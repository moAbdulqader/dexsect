import json
import os
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Set

from ..core.context import ArtifactUnit, PipelineContext
from ..core.utils import safe_copy_zip_member
from ..parsers.elf import ELF_MAGIC, parse_elf
from ..phases.fingerprint import FRAMEWORK_SO_PREFIXES
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult


MAX_ZIP_SO_BYTES = 128 * 1024 * 1024


def _is_elf(path: Path) -> bool:
    try:
        if path.is_symlink():
            return False
        with path.open("rb") as f:
            return f.read(4) == ELF_MAGIC
    except OSError:
        return False


class NativeFwInspector(BaseInspector):
    name = "native_fw"
    description = "Inspect ELF hardening, BuildID, JNI cross-refs, and unpacked framework artifacts"
    domains = ["Native Libraries", "Frameworks"]
    catalog_ids = [
        "NAT-001", "NAT-002", "NAT-003", "NAT-004", "NAT-005",
        "FLT-001", "RN-001", "UNT-001", "WEB-001", "XAM-001",
    ]
    owned_layers = ["native", "framework"]

    def _inspect_so_list(
        self,
        unit: ArtifactUnit,
        so_list: List[Path],
        dec: Path | None,
        zip_rel_map: Dict[Path, str],
        declared_set: Set[str],
        profile: str,
        findings: List[FindingItem],
    ) -> int:
        jni_matched = 0
        for so_p in so_list:
            if so_p in zip_rel_map:
                rel = zip_rel_map[so_p]
                loc_tag = Path(rel).parent.name or "apk_zip"
                stored_fp = f"{unit.source_path}!{rel}"
            else:
                rel = so_p.relative_to(dec).as_posix() if (dec and so_p.is_relative_to(dec)) else so_p.name
                loc_tag = so_p.parent.name
                stored_fp = str(so_p)

            elf = parse_elf(so_p)
            relro_lvl = elf.get("relro_level", "none")
            canary = elf.get("stack_canary", False)

            findings.append(FindingItem(
                catalog_id="NAT-001", domain="Native Libraries", subdomain="ELF",
                unit_id=unit.unit_id, layer="native", title=so_p.name,
                value=f"{rel} (dir={loc_tag}, size={elf['size_bytes']})", file_path=stored_fp,
            ))
            findings.append(FindingItem(
                catalog_id="NAT-002", domain="Native Libraries", subdomain="ELF",
                unit_id=unit.unit_id, layer="native", title=f"ELF Header ({so_p.name})",
                value=f"{elf['machine']} | {elf['elf_type']} | build_id={elf['build_id'] or '-'} | needed={elf['needed_libs']}",
                file_path=stored_fp, extra={"needed": elf["needed_libs"], "soname": elf["soname"], "build_id": elf["build_id"]},
            ))
            hard = {
                "nx": elf["nx"], "relro": elf["relro"], "relro_level": relro_lvl,
                "pie": elf["pie"], "stack_canary": canary, "stripped": elf["stripped"],
            }
            findings.append(FindingItem(
                catalog_id="NAT-003", domain="Native Libraries", subdomain="Hardening",
                unit_id=unit.unit_id, layer="native", title=f"ELF Hardening ({so_p.name})",
                value=f"NX={elf['nx']}, RELRO={elf['relro']} ({relro_lvl}), PIE={elf['pie']}, Canary={canary}, stripped={elf['stripped']}",
                file_path=stored_fp, extra=hard,
            ))

            if profile == "deep":
                tot_exp = len(elf["exported_functions"])
                if tot_exp > 500:
                    findings_cov_buf = getattr(self, "_cov_buf", None)
                    if findings_cov_buf is not None:
                        findings_cov_buf.append({
                            "unit_id": unit.unit_id, "phase_or_inspector": self.name,
                            "reason_code": "ELF_EXPORTS_CAP", "cap_limit": 500,
                            "actual_count": tot_exp, "dropped_count": tot_exp - 500,
                            "mode": profile, "details": so_p.name,
                        })
                for sym in elf["exported_functions"][:500]:
                    findings.append(FindingItem(
                        catalog_id="NAT-004", domain="Native Libraries", subdomain="Symbols",
                        unit_id=unit.unit_id, layer="native", title=f"Export ({so_p.name})",
                        value=sym, file_path=stored_fp,
                    ))

            for j in elf["jni_exports"]:
                dem = j["demangled"]
                base_sig = dem.split("(", 1)[0]
                java_match = base_sig in declared_set
                if java_match:
                    jni_matched += 1
                findings.append(FindingItem(
                    catalog_id="NAT-005", domain="Native Libraries", subdomain="JNI",
                    unit_id=unit.unit_id, layer="native", title=f"JNI ({so_p.name})",
                    value=f"{dem}  [raw={j['symbol']}, java_match={java_match}]",
                    file_path=stored_fp, extra={"raw": j["symbol"], "java_match": java_match},
                ))
        return jni_matched

    def run(
        self,
        ctx: PipelineContext,
        db: FindingsDB,
        units: List[ArtifactUnit],
        profile: str,
    ) -> InspectorResult:
        t0 = time.time()
        findings: List[FindingItem] = []
        self._cov_buf: List[Dict[str, Any]] = []
        summary: Dict[str, Any] = {}
        include_all_so = bool(getattr(ctx.cfg, "all_so", False))

        java_native_methods: Dict[str, Set[str]] = {}
        for r in db.query_findings(catalog_ids=["COD-003"]):
            cls = r.get("class_name") or ""
            mth = r.get("method_name") or ""
            if cls and mth:
                java_native_methods.setdefault(r["unit_id"], set()).add(f"{cls}.{mth}")

        all_units = ctx.state.get_units() or units
        main_split_methods: Set[str] = set()
        for u_all in all_units:
            if u_all.role in ("MAIN", "SPLIT"):
                main_split_methods.update(java_native_methods.get(u_all.unit_id, set()))

        for unit in units:
            dec = Path(unit.decode_dir) if unit.decode_dir else None
            fw_dir = Path(unit.frameworks_dir) if unit.frameworks_dir else None

            fp_done = (unit.phase_status.get("fingerprint") == "SUCCESS")
            so_candidates: List[Path] = []
            zip_so_entries: List[str] = []
            if unit.custom_so_paths:
                for raw_p in unit.custom_so_paths:
                    if str(raw_p).startswith("zip://"):
                        zip_so_entries.append(str(raw_p)[6:])
                    elif not Path(raw_p).is_symlink() and Path(raw_p).is_file():
                        so_candidates.append(Path(raw_p))

            if include_all_so and dec and (dec / "lib").is_dir() and not (dec / "lib").is_symlink():
                for p in (dec / "lib").rglob("*.so"):
                    if not p.is_symlink() and p.is_file():
                        so_candidates.append(p)

            if dec and dec.is_dir() and not dec.is_symlink():
                existing_set = set(so_candidates)
                for root, dirs, files in os.walk(dec):
                    rel_root = Path(root).relative_to(dec).as_posix()
                    if rel_root == ".":
                        dirs[:] = [
                            d for d in sorted(dirs)
                            if not d.startswith(("smali", "META-INF")) and not (dec / d).is_symlink()
                        ]
                    elif rel_root == "res":
                        dirs[:] = [
                            d for d in sorted(dirs)
                            if (d == "raw" or d.startswith("raw-")) and not (Path(root) / d).is_symlink()
                        ]
                        continue
                    else:
                        dirs[:] = [d for d in sorted(dirs) if not (Path(root) / d).is_symlink()]

                    for fn in sorted(files):
                        p = Path(root) / fn
                        if p.is_symlink() or p in existing_set:
                            continue
                        try:
                            fsz = p.stat().st_size
                        except OSError:
                            continue
                        if fn.lower().endswith(".so") or (p.suffix == "" and fsz >= 64 and _is_elf(p)):
                            if rel_root.startswith("lib"):
                                if not include_all_so and (unit.custom_so_paths or (fp_done and unit.framework_so_paths)):
                                    continue
                                if not include_all_so and any(fn.lower().startswith(pref) for pref in FRAMEWORK_SO_PREFIXES):
                                    continue
                                so_candidates.append(p)
                            else:
                                if not include_all_so and any(fn.lower().startswith(pref) for pref in FRAMEWORK_SO_PREFIXES):
                                    continue
                                so_candidates.append(p)

            if unit.role in ("MAIN", "SPLIT"):
                declared_set = java_native_methods.get(unit.unit_id, set()) | main_split_methods
            else:
                declared_set = java_native_methods.get(unit.unit_id, set())

            jni_matched = 0
            total_inspected = 0
            ordered_disk_so = sorted(set(so_candidates))
            if ordered_disk_so:
                total_inspected += len(ordered_disk_so)
                jni_matched += self._inspect_so_list(
                    unit, ordered_disk_so, dec, {}, declared_set, profile, findings
                )
            elif zip_so_entries and unit.source_path:
                src_p = Path(unit.source_path)
                if not src_p.is_symlink() and src_p.is_file() and zipfile.is_zipfile(src_p):
                    with tempfile.TemporaryDirectory(prefix="dexsect_zipso_") as td:
                        td_p = Path(td)
                        td_res = td_p.resolve()
                        zip_paths: List[Path] = []
                        zip_rel_map: Dict[Path, str] = {}
                        with zipfile.ZipFile(src_p, "r") as zf:
                            for idx_z, zname in enumerate(sorted(set(zip_so_entries))):
                                dest = (td_p / f"{idx_z:03d}_{Path(zname).name}").resolve()
                                if not dest.is_relative_to(td_res):
                                    continue
                                try:
                                    safe_copy_zip_member(zf, zname, dest, max_bytes=MAX_ZIP_SO_BYTES)
                                    zip_paths.append(dest)
                                    zip_rel_map[dest] = zname
                                except Exception:
                                    continue
                        total_inspected += len(zip_paths)
                        jni_matched += self._inspect_so_list(
                            unit, zip_paths, None, zip_rel_map, declared_set, profile, findings
                        )

            for fw in unit.framework_plan:
                ftype = fw.get("framework")
                if ftype == "Flutter":
                    pkgs = []
                    dp_file = (fw_dir / "flutter" / "dart_packages.txt") if fw_dir else None
                    if dp_file and not dp_file.is_symlink() and dp_file.is_file():
                        pkgs = dp_file.read_text(encoding="utf-8", errors="ignore").splitlines()
                    findings.append(FindingItem(
                        catalog_id="FLT-001", domain="Frameworks", subdomain="Flutter",
                        unit_id=unit.unit_id, layer="framework", title="Flutter Metadata",
                        value=f"mode={fw.get('mode')}, dart_packages={len(pkgs)}",
                        extra={"packages_sample": pkgs[:30]},
                    ))
                elif ftype == "ReactNative":
                    for b in fw.get("bundles", []):
                        findings.append(FindingItem(
                            catalog_id="RN-001", domain="Frameworks", subdomain="React Native",
                            unit_id=unit.unit_id, layer="framework", title=b.get("rel_path", "bundle"),
                            value=f"format={b.get('format')}, hermes_version={b.get('hermes_version')}",
                            file_path=b.get("path", ""), extra=b,
                        ))
                elif ftype in ("Unity_IL2CPP", "Unity_Mono"):
                    findings.append(FindingItem(
                        catalog_id="UNT-001", domain="Frameworks", subdomain="Unity",
                        unit_id=unit.unit_id, layer="framework", title=ftype,
                        value=json.dumps(fw.get("metadata_info") or {"dlls": len(fw.get("dll_paths", []))}),
                        extra=fw,
                    ))
                elif ftype == "WebHybrid":
                    cfg_files: List[str] = []
                    if dec and dec.is_dir():
                        for cand in (dec / "res" / "xml" / "config.xml", dec / "assets" / "capacitor.config.json"):
                            if not cand.is_symlink() and cand.is_file():
                                cfg_files.append(cand.relative_to(dec).as_posix())
                    js_cnt = html_cnt = map_cnt = 0
                    zip_web_prefs: List[str] = []
                    for wd_str in fw.get("web_dirs", []):
                        if isinstance(wd_str, str) and wd_str.startswith("zip://"):
                            zip_web_prefs.append(wd_str[6:].rstrip("/") + "/")
                            continue
                        wd = Path(wd_str)
                        if not wd.is_symlink() and wd.is_dir():
                            for wf in wd.rglob("*"):
                                if wf.is_symlink() or not wf.is_file():
                                    continue
                                sfx = wf.suffix.lower()
                                if sfx in (".js", ".mjs"):
                                    js_cnt += 1
                                elif sfx in (".html", ".htm"):
                                    html_cnt += 1
                                elif sfx == ".map":
                                    map_cnt += 1
                    if zip_web_prefs and unit.source_path:
                        src_w = Path(unit.source_path)
                        if not src_w.is_symlink() and src_w.is_file() and zipfile.is_zipfile(src_w):
                            with zipfile.ZipFile(src_w, "r") as zf:
                                for nm in zf.namelist():
                                    if nm.endswith("/") or not any(nm.startswith(pref) for pref in zip_web_prefs):
                                        continue
                                    low_nm = nm.lower()
                                    if low_nm.endswith((".js", ".mjs")):
                                        js_cnt += 1
                                    elif low_nm.endswith((".html", ".htm")):
                                        html_cnt += 1
                                    elif low_nm.endswith(".map"):
                                        map_cnt += 1
                    web_extra = {
                        "web_dirs": fw.get("web_dirs", []),
                        "configs": cfg_files,
                        "js_files": js_cnt,
                        "html_files": html_cnt,
                        "sourcemap_files": map_cnt,
                    }
                    findings.append(FindingItem(
                        catalog_id="WEB-001", domain="Frameworks", subdomain="Web Hybrid",
                        unit_id=unit.unit_id, layer="framework", title="Web Hybrid Artifacts",
                        value=f"configs={cfg_files or '-'} | js={js_cnt}, html={html_cnt}, sourcemaps={map_cnt} | dirs={', '.join(fw.get('web_dirs', []))}",
                        extra=web_extra,
                    ))
                elif ftype == "Xamarin":
                    findings.append(FindingItem(
                        catalog_id="XAM-001", domain="Frameworks", subdomain="Xamarin",
                        unit_id=unit.unit_id, layer="framework", title="Xamarin Assemblies",
                        value=f"dlls={len(fw.get('dll_paths', []))}, blobs={len(fw.get('blobs', []))}",
                    ))

            summary[unit.unit_id] = {"so_inspected": total_inspected, "jni_java_matched": jni_matched}

        if self._cov_buf and hasattr(db, "record_coverage_events"):
            db.record_coverage_events(self._cov_buf)
        self._cov_buf = []
        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary=summary,
        )
