import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Set

from ..core.context import ArtifactUnit, PipelineContext
from ..parsers.elf import ELF_MAGIC, parse_elf
from ..phases.fingerprint import FRAMEWORK_SO_PREFIXES
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult


def _is_elf(path: Path) -> bool:
    try:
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

    def run(
        self,
        ctx: PipelineContext,
        db: FindingsDB,
        units: List[ArtifactUnit],
        profile: str,
    ) -> InspectorResult:
        t0 = time.time()
        findings: List[FindingItem] = []
        summary: Dict[str, Any] = {}
        include_all_so = bool(getattr(ctx.cfg, "all_so", False))

        java_native_methods: Dict[str, Set[str]] = {}
        for r in db.query_findings(catalog_ids=["COD-003"]):
            cls = r.get("class_name") or ""
            mth = r.get("method_name") or ""
            if cls and mth:
                java_native_methods.setdefault(r["unit_id"], set()).add(f"{cls}.{mth}")

        for unit in units:
            dec = Path(unit.decode_dir) if unit.decode_dir else None
            fw_dir = Path(unit.frameworks_dir) if unit.frameworks_dir else None

            fp_done = (unit.phase_status.get("fingerprint") == "SUCCESS")
            so_candidates: List[Path] = []
            if unit.custom_so_paths:
                so_candidates.extend(Path(p) for p in unit.custom_so_paths if Path(p).is_file())
            if include_all_so and dec and (dec / "lib").is_dir():
                for p in (dec / "lib").rglob("*.so"):
                    if p.is_file():
                        so_candidates.append(p)
            if dec and dec.is_dir():
                existing_set = set(so_candidates)
                for root, _dirs, files in os.walk(dec):
                    rel_root = Path(root).relative_to(dec).as_posix()
                    if rel_root.startswith(("smali", "res", "META-INF")):
                        continue
                    for fn in sorted(files):
                        p = Path(root) / fn
                        if p in existing_set:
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

            jni_matched = 0
            for so_p in sorted(set(so_candidates)):
                rel = so_p.relative_to(dec).as_posix() if (dec and so_p.is_relative_to(dec)) else so_p.name
                loc_tag = so_p.parent.name
                elf = parse_elf(so_p)

                findings.append(FindingItem(
                    catalog_id="NAT-001", domain="Native Libraries", subdomain="ELF",
                    unit_id=unit.unit_id, layer="native", title=so_p.name,
                    value=f"{rel} (dir={loc_tag}, size={elf['size_bytes']})", file_path=str(so_p),
                ))
                findings.append(FindingItem(
                    catalog_id="NAT-002", domain="Native Libraries", subdomain="ELF",
                    unit_id=unit.unit_id, layer="native", title=f"ELF Header ({so_p.name})",
                    value=f"{elf['machine']} | {elf['elf_type']} | build_id={elf['build_id'] or '-'} | needed={elf['needed_libs']}",
                    file_path=str(so_p), extra={"needed": elf["needed_libs"], "soname": elf["soname"], "build_id": elf["build_id"]},
                ))
                hard = {"nx": elf["nx"], "relro": elf["relro"], "pie": elf["pie"], "stripped": elf["stripped"]}
                findings.append(FindingItem(
                    catalog_id="NAT-003", domain="Native Libraries", subdomain="Hardening",
                    unit_id=unit.unit_id, layer="native", title=f"ELF Hardening ({so_p.name})",
                    value=f"NX={elf['nx']}, RELRO={elf['relro']}, PIE={elf['pie']}, stripped={elf['stripped']}",
                    file_path=str(so_p), extra=hard,
                ))

                if profile == "deep":
                    for sym in elf["exported_functions"][:500]:
                        findings.append(FindingItem(
                            catalog_id="NAT-004", domain="Native Libraries", subdomain="Symbols",
                            unit_id=unit.unit_id, layer="native", title=f"Export ({so_p.name})",
                            value=sym, file_path=str(so_p),
                        ))

                declared_set = java_native_methods.get(unit.unit_id, set())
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
                        file_path=str(so_p), extra={"raw": j["symbol"], "java_match": java_match},
                    ))

            for fw in unit.framework_plan:
                ftype = fw.get("framework")
                if ftype == "Flutter":
                    pkgs = []
                    if fw_dir and (fw_dir / "flutter" / "dart_packages.txt").is_file():
                        pkgs = (fw_dir / "flutter" / "dart_packages.txt").read_text(encoding="utf-8", errors="ignore").splitlines()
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
                    findings.append(FindingItem(
                        catalog_id="WEB-001", domain="Frameworks", subdomain="Web Hybrid",
                        unit_id=unit.unit_id, layer="framework", title="Web Directories",
                        value=", ".join(fw.get("web_dirs", [])),
                    ))
                elif ftype == "Xamarin":
                    findings.append(FindingItem(
                        catalog_id="XAM-001", domain="Frameworks", subdomain="Xamarin",
                        unit_id=unit.unit_id, layer="framework", title="Xamarin Assemblies",
                        value=f"dlls={len(fw.get('dll_paths', []))}, blobs={len(fw.get('blobs', []))}",
                    ))

            summary[unit.unit_id] = {"so_inspected": len(so_candidates), "jni_java_matched": jni_matched}

        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary=summary,
        )
