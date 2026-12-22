import os
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from ..core.context import ArtifactUnit, PipelineContext
from ..core.utils import collect_java_roots as _collect_java_roots, extract_dex_strings, extract_strings_chunked, safe_copy_zip_member, safe_read_zip_bytes
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult
from .text_scanner import classify_code_scope, record_domain_scope, scan_text_lines


TEXT_EXTS = {
    ".java", ".kt", ".xml", ".json", ".js", ".mjs", ".cjs",
    ".ts", ".tsx", ".jsx", ".cs", ".dart", ".asm",
    ".html", ".htm", ".properties", ".yml", ".yaml", ".txt", ".env", ".hasm",
}
MAX_SCAN_FILE_BYTES = 15 * 1024 * 1024
MAX_SCAN_DEX_BYTES = 128 * 1024 * 1024


class ScannerInspector(BaseInspector):
    name = "scanner"
    description = "Single-pass multi-layer scanner for URLs, custom schemes, IPv4/IPv6, emails, secrets, Base64 & strings"
    domains = ["Network & URLs", "Configuration & IDs", "Strings & Constants", "Native Libraries"]
    catalog_ids = [
        "URL-001", "URL-002", "URL-003", "URL-004",
        "NET-001", "NET-002", "NET-003", "NET-004",
        "CFG-004", "CFG-005", "NAT-006",
        "STR-001", "STR-002", "STR-003", "STR-004",
    ]
    owned_layers = ["dex", "java", "smali", "resources", "assets", "framework", "native", "correlated"]

    def _scan_raw_dex_strings(
        self,
        uid: str,
        apk_path: Path,
        profile: str,
        findings: List[FindingItem],
        strings_rows: List[tuple],
        seen_domains: Dict[str, Dict[str, str]],
        seen_values: Set[Tuple[Any, ...]],
        budget_state: Dict[str, int],
    ) -> None:
        try:
            if apk_path.is_symlink() or not apk_path.is_file() or not zipfile.is_zipfile(apk_path):
                return
            with zipfile.ZipFile(apk_path, "r") as zf:
                for zi in zf.infolist():
                    if not zi.filename.lower().endswith(".dex") or zi.filename.endswith("/"):
                        continue
                    try:
                        data = safe_read_zip_bytes(zf, zi, max_bytes=MAX_SCAN_DEX_BYTES)
                    except ValueError:
                        continue
                    dex_strs = extract_dex_strings(data)
                    scan_text_lines(
                        uid, "dex", f"{apk_path.name}!{zi.filename}", dex_strs, profile, "app",
                        findings, strings_rows, seen_domains, seen_values,
                        quoted_only=False, budget_state=budget_state,
                    )
        except (zipfile.BadZipFile, OSError, Exception):
            pass

    def run(
        self,
        ctx: PipelineContext,
        db: FindingsDB,
        units: List[ArtifactUnit],
        profile: str,
    ) -> InspectorResult:
        t0 = time.time()
        findings: List[FindingItem] = []
        strings_rows: List[tuple] = []
        seen_domains: Dict[str, Dict[str, str]] = {}
        for uid, dom_map in ctx.runtime_cache.get("java_seen_domains", {}).items():
            for d_host, d_scope in dom_map.items():
                record_domain_scope(seen_domains, uid, d_host, d_scope)
        already_java_units: Set[str] = ctx.runtime_cache.get("java_scanned_units", set())
        app_pkgs: Dict[str, str] = {
            r["unit_id"]: r["value"] for r in db.query_findings(catalog_ids=["APP-001"])
        }

        seen_values: Set[Tuple[Any, ...]] = set()
        budget_state: Dict[str, int] = {"app_str": 0, "other_str": 0}
        scanned_files = 0
        last_tick = time.time()
        skip_so_strings = bool(getattr(ctx.cfg, "is_skipped", lambda _: False)("so-strings"))

        for unit in units:
            dec = Path(unit.decode_dir) if unit.decode_dir else None
            java_dir = Path(unit.java_dir) if unit.java_dir else None
            fw_dir = Path(unit.frameworks_dir) if unit.frameworks_dir else None
            nat_dir = Path(unit.native_dir) if unit.native_dir else None
            app_pkg = app_pkgs.get(unit.unit_id, "")

            if unit.source_path:
                ctx.ui.push_stream(f"Scanning raw DEX string pools: {unit.name}")
                ctx.ui.render()
                self._scan_raw_dex_strings(
                    unit.unit_id, Path(unit.source_path), profile,
                    findings, strings_rows, seen_domains, seen_values, budget_state,
                )

            layer_roots: List[Tuple[str, Path]] = []
            java_roots = _collect_java_roots(java_dir) if java_dir else []
            if java_roots and unit.unit_id not in already_java_units:
                for jroot in java_roots:
                    layer_roots.append(("java", jroot))

            if dec and not dec.is_symlink() and dec.is_dir():
                for sub, lyr in (("res", "resources"), ("assets", "assets"), ("unknown", "assets")):
                    cand = dec / sub
                    if cand.is_dir() and not cand.is_symlink():
                        layer_roots.append((lyr, cand))
                if not java_roots:
                    for sdir in sorted(dec.iterdir()):
                        if not sdir.is_symlink() and sdir.is_dir() and sdir.name.startswith("smali"):
                            layer_roots.append(("smali", sdir))

            if fw_dir and not fw_dir.is_symlink() and fw_dir.is_dir():
                layer_roots.append(("framework", fw_dir))
            if nat_dir and not nat_dir.is_symlink() and nat_dir.is_dir():
                layer_roots.append(("native", nat_dir))

            for layer, root_p in layer_roots:
                allowed_exts = {".smali"} if layer == "smali" else TEXT_EXTS
                for root, dirs, files in os.walk(root_p):
                    if layer == "java":
                        dirs[:] = [
                            d for d in sorted(dirs)
                            if not d.startswith("sources.partial_") and d != "embedded_dex"
                            and not (Path(root) / d).is_symlink()
                        ]
                    else:
                        dirs[:] = [d for d in sorted(dirs) if not (Path(root) / d).is_symlink()]
                    for fn in sorted(files):
                        fp = Path(root) / fn
                        if fp.is_symlink() or fp.suffix.lower() not in allowed_exts:
                            continue
                        try:
                            if fp.stat().st_size > MAX_SCAN_FILE_BYTES:
                                continue
                            lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
                        except OSError:
                            continue
                        scanned_files += 1
                        if time.time() - last_tick >= 0.3:
                            last_tick = time.time()
                            ctx.ui.push_stream(f"[{layer}] {scanned_files} files | {fn}")
                            ctx.ui.render()
                        cls_name = ""
                        eff_scope = "app"
                        if layer in ("java", "smali"):
                            try:
                                cls_name = fp.relative_to(root_p).with_suffix("").as_posix().replace("/", ".")
                                eff_scope = classify_code_scope(cls_name, app_pkg)
                            except ValueError:
                                pass
                        is_raw_strings = (
                            (layer == "native" and fn == "strings.txt")
                            or (layer == "framework" and fn.endswith("_strings.txt"))
                        )
                        scan_text_lines(
                            unit.unit_id, layer, str(fp), lines, profile, eff_scope,
                            findings, strings_rows, seen_domains, seen_values,
                            class_name=cls_name, quoted_only=(not is_raw_strings), budget_state=budget_state,
                        )

            has_nat_strings = bool(
                nat_dir and not nat_dir.is_symlink() and nat_dir.is_dir()
                and any(not p.is_symlink() and p.is_file() for p in nat_dir.rglob("strings.txt"))
            )
            if (not skip_so_strings) and (not has_nat_strings) and unit.custom_so_paths and profile != "fast":
                zip_so_list = [str(s)[6:] for s in unit.custom_so_paths if str(s).startswith("zip://")]
                for so_str in unit.custom_so_paths:
                    if str(so_str).startswith("zip://"):
                        continue
                    so_p = Path(so_str)
                    if not so_p.is_symlink() and so_p.is_file():
                        strs = extract_strings_chunked(so_p, max_strings=30000)
                        scan_text_lines(
                            unit.unit_id, "native", str(so_p), strs, profile, "app",
                            findings, strings_rows, seen_domains, seen_values,
                            quoted_only=False, budget_state=budget_state,
                        )
                if zip_so_list and unit.source_path:
                    src_zip = Path(unit.source_path)
                    if not src_zip.is_symlink() and src_zip.is_file() and zipfile.is_zipfile(src_zip):
                        with tempfile.TemporaryDirectory(prefix="dexsect_scnso_") as td:
                            td_p = Path(td)
                            td_res = td_p.resolve()
                            with zipfile.ZipFile(src_zip, "r") as zf:
                                for idx_z, zname in enumerate(sorted(set(zip_so_list))):
                                    dest = (td_p / f"{idx_z:03d}_{Path(zname).name}").resolve()
                                    if not dest.is_relative_to(td_res):
                                        continue
                                    try:
                                        safe_copy_zip_member(zf, zname, dest, max_bytes=MAX_SCAN_DEX_BYTES)
                                        strs = extract_strings_chunked(dest, max_strings=30000)
                                        scan_text_lines(
                                            unit.unit_id, "native", f"{src_zip.name}!{zname}", strs, profile, "app",
                                            findings, strings_rows, seen_domains, seen_values,
                                            quoted_only=False, budget_state=budget_state,
                                        )
                                    except Exception:
                                        continue

        for uid, dom_map in sorted(seen_domains.items()):
            for d, d_scope in sorted(dom_map.items()):
                findings.append(FindingItem(
                    catalog_id="NET-001", domain="Network & URLs", subdomain="Hosts",
                    unit_id=uid, layer="correlated", title="Domain", value=d, scope=d_scope,
                ))

        cov_ev = []
        if budget_state.get("dropped_app_noisy", 0):
            cov_ev.append({"unit_id": "0000", "phase_or_inspector": self.name, "reason_code": "TEXT_APP_NOISY_CAP", "cap_limit": 80000, "actual_count": budget_state.get("app_str", 0) + budget_state["dropped_app_noisy"], "dropped_count": budget_state["dropped_app_noisy"], "mode": profile})
        if budget_state.get("dropped_other_noisy", 0):
            cov_ev.append({"unit_id": "0000", "phase_or_inspector": self.name, "reason_code": "TEXT_OTHER_NOISY_CAP", "cap_limit": 25000, "actual_count": budget_state.get("other_str", 0) + budget_state["dropped_other_noisy"], "dropped_count": budget_state["dropped_other_noisy"], "mode": profile})
        if budget_state.get("dropped_strings_index", 0):
            cov_ev.append({"unit_id": "0000", "phase_or_inspector": self.name, "reason_code": "STRINGS_INDEX_CAP", "cap_limit": 100000, "actual_count": 100000 + budget_state["dropped_strings_index"], "dropped_count": budget_state["dropped_strings_index"], "mode": profile})
        if cov_ev and hasattr(db, "record_coverage_events"):
            db.record_coverage_events(cov_ev)
        inserted = db.insert_findings(findings)
        str_inserted = db.insert_strings(strings_rows)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary={"files_scanned": scanned_files, "strings_indexed": str_inserted},
        )
