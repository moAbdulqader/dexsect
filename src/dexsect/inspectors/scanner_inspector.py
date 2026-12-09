import os
import time
import zipfile
from pathlib import Path
from typing import Dict, List, Set, Tuple

from ..core.context import ArtifactUnit, PipelineContext
from ..core.utils import ASCII_STR_RE, extract_strings_chunked
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult
from .text_scanner import classify_code_scope, record_domain_scope, scan_text_lines


TEXT_EXTS = {
    ".java", ".kt", ".xml", ".json", ".js", ".mjs", ".html", ".htm",
    ".properties", ".yml", ".yaml", ".txt", ".env", ".hasm",
}
MAX_SCAN_FILE_BYTES = 15 * 1024 * 1024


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
    owned_layers = ["dex", "java", "resources", "assets", "framework", "native", "correlated"]

    def _scan_raw_dex_strings(
        self,
        uid: str,
        apk_path: Path,
        profile: str,
        findings: List[FindingItem],
        strings_rows: List[tuple],
        seen_domains: Dict[str, Dict[str, str]],
        seen_values: Set[Tuple[str, str, str, str]],
    ) -> None:
        try:
            if not apk_path.is_file() or not zipfile.is_zipfile(apk_path):
                return
            with zipfile.ZipFile(apk_path, "r") as zf:
                for zi in zf.infolist():
                    if not zi.filename.lower().endswith(".dex") or "/" in zi.filename:
                        continue
                    data = zf.read(zi)
                    dex_strs = [m.decode("ascii", errors="ignore") for m in ASCII_STR_RE.findall(data)]
                    scan_text_lines(
                        uid, "dex", f"{apk_path.name}!{zi.filename}", dex_strs, profile, "app",
                        findings, strings_rows, seen_domains, seen_values,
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

        seen_values: Set[Tuple[str, str, str, str]] = set()
        scanned_files = 0
        last_tick = time.time()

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
                    findings, strings_rows, seen_domains, seen_values,
                )

            layer_roots: List[Tuple[str, Path]] = []
            if java_dir and java_dir.is_dir() and unit.unit_id not in already_java_units:
                src_sub = java_dir / "sources"
                layer_roots.append(("java", src_sub if src_sub.is_dir() else java_dir))
            if dec and dec.is_dir():
                for sub, lyr in (("res", "resources"), ("assets", "assets"), ("unknown", "assets")):
                    if (dec / sub).is_dir():
                        layer_roots.append((lyr, dec / sub))
            if fw_dir and fw_dir.is_dir():
                layer_roots.append(("framework", fw_dir))
            if nat_dir and nat_dir.is_dir():
                layer_roots.append(("native", nat_dir))

            for layer, root_p in layer_roots:
                for root, dirs, files in os.walk(root_p):
                    if layer == "java":
                        dirs[:] = [d for d in dirs if not d.startswith("sources.partial_")]
                    for fn in files:
                        fp = Path(root) / fn
                        if fp.suffix.lower() not in TEXT_EXTS:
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
                        if layer == "java":
                            try:
                                cls_name = fp.relative_to(root_p).with_suffix("").as_posix().replace("/", ".")
                                eff_scope = classify_code_scope(cls_name, app_pkg)
                            except ValueError:
                                pass
                        scan_text_lines(
                            unit.unit_id, layer, str(fp), lines, profile, eff_scope,
                            findings, strings_rows, seen_domains, seen_values, class_name=cls_name,
                        )

            has_nat_strings = bool(nat_dir and nat_dir.is_dir() and any(nat_dir.rglob("strings.txt")))
            if not has_nat_strings and unit.custom_so_paths and profile != "fast":
                for so_str in unit.custom_so_paths:
                    so_p = Path(so_str)
                    if so_p.is_file():
                        strs = extract_strings_chunked(so_p, max_strings=30000)
                        scan_text_lines(
                            unit.unit_id, "native", str(so_p), strs, profile, "app",
                            findings, strings_rows, seen_domains, seen_values,
                        )

        for uid, dom_map in seen_domains.items():
            for d, d_scope in sorted(dom_map.items()):
                findings.append(FindingItem(
                    catalog_id="NET-001", domain="Network & URLs", subdomain="Hosts",
                    unit_id=uid, layer="correlated", title="Domain", value=d, scope=d_scope,
                ))

        inserted = db.insert_findings(findings)
        str_inserted = db.insert_strings(strings_rows)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary={"files_scanned": scanned_files, "strings_indexed": str_inserted},
        )
