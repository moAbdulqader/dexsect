import os
import re
import time
import zipfile
from pathlib import Path
from typing import Dict, List, Set, Tuple

from ..core.context import ArtifactUnit, PipelineContext
from ..core.utils import ASCII_STR_RE, extract_strings_chunked
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult


URL_STD_RE = re.compile(r"(https?|wss?|ftp|rtsp|rtmp)://[^\s\"'<>\\`\)\]]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))(?::(\d{1,5}))?\b")
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,12}\b")
PATH_RE = re.compile(r"['\"](/(?:data/data|data/user|sdcard|storage/emulated|proc|system/bin|system/xbin|vendor)/[^'\"\s<>]{2,120})['\"]")
DB_URI_RE = re.compile(r"(?:jdbc:[a-z0-9]+://|mongodb(?:\+srv)?://|postgres(?:ql)?://|mysql://|redis://)[^\s\"'<>]+", re.IGNORECASE)
UUID_RE = re.compile(r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b")

SECRET_PREFILTER_RE = re.compile(r"(?:AKIA|AIza|PRIVATE KEY-----|eyJ|sk_live_|gh[pousr]_|xox[baprs]-)")
SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("AWS Access Key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("Google/Firebase API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("Private Key Header", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)")),
    ("JWT Token", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b")),
    ("Stripe Live Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b")),
    ("GitHub Token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,})\b")),
    ("Slack Token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b")),
]

TEXT_EXTS = {
    ".java", ".kt", ".xml", ".json", ".js", ".mjs", ".html", ".htm",
    ".properties", ".yml", ".yaml", ".txt", ".env", ".hasm",
}
MAX_SCAN_FILE_BYTES = 15 * 1024 * 1024


def _extract_host(url: str) -> str:
    try:
        rest = url.split("://", 1)[1]
        host_port = rest.split("/", 1)[0].split("?", 1)[0].split("@")[-1]
        if host_port.startswith("["):
            return host_port.split("]", 1)[0] + "]"
        return host_port.split(":", 1)[0].lower()
    except Exception:
        return ""


class ScannerInspector(BaseInspector):
    name = "scanner"
    description = "Single-pass multi-layer scanner for URLs, domains, IPs, emails, secrets, DB URIs & strings"
    domains = ["Network & URLs", "Configuration & IDs", "Strings & Constants", "Native Libraries"]
    catalog_ids = [
        "URL-001", "URL-002", "URL-003", "URL-004",
        "NET-001", "NET-002", "NET-003", "NET-004",
        "CFG-004", "CFG-005", "NAT-006",
        "STR-001", "STR-002", "STR-003", "STR-004",
    ]

    def _scan_lines(
        self,
        uid: str,
        layer: str,
        file_path: str,
        lines: List[str],
        profile: str,
        findings: List[FindingItem],
        strings_rows: List[tuple],
        seen_domains: Dict[str, Set[str]],
        seen_values: Set[Tuple[str, str, str]],
    ) -> None:
        for ln_no, line in enumerate(lines, start=1):
            if not line:
                continue

            # URLs & DB URIs (never truncate minified JS lines!)
            if "://" in line:
                for m in URL_STD_RE.finditer(line):
                    url = m.group(0).rstrip(".,;:\"'")
                    if len(url) > 512:
                        url = url[:512]
                    proto = m.group(1).lower()
                    cid = "URL-001" if proto in ("http", "https") else ("URL-002" if proto in ("ws", "wss") else "URL-003")
                    key = (cid, uid, layer, url)
                    if key not in seen_values:
                        seen_values.add(key)
                        findings.append(FindingItem(
                            catalog_id=cid, domain="Network & URLs", subdomain="URLs",
                            unit_id=uid, layer=layer, title=proto.upper(),
                            value=url, file_path=file_path, line_no=ln_no,
                        ))
                        if layer == "native":
                            findings.append(FindingItem(
                                catalog_id="NAT-006", domain="Native Libraries", subdomain="Strings",
                                unit_id=uid, layer="native", title="Native URL",
                                value=url, file_path=file_path, line_no=ln_no,
                            ))
                    host = _extract_host(url)
                    if host and "." in host and not host.replace(".", "").isdigit() and "${" not in host:
                        seen_domains.setdefault(uid, set()).add(host)

                if "jdbc:" in line or "mongodb" in line or "postgres" in line or "mysql:" in line or "redis:" in line:
                    for m in DB_URI_RE.finditer(line):
                        findings.append(FindingItem(
                            catalog_id="CFG-005", domain="Configuration & IDs", subdomain="Configs",
                            unit_id=uid, layer=layer, title="DB Connection URI",
                            value=m.group(0)[:300], file_path=file_path, line_no=ln_no,
                        ))

            # IPv4 (fast check for digits + dot, skip huge single-line minified JS arrays unless short)
            if "." in line and len(line) <= 16384 and any(ch.isdigit() for ch in line[:256] + line[-256:]):
                for m in IPV4_RE.finditer(line):
                    ip = m.group(1)
                    if ip in ("0.0.0.0", "127.0.0.1", "255.255.255.255") or ip.startswith("0."):
                        continue
                    val = f"{ip}:{m.group(2)}" if m.group(2) else ip
                    key = ("NET-002", uid, layer, val)
                    if key not in seen_values:
                        seen_values.add(key)
                        findings.append(FindingItem(
                            catalog_id="NET-002", domain="Network & URLs", subdomain="Hosts",
                            unit_id=uid, layer=layer, title="IPv4",
                            value=val, file_path=file_path, line_no=ln_no,
                        ))

            # Emails
            if "@" in line:
                for m in EMAIL_RE.finditer(line):
                    em = m.group(0)
                    if em.endswith((".png", ".jpg", ".xml", ".js", ".css")):
                        continue
                    key = ("NET-004", uid, layer, em)
                    if key not in seen_values:
                        seen_values.add(key)
                        findings.append(FindingItem(
                            catalog_id="NET-004", domain="Network & URLs", subdomain="Identifiers",
                            unit_id=uid, layer=layer, title="Email",
                            value=em, file_path=file_path, line_no=ln_no,
                        ))

            # Paths
            if "/data/" in line or "/sdcard/" in line or "/storage/" in line or "/proc/" in line or "/system/" in line:
                for m in PATH_RE.finditer(line):
                    pval = m.group(1)
                    key = ("STR-004", uid, layer, pval)
                    if key not in seen_values:
                        seen_values.add(key)
                        findings.append(FindingItem(
                            catalog_id="STR-004", domain="Strings & Constants", subdomain="Patterns",
                            unit_id=uid, layer=layer, title="Embedded Path",
                            value=pval, file_path=file_path, line_no=ln_no,
                        ))

            # Hardcoded Secret Candidates (fast prefilter)
            if SECRET_PREFILTER_RE.search(line):
                for sname, srx in SECRET_PATTERNS:
                    for sm in srx.finditer(line):
                        sval = sm.group(1)
                        key = ("CFG-004", uid, layer, sval)
                        if key not in seen_values:
                            seen_values.add(key)
                            findings.append(FindingItem(
                                catalog_id="CFG-004", domain="Configuration & IDs", subdomain="Candidates",
                                unit_id=uid, layer=layer, title=sname,
                                value=sval, file_path=file_path, line_no=ln_no,
                            ))

            if profile == "deep" and len(line) <= 8192:
                if "-" in line:
                    for m in UUID_RE.finditer(line):
                        uv = m.group(1)
                        if ("STR-003", uid, uv) not in seen_values and len(seen_values) < 25000:
                            seen_values.add(("STR-003", uid, uv))
                            findings.append(FindingItem(
                                catalog_id="STR-003", domain="Strings & Constants", subdomain="Patterns",
                                unit_id=uid, layer=layer, title="UUID",
                                value=uv, file_path=file_path, line_no=ln_no,
                            ))
                if len(strings_rows) < 100000:
                    for qm in re.finditer(r'"([^"\\]{6,180})"', line):
                        strings_rows.append((uid, layer, file_path, ln_no, qm.group(1)))

    def _scan_raw_dex_strings(
        self,
        uid: str,
        apk_path: Path,
        profile: str,
        findings: List[FindingItem],
        strings_rows: List[tuple],
        seen_domains: Dict[str, Set[str]],
        seen_values: Set[Tuple[str, str, str]],
    ) -> None:
        if not apk_path.is_file() or not zipfile.is_zipfile(apk_path):
            return
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for zi in zf.infolist():
                    if not zi.filename.lower().endswith(".dex") or "/" in zi.filename:
                        continue
                    data = zf.read(zi)
                    dex_strs = [m.decode("ascii", errors="ignore") for m in ASCII_STR_RE.findall(data)]
                    self._scan_lines(
                        uid, "dex", f"{apk_path.name}!{zi.filename}", dex_strs, profile,
                        findings, strings_rows, seen_domains, seen_values,
                    )
        except Exception:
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
        seen_domains: Dict[str, Set[str]] = {}
        seen_values: Set[Tuple[str, str, str]] = set()
        scanned_files = 0
        last_tick = time.time()

        for unit in units:
            dec = Path(unit.decode_dir) if unit.decode_dir else None
            java_dir = Path(unit.java_dir) if unit.java_dir else None
            fw_dir = Path(unit.frameworks_dir) if unit.frameworks_dir else None
            nat_dir = Path(unit.native_dir) if unit.native_dir else None

            # Scan raw DEX strings directly from APK (fast & catches JADX-missed strings)
            if unit.source_path:
                ctx.ui.push_stream(f"Scanning raw DEX string pools: {unit.name}")
                ctx.ui.render()
                self._scan_raw_dex_strings(
                    unit.unit_id, Path(unit.source_path), profile,
                    findings, strings_rows, seen_domains, seen_values,
                )

            layer_roots: List[Tuple[str, Path]] = []
            if java_dir and java_dir.is_dir():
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
                for root, _dirs, files in os.walk(root_p):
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
                        self._scan_lines(
                            unit.unit_id, layer, str(fp), lines, profile,
                            findings, strings_rows, seen_domains, seen_values,
                        )

            if (not nat_dir or not nat_dir.is_dir()) and unit.custom_so_paths and profile != "fast":
                for so_str in unit.custom_so_paths:
                    so_p = Path(so_str)
                    if so_p.is_file():
                        strs = extract_strings_chunked(so_p, max_strings=30000)
                        self._scan_lines(
                            unit.unit_id, "native", str(so_p), strs, profile,
                            findings, strings_rows, seen_domains, seen_values,
                        )

        for uid, doms in seen_domains.items():
            for d in sorted(doms):
                findings.append(FindingItem(
                    catalog_id="NET-001", domain="Network & URLs", subdomain="Hosts",
                    unit_id=uid, layer="correlated", title="Domain", value=d,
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
