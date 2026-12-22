import json
import re
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from ..core.context import ArtifactUnit, PipelineContext
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult


CLOUD_STRING_KEYS = {
    "google_api_key", "google_app_id", "firebase_database_url", "project_id",
    "gcm_defaultSenderId", "google_storage_bucket", "google_crash_reporting_api_key",
    "default_web_client_id", "facebook_app_id", "fb_login_protocol_scheme",
    "com.crashlytics.ApiKey", "io.fabric.ApiKey", "sentry_dsn", "appsflyer_dev_key",
}
PERM_RES_RE = re.compile(r"\b((?:android\.permission|[a-z][a-z0-9_.]*\.permission)\.[A-Z0-9_]+)\b")

NON_LOCALE_QUALIFIERS = {
    "car", "desk", "watch", "television", "appliance", "vrheadset",
    "port", "land", "night", "notnight", "small", "normal", "large", "xlarge",
    "long", "notlong", "round", "notround", "ldltr", "ldrtl", "ldr", "highdr",
    "anydpi", "nodpi", "tvdpi", "hdpi", "mdpi", "ldpi", "xhdpi", "xxhdpi", "xxxhdpi",
    "finger", "stylus", "notouch", "nokeys", "qwerty", "12key",
    "keysexposed", "keyshidden", "keyssoft", "navexposed", "navhidden",
}
DIM_OR_VER_QUAL_RE = re.compile(r"^(?:v\d+|sw\d+dp|w\d+dp|h\d+dp|mcc\d+|mnc\d+)$", re.IGNORECASE)
BCP47_QUAL_RE = re.compile(r"^(b\+[a-z]{2,3}(?:\+[a-zA-Z0-9]{2,4})*)(?:-|$)")


def _extract_locale_qualifier(dname: str) -> Optional[str]:
    if not dname.startswith("values-"):
        return None
    raw_q = dname[7:]
    if not raw_q:
        return None
    m_bcp = BCP47_QUAL_RE.match(raw_q)
    if m_bcp:
        return m_bcp.group(1)
    parts = raw_q.split("-")
    while parts and re.match(r"^(?:mcc\d+|mnc\d+)$", parts[0], re.IGNORECASE):
        parts.pop(0)
    if not parts:
        return None
    lang = parts[0]
    if lang.lower() in NON_LOCALE_QUALIFIERS or DIM_OR_VER_QUAL_RE.match(lang):
        return None
    if re.match(r"^(?:[a-z]{2}|fil|yue|nan)$", lang):
        if len(parts) >= 2 and re.match(r"^r[A-Za-z0-9]{2,3}$", parts[1]):
            return f"{lang}-{parts[1]}"
        return lang
    return None


def _read_safe_utf8_prefix(path: Path, max_bytes: int = 65536) -> Optional[str]:
    try:
        with path.open("rb") as f:
            raw_bytes = f.read(max_bytes)
        if b"\x00" in raw_bytes:
            return None
        if len(raw_bytes) == max_bytes:
            # Trim incomplete trailing UTF-8 sequence if cut mid-character
            trim_start = len(raw_bytes)
            for back in range(1, min(4, len(raw_bytes)) + 1):
                b = raw_bytes[-back]
                if b < 0x80:
                    break
                if 0xC2 <= b <= 0xF4:
                    exp = 2 if b < 0xE0 else (3 if b < 0xF0 else 4)
                    if back < exp:
                        trim_start = len(raw_bytes) - back
                    break
            raw_bytes = raw_bytes[:trim_start]
        txt = raw_bytes.decode("utf-8", errors="replace")
        if "\ufffd" in txt or len(txt.strip()) == 0:
            return None
        return txt
    except OSError:
        return None


class ResourcesInspector(BaseInspector):
    name = "resources"
    description = "Extract RES-* resource maps/strings/locales, PER-012, and CFG-001..003 cloud/env configs"
    domains = ["Resources", "Configuration & IDs", "Permissions"]
    catalog_ids = ["RES-001", "RES-002", "RES-003", "RES-004", "RES-005", "CFG-001", "CFG-002", "CFG-003", "PER-012"]
    owned_layers = ["resources", "assets"]

    def run(
        self,
        ctx: PipelineContext,
        db: FindingsDB,
        units: List[ArtifactUnit],
        profile: str,
    ) -> InspectorResult:
        t0 = time.time()
        findings: List[FindingItem] = []
        summary: Dict[str, Dict] = {}

        for unit in units:
            dec = Path(unit.decode_dir) if unit.decode_dir else None
            if not dec or not dec.is_dir():
                continue

            res_dir = dec / "res"
            locales: List[str] = []
            ui_counts = {"layout": 0, "menu": 0, "navigation": 0, "drawable": 0, "font": 0}
            xml_raw_files: List[str] = []
            strings_count = 0
            strings_cap = 5000 if profile == "standard" else (50000 if profile == "deep" else 0)
            public_count = 0
            seen_res_perms: Set[Tuple[str, str]] = set()

            if not res_dir.is_symlink() and res_dir.is_dir():
                for entry in sorted(res_dir.iterdir()):
                    if entry.is_symlink() or not entry.is_dir():
                        continue
                    dname = entry.name
                    loc_q = _extract_locale_qualifier(dname)
                    if loc_q:
                        locales.append(loc_q)
                    for cat in ui_counts:
                        if dname == cat or dname.startswith(cat + "-"):
                            ui_counts[cat] += sum(
                                1 for f in entry.iterdir()
                                if not f.is_symlink() and f.is_file()
                            )
                    if dname in ("xml", "raw") or dname.startswith(("xml-", "raw-")):
                        for f in sorted(entry.iterdir()):
                            if not f.is_symlink() and f.is_file():
                                rel = f.relative_to(dec).as_posix()
                                xml_raw_files.append(rel)
                                findings.append(FindingItem(
                                    catalog_id="RES-004", domain="Resources", subdomain="Files",
                                    unit_id=unit.unit_id, layer="resources", title=dname,
                                    value=rel, file_path=str(f),
                                ))

                if locales:
                    findings.append(FindingItem(
                        catalog_id="RES-003", domain="Resources", subdomain="Qualifiers",
                        unit_id=unit.unit_id, layer="resources", title="Locales",
                        value=", ".join(sorted(set(locales))),
                    ))

                findings.append(FindingItem(
                    catalog_id="RES-005", domain="Resources", subdomain="UI",
                    unit_id=unit.unit_id, layer="resources", title="Resource Counts",
                    value=json.dumps(ui_counts), extra=ui_counts,
                ))

                if profile == "deep":
                    sxml_list = sorted(res_dir.glob("values*/strings.xml")) + sorted(res_dir.glob("values*/arrays.xml"))
                else:
                    sxml_list = [res_dir / "values" / "strings.xml", res_dir / "values" / "arrays.xml"]

                for sxml in sxml_list:
                    if sxml.is_symlink() or not sxml.is_file():
                        continue
                    try:
                        root = ET.parse(sxml).getroot()
                        for el in root.findall("string"):
                            k = el.attrib.get("name", "")
                            v = "".join(el.itertext()).strip()
                            if not k:
                                continue
                            strings_count += 1
                            k_low = k.lower()
                            if k in CLOUD_STRING_KEYS or any(tok in k_low for tok in ("firebase", "api_key", "client_id", "sentry", "dsn")):
                                cid = "CFG-001" if any(t in k_low for t in ("firebase", "google", "gcm", "project_id")) else "CFG-002"
                                findings.append(FindingItem(
                                    catalog_id=cid, domain="Configuration & IDs", subdomain="Cloud/Auth",
                                    unit_id=unit.unit_id, layer="resources", title=k,
                                    value=v, file_path=str(sxml),
                                ))
                            if profile in ("standard", "deep") and strings_count <= strings_cap:
                                findings.append(FindingItem(
                                    catalog_id="RES-002", domain="Resources", subdomain="Values",
                                    unit_id=unit.unit_id, layer="resources", title=k,
                                    value=v[:500], file_path=str(sxml),
                                ))
                        for arr_tag in ("string-array", "array"):
                            for ael in root.findall(arr_tag):
                                ak = ael.attrib.get("name", "")
                                items_txt = [
                                    "".join(it.itertext()).strip()
                                    for it in ael.findall("item")
                                    if "".join(it.itertext()).strip()
                                ]
                                if ak and items_txt:
                                    strings_count += 1
                                    if profile in ("standard", "deep") and strings_count <= strings_cap:
                                        findings.append(FindingItem(
                                            catalog_id="RES-002", domain="Resources", subdomain="Values",
                                            unit_id=unit.unit_id, layer="resources", title=f"{arr_tag}:{ak}",
                                            value=", ".join(items_txt)[:500], file_path=str(sxml),
                                        ))
                    except Exception:
                        continue

                if profile in ("standard", "deep"):
                    for xml_f in sorted(res_dir.rglob("*.xml")):
                        if xml_f.name == "public.xml" or xml_f.is_symlink() or not xml_f.is_file():
                            continue
                        try:
                            if xml_f.stat().st_size > 4 * 1024 * 1024:
                                continue
                            txt = xml_f.read_text(encoding="utf-8", errors="ignore")
                        except OSError:
                            continue
                        if ".permission." not in txt:
                            continue
                        for ln_no, line in enumerate(txt.splitlines(), start=1):
                            if ".permission." not in line:
                                continue
                            for pm in PERM_RES_RE.finditer(line):
                                p_val = pm.group(1)
                                key = (str(xml_f), p_val)
                                if key not in seen_res_perms:
                                    seen_res_perms.add(key)
                                    findings.append(FindingItem(
                                        catalog_id="PER-012", domain="Permissions", subdomain="Resources",
                                        unit_id=unit.unit_id, layer="resources", title="Resource Permission Ref",
                                        value=p_val, file_path=str(xml_f), line_no=ln_no,
                                    ))

                pub_xml = res_dir / "values" / "public.xml"
                if profile in ("standard", "deep") and not pub_xml.is_symlink() and pub_xml.is_file():
                    try:
                        proot = ET.parse(pub_xml).getroot()
                        pub_items = []
                        for el in proot.findall("public"):
                            public_count += 1
                            if profile == "deep" or public_count <= 2000:
                                pub_items.append(FindingItem(
                                    catalog_id="RES-001", domain="Resources", subdomain="Compiled",
                                    unit_id=unit.unit_id, layer="resources",
                                    title=f"{el.attrib.get('type', '')}/{el.attrib.get('name', '')}",
                                    value=el.attrib.get("id", ""), file_path=str(pub_xml),
                                ))
                        findings.extend(pub_items)
                    except Exception:
                        pass

            for scan_dir in (dec / "assets", dec / "unknown", res_dir / "raw"):
                if scan_dir.is_symlink() or not scan_dir.is_dir():
                    continue
                for f in sorted(scan_dir.rglob("*")):
                    if f.is_symlink() or not f.is_file():
                        continue
                    low = f.name.lower()
                    if low == "google-services.json":
                        try:
                            gs = json.loads(f.read_text(encoding="utf-8", errors="replace"))
                            findings.append(FindingItem(
                                catalog_id="CFG-001", domain="Configuration & IDs", subdomain="Cloud",
                                unit_id=unit.unit_id, layer="assets", title="google-services.json",
                                value=json.dumps(gs.get("project_info", {})), file_path=str(f), extra=gs,
                            ))
                        except Exception:
                            pass
                    elif low in (".env", "awsconfiguration.json", "amplifyconfiguration.json") or low.endswith(".properties"):
                        txt = _read_safe_utf8_prefix(f, max_bytes=65536)
                        if not txt:
                            continue
                        cfg_kw = ("version=", "client=", "endpoint", "host=", "url=", "api_key", "apikey", "firebase", "aws", "project", "app_id", "secret", "token", "port=", "env=", "debug=")
                        if low.endswith(".properties"):
                            matched_lines = [
                                ln.strip() for ln in txt.splitlines()
                                if ln.strip() and not ln.strip().startswith("#") and "=" in ln and any(kw in ln.lower() for kw in cfg_kw)
                            ]
                            if not matched_lines:
                                continue
                            txt_out = "\n".join(matched_lines)[:3000]
                        else:
                            txt_out = txt[:3000]
                        findings.append(FindingItem(
                            catalog_id="CFG-003", domain="Configuration & IDs", subdomain="Configs",
                            unit_id=unit.unit_id, layer="assets", title=f.name,
                            value=txt_out, file_path=str(f),
                        ))

            summary[unit.unit_id] = {
                "locales_count": len(set(locales)),
                "strings_parsed": strings_count,
                "strings_truncated": bool(strings_cap and strings_count > strings_cap),
                "public_ids": public_count,
                "public_truncated": bool(profile != "deep" and public_count > 2000),
                "xml_raw_count": len(xml_raw_files),
                "ui_counts": ui_counts,
            }

        cov_ev = []
        s_cap = 5000 if profile == "standard" else (50000 if profile == "deep" else 0)
        for uid_k, meta_k in summary.items():
            if meta_k.get("strings_truncated"):
                sc = meta_k["strings_parsed"]
                cov_ev.append({"unit_id": uid_k, "phase_or_inspector": self.name, "reason_code": "RESOURCES_STRINGS_CAP", "cap_limit": s_cap, "actual_count": sc, "dropped_count": max(0, sc - s_cap), "mode": profile})
            if meta_k.get("public_truncated"):
                pc = meta_k["public_ids"]
                cov_ev.append({"unit_id": uid_k, "phase_or_inspector": self.name, "reason_code": "RESOURCES_PUBLIC_XML_CAP", "cap_limit": 2000, "actual_count": pc, "dropped_count": max(0, pc - 2000), "mode": profile})
        if cov_ev and hasattr(db, "record_coverage_events"):
            db.record_coverage_events(cov_ev)
        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary=summary,
        )
