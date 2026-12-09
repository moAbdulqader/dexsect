import json
import re
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Set, Tuple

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
            public_count = 0
            seen_res_perms: Set[Tuple[str, str]] = set()

            if res_dir.is_dir():
                for entry in sorted(res_dir.iterdir()):
                    if not entry.is_dir():
                        continue
                    dname = entry.name
                    if dname.startswith("values-"):
                        locales.append(dname[7:])
                    for cat in ui_counts:
                        if dname == cat or dname.startswith(cat + "-"):
                            ui_counts[cat] += sum(1 for f in entry.iterdir() if f.is_file())
                    if dname in ("xml", "raw") or dname.startswith(("xml-", "raw-")):
                        for f in sorted(entry.iterdir()):
                            if f.is_file():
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

                # Parse strings.xml & arrays.xml (and values-*/ in deep mode)
                if profile == "deep":
                    sxml_list = sorted(res_dir.glob("values*/strings.xml")) + sorted(res_dir.glob("values*/arrays.xml"))
                else:
                    sxml_list = [res_dir / "values" / "strings.xml", res_dir / "values" / "arrays.xml"]

                for sxml in sxml_list:
                    if not sxml.is_file():
                        continue
                    try:
                        root = ET.parse(sxml).getroot()
                        for el in root.findall("string"):
                            k = el.attrib.get("name", "")
                            v = (el.text or "").strip()
                            if not k:
                                continue
                            strings_count += 1
                            if k in CLOUD_STRING_KEYS or any(tok in k.lower() for tok in ("firebase", "api_key", "client_id", "sentry", "dsn")):
                                cid = "CFG-001" if ("firebase" in k.lower() or "google" in k.lower() or "gcm" in k.lower()) else "CFG-002"
                                findings.append(FindingItem(
                                    catalog_id=cid, domain="Configuration & IDs", subdomain="Cloud/Auth",
                                    unit_id=unit.unit_id, layer="resources", title=k,
                                    value=v, file_path=str(sxml),
                                ))
                            if profile in ("standard", "deep") and strings_count <= (5000 if profile == "standard" else 50000):
                                findings.append(FindingItem(
                                    catalog_id="RES-002", domain="Resources", subdomain="Values",
                                    unit_id=unit.unit_id, layer="resources", title=k,
                                    value=v[:500], file_path=str(sxml),
                                ))
                        for arr_tag in ("string-array", "array"):
                            for ael in root.findall(arr_tag):
                                ak = ael.attrib.get("name", "")
                                items_txt = [(it.text or "").strip() for it in ael.findall("item") if (it.text or "").strip()]
                                if ak and items_txt:
                                    strings_count += 1
                                    if profile in ("standard", "deep") and strings_count <= (5000 if profile == "standard" else 50000):
                                        findings.append(FindingItem(
                                            catalog_id="RES-002", domain="Resources", subdomain="Values",
                                            unit_id=unit.unit_id, layer="resources", title=f"{arr_tag}:{ak}",
                                            value=", ".join(items_txt)[:500], file_path=str(sxml),
                                        ))
                    except Exception:
                        continue

                # PER-012: Permission references inside res/ XML files (standard/deep)
                if profile in ("standard", "deep"):
                    for xml_f in sorted(res_dir.rglob("*.xml")):
                        if xml_f.name == "public.xml" or not xml_f.is_file():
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

                # public.xml (standard/deep)
                pub_xml = res_dir / "values" / "public.xml"
                if profile in ("standard", "deep") and pub_xml.is_file():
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
                if not scan_dir.is_dir():
                    continue
                for f in scan_dir.rglob("*"):
                    if not f.is_file():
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
                        try:
                            raw_bytes = f.read_bytes()[:32768]
                            if b"\x00" in raw_bytes:
                                continue
                            txt = raw_bytes.decode("utf-8", errors="replace")
                            if "\ufffd" in txt or len(txt.strip()) == 0:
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
                        except Exception:
                            pass

            summary[unit.unit_id] = {
                "locales_count": len(set(locales)),
                "strings_parsed": strings_count,
                "public_ids": public_count,
                "xml_raw_count": len(xml_raw_files),
                "ui_counts": ui_counts,
            }

        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary=summary,
        )
