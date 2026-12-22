import re
import time
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..core.context import ArtifactUnit, PipelineContext
from ..core.utils import safe_read_zip_bytes
from ..parsers.axml import decode_axml_bytes
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult
from .text_scanner import classify_code_scope


ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
MAX_MANIFEST_XML_BYTES = 16 * 1024 * 1024  # 16 MB
RISKY_FP_TAGS = {
    "root-path", "external-path", "external-files-path",
    "external-cache-path", "external-media-path",
}


def _attr(elem: ET.Element, name: str, default: Optional[str] = None) -> Optional[str]:
    return elem.attrib.get(f"{ANDROID_NS}{name}", elem.attrib.get(name, default))


def _safe_int(val: Optional[str]) -> Optional[int]:
    if not val:
        return None
    try:
        return int(str(val).strip())
    except ValueError:
        return None


def _qualify_comp_name(raw_name: str, pkg: str) -> str:
    if not raw_name:
        return ""
    if raw_name.startswith(".") and pkg:
        return pkg + raw_name
    if "." not in raw_name and pkg:
        return f"{pkg}.{raw_name}"
    return raw_name


def _parse_apktool_yml(yml_path: Optional[Path]) -> Dict[str, str]:
    info: Dict[str, str] = {}
    if not yml_path or yml_path.is_symlink() or not yml_path.is_file():
        return info
    try:
        text = yml_path.read_text(encoding="utf-8", errors="replace")
        for key in ("minSdkVersion", "targetSdkVersion", "versionCode", "versionName"):
            m = re.search(rf"^\s*{key}:\s*['\"]?([^'\"\r\n]+)['\"]?", text, re.MULTILINE)
            if m:
                info[key] = m.group(1).strip()
    except OSError:
        pass
    return info


def _build_line_index(xml_text: str) -> Dict[str, deque]:
    idx: Dict[str, deque] = defaultdict(deque)
    for ln_no, line in enumerate(xml_text.splitlines(), start=1):
        for m in re.finditer(r'(?:android:name|package)="([^"]+)"', line):
            idx[m.group(1)].append(ln_no)
    return idx


def _consume_line(ln_idx: Dict[str, deque], key: Optional[str]) -> int:
    if not key:
        return 0
    q = ln_idx.get(key)
    if not q:
        return 0
    if len(q) > 1:
        return q.popleft()
    return q[0]


def _resolve_string_ref(val: Optional[str], decode_dir: Optional[Path]) -> Optional[str]:
    if not val or not decode_dir:
        return val
    if val.startswith("@string/"):
        key = val.split("/", 1)[1]
        res_dir = decode_dir / "res"
        cands: List[Path] = [res_dir / "values" / "strings.xml", res_dir / "values-en" / "strings.xml"]
        if res_dir.is_dir() and not res_dir.is_symlink():
            for extra_s in sorted(res_dir.glob("values*/strings.xml")):
                if extra_s not in cands:
                    cands.append(extra_s)
        for sxml in cands:
            if sxml.is_symlink() or not sxml.is_file():
                continue
            try:
                root = ET.parse(sxml).getroot()
                for el in root.findall("string"):
                    if el.attrib.get("name") == key:
                        txt = "".join(el.itertext()).strip()
                        if txt:
                            return f"{txt} ({val})"
            except Exception:
                pass
    return val


def _parse_intent_filters(comp: ET.Element) -> List[Dict[str, Any]]:
    filters = []
    for if_el in comp.findall("intent-filter"):
        actions = [_attr(a, "name", "") for a in if_el.findall("action")]
        cats = [_attr(c, "name", "") for c in if_el.findall("category")]
        data_list = []
        for d in if_el.findall("data"):
            dd = {}
            for k in (
                "scheme", "host", "port", "path", "pathPrefix", "pathSuffix",
                "pathPattern", "pathAdvancedPattern", "mimeType",
            ):
                v = _attr(d, k)
                if v:
                    dd[k] = v
            if dd:
                data_list.append(dd)
        filters.append({
            "autoVerify": _attr(if_el, "autoVerify", "false"),
            "actions": [a for a in actions if a],
            "categories": [c for c in cats if c],
            "data": data_list,
        })
    return filters


def _parse_metadata(parent: ET.Element) -> List[Dict[str, Optional[str]]]:
    out = []
    for md in parent.findall("meta-data"):
        out.append({
            "name": _attr(md, "name"),
            "value": _attr(md, "value"),
            "resource": _attr(md, "resource"),
        })
    return out


def _safe_res_xml_path(dec_dir: Path, res_ref: str) -> Optional[Path]:
    if not res_ref.startswith("@xml/"):
        return None
    rel = res_ref.split("/", 1)[1].strip().replace("\x00", "").replace("\\", "/")
    if not rel or Path(rel).is_absolute() or ".." in Path(rel).parts:
        return None
    res_dir = dec_dir / "res"
    if not res_dir.is_dir() or res_dir.is_symlink():
        return None
    xml_dirs = [res_dir / "xml"]
    xml_dirs.extend(sorted(d for d in res_dir.glob("xml-*") if d.is_dir() and not d.is_symlink()))
    for xdir in xml_dirs:
        if xdir.is_symlink() or not xdir.is_dir():
            continue
        xroot = xdir.resolve()
        raw_cand = xdir / f"{rel}.xml"
        if raw_cand.is_symlink():
            continue
        cand = raw_cand.resolve()
        if cand.is_relative_to(xroot) and cand.is_file():
            return cand
    return None


class ManifestInspector(BaseInspector):
    name = "manifest"
    description = "Extract APP, PER, ACT, SRV, REC, PRO, INT, and manifest SEC items"
    domains = ["Application Identity", "Permissions", "Components", "Intents & Deep Links", "Security Indicators"]
    catalog_ids = [
        "APP-*", "PER-001", "PER-002", "PER-003", "PER-004", "PER-005", "PER-006", "PER-007", "PER-008", "PER-009",
        "ACT-*", "SRV-*", "REC-*", "PRO-*", "INT-001", "INT-002", "INT-003", "INT-004", "SEC-001", "SEC-002", "SEC-007", "SEC-008",
    ]
    owned_layers = ["manifest", "resources"]

    def _load_manifest_xml(self, unit: ArtifactUnit) -> Tuple[Optional[str], str]:
        if unit.manifest_xml:
            p = Path(unit.manifest_xml)
            if not p.is_symlink() and p.is_file():
                try:
                    if p.stat().st_size <= MAX_MANIFEST_XML_BYTES:
                        return decode_axml_bytes(p.read_bytes()), str(p)
                except Exception:
                    return None, ""
        src = Path(unit.source_path) if unit.source_path else None
        if src and not src.is_symlink() and src.is_file():
            if src.suffix.lower() == ".xml":
                try:
                    if src.stat().st_size <= MAX_MANIFEST_XML_BYTES:
                        return decode_axml_bytes(src.read_bytes()), str(src)
                except Exception:
                    return None, ""
            try:
                if zipfile.is_zipfile(src):
                    with zipfile.ZipFile(src, "r") as zf:
                        if "AndroidManifest.xml" in zf.namelist():
                            raw_m = safe_read_zip_bytes(zf, "AndroidManifest.xml", max_bytes=MAX_MANIFEST_XML_BYTES)
                            return decode_axml_bytes(raw_m), f"{src}!AndroidManifest.xml"
            except (zipfile.BadZipFile, OSError, ValueError):
                pass
        return None, ""

    def run(
        self,
        ctx: PipelineContext,
        db: FindingsDB,
        units: List[ArtifactUnit],
        profile: str,
    ) -> InspectorResult:
        t0 = time.time()
        findings: List[FindingItem] = []
        summary: Dict[str, Any] = {"units": {}}
        perm_across_units: Dict[str, List[str]] = defaultdict(list)

        for unit in units:
            xml_text, m_path = self._load_manifest_xml(unit)
            if not xml_text:
                continue
            try:
                root = ET.fromstring(xml_text)
            except ET.ParseError:
                continue

            dec_dir = Path(unit.decode_dir) if unit.decode_dir else None
            yml_info = _parse_apktool_yml(Path(unit.apktool_yml) if unit.apktool_yml else None)
            ln_idx = _build_line_index(xml_text)

            def add(
                cid: str,
                dom: str,
                sub: str,
                title: str,
                val: Optional[str],
                extra: Optional[Dict] = None,
                scope: str = "app",
                line_key: Optional[str] = None,
                line_no: Optional[int] = None,
            ) -> None:
                if val is None or val == "":
                    return
                if line_no is None:
                    lk = line_key if line_key is not None else str(val)
                    q = ln_idx.get(lk)
                    resolved_ln = q[0] if q else 0
                else:
                    resolved_ln = line_no
                findings.append(FindingItem(
                    catalog_id=cid,
                    domain=dom,
                    subdomain=sub,
                    unit_id=unit.unit_id,
                    layer="manifest",
                    title=title,
                    value=str(val),
                    file_path=m_path,
                    line_no=resolved_ln,
                    scope=scope,
                    extra=extra or {},
                ))

            pkg = root.attrib.get("package", "")
            vname = _attr(root, "versionName") or yml_info.get("versionName", "")
            vcode = _attr(root, "versionCode") or yml_info.get("versionCode", "")
            csdk = _attr(root, "compileSdkVersion") or root.attrib.get("platformBuildVersionCode", "")
            uses_sdk = root.find("uses-sdk")
            min_sdk = (_attr(uses_sdk, "minSdkVersion") if uses_sdk is not None else None) or yml_info.get("minSdkVersion", "")
            tgt_sdk = (_attr(uses_sdk, "targetSdkVersion") if uses_sdk is not None else None) or yml_info.get("targetSdkVersion", "")
            min_sdk_int = _safe_int(min_sdk)
            tgt_sdk_int = _safe_int(tgt_sdk)
            provider_default_exp = (
                (min_sdk_int is not None and min_sdk_int <= 16)
                or (tgt_sdk_int is not None and tgt_sdk_int <= 16)
            )

            add("APP-001", "Application Identity", "Core", "Package Name", pkg)
            add("APP-003", "Application Identity", "Core", "Version Name", vname)
            add("APP-004", "Application Identity", "Core", "Version Code", vcode)
            add("APP-005", "Application Identity", "SDK", "Min SDK", min_sdk)
            add("APP-006", "Application Identity", "SDK", "Target SDK", tgt_sdk)
            add("APP-007", "Application Identity", "SDK", "Compile SDK", csdk)
            add("APP-010", "Application Identity", "Application", "Shared User ID", _attr(root, "sharedUserId"))
            add("APP-011", "Application Identity", "Application", "Shared User Label", _attr(root, "sharedUserLabel"))
            add("APP-012", "Application Identity", "Manifest", "Install Location", _attr(root, "installLocation"))

            dex_names: List[str] = []
            src_p = Path(unit.source_path) if unit.source_path else None
            try:
                if src_p and not src_p.is_symlink() and src_p.is_file() and zipfile.is_zipfile(src_p):
                    with zipfile.ZipFile(src_p, "r") as zf:
                        dex_names = [n for n in zf.namelist() if n.lower().endswith(".dex") and "/" not in n]
            except (zipfile.BadZipFile, OSError):
                pass

            app_el = root.find("application")
            app_flags: Dict[str, Any] = {}
            app_perm: Optional[str] = None
            app_cls = ""
            if app_el is not None:
                lbl = _resolve_string_ref(_attr(app_el, "label"), dec_dir)
                app_cls = _qualify_comp_name(_attr(app_el, "name") or "", pkg)
                app_perm = _attr(app_el, "permission")
                dbg = _attr(app_el, "debuggable", "false")
                bkp = _attr(app_el, "allowBackup", "true")
                clr = _attr(app_el, "usesCleartextTraffic")
                nsc = _attr(app_el, "networkSecurityConfig")
                app_flags = {"debuggable": dbg, "allowBackup": bkp, "cleartext": clr, "networkSecurityConfig": nsc}

                add("APP-002", "Application Identity", "Core", "App Label", lbl)
                add("APP-008", "Application Identity", "Application", "Application Class", app_cls, line_key=_attr(app_el, "name"))
                add("APP-009", "Application Identity", "Application", "Process Name", _attr(app_el, "process"))
                add("APP-013", "Application Identity", "Flags", "Debuggable", dbg)
                add("APP-014", "Application Identity", "Flags", "Allow Backup", bkp)
                add("APP-015", "Application Identity", "Flags", "Full Backup Content", _attr(app_el, "fullBackupContent"))
                add("APP-016", "Application Identity", "Flags", "Data Extraction Rules", _attr(app_el, "dataExtractionRules"))
                add("APP-017", "Application Identity", "Flags", "Cleartext Traffic", clr)
                add("APP-018", "Application Identity", "Flags", "RTL & LargeHeap", f"supportsRtl={_attr(app_el, 'supportsRtl')}, largeHeap={_attr(app_el, 'largeHeap')}")
                add("APP-021", "Application Identity", "UI", "Theme & Icon", f"theme={_attr(app_el, 'theme')}, icon={_attr(app_el, 'icon')}, roundIcon={_attr(app_el, 'roundIcon')}")
                add("APP-022", "Application Identity", "Flags", "Network Security Config", nsc)
                if app_perm:
                    add("PER-008", "Permissions", "Manifest", "Application Guard", app_perm)

                for md in _parse_metadata(app_el):
                    if md["name"]:
                        md_ln = _consume_line(ln_idx, md["name"])
                        md_scope = "third_party" if md["name"].startswith(("com.google.", "com.facebook.", "com.applovin.", "com.bytedance.")) else "app"
                        add("APP-020", "Application Identity", "Application", f"MetaData: {md['name']}", md["value"] or md["resource"] or "", md, scope=md_scope, line_no=md_ln)

                add("SEC-001", "Security Indicators", "Manifest", "Manifest Security Flags",
                    f"debuggable={dbg}, allowBackup={bkp}, cleartext={clr}, testOnly={_attr(app_el, 'testOnly', 'false')}", app_flags)

                if nsc and dec_dir:
                    nsc_file = _safe_res_xml_path(dec_dir, nsc)
                    if nsc_file is not None:
                        try:
                            nroot = ET.parse(nsc_file).getroot()
                            for tag_name in ("base-config", "domain-config", "debug-overrides"):
                                for cfg_el in nroot.findall(f".//{tag_name}"):
                                    domains_txt = [d.text.strip() for d in cfg_el.findall("domain") if d.text]
                                    pins = [p.text.strip() for p in cfg_el.findall(".//pin") if p.text]
                                    certs = [_attr(c, "src") for c in cfg_el.findall(".//certificates")]
                                    val_str = (
                                        f"{tag_name} cleartext={cfg_el.attrib.get('cleartextTrafficPermitted')} "
                                        f"domains={domains_txt} certs={certs} pins={len(pins)}"
                                    )
                                    findings.append(FindingItem(
                                        catalog_id="SEC-002", domain="Security Indicators", subdomain="Network",
                                        unit_id=unit.unit_id, layer="resources", title=f"NSC {tag_name}",
                                        value=val_str, file_path=str(nsc_file),
                                        extra={"domains": domains_txt, "certs": certs, "pins": pins},
                                    ))
                        except Exception:
                            pass

            is_multidex_cls = bool(app_cls and "MultiDexApplication" in app_cls)
            if len(dex_names) > 1 or is_multidex_cls:
                md_parts = []
                if len(dex_names) > 1:
                    md_parts.append(f"{len(dex_names)} DEX files: {', '.join(sorted(dex_names))}")
                if is_multidex_cls:
                    md_parts.append(f"app={app_cls}")
                add("APP-019", "Application Identity", "Runtime", "MultiDex", " | ".join(md_parts))

            seen_unit_perms: Dict[str, int] = defaultdict(int)
            for p_tag, cid in (("uses-permission", "PER-001"), ("uses-permission-sdk-23", "PER-006")):
                for pel in root.findall(p_tag):
                    pname = _attr(pel, "name")
                    if not pname:
                        continue
                    p_ln = _consume_line(ln_idx, pname)
                    seen_unit_perms[pname] += 1
                    perm_across_units[pname].append(unit.unit_id)
                    pflags = _attr(pel, "usesPermissionFlags")
                    max_sdk = _attr(pel, "maxSdkVersion")
                    add(cid, "Permissions", "Manifest", "Requested Permission", pname, {"flags": pflags, "maxSdk": max_sdk}, line_no=p_ln)
                    if pflags or max_sdk:
                        add("PER-007", "Permissions", "Manifest", f"Permission Flags ({pname})", f"flags={pflags}, maxSdk={max_sdk}", line_no=p_ln)

            for p_el in root.findall("permission"):
                cname = _attr(p_el, "name")
                plvl = _attr(p_el, "protectionLevel", "normal")
                if cname:
                    c_ln = _consume_line(ln_idx, cname)
                    add("PER-003", "Permissions", "Manifest", "Custom Permission", cname, {"protectionLevel": plvl}, line_no=c_ln)
                    add("PER-004", "Permissions", "Manifest", f"Protection Level ({cname})", plvl, line_no=c_ln)

            for pg in root.findall("permission-group") + root.findall("permission-tree"):
                gname = _attr(pg, "name")
                if gname:
                    add("PER-005", "Permissions", "Manifest", pg.tag, gname, line_no=_consume_line(ln_idx, gname))

            for q_el in root.findall("queries"):
                for q_pkg in q_el.findall("package"):
                    qn = _attr(q_pkg, "name")
                    if qn:
                        add("APP-020", "Application Identity", "Queries", "Manifest Query Package", qn, line_no=_consume_line(ln_idx, qn))
                for q_int in q_el.findall("intent"):
                    qacts = [_attr(a, "name", "") for a in q_int.findall("action")]
                    if qacts:
                        add("INT-001", "Intents & Deep Links", "Manifest", "Queries Intent", ", ".join(qacts))

            for uf in root.findall("uses-feature"):
                ufn = _attr(uf, "name") or _attr(uf, "glEsVersion")
                if ufn:
                    add("APP-020", "Application Identity", "Features", "Uses-Feature", f"{ufn} (req={_attr(uf, 'required', 'true')})", line_no=_consume_line(ln_idx, ufn))

            comp_counts = {"activities": 0, "services": 0, "receivers": 0, "providers": 0, "unprotected_exported": 0}
            if app_el is not None:
                for act_tag in ("activity", "activity-alias"):
                    for el in app_el.findall(act_tag):
                        comp_counts["activities"] += 1
                        raw_name = _attr(el, "name", "") or ""
                        comp_ln = _consume_line(ln_idx, raw_name)
                        name = _qualify_comp_name(raw_name, pkg)
                        c_scope = classify_code_scope(name, pkg)
                        filters = _parse_intent_filters(el)
                        exp_raw = _attr(el, "exported")
                        is_exp = (exp_raw.lower() == "true") if exp_raw is not None else bool(filters)
                        enabled = _attr(el, "enabled", "true")
                        own_perm = _attr(el, "permission")
                        eff_perm = own_perm or app_perm

                        add("ACT-001", "Components", "Activities", "Activity", name, {"tag": act_tag, "exported": is_exp, "enabled": enabled}, scope=c_scope, line_no=comp_ln)
                        if act_tag == "activity-alias":
                            tgt_act = _qualify_comp_name(_attr(el, "targetActivity") or "", pkg)
                            add("ACT-002", "Components", "Activities", "Activity Alias Target", f"{name} -> {tgt_act}", scope=c_scope, line_no=comp_ln)
                        if is_exp:
                            add("ACT-004", "Components", "Activities", "Exported Activity", name, {"permission": eff_perm, "explicit": exp_raw is not None, "enabled": enabled}, scope=c_scope, line_no=comp_ln)
                            if not eff_perm:
                                add("ACT-005", "Components", "Activities", "Unprotected Exported Activity", name, {"enabled": enabled}, scope=c_scope, line_no=comp_ln)
                                if enabled.lower() != "false":
                                    comp_counts["unprotected_exported"] += 1
                                    add("SEC-008", "Security Indicators", "Components", "Unprotected Exported", f"Activity: {name}", scope=c_scope, line_no=comp_ln)
                        add("ACT-006", "Components", "Activities", f"Enabled={enabled}", name, scope=c_scope, line_no=comp_ln)
                        if own_perm:
                            add("ACT-010", "Components", "Activities", f"Permission on {name}", own_perm, scope=c_scope, line_no=comp_ln)
                            add("PER-008", "Permissions", "Manifest", f"Activity Guard ({name})", own_perm, scope=c_scope, line_no=comp_ln)
                        lm = _attr(el, "launchMode")
                        ta = _attr(el, "taskAffinity")
                        atr = _attr(el, "allowTaskReparenting")
                        dlm = _attr(el, "documentLaunchMode")
                        if lm or ta or atr or dlm:
                            add("ACT-008", "Components", "Activities", f"Launch/Task ({name})", f"launchMode={lm}, taskAffinity={ta}, allowTaskReparenting={atr}, documentLaunchMode={dlm}", scope=c_scope, line_no=comp_ln)
                        if profile in ("standard", "deep"):
                            add("ACT-009", "Components", "Activities", f"UI Attrs ({name})", f"theme={_attr(el, 'theme')}, orientation={_attr(el, 'screenOrientation')}, configChanges={_attr(el, 'configChanges')}, parentActivityName={_attr(el, 'parentActivityName')}", scope=c_scope, line_no=comp_ln)

                        for flt in filters:
                            add("ACT-007", "Components", "Activities", f"IntentFilter ({name})", f"actions={flt['actions']}, cats={flt['categories']}", flt, scope=c_scope, line_no=comp_ln)
                            if "android.intent.action.MAIN" in flt["actions"] and "android.intent.category.LAUNCHER" in flt["categories"]:
                                add("ACT-003", "Components", "Activities", "Launcher Activity", name, scope=c_scope, line_no=comp_ln)
                            self._emit_intent_findings(
                                unit.unit_id, name, flt, m_path, comp_ln, findings, c_scope,
                            )

                for el in app_el.findall("service"):
                    comp_counts["services"] += 1
                    raw_name = _attr(el, "name", "") or ""
                    comp_ln = _consume_line(ln_idx, raw_name)
                    name = _qualify_comp_name(raw_name, pkg)
                    c_scope = classify_code_scope(name, pkg)
                    filters = _parse_intent_filters(el)
                    exp_raw = _attr(el, "exported")
                    is_exp = (exp_raw.lower() == "true") if exp_raw is not None else bool(filters)
                    enabled = _attr(el, "enabled", "true")
                    own_perm = _attr(el, "permission")
                    eff_perm = own_perm or app_perm

                    add("SRV-001", "Components", "Services", "Service", name, {"exported": is_exp, "enabled": enabled}, scope=c_scope, line_no=comp_ln)
                    if is_exp:
                        add("SRV-002", "Components", "Services", "Exported Service", f"{name} (perm={eff_perm})", {"enabled": enabled}, scope=c_scope, line_no=comp_ln)
                        if not eff_perm and enabled.lower() != "false":
                            comp_counts["unprotected_exported"] += 1
                            add("SEC-008", "Security Indicators", "Components", "Unprotected Exported", f"Service: {name}", scope=c_scope, line_no=comp_ln)
                    add("SRV-003", "Components", "Services", f"Enabled={enabled}", name, scope=c_scope, line_no=comp_ln)
                    if own_perm:
                        add("SRV-005", "Components", "Services", f"Service Permission ({name})", own_perm, scope=c_scope, line_no=comp_ln)
                        add("PER-008", "Permissions", "Manifest", f"Service Guard ({name})", own_perm, scope=c_scope, line_no=comp_ln)
                    fst = _attr(el, "foregroundServiceType")
                    if fst:
                        add("SRV-006", "Components", "Services", f"ForegroundType ({name})", fst, scope=c_scope, line_no=comp_ln)
                    iso = _attr(el, "isolatedProcess")
                    zyg = _attr(el, "useAppZygote")
                    proc = _attr(el, "process")
                    if iso or zyg or proc:
                        add("SRV-007", "Components", "Services", f"Process/Isolated ({name})", f"isolated={iso}, useAppZygote={zyg}, process={proc}", scope=c_scope, line_no=comp_ln)
                    for flt in filters:
                        add("SRV-004", "Components", "Services", f"IntentFilter ({name})", f"actions={flt['actions']}", flt, scope=c_scope, line_no=comp_ln)
                        self._emit_intent_findings(
                            unit.unit_id, name, flt, m_path, comp_ln, findings, c_scope,
                        )
                    for md in _parse_metadata(el):
                        if md["name"]:
                            add("SRV-008", "Components", "Services", f"Service MetaData ({name})", f"{md['name']}={md['value'] or md['resource']}", scope=c_scope, line_no=comp_ln)

                for el in app_el.findall("receiver"):
                    comp_counts["receivers"] += 1
                    raw_name = _attr(el, "name", "") or ""
                    comp_ln = _consume_line(ln_idx, raw_name)
                    name = _qualify_comp_name(raw_name, pkg)
                    c_scope = classify_code_scope(name, pkg)
                    filters = _parse_intent_filters(el)
                    exp_raw = _attr(el, "exported")
                    is_exp = (exp_raw.lower() == "true") if exp_raw is not None else bool(filters)
                    enabled = _attr(el, "enabled", "true")
                    own_perm = _attr(el, "permission")
                    eff_perm = own_perm or app_perm

                    add("REC-001", "Components", "Receivers", "Receiver", name, {"exported": is_exp, "enabled": enabled}, scope=c_scope, line_no=comp_ln)
                    if is_exp:
                        add("REC-002", "Components", "Receivers", "Exported Receiver", f"{name} (perm={eff_perm})", {"enabled": enabled}, scope=c_scope, line_no=comp_ln)
                        if not eff_perm and enabled.lower() != "false":
                            comp_counts["unprotected_exported"] += 1
                            add("SEC-008", "Security Indicators", "Components", "Unprotected Exported", f"Receiver: {name}", scope=c_scope, line_no=comp_ln)
                    add("REC-003", "Components", "Receivers", f"Enabled={enabled}", name, scope=c_scope, line_no=comp_ln)
                    if own_perm:
                        add("PER-008", "Permissions", "Manifest", f"Receiver Guard ({name})", own_perm, scope=c_scope, line_no=comp_ln)
                        add("REC-005", "Components", "Receivers", f"Receiver Permission ({name})", own_perm, scope=c_scope, line_no=comp_ln)
                    for flt in filters:
                        add("REC-004", "Components", "Receivers", f"IntentFilter ({name})", f"actions={flt['actions']}", flt, scope=c_scope, line_no=comp_ln)
                        self._emit_intent_findings(
                            unit.unit_id, name, flt, m_path, comp_ln, findings, c_scope,
                        )
                    for md in _parse_metadata(el):
                        if md["name"]:
                            add("REC-005", "Components", "Receivers", f"Receiver MetaData ({name})", f"{md['name']}={md['value'] or md['resource']}", scope=c_scope, line_no=comp_ln)

                for el in app_el.findall("provider"):
                    comp_counts["providers"] += 1
                    raw_name = _attr(el, "name", "") or ""
                    comp_ln = _consume_line(ln_idx, raw_name)
                    name = _qualify_comp_name(raw_name, pkg)
                    c_scope = classify_code_scope(name, pkg)
                    auth = _attr(el, "authorities", "")
                    exp_raw = _attr(el, "exported")
                    is_exp = (exp_raw.lower() == "true") if exp_raw is not None else provider_default_exp
                    enabled = _attr(el, "enabled", "true")
                    own_perm = _attr(el, "permission")
                    eff_perm = own_perm or app_perm
                    rperm = _attr(el, "readPermission")
                    wperm = _attr(el, "writePermission")
                    grant = _attr(el, "grantUriPermissions")

                    add("PRO-001", "Components", "Providers", "Provider", name, scope=c_scope, line_no=comp_ln)
                    add("PRO-002", "Components", "Providers", f"Authorities ({name})", auth, scope=c_scope, line_no=comp_ln)
                    if is_exp:
                        perm_desc = eff_perm or (f"read={rperm},write={wperm}" if (rperm or wperm) else "None")
                        add("PRO-003", "Components", "Providers", "Exported Provider", f"{name} | authorities={auth} | perm={perm_desc}", {"enabled": enabled}, scope=c_scope, line_no=comp_ln)
                        fully_guarded = bool(eff_perm or (rperm and wperm))
                        if not fully_guarded and enabled.lower() != "false":
                            gap = "unprotected write" if (rperm and not wperm) else ("unprotected read" if (wperm and not rperm) else "unprotected")
                            comp_counts["unprotected_exported"] += 1
                            add("SEC-008", "Security Indicators", "Components", "Unprotected Exported", f"Provider ({gap}): {name} ({auth})", scope=c_scope, line_no=comp_ln)
                    add("PRO-004", "Components", "Providers", f"Enabled/Init ({name})", f"enabled={enabled}, initOrder={_attr(el, 'initOrder')}", scope=c_scope, line_no=comp_ln)
                    if own_perm or rperm or wperm or grant:
                        mat = f"perm={own_perm}, read={rperm}, write={wperm}, grantUri={grant}"
                        add("PRO-005", "Components", "Providers", f"Provider Permissions ({name})", mat, scope=c_scope, line_no=comp_ln)
                        add("PER-009", "Permissions", "Manifest", f"Provider Perms ({name})", mat, scope=c_scope, line_no=comp_ln)
                    for pp in el.findall("path-permission") + el.findall("grant-uri-permission"):
                        add("PRO-006", "Components", "Providers", f"{pp.tag} ({name})", str(dict(pp.attrib)), scope=c_scope, line_no=comp_ln)

                    for md in _parse_metadata(el):
                        if not md["name"]:
                            continue
                        add("PRO-007", "Components", "Providers", f"MetaData ({name})", f"{md['name']}={md['value'] or md['resource']}", scope=c_scope, line_no=comp_ln)
                        if md["name"] == "android.support.FILE_PROVIDER_PATHS" and md["resource"] and dec_dir:
                            fp_xml = _safe_res_xml_path(dec_dir, md["resource"])
                            if fp_xml is not None:
                                try:
                                    fproot = ET.parse(fp_xml).getroot()
                                    for p_el in list(fproot):
                                        path_desc = f"{p_el.tag} name={p_el.attrib.get('name')} path={p_el.attrib.get('path')}"
                                        findings.append(FindingItem(
                                            catalog_id="PRO-007", domain="Components", subdomain="Providers",
                                            unit_id=unit.unit_id, layer="resources", title=f"FileProvider Path ({name})",
                                            value=path_desc, file_path=str(fp_xml), scope=c_scope,
                                        ))
                                        if p_el.tag in RISKY_FP_TAGS:
                                            findings.append(FindingItem(
                                                catalog_id="SEC-007", domain="Security Indicators", subdomain="IPC/Storage",
                                                unit_id=unit.unit_id, layer="resources", title=f"FileProvider Exposure ({name})",
                                                value=path_desc, file_path=str(fp_xml), scope=c_scope,
                                            ))
                                except Exception:
                                    pass

            summary["units"][unit.unit_id] = {
                "package": pkg,
                "version_name": vname,
                "version_code": vcode,
                "min_sdk": min_sdk,
                "target_sdk": tgt_sdk,
                "permissions_count": len(seen_unit_perms),
                "components": comp_counts,
                "flags": app_flags,
            }

        for pname, uids in sorted(perm_across_units.items()):
            if len(uids) > 1:
                findings.append(FindingItem(
                    catalog_id="PER-002", domain="Permissions", subdomain="Manifest",
                    unit_id=",".join(sorted(set(uids))), layer="manifest", title="Duplicate Permission",
                    value=pname, extra={"units": uids},
                ))

        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary=summary,
        )

    def _emit_intent_findings(
        self, uid: str, comp_name: str, flt: Dict[str, Any], m_path: str, line_no: int, out: List[FindingItem], scope: str
    ) -> None:
        for act in flt["actions"]:
            out.append(FindingItem(
                catalog_id="INT-001", domain="Intents & Deep Links", subdomain="Manifest",
                unit_id=uid, layer="manifest", title=f"Action ({comp_name})",
                value=act, file_path=m_path, line_no=line_no, scope=scope,
            ))
        for d in flt["data"]:
            scheme = d.get("scheme", "")
            if scheme and scheme.lower() not in ("http", "https"):
                out.append(FindingItem(
                    catalog_id="INT-002", domain="Intents & Deep Links", subdomain="Deep Links",
                    unit_id=uid, layer="manifest", title=f"Custom Scheme ({comp_name})",
                    value=scheme, file_path=m_path, line_no=line_no, scope=scope, extra=d,
                ))
            path_part = (
                d.get("path") or d.get("pathPrefix") or d.get("pathSuffix")
                or d.get("pathPattern") or d.get("pathAdvancedPattern") or ""
            )
            out.append(FindingItem(
                catalog_id="INT-003", domain="Intents & Deep Links", subdomain="Deep Links",
                unit_id=uid, layer="manifest", title=f"Deep Link ({comp_name})",
                value=f"{scheme}://{d.get('host', '*')}{path_part}",
                file_path=m_path, line_no=line_no, scope=scope, extra=d,
            ))
            if flt.get("autoVerify") == "true" and scheme.lower() in ("http", "https") and d.get("host"):
                out.append(FindingItem(
                    catalog_id="INT-004", domain="Intents & Deep Links", subdomain="App Links",
                    unit_id=uid, layer="manifest", title=f"App Link ({comp_name})",
                    value=d["host"], file_path=m_path, line_no=line_no, scope=scope, extra=d,
                ))
