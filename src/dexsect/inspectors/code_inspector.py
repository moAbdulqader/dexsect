import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from ..core.context import ArtifactUnit, PipelineContext
from ..core.utils import collect_java_roots as _collect_java_roots
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult
from .text_scanner import classify_code_scope, scan_text_lines


PKG_RE = re.compile(r"^\s*package\s+([a-zA-Z0-9_.]+)\s*;?")
TYPE_DECL_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|abstract|final|static|open|sealed|data|internal|inner|annotation)\s+)*"
    r"(enum\s+class|class|interface|enum|@interface|object)\s+([A-Za-z0-9_$]+)"
)
TYPE_LINE_PREF = (
    "public ", "private ", "protected ", "abstract ", "final ", "static ",
    "open ", "sealed ", "data ", "internal ", "inner ", "annotation ",
    "class ", "interface ", "enum ", "object ", "@interface ",
)
NATIVE_METHOD_RE = re.compile(r"\bnative\s+(?:[^\s(]+\s+)+?([A-Za-z0-9_$]+)\s*\(")
KOTLIN_EXTERNAL_RE = re.compile(
    r"\bexternal\s+(?:(?:suspend|inline|operator|infix|tailrec|override|open|final|private|protected|public|internal)\s+)*"
    r"fun\s+(?:<[^>]{1,120}>\s+)?(?:[A-Za-z0-9_$.]+\.)?([A-Za-z0-9_$]+)\s*\("
)
PERM_STR_RE = re.compile(r'"((?:android\.permission|[a-z][a-z0-9_.]*\.permission)\.[A-Z0-9_]+)"')
JADX_INLINE_WARN_RE = re.compile(r"/\*\s*JADX\s+(?:WARN|ERROR):\s*(.+?)\*/")
SMALI_API_FALLBACK_RE = re.compile(
    r"(Ldalvik/system/(?:DexClassLoader|PathClassLoader|InMemoryDexClassLoader)|"
    r"Ljava/lang/Runtime;->exec|"
    r"Ljavax/crypto/Cipher;->getInstance|"
    r"Ljava/security/MessageDigest;->getInstance|"
    r"Ljavax/net/ssl/(?:X509TrustManager|HostnameVerifier)|"
    r"Ljava/lang/System;->load(?:Library)?)"
)

CODE_PREFILTER_RE = re.compile(
    r"(?:Intent|Extra|PendingIntent|OkHttpClient|Retrofit|HttpURLConnection|HttpsURLConnection|"
    r"Volley|RequestQueue|HttpClient|CronetEngine|Socket|WebSocketListener|Proxy|InetAddress|"
    r"Class\.forName|ClassLoader|System\.load|addJavascriptInterface|evaluateJavascript|loadUrl|"
    r"SharedPreferences|Database|ContentResolver|LocationManager|CameraManager|AudioRecord|"
    r"BluetoothAdapter|ClipboardManager|AccessibilityService|getInstalled|queryIntentActivities|"
    r"X509TrustManager|HostnameVerifier|setHostnameVerifier|setDefaultHostnameVerifier|"
    r"setSSLSocketFactory|ALLOW_ALL_HOSTNAME_VERIFIER|boolean\s+verify|checkServerTrusted|SSLContext|"
    r"setJavaScriptEnabled|setAllowFileAccess|setAllowUniversalAccessFromFileURLs|setWebContentsDebuggingEnabled|"
    r"Cipher\.getInstance|MessageDigest\.getInstance|SecretKeySpec|IvParameterSpec|KeyStore\.getInstance|"
    r"/su|noshufou|xposed|frida-server|isDebuggerConnected|RootBeer|ro\.kernel\.qemu|ObjectInputStream)"
)

CODE_RULES: List[Tuple[str, str, str, str, re.Pattern, str]] = [
    ("INT-005", "Intents & Deep Links", "Code", "Intent Call", re.compile(r"\bnew\s+Intent\s*\(|\.\s*(?:setAction|setComponent|setClassName)\s*\("), "standard"),
    ("INT-006", "Intents & Deep Links", "Code", "Intent Extra", re.compile(r'\.\s*(?:putExtra|getStringExtra|getIntExtra|getBooleanExtra)\s*\(\s*"([^"]+)"'), "deep"),
    ("INT-007", "Intents & Deep Links", "Code", "PendingIntent", re.compile(r"\bPendingIntent\.(?:getActivity|getService|getBroadcast|getForegroundService|getActivities)\s*\("), "standard"),
    ("NAPI-001", "Network & URLs", "Network APIs", "HTTP Client", re.compile(r"\b(?:OkHttpClient|Retrofit|HttpURLConnection|HttpsURLConnection|Volley|RequestQueue|HttpClient|CronetEngine)\b"), "standard"),
    ("NAPI-002", "Network & URLs", "Network APIs", "Socket/WebSocket", re.compile(r"\b(?:ServerSocket|DatagramSocket|WebSocketListener|new\s+Socket\s*\()\b"), "standard"),
    ("NAPI-003", "Network & URLs", "Network APIs", "Proxy/DNS", re.compile(r"\b(?:ProxySelector|InetAddress\.getByName|java\.net\.Proxy)\b"), "deep"),
    ("REF-001", "Code Intelligence", "Sensitive APIs", "Reflection/DynLoad", re.compile(r"\b(?:Class\.forName|DexClassLoader|PathClassLoader|InMemoryDexClassLoader|BaseDexClassLoader)\b"), "standard"),
    ("REF-002", "Code Intelligence", "Sensitive APIs", "Native Load", re.compile(r"\bSystem\.(?:loadLibrary|load)\s*\(([^)]+)\)"), "standard"),
    ("REF-003", "Code Intelligence", "Sensitive APIs", "WebView/JSBridge", re.compile(r"\b(?:addJavascriptInterface|evaluateJavascript|loadUrl)\s*\("), "standard"),
    ("REF-004", "Code Intelligence", "Sensitive APIs", "Storage/DB API", re.compile(r"\b(?:getSharedPreferences|openOrCreateDatabase|SQLiteDatabase|ContentResolver)\b"), "deep"),
    ("REF-005", "Code Intelligence", "Sensitive APIs", "Hardware/Sensor", re.compile(r"\b(?:LocationManager|CameraManager|AudioRecord|BluetoothAdapter|ClipboardManager|AccessibilityService)\b"), "standard"),
    ("REF-006", "Code Intelligence", "Sensitive APIs", "PkgMgr/IPC", re.compile(r"\b(?:getInstalledPackages|getInstalledApplications|queryIntentActivities)\b"), "deep"),
    ("SEC-003", "Security Indicators", "TLS", "TrustManager/Verifier", re.compile(r'(?:implements\s+[^{]*\b(?:X509TrustManager|HostnameVerifier)\b|new\s+(?:X509TrustManager|HostnameVerifier)\s*\(|\.(?:setHostnameVerifier|setDefaultHostnameVerifier|setSSLSocketFactory)\s*\(|public\s+(?:boolean\s+verify|void\s+checkServerTrusted)\s*\(|ALLOW_ALL_HOSTNAME_VERIFIER|SSLContext\.getInstance\s*\(\s*"(?:SSL|SSLv3|TLSv1|TLSv1\.1)")'), "standard"),
    ("SEC-004", "Security Indicators", "WebView", "WebView Security", re.compile(r"\b(?:setJavaScriptEnabled|setAllowFileAccess|setAllowUniversalAccessFromFileURLs|setWebContentsDebuggingEnabled)\s*\([^)]*\)"), "standard"),
    ("SEC-005", "Security Indicators", "Crypto", "Crypto API", re.compile(r"\b(?:Cipher\.getInstance|MessageDigest\.getInstance|SecretKeySpec|IvParameterSpec|KeyStore\.getInstance)\s*\(([^)]*)\)"), "standard"),
    ("SEC-006", "Security Indicators", "Hardening", "Anti-Analysis/Root", re.compile(r"(?:/system/bin/su|/system/xbin/su|com\.noshufou\.android\.su|de\.robv\.android\.xposed|frida-server|isDebuggerConnected|RootBeer|ro\.kernel\.qemu)"), "standard"),
    ("SEC-007", "Security Indicators", "IPC/Storage", "Serialization", re.compile(r"\bObjectInputStream\b"), "standard"),
]


def _count_braces_outside_literals(line: str) -> Tuple[int, int]:
    opens = 0
    closes = 0
    in_str: str = ""
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = ""
        else:
            if ch == "/" and i + 1 < n and line[i + 1] == "/":
                break
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "{":
                opens += 1
            elif ch == "}":
                closes += 1
        i += 1
    return opens, closes


class CodeInspector(BaseInspector):
    name = "code"
    description = "Analyze decompiled Java/Kotlin, JADX recovery gap, Smali fallback, scope & shared line scan"
    domains = ["Code Intelligence", "Permissions", "Intents & Deep Links", "Network & URLs", "Security Indicators"]
    catalog_ids = [
        "COD-001", "COD-002", "COD-003", "COD-GAP-001", "COD-GAP-002", "KOT-001",
        "PER-010", "PER-011", "INT-005", "INT-006", "INT-007",
        "NAPI-001", "NAPI-002", "NAPI-003",
        "REF-001", "REF-002", "REF-003", "REF-004", "REF-005", "REF-006",
        "SEC-003", "SEC-004", "SEC-005", "SEC-006", "SEC-007",
    ]
    owned_layers = ["java", "kotlin", "smali"]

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

        app_pkgs: Dict[str, str] = {
            r["unit_id"]: r["value"] for r in db.query_findings(catalog_ids=["APP-001"])
        }
        manifest_perms: Dict[str, Set[str]] = {}
        for r in db.query_findings(catalog_ids=["PER-001", "PER-006"]):
            manifest_perms.setdefault(r["unit_id"], set()).add(r["value"])

        also_scan_text = ctx.runtime_cache.get("run_scanner_with_code", True)
        text_strings_rows: List[tuple] = []
        seen_domains: Dict[str, Dict[str, str]] = {}
        seen_text_vals: Set[Tuple[Any, ...]] = set()
        text_budget: Dict[str, int] = {"app_str": 0, "other_str": 0}
        cov_events: List[Dict[str, Any]] = []
        java_scanned_units: Set[str] = set()

        for unit in units:
            java_root = Path(unit.java_dir) if unit.java_dir else None
            dec = Path(unit.decode_dir) if unit.decode_dir else None
            src_scan_roots = _collect_java_roots(java_root) if java_root else []
            app_pkg = app_pkgs.get(unit.unit_id, "")

            packages: Set[str] = set()
            type_counts = {"class": 0, "interface": 0, "enum": 0, "@interface": 0, "object": 0}
            java_rel_classes: Set[str] = set()
            warned_classes: Set[str] = set()
            kotlin_meta_hits = 0
            kotlin_modules: List[str] = []
            code_perms_found: Set[str] = set()
            total_lines = 0
            scanned_src_cnt = 0
            last_tick = time.time()
            third_party_caps: Dict[str, int] = {}
            third_party_dropped: Dict[str, int] = {}
            long_line_skips = 0
            long_line_sample = ""

            if dec and not dec.is_symlink() and (dec / "kotlin").is_dir() and not (dec / "kotlin").is_symlink():
                for km in (dec / "kotlin").rglob("*.kotlin_module"):
                    if not km.is_symlink() and km.is_file():
                        kotlin_modules.append(km.relative_to(dec).as_posix())
                if kotlin_modules:
                    findings.append(FindingItem(
                        catalog_id="KOT-001", domain="Code Intelligence", subdomain="Kotlin",
                        unit_id=unit.unit_id, layer="kotlin", title="Kotlin Modules",
                        value=f"{len(kotlin_modules)} modules: {', '.join(kotlin_modules[:10])}",
                    ))

            for src_scan_root in src_scan_roots:
                for root, dirs, files in os.walk(src_scan_root):
                    dirs[:] = [
                        d for d in sorted(dirs)
                        if not d.startswith("sources.partial_") and d != "embedded_dex"
                        and not (Path(root) / d).is_symlink()
                    ]
                    for fn in sorted(files):
                        if not fn.endswith((".java", ".kt")):
                            continue
                        fp = Path(root) / fn
                        if fp.is_symlink():
                            continue
                        scanned_src_cnt += 1
                        if time.time() - last_tick >= 0.3:
                            last_tick = time.time()
                            ctx.ui.push_stream(f"Scanning [{scanned_src_cnt}]: {fn}")
                            ctx.ui.render()

                        rel_cls = fp.relative_to(src_scan_root).with_suffix("").as_posix()
                        java_rel_classes.add(rel_cls)
                        primary_cls = rel_cls.replace("/", ".")
                        scope = classify_code_scope(primary_cls, app_pkg)

                        try:
                            text = fp.read_text(encoding="utf-8", errors="ignore")
                        except OSError:
                            continue

                        lines = text.splitlines()
                        total_lines += len(lines)
                        pkg_name = primary_cls.rsplit(".", 1)[0] if "." in primary_cls else ""
                        is_kt = fn.endswith(".kt")

                        if also_scan_text:
                            scan_text_lines(
                                unit.unit_id, "java", str(fp), lines, profile, scope,
                                findings, text_strings_rows, seen_domains, seen_text_vals,
                                class_name=primary_cls, budget_state=text_budget,
                            )

                        num_lines = len(lines)
                        brace_depth = 0
                        cls_stack: List[Tuple[str, int]] = []
                        pending_cls: str = ""

                        for idx_l, line in enumerate(lines):
                            ln_no = idx_l + 1
                            stripped_l = line.lstrip()
                            if idx_l < 15:
                                pm = PKG_RE.match(line)
                                if pm:
                                    pkg_name = pm.group(1)
                                    packages.add(pkg_name)

                            if len(line) > 2048 and not stripped_l.startswith(("//", "/*", "*", "import ", "package ")):
                                if any(kw in line for kw in ("class ", "interface ", "enum ", "object ", "native ", "external ")):
                                    long_line_skips += 1
                                    if not long_line_sample:
                                        long_line_sample = f"{primary_cls}:{ln_no}"

                            if ("class " in line or "interface " in line or "enum " in line or "object " in line) and len(line) <= 2048 and stripped_l.startswith(TYPE_LINE_PREF):
                                tm = TYPE_DECL_RE.search(line)
                                if tm:
                                    raw_kind, tname = tm.group(1), tm.group(2)
                                    tkind = "enum" if raw_kind.startswith("enum") else raw_kind
                                    type_counts[tkind] = type_counts.get(tkind, 0) + 1
                                    if cls_stack:
                                        full_cls = f"{cls_stack[-1][0]}${tname}"
                                    else:
                                        full_cls = f"{pkg_name}.{tname}" if pkg_name else tname
                                    pending_cls = full_cls
                                    if profile == "deep" or scope == "app":
                                        findings.append(FindingItem(
                                            catalog_id="COD-001", domain="Code Intelligence", subdomain="Java/Kotlin",
                                            unit_id=unit.unit_id, layer="java", title=tkind,
                                            value=full_cls,
                                            file_path=str(fp), line_no=ln_no, class_name=full_cls, scope=scope,
                                        ))

                            opens, closes = _count_braces_outside_literals(line)
                            if pending_cls and opens > 0:
                                cls_stack.append((pending_cls, brace_depth + 1))
                                pending_cls = ""

                            active_cls = cls_stack[-1][0] if cls_stack else primary_cls

                            if "@Metadata(" in line:
                                kotlin_meta_hits += 1

                            if "JADX " in line:
                                jwm = JADX_INLINE_WARN_RE.search(line)
                                if jwm:
                                    warned_classes.add(active_cls)
                                    findings.append(FindingItem(
                                        catalog_id="COD-GAP-002", domain="Code Intelligence", subdomain="Recovery",
                                        unit_id=unit.unit_id, layer="java", title="JADX Method Warning/Error",
                                        value=jwm.group(1).strip()[:240], file_path=str(fp), line_no=ln_no,
                                        class_name=active_cls, scope=scope,
                                    ))

                            if len(line) <= 2048 and not stripped_l.startswith(("//", "/*", "*", "import ", "package ")):
                                if "native " in line and "=" not in line.split("(", 1)[0]:
                                    nm = NATIVE_METHOD_RE.search(line)
                                    if nm:
                                        findings.append(FindingItem(
                                            catalog_id="COD-003", domain="Code Intelligence", subdomain="JNI",
                                            unit_id=unit.unit_id, layer="java", title=f"native {nm.group(1)}",
                                            value=line.strip()[:240], file_path=str(fp), line_no=ln_no,
                                            class_name=active_cls, method_name=nm.group(1), scope=scope,
                                        ))
                                elif is_kt and "external " in line and "fun " in line and "=" not in line.split("(", 1)[0]:
                                    km = KOTLIN_EXTERNAL_RE.search(line)
                                    if km:
                                        findings.append(FindingItem(
                                            catalog_id="COD-003", domain="Code Intelligence", subdomain="JNI",
                                            unit_id=unit.unit_id, layer="java", title=f"external {km.group(1)}",
                                            value=line.strip()[:240], file_path=str(fp), line_no=ln_no,
                                            class_name=active_cls, method_name=km.group(1), scope=scope,
                                        ))

                            if ".permission." in line:
                                for pm in PERM_STR_RE.finditer(line):
                                    p_str = pm.group(1)
                                    code_perms_found.add(p_str)
                                    findings.append(FindingItem(
                                        catalog_id="PER-010", domain="Permissions", subdomain="Code",
                                        unit_id=unit.unit_id, layer="java", title="Code Permission Ref",
                                        value=p_str, file_path=str(fp), line_no=ln_no, class_name=active_cls, scope=scope,
                                    ))

                            if not stripped_l.startswith(("import ", "package ", "//", "/*", "*")) and CODE_PREFILTER_RE.search(line):
                                target_expr = line
                                if line.count("(") > line.count(")") and idx_l + 1 < num_lines:
                                    target_expr = " ".join(x.strip() for x in lines[idx_l : min(num_lines, idx_l + 4)])
                                for cid, dom, sub, title, rx, min_prof in CODE_RULES:
                                    if min_prof == "deep" and profile != "deep":
                                        continue
                                    if profile == "fast" and min_prof != "fast":
                                        continue
                                    if scope == "third_party" and profile == "standard":
                                        if third_party_caps.get(cid, 0) >= 350:
                                            third_party_dropped[cid] = third_party_dropped.get(cid, 0) + 1
                                            continue
                                    m = rx.search(target_expr)
                                    if m:
                                        if scope == "third_party":
                                            third_party_caps[cid] = third_party_caps.get(cid, 0) + 1
                                        val = m.group(1) if (m.lastindex and m.group(1)) else m.group(0)
                                        findings.append(FindingItem(
                                            catalog_id=cid, domain=dom, subdomain=sub,
                                            unit_id=unit.unit_id, layer="java", title=title,
                                            value=f"{val.strip()}  |  {target_expr.strip()[:160]}",
                                            file_path=str(fp), line_no=ln_no, class_name=active_cls, scope=scope,
                                        ))

                            brace_depth = max(0, brace_depth + opens - closes)
                            while cls_stack and brace_depth < cls_stack[-1][1]:
                                cls_stack.pop()

            if src_scan_roots:
                if also_scan_text and scanned_src_cnt > 0:
                    java_scanned_units.add(unit.unit_id)

                findings.append(FindingItem(
                    catalog_id="COD-002", domain="Code Intelligence", subdomain="Java/Kotlin",
                    unit_id=unit.unit_id, layer="java", title="Code Scale Stats",
                    value=f"packages={len(packages)}, files={len(java_rel_classes)}, lines={total_lines}, types={type_counts}",
                    extra={"packages": len(packages), "files": len(java_rel_classes), "lines": total_lines, "types": type_counts},
                ))
                if kotlin_meta_hits > 0:
                    findings.append(FindingItem(
                        catalog_id="KOT-001", domain="Code Intelligence", subdomain="Kotlin",
                        unit_id=unit.unit_id, layer="java", title="Kotlin @Metadata Classes",
                        value=str(kotlin_meta_hits),
                    ))

            declared = manifest_perms.get(unit.unit_id, set())
            for cp in sorted(code_perms_found - declared):
                findings.append(FindingItem(
                    catalog_id="PER-011", domain="Permissions", subdomain="Code",
                    unit_id=unit.unit_id, layer="java", title="Undeclared Code Permission",
                    value=cp,
                ))

            jf_file = java_root / "jadx_failed_items.json" if java_root else None
            if jf_file and not jf_file.is_symlink() and jf_file.is_file():
                try:
                    jf_all = json.loads(jf_file.read_text(encoding="utf-8", errors="ignore"))
                    if len(jf_all) > 200:
                        cov_events.append({
                            "unit_id": unit.unit_id, "phase_or_inspector": self.name,
                            "reason_code": "JADX_FAILED_ITEMS_CAP", "cap_limit": 200,
                            "actual_count": len(jf_all), "dropped_count": len(jf_all) - 200, "mode": profile,
                        })
                    for item_err in jf_all[:200]:
                        err_s = str(item_err)
                        if "(" in err_s and "." in err_s.split("(", 1)[0]:
                            warned_classes.add(err_s.split("(", 1)[0].rsplit(".", 1)[0].strip())
                        findings.append(FindingItem(
                            catalog_id="COD-GAP-002", domain="Code Intelligence", subdomain="Recovery",
                            unit_id=unit.unit_id, layer="java", title="JADX Log Failure",
                            value=err_s[:240], file_path=str(jf_file),
                        ))
                except Exception:
                    pass

            missing_from_jadx: List[str] = []
            if dec and not dec.is_symlink() and dec.is_dir():
                smali_dirs = [
                    sdir for sdir in sorted(dec.iterdir())
                    if not sdir.is_symlink() and sdir.is_dir() and sdir.name.startswith("smali")
                ]
                if java_rel_classes:
                    for sdir in smali_dirs:
                        for root, dirs, files in os.walk(sdir):
                            dirs[:] = [d for d in sorted(dirs) if not (Path(root) / d).is_symlink()]
                            for fn in sorted(files):
                                if not fn.endswith(".smali"):
                                    continue
                                sm_fp = Path(root) / fn
                                if sm_fp.is_symlink():
                                    continue
                                rel_s = sm_fp.relative_to(sdir).with_suffix("").as_posix()
                                base_rel = rel_s.split("$", 1)[0]
                                if base_rel not in java_rel_classes:
                                    missing_from_jadx.append(rel_s.replace("/", "."))

                    missing_set = set(missing_from_jadx)
                    missing_sorted = sorted(missing_set, key=lambda c: (0 if classify_code_scope(c, app_pkg) == "app" else 1, c))
                    if len(missing_set) > 200:
                        cov_events.append({
                            "unit_id": unit.unit_id, "phase_or_inspector": self.name,
                            "reason_code": "COD_GAP_MISSING_CAP", "cap_limit": 200,
                            "actual_count": len(missing_set), "dropped_count": len(missing_set) - 200, "mode": profile,
                        })
                    for cls in missing_sorted[:200]:
                        findings.append(FindingItem(
                            catalog_id="COD-GAP-001", domain="Code Intelligence", subdomain="Recovery",
                            unit_id=unit.unit_id, layer="smali", title="Missing from JADX",
                            value=cls, class_name=cls, scope=classify_code_scope(cls, app_pkg),
                            extra={"total_missing": len(missing_set)} if len(missing_set) > 200 else {},
                        ))

                    fallback_set = missing_set | warned_classes
                    if fallback_set:
                        if len(fallback_set) > 400:
                            cov_events.append({
                                "unit_id": unit.unit_id, "phase_or_inspector": self.name,
                                "reason_code": "SMALI_FALLBACK_CAP", "cap_limit": 400,
                                "actual_count": len(fallback_set), "dropped_count": len(fallback_set) - 400, "mode": profile,
                            })
                        fallback_ordered = sorted(
                            fallback_set,
                            key=lambda c: (0 if classify_code_scope(c, app_pkg) == "app" else 1, c),
                        )[:400]
                        for sdir in smali_dirs:
                            for cls in fallback_ordered:
                                sm_p = sdir / (cls.replace(".", "/") + ".smali")
                                if sm_p.is_symlink() or not sm_p.is_file():
                                    continue
                                try:
                                    sm_lines = sm_p.read_text(encoding="utf-8", errors="ignore").splitlines()
                                except OSError:
                                    continue
                                c_scope = classify_code_scope(cls, app_pkg)
                                if also_scan_text and cls in missing_set:
                                    scan_text_lines(
                                        unit.unit_id, "smali", str(sm_p), sm_lines, profile, c_scope,
                                        findings, text_strings_rows, seen_domains, seen_text_vals,
                                        class_name=cls, budget_state=text_budget,
                                    )
                                for sln, sline in enumerate(sm_lines, start=1):
                                    if "invoke-" in sline:
                                        sm_m = SMALI_API_FALLBACK_RE.search(sline)
                                        if sm_m:
                                            findings.append(FindingItem(
                                                catalog_id="COD-GAP-002", domain="Code Intelligence", subdomain="Recovery",
                                                unit_id=unit.unit_id, layer="smali", title="Smali Fallback API",
                                                value=f"{sm_m.group(1)}  |  {sline.strip()[:140]}",
                                                file_path=str(sm_p), line_no=sln, class_name=cls, scope=c_scope,
                                            ))
                elif smali_dirs and profile in ("standard", "deep"):
                    # JADX produced 0 files (failed completely or absent): scan Smali directly with app priority
                    smali_candidates: List[Tuple[int, str, str, Path]] = []
                    for sdir in smali_dirs:
                        for root, dirs, files in os.walk(sdir):
                            dirs[:] = [d for d in sorted(dirs) if not (Path(root) / d).is_symlink()]
                            for fn in sorted(files):
                                if not fn.endswith(".smali"):
                                    continue
                                sm_p = Path(root) / fn
                                if sm_p.is_symlink():
                                    continue
                                cls = sm_p.relative_to(sdir).with_suffix("").as_posix().replace("/", ".")
                                c_scope = classify_code_scope(cls, app_pkg)
                                smali_candidates.append((0 if c_scope == "app" else 1, cls, c_scope, sm_p))
                    smali_candidates.sort(key=lambda x: (x[0], x[1]))
                    if len(smali_candidates) > 800:
                        cov_events.append({
                            "unit_id": unit.unit_id, "phase_or_inspector": self.name,
                            "reason_code": "SMALI_DIRECT_SCAN_CAP", "cap_limit": 800,
                            "actual_count": len(smali_candidates), "dropped_count": len(smali_candidates) - 800, "mode": profile,
                        })
                    for _prio, cls, c_scope, sm_p in smali_candidates[:800]:
                        try:
                            sm_lines = sm_p.read_text(encoding="utf-8", errors="ignore").splitlines()
                        except OSError:
                            continue
                        for sln, sline in enumerate(sm_lines, start=1):
                            if "invoke-" in sline:
                                sm_m = SMALI_API_FALLBACK_RE.search(sline)
                                if sm_m:
                                    cid_fb, dom_fb, sub_fb, ttl_fb = (
                                        ("COD-GAP-002", "Code Intelligence", "Recovery", "Smali Fallback API")
                                        if java_root is not None
                                        else ("DEX-004", "DEX & Smali", "Smali", "Sensitive Smali Invoke")
                                    )
                                    findings.append(FindingItem(
                                        catalog_id=cid_fb, domain=dom_fb, subdomain=sub_fb,
                                        unit_id=unit.unit_id, layer="smali", title=ttl_fb,
                                        value=f"{sm_m.group(1)}  |  {sline.strip()[:140]}",
                                        file_path=str(sm_p), line_no=sln, class_name=cls, scope=c_scope,
                                    ))

            if long_line_skips > 0:
                cov_events.append({
                    "unit_id": unit.unit_id, "phase_or_inspector": self.name,
                    "reason_code": "CODE_LINE_TOO_LONG_SKIP", "cap_limit": 2048,
                    "actual_count": long_line_skips, "dropped_count": long_line_skips,
                    "mode": profile, "details": long_line_sample,
                })
            for d_cid, d_cnt in sorted(third_party_dropped.items()):
                cov_events.append({
                    "unit_id": unit.unit_id, "phase_or_inspector": self.name,
                    "reason_code": "THIRD_PARTY_RULE_CAP", "cap_limit": 350,
                    "actual_count": 350 + d_cnt, "dropped_count": d_cnt, "mode": profile, "details": d_cid,
                })
            summary[unit.unit_id] = {
                "packages": len(packages),
                "source_files": len(java_rel_classes),
                "total_lines": total_lines,
                "jadx_missing_classes": len(missing_from_jadx),
                "kotlin_metadata_classes": kotlin_meta_hits,
            }

        if also_scan_text:
            ctx.runtime_cache["java_scanned_units"] = java_scanned_units
            ctx.runtime_cache["java_seen_domains"] = seen_domains
            if text_strings_rows:
                db.insert_strings(text_strings_rows)

        if text_budget.get("dropped_app_noisy", 0):
            cov_events.append({"unit_id": "0000", "phase_or_inspector": self.name, "reason_code": "TEXT_APP_NOISY_CAP", "cap_limit": 80000, "actual_count": text_budget.get("app_str", 0) + text_budget["dropped_app_noisy"], "dropped_count": text_budget["dropped_app_noisy"], "mode": profile})
        if text_budget.get("dropped_other_noisy", 0):
            cov_events.append({"unit_id": "0000", "phase_or_inspector": self.name, "reason_code": "TEXT_OTHER_NOISY_CAP", "cap_limit": 25000, "actual_count": text_budget.get("other_str", 0) + text_budget["dropped_other_noisy"], "dropped_count": text_budget["dropped_other_noisy"], "mode": profile})
        if cov_events and hasattr(db, "record_coverage_events"):
            db.record_coverage_events(cov_events)
        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary=summary,
        )
