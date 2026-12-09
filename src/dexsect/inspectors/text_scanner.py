import base64
import ipaddress
import re
from typing import Dict, List, Optional, Set, Tuple

from ..storage.findings_db import FindingItem


URL_STD_RE = re.compile(
    r"(https?|wss?|ftp|rtsp|rtmp|file|content)://[^\s\"'<>\\`\)\]]+",
    re.IGNORECASE,
)
CUSTOM_SCHEME_RE = re.compile(
    r"['\"]([a-zA-Z][a-zA-Z0-9+.-]{2,22}://[^'\"\s<>\\]{2,200})['\"]"
)
STD_SCHEMES = {"http", "https", "ws", "wss", "ftp", "rtsp", "rtmp", "file", "content"}
VALID_HOST_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$",
    re.IGNORECASE,
)

IPV4_RE = re.compile(r"\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))(?::(\d{1,5}))?\b")
IPV6_CAND_RE = re.compile(r"['\"\[]([0-9a-fA-F:]{3,39}(?:%[a-zA-Z0-9._-]+)?)['\"\]]")
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,12}\b")
PATH_RE = re.compile(r"['\"](/(?:data/data|data/user|sdcard|storage/emulated|proc|system/bin|system/xbin|vendor)/[^'\"\s<>]{2,120})['\"]")
DB_URI_RE = re.compile(r"(?:jdbc:[a-z0-9]+://|mongodb(?:\+srv)?://|postgres(?:ql)?://|mysql://|redis://)[^\s\"'<>]+", re.IGNORECASE)
UUID_RE = re.compile(r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b")
BASE64_QUOTED_RE = re.compile(r"['\"]([A-Za-z0-9+/]{24,}={0,2})['\"]")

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

KNOWN_3P_PREFIXES = (
    "androidx.", "android.support.", "kotlin.", "kotlinx.",
    "com.google.", "com.android.", "com.facebook.", "com.applovin.",
    "com.bytedance.", "com.mbridge.", "com.unity3d.", "com.ironsource.",
    "com.chartboost.", "com.inmobi.", "com.vungle.", "io.bidmachine.",
    "sg.bigo.", "com.fyber.", "com.smaato.", "com.yandex.", "com.pubmatic.",
    "com.moloco.", "com.ogury.", "com.criteo.", "com.amazon.",
    "org.prebid.", "com.five_corp.", "com.ysocorp.", "com.mngads.",
    "com.mopub.", "com.madvertise.", "com.smartadserver.", "com.hyprmx.",
    "net.pubnative.", "jp.maio.", "com.appnexus.", "com.yoc.", "com.feedad.",
    "com.sfbx.", "com.tappx.", "com.mobilefuse.", "com.adcolony.",
    "okhttp3.", "retrofit2.", "com.squareup.", "io.reactivex.", "org.apache.",
    "com.pairip.", "io.flutter.", "com.facebook.react.", "io.appmetrica.",
    "io.ktor.", "com.crashlytics.", "io.fabric.",
    "io.sentry.", "io.branch.", "io.adjoe.", "io.invertase.", "io.coil",
    "de.robv.android.", "de.hdodenhof.", "me.leolin.", "uk.co.",
)

KNOWN_2CHAR_TLDS = {
    "io", "de", "me", "uk", "jp", "cn", "ru", "tv", "cc", "im",
    "nl", "fr", "se", "pl", "be", "at", "ch", "dk", "fi", "no",
    "it", "es", "br", "in", "kr", "tw", "sg", "id", "vn", "za",
    "au", "ca", "nz", "co", "sg", "my",
}

BOILERPLATE_HOST_SET = {
    "schemas.android.com", "schemas.xmlsoap.org", "www.w3.org", "ns.adobe.com",
    "purl.org", "www.apache.org", "apache.org", "xml.org", "xmlpull.org",
    "javax.xml.xmlconstants", "localhost", "127.0.0.1", "example.com",
    "www.example.com", "example.org", "example.net",
}

BOILERPLATE_URL_HINTS = (
    "schemas.android.com/", "schemas.xmlsoap.org/", "www.w3.org/",
    "javax.xml.xmlconstants/", "ns.adobe.com/", "apache.org/licenses",
    "ktor.io/docs", "youtrack.jetbrains.com/", "goo.gle/",
    "developer.android.com/", "github.com/google/", "issuetracker.google.com/",
)

THIRD_PARTY_INFRA_DOMAINS = (
    "applovin.com", "applvn.com", "amazon-adsystem.com", "adnxs.com",
    "admixer.com", "ogury.io", "presage.io", "pubmatic.com", "inner-active.mobi",
    "mbridge.com", "bytedance.com", "pangle.io", "vungle.com", "inmobi.com",
    "unity3d.com", "chartboost.com", "ironsrc.com", "smaato.net", "bidmachine.io",
    "moloco.com", "criteo.com", "pubnative.net", "fyber.com", "mobilefuse.com",
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "app-measurement.com", "crashlytics.com", "googleapis.com", "google.com",
    "gstatic.com", "facebook.com", "fbcdn.net", "appmetrica.yandex.ru",
)


def classify_code_scope(class_or_pkg: str, app_pkg: str) -> str:
    if not class_or_pkg:
        return "app"
    norm_raw = class_or_pkg.replace("/", ".").strip()
    # Relative component shorthand like .MainActivity or MainActivity is always app code
    if norm_raw.startswith(".") or "." not in norm_raw:
        return "app"
    cls = norm_raw.lower()
    if app_pkg:
        pkg_low = app_pkg.lower()
        parts = [p for p in pkg_low.split(".") if p]
        app_root = ".".join(parts[:2]) if len(parts) >= 2 else parts[0]
        if cls.startswith(pkg_low + ".") or cls == pkg_low:
            return "app"
        if app_root not in ("com.google", "com.android", "org.apache", "io.github") and cls.startswith(app_root + "."):
            return "app"
    if cls.startswith(KNOWN_3P_PREFIXES):
        return "third_party"
    if not app_pkg:
        return "app"
    first_seg = cls.split(".")[0]
    if len(first_seg) == 1:
        return "app"
    if first_seg in KNOWN_2CHAR_TLDS:
        return "third_party"
    return "app" if len(first_seg) <= 2 else "third_party"


def classify_url_or_host_scope(url: str, host: str, base_scope: str) -> str:
    low_url = url.lower()
    low_host = host.lower()
    if low_host in BOILERPLATE_HOST_SET or any(h in low_url for h in BOILERPLATE_URL_HINTS):
        return "boilerplate"
    if base_scope == "third_party":
        return "third_party"
    if any(low_host == d or low_host.endswith("." + d) for d in THIRD_PARTY_INFRA_DOMAINS):
        return "third_party"
    return base_scope


def extract_host(url: str) -> str:
    try:
        rest = url.split("://", 1)[1]
        host_port = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split("@")[-1]
        if host_port.startswith("["):
            return host_port.split("]", 1)[0] + "]"
        host = host_port.split(":", 1)[0].lower().strip(".")
        if not host or any(ch in host for ch in ("%", "{", "}", "$", "*", " ", "\\")):
            return ""
        if VALID_HOST_RE.match(host) or host == "localhost":
            return host
        return ""
    except Exception:
        return ""


def valid_ipv6(cand: str) -> Optional[str]:
    if cand.count(":") < 2:
        return None
    clean = cand.split("%", 1)[0]
    try:
        addr = ipaddress.IPv6Address(clean)
        if addr.is_unspecified or addr.is_loopback:
            return None
        return str(addr)
    except ValueError:
        return None


def decode_b64_preview(cand: str) -> Optional[str]:
    if len(cand) % 4 != 0 or len(cand) > 512:
        return None
    has_digit = any(c.isdigit() for c in cand)
    has_sym = ("+" in cand or "/" in cand or "=" in cand)
    if not (has_digit or has_sym):
        return None
    try:
        raw = base64.b64decode(cand, validate=True)
    except Exception:
        return None
    if len(raw) < 12:
        return None
    printable = sum(1 for b in raw if 32 <= b <= 126 or b in (9, 10, 13))
    if printable / len(raw) >= 0.85:
        return raw.decode("utf-8", errors="replace").strip()[:200]
    return None


def record_domain_scope(seen_domains: Dict[str, Dict[str, str]], uid: str, host: str, scope: str) -> None:
    udict = seen_domains.setdefault(uid, {})
    prev = udict.get(host)
    if prev is None:
        udict[host] = scope
    elif prev != scope:
        if scope == "boilerplate" or prev == "boilerplate":
            udict[host] = "boilerplate"
        elif scope == "third_party" and any(host == d or host.endswith("." + d) for d in THIRD_PARTY_INFRA_DOMAINS):
            udict[host] = "third_party"


def scan_text_lines(
    uid: str,
    layer: str,
    file_path: str,
    lines: List[str],
    profile: str,
    scope: str,
    findings: List[FindingItem],
    strings_rows: List[tuple],
    seen_domains: Dict[str, Dict[str, str]],
    seen_values: Set[Tuple[str, str, str, str]],
    class_name: str = "",
) -> None:
    for ln_no, line in enumerate(lines, start=1):
        if not line:
            continue
        stripped = line.lstrip()
        is_comment_line = stripped.startswith(("//", "/*", "* "))

        if "://" in line:
            for m in URL_STD_RE.finditer(line):
                url = m.group(0).rstrip(".,;:\"'")
                if len(url) > 512:
                    url = url[:512]
                proto = m.group(1).lower()
                cid = "URL-001" if proto in ("http", "https") else ("URL-002" if proto in ("ws", "wss") else "URL-003")
                host = extract_host(url) if proto in ("http", "https", "ws", "wss", "ftp", "rtsp", "rtmp") else ""
                eff_scope = "boilerplate" if is_comment_line else classify_url_or_host_scope(url, host, scope)

                key = (cid, uid, layer, url)
                if key not in seen_values:
                    seen_values.add(key)
                    findings.append(FindingItem(
                        catalog_id=cid, domain="Network & URLs", subdomain="URLs",
                        unit_id=uid, layer=layer, title=proto.upper(),
                        value=url, file_path=file_path, line_no=ln_no, class_name=class_name, scope=eff_scope,
                    ))
                    if layer == "native" and proto in ("http", "https", "ws", "wss", "ftp"):
                        findings.append(FindingItem(
                            catalog_id="NAT-006", domain="Native Libraries", subdomain="Strings",
                            unit_id=uid, layer="native", title="Native URL",
                            value=url, file_path=file_path, line_no=ln_no, scope=eff_scope,
                        ))
                if host and "." in host:
                    record_domain_scope(seen_domains, uid, host, eff_scope)

            for cm in CUSTOM_SCHEME_RE.finditer(line):
                full_uri = cm.group(1)
                scheme = full_uri.split("://", 1)[0].lower()
                if scheme in STD_SCHEMES or scheme in ("jdbc", "mongodb", "postgres", "postgresql", "mysql", "redis", "xmlns"):
                    continue
                key = ("URL-004", uid, layer, full_uri)
                if key not in seen_values:
                    seen_values.add(key)
                    findings.append(FindingItem(
                        catalog_id="URL-004", domain="Network & URLs", subdomain="URLs",
                        unit_id=uid, layer=layer, title=f"Scheme {scheme}://",
                        value=full_uri, file_path=file_path, line_no=ln_no, class_name=class_name, scope=scope,
                    ))

            low_line = line.lower()
            if "jdbc:" in low_line or "mongodb" in low_line or "postgres" in low_line or "mysql:" in low_line or "redis:" in low_line:
                for m in DB_URI_RE.finditer(line):
                    findings.append(FindingItem(
                        catalog_id="CFG-005", domain="Configuration & IDs", subdomain="Configs",
                        unit_id=uid, layer=layer, title="DB Connection URI",
                        value=m.group(0)[:300], file_path=file_path, line_no=ln_no, class_name=class_name, scope=scope,
                    ))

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
                        value=val, file_path=file_path, line_no=ln_no, class_name=class_name, scope=scope,
                    ))

        if "::" in line or line.count(":") >= 4:
            for m in IPV6_CAND_RE.finditer(line):
                v6 = valid_ipv6(m.group(1))
                if v6:
                    key = ("NET-003", uid, layer, v6)
                    if key not in seen_values:
                        seen_values.add(key)
                        findings.append(FindingItem(
                            catalog_id="NET-003", domain="Network & URLs", subdomain="Hosts",
                            unit_id=uid, layer=layer, title="IPv6",
                            value=v6, file_path=file_path, line_no=ln_no, class_name=class_name, scope=scope,
                        ))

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
                        value=em, file_path=file_path, line_no=ln_no, class_name=class_name,
                        scope=("boilerplate" if is_comment_line else scope),
                    ))

        if "/data/" in line or "/sdcard/" in line or "/storage/" in line or "/proc/" in line or "/system/" in line:
            for m in PATH_RE.finditer(line):
                pval = m.group(1)
                key = ("STR-004", uid, layer, pval)
                if key not in seen_values:
                    seen_values.add(key)
                    findings.append(FindingItem(
                        catalog_id="STR-004", domain="Strings & Constants", subdomain="Patterns",
                        unit_id=uid, layer=layer, title="Embedded Path",
                        value=pval, file_path=file_path, line_no=ln_no, class_name=class_name, scope=scope,
                    ))

        if ('"' in line or "'" in line) and len(line) <= 8192 and len(findings) < 120000:
            for bm in BASE64_QUOTED_RE.finditer(line):
                b_raw = bm.group(1)
                preview = decode_b64_preview(b_raw)
                if preview:
                    key = ("STR-002", uid, layer, b_raw)
                    if key not in seen_values:
                        seen_values.add(key)
                        findings.append(FindingItem(
                            catalog_id="STR-002", domain="Strings & Constants", subdomain="Patterns",
                            unit_id=uid, layer=layer, title="Base64 String",
                            value=b_raw, file_path=file_path, line_no=ln_no, class_name=class_name, scope=scope,
                            extra={"decoded_preview": preview},
                        ))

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
                            value=sval, file_path=file_path, line_no=ln_no, class_name=class_name, scope=scope,
                        ))

        if profile == "deep" and len(line) <= 8192:
            if "-" in line and len(findings) < 120000:
                for m in UUID_RE.finditer(line):
                    uv = m.group(1)
                    key = ("STR-003", uid, layer, uv)
                    if key not in seen_values:
                        seen_values.add(key)
                        findings.append(FindingItem(
                            catalog_id="STR-003", domain="Strings & Constants", subdomain="Patterns",
                            unit_id=uid, layer=layer, title="UUID",
                            value=uv, file_path=file_path, line_no=ln_no, class_name=class_name, scope=scope,
                        ))
            if len(strings_rows) < 100000:
                for qm in re.finditer(r'"([^"\\]{6,180})"', line):
                    strings_rows.append((uid, layer, file_path, ln_no, qm.group(1)))
