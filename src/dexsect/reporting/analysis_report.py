import html
import json
import re
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .. import __version__
from ..core.context import WorkspaceState
from ..core.i18n import load_locale
from ..storage.findings_db import FindingsDB


BOILERPLATE_DOMAINS = {
    "schemas.android.com",
    "schemas.xmlsoap.org",
    "www.w3.org",
    "ns.adobe.com",
    "purl.org",
    "www.apache.org",
    "apache.org",
    "xml.org",
    "xmlpull.org",
    "javax.xml.org",
}

BOILERPLATE_URL_SUBSTRINGS = (
    "schemas.android.com/apk/res",
    "schemas.android.com/tools",
    "schemas.android.com/aapt",
    "www.w3.org/2000/",
    "www.w3.org/1999/",
    "ns.adobe.com/",
    "www.apache.org/licenses/",
    "apache.org/licenses/LICENSE",
    "purl.org/dc/",
)

NOISY_ENABLED_CIDS = {"ACT-006", "SRV-003", "REC-003"}
MD_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]")


def _clean_md(val: Any) -> str:
    return MD_CTRL_RE.sub("", str(val if val is not None else ""))


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def _load_catalog_specs() -> Dict[str, Dict[str, str]]:
    cat_path = Path(__file__).resolve().parent.parent / "catalog" / "EXTRACTION_CATALOG.json"
    if not cat_path.is_file():
        return {}
    try:
        data = json.loads(cat_path.read_text(encoding="utf-8"))
        return {
            it["id"]: {"name": it.get("name", ""), "description": it.get("description", "")}
            for it in data.get("items", [])
        }
    except Exception:
        return {}


def _is_boilerplate_row(row: Dict[str, Any]) -> bool:
    if row.get("scope") == "boilerplate":
        return True
    cid = row.get("catalog_id", "")
    val = str(row.get("value", "")).lower()
    if cid in NOISY_ENABLED_CIDS and row.get("title") == "Enabled=true":
        return True
    if cid == "NET-001" and val in BOILERPLATE_DOMAINS:
        return True
    if cid in ("URL-001", "URL-003", "URL-004"):
        if any(sub in val for sub in BOILERPLATE_URL_SUBSTRINGS):
            return True
    return False


def _clean_and_collapse(rows: List[Dict[str, Any]], include_noise: bool) -> Tuple[List[Dict[str, Any]], int]:
    hidden = 0
    grouped: "OrderedDict[Tuple[str, str, str, str], Dict[str, Any]]" = OrderedDict()
    for r in rows:
        if not include_noise and _is_boilerplate_row(r):
            hidden += 1
            continue
        key = (r["catalog_id"], r["unit_id"], r.get("scope", "app"), r["value"])
        if key not in grouped:
            entry = dict(r)
            entry["hits"] = 1
            grouped[key] = entry
        else:
            grouped[key]["hits"] += 1
    return list(grouped.values()), hidden


def _build_executive_data(
    state: WorkspaceState,
    db: FindingsDB,
    include_noise: bool,
) -> Dict[str, Any]:
    units = state.get_units()

    def _first_val(cid: str) -> str:
        res = db.query_findings(catalog_ids=[cid], limit=1)
        return res[0]["value"] if res else "-"

    pkg = _first_val("APP-001")
    ver = f"{_first_val('APP-003')} ({_first_val('APP-004')})"
    sdk = f"min={_first_val('APP-005')} / target={_first_val('APP-006')}"
    flags = _first_val("SEC-001")

    certs = [
        {"unit": r["unit_id"], "title": r["title"], "value": r["value"]}
        for r in db.query_findings(catalog_ids=["SIG-002", "SIG-004", "SIG-006", "SIG-007"], limit=40)
    ]
    unprotected = db.query_findings(catalog_ids=["ACT-005", "SEC-008"], unique_only=True, limit=200)
    secrets = db.query_findings(catalog_ids=["CFG-004", "CFG-005"], unique_only=True, limit=100)
    custom_hits = db.query_findings(catalog_ids=["CUSTOM-*"], limit=200)
    jni_hits = db.query_findings(catalog_ids=["NAT-005"], limit=200)
    elf_hard = db.query_findings(catalog_ids=["NAT-003"], limit=100)

    raw_domains = db.query_findings(catalog_ids=["NET-001"], unique_only=True, limit=500)
    clean_domains = [
        r["value"] for r in raw_domains
        if include_noise or (r.get("scope") != "boilerplate" and r["value"].lower() not in BOILERPLATE_DOMAINS)
    ]

    scope_counts = db.counts_by_scope()
    app_cnt = scope_counts.get("app", 0)
    tp_cnt = scope_counts.get("third_party", 0)

    return {
        "package": pkg,
        "version": ver,
        "sdk": sdk,
        "security_flags": flags,
        "stacks": [f"[{u.unit_id}] {u.name}: {u.primary_stack or 'Unknown'}" for u in units],
        "certs": certs,
        "counts": {
            "unprotected_exported": len(unprotected),
            "secrets": len(secrets),
            "custom_rules": len(custom_hits),
            "jni_functions": len(jni_hits),
            "elf_libs": len(elf_hard),
            "clean_domains": len(clean_domains),
            "scope_app": app_cnt,
            "scope_third_party": tp_cnt,
        },
        "top_domains": clean_domains[:45],
        "unprotected_sample": [r["value"] for r in unprotected[:25]],
        "secrets_sample": [
            {"title": r["title"], "value": r["value"], "file": Path(r["file_path"]).name if r.get("file_path") else "-"}
            for r in secrets[:15]
        ],
        "elf_hardening": [{"lib": r["title"], "value": r["value"]} for r in elf_hard[:20]],
    }


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="__LANG__" dir="__DIR__" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">
<title>__PAGE_TITLE__</title>
<style>
:root[data-theme="dark"] {
  --bg: #111015; --sidebar: #16141C; --card: #1B1823; --card2: #231F2D;
  --border: #35293A; --text: #F5EFE6; --muted: #A39AA8; --accent: #FF8C24;
  --accent-hi: #FFA94D; --accent2: #B83B5E;
  --accent-soft: rgba(255, 140, 36, 0.14); --crimson-soft: rgba(184, 59, 94, 0.16);
  --ok: #34D399; --ok-soft: rgba(52, 211, 153, 0.14);
  --warn: #FBBF24; --warn-soft: rgba(251, 191, 36, 0.14);
  --bad: #F87171; --bad-soft: rgba(248, 113, 113, 0.14);
  --hover: #292233; --grid-line: rgba(184, 59, 94, 0.06);
  --shadow: 0 10px 30px rgba(0, 0, 0, 0.45);
}
:root[data-theme="light"] {
  --bg: #FAF7F2; --sidebar: #FFFFFF; --card: #FFFFFF; --card2: #F4EFE8;
  --border: #E5D9CF; --text: #1B1622; --muted: #6E6273; --accent: #EA580C;
  --accent-hi: #F97316; --accent2: #9E2A4B;
  --accent-soft: rgba(234, 88, 12, 0.10); --crimson-soft: rgba(158, 42, 75, 0.10);
  --ok: #059669; --ok-soft: rgba(5, 150, 105, 0.10);
  --warn: #D97706; --warn-soft: rgba(217, 119, 6, 0.10);
  --bad: #DC2626; --bad-soft: rgba(220, 38, 38, 0.10);
  --hover: #F6EFE6; --grid-line: rgba(158, 42, 75, 0.04);
  --shadow: 0 4px 18px rgba(27, 22, 34, 0.07);
}
* { box-sizing: border-box; }
html, body {
  margin: 0; padding: 0; min-height: 100%; background: var(--bg);
  background-image: linear-gradient(to right, var(--grid-line) 1px, transparent 1px), linear-gradient(to bottom, var(--grid-line) 1px, transparent 1px);
  background-size: 34px 34px; color: var(--text);
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, Tahoma, Arial, sans-serif; line-height: 1.48;
}
.app-shell { display: flex; min-height: 100vh; }
.sidebar {
  width: 274px; flex-shrink: 0; background: var(--sidebar); border-inline-end: 1px solid var(--border);
  display: flex; flex-direction: column; position: sticky; top: 0; height: 100vh; z-index: 40; transition: transform 0.22s ease;
}
.brand-box {
  padding: 18px 16px; border-bottom: 1px solid var(--border);
  background: linear-gradient(145deg, var(--card) 0%, var(--sidebar) 100%);
  display: flex; align-items: center; gap: 12px;
}
.logo-mark {
  width: 42px; height: 42px; border-radius: 10px; flex-shrink: 0;
  background: radial-gradient(circle at 70% 35%, rgba(255,140,36,0.22), rgba(184,59,94,0.18) 70%, transparent);
  border: 1px solid rgba(184, 59, 94, 0.55); display: flex; align-items: center; justify-content: center;
  box-shadow: 0 0 18px rgba(255, 140, 36, 0.16);
}
.brand-name { font-weight: 800; font-size: 18px; letter-spacing: 0.2px; display: flex; align-items: center; gap: 7px; }
.brand-dex { color: var(--accent); } .brand-sect { color: var(--text); }
.brand-ver {
  font-size: 10px; padding: 2px 7px; border-radius: 999px; background: var(--crimson-soft);
  color: var(--accent-hi); border: 1px solid rgba(184, 59, 94, 0.4); font-weight: 700;
}
.brand-sub { font-size: 11px; color: var(--muted); margin-top: 2px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 185px; }
.nav-scroll { flex: 1; overflow-y: auto; padding: 12px 10px; }
.nav-label { font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.9px; color: var(--accent2); padding: 10px 10px 5px; font-weight: 800; }
.nav-item {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 9px 11px; border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 600;
  color: var(--text); margin-bottom: 3px; border: 1px solid transparent; transition: 0.14s;
}
.nav-item:hover { background: var(--hover); border-color: var(--border); }
.nav-item.active { background: linear-gradient(90deg, var(--accent-soft), var(--crimson-soft)); color: var(--accent); border-color: rgba(255, 140, 36, 0.4); }
.nav-cnt { font-size: 11px; font-family: ui-monospace, monospace; padding: 1px 7px; border-radius: 999px; background: var(--card2); color: var(--muted); }
.nav-item.active .nav-cnt { background: var(--accent); color: #111015; font-weight: 800; }
.sidebar-foot { padding: 12px; border-top: 1px solid var(--border); display: flex; gap: 8px; }
.sidebar-foot button { flex: 1; }
.main { flex: 1; min-width: 0; display: flex; flex-direction: column; }
.topbar {
  position: sticky; top: 0; z-index: 25; background: var(--card); border-bottom: 1px solid var(--border);
  padding: 11px 18px; display: flex; align-items: center; justify-content: space-between; gap: 10px;
}
.topbar-left { display: flex; align-items: center; gap: 10px; min-width: 0; }
.menu-btn { display: none; padding: 6px 10px; font-size: 18px; line-height: 1; border-color: var(--border); }
.topbar-title { font-size: 15.5px; font-weight: 800; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: var(--text); }
.topbar-meta { font-size: 11.5px; color: var(--muted); }
.topbar-actions { display: flex; gap: 6px; flex-wrap: wrap; }
button, select, input {
  background: var(--card2); color: var(--text); border: 1px solid var(--border);
  border-radius: 8px; padding: 7px 11px; font-size: 12.5px; min-height: 36px; font-family: inherit;
}
input:focus, select:focus { outline: none; border-color: var(--accent); box-shadow: 0 0 0 2px var(--accent-soft); }
button { cursor: pointer; font-weight: 600; transition: 0.14s; }
button:hover { border-color: var(--accent); }
.btn-accent { background: linear-gradient(135deg, var(--accent), #E66D12); color: #111015; border-color: var(--accent); font-weight: 800; }
.btn-accent:hover { filter: brightness(1.08); }
.btn-sm { padding: 4px 9px; font-size: 11.5px; min-height: 28px; }
.content { padding: 18px; max-width: 1460px; width: 100%; margin: 0 auto; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 16px; }
.kpi {
  background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px;
  box-shadow: var(--shadow); border-top: 3px solid var(--accent); position: relative; overflow: hidden;
}
.kpi:nth-child(even) { border-top-color: var(--accent2); }
.kpi-val { font-size: 24px; font-weight: 800; color: var(--accent); line-height: 1.1; }
.kpi:nth-child(even) .kpi-val { color: var(--text); }
.kpi-lbl { font-size: 12px; color: var(--muted); margin-top: 5px; font-weight: 600; }
.exec-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(330px, 1fr)); gap: 14px; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 15px; box-shadow: var(--shadow); }
.card h3 {
  margin: 0 0 12px; font-size: 14px; font-weight: 800; color: var(--accent);
  display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 8px;
}
.kv { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; padding: 6px 0; border-bottom: 1px dashed var(--border); font-size: 12.5px; }
.kv:last-child { border-bottom: none; }
.kv-k { color: var(--muted); flex-shrink: 0; } .kv-v { text-align: end; word-break: break-word; }
.bar-row { margin-bottom: 9px; cursor: pointer; }
.bar-row:hover .bar-lbl { color: var(--accent); }
.bar-head { display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 3px; font-weight: 600; }
.bar-track { height: 7px; border-radius: 999px; background: var(--card2); overflow: hidden; }
.bar-fill { height: 100%; border-radius: 999px; background: linear-gradient(90deg, var(--accent2), var(--accent)); }
.ratio-bar { display: flex; height: 12px; border-radius: 999px; overflow: hidden; background: var(--card2); margin: 10px 0 6px; border: 1px solid var(--border); }
.ratio-app { background: var(--ok); } .ratio-3p { background: var(--accent); }
.chip-list { display: flex; flex-wrap: wrap; gap: 6px; }
.chip { padding: 4px 9px; border-radius: 6px; font-size: 11.5px; background: var(--card2); border: 1px solid var(--border); font-family: ui-monospace, monospace; direction: ltr; color: var(--text); }
.controls-panel { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 12px; margin-bottom: 12px; box-shadow: var(--shadow); }
.ctrl-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px; }
.ctrl-row:last-child { margin-bottom: 0; }
.search-input { flex: 2; min-width: 200px; } .excl-input { flex: 1; min-width: 160px; }
.toggle-pill { display: inline-flex; align-items: center; gap: 5px; padding: 6px 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--card2); font-size: 12px; cursor: pointer; user-select: none; min-height: 36px; }
.toggle-pill.on { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); font-weight: 700; }
.view-seg { display: inline-flex; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
.view-seg button { border: none; border-radius: 0; border-inline-end: 1px solid var(--border); padding: 6px 11px; min-height: 34px; }
.view-seg button:last-child { border-inline-end: none; }
.view-seg button.active { background: var(--accent); color: #111015; font-weight: 800; }
.cid-bar { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; padding-top: 8px; border-top: 1px solid var(--border); margin-top: 8px; }
.cid-chip { padding: 3px 9px; border-radius: 999px; font-size: 11px; font-family: ui-monospace, monospace; background: var(--card2); border: 1px solid var(--border); cursor: pointer; user-select: none; }
.cid-chip:hover { border-color: var(--accent2); }
.cid-chip.selected { background: var(--accent); color: #111015; border-color: var(--accent); font-weight: 800; }
.col-menu-wrap { position: relative; }
.col-dropdown { position: absolute; top: 40px; inset-inline-end: 0; z-index: 30; background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 10px; min-width: 175px; box-shadow: var(--shadow); display: none; }
.col-dropdown.open { display: block; }
.col-opt { display: flex; align-items: center; gap: 8px; padding: 4px 0; font-size: 12.5px; cursor: pointer; }
.col-opt input { min-height: auto; width: 15px; height: 15px; accent-color: var(--accent); }
.status-bar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; font-size: 12px; color: var(--muted); }
.sub-note { font-size: 11.5px; color: var(--muted); margin-bottom: 8px; }
.table-wrap { background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow-x: auto; box-shadow: var(--shadow); }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: start; vertical-align: top; }
th { background: var(--card2); font-size: 11.5px; color: var(--muted); font-weight: 700; white-space: nowrap; }
tbody tr { cursor: pointer; transition: background 0.1s; } tbody tr:hover { background: var(--hover); }
.badge { display: inline-block; padding: 2px 8px; border-radius: 5px; font-family: ui-monospace, monospace; font-size: 11px; font-weight: 800; background: var(--accent-soft); color: var(--accent); border: 1px solid rgba(255, 140, 36, 0.3); direction: ltr; white-space: nowrap; }
.pill { display: inline-block; padding: 2px 6px; border-radius: 5px; font-size: 11px; background: var(--card2); border: 1px solid var(--border); color: var(--muted); white-space: nowrap; }
.sc-app { background: var(--ok-soft); color: var(--ok); border-color: rgba(52,211,153,0.35); }
.sc-3p { background: var(--crimson-soft); color: var(--accent-hi); border-color: rgba(184,59,94,0.4); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-word; font-size: 12px; direction: ltr; }
.val-clamp { display: -webkit-box; -webkit-line-clamp: 3; -webkit-box-orient: vertical; overflow: hidden; }
.cards-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(310px, 1fr)); gap: 10px; }
.f-card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px; display: flex; flex-direction: column; gap: 8px; cursor: pointer; box-shadow: var(--shadow); transition: border-color 0.14s, transform 0.12s; }
.f-card:hover { border-color: var(--accent); transform: translateY(-1px); }
.f-card-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; flex-wrap: wrap; }
.f-card-pills { display: flex; gap: 4px; flex-wrap: wrap; }
.f-card-title { font-size: 13px; font-weight: 700; color: var(--text); }
.f-card-val { background: var(--card2); border: 1px solid var(--border); border-radius: 6px; padding: 7px 9px; font-size: 12px; max-height: 92px; overflow: hidden; }
.f-card-foot { display: flex; justify-content: space-between; align-items: center; gap: 8px; font-size: 11px; color: var(--muted); }
.grp-box { background: var(--card); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 10px; overflow: hidden; }
.grp-sum { padding: 11px 14px; cursor: pointer; display: flex; justify-content: space-between; align-items: center; gap: 10px; background: var(--card2); font-weight: 700; font-size: 13px; list-style: none; }
.grp-sum-left { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.grp-desc { font-weight: 400; font-size: 12px; color: var(--muted); }
.grp-body { padding: 10px 14px; }
.grp-row { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; padding: 7px 0; border-bottom: 1px dashed var(--border); cursor: pointer; }
.grp-row:last-child { border-bottom: none; } .grp-row:hover { color: var(--accent); }
.modal-bg { position: fixed; inset: 0; background: rgba(9, 8, 12, 0.75); z-index: 60; display: none; align-items: center; justify-content: center; padding: 14px; }
.modal-bg.open { display: flex; }
.modal { background: var(--card); border: 1px solid var(--border); border-radius: 14px; max-width: 720px; width: 100%; max-height: 88vh; display: flex; flex-direction: column; box-shadow: 0 20px 55px rgba(0, 0, 0, 0.65); border-top: 3px solid var(--accent); }
.modal-hdr { padding: 14px 18px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; }
.modal-hdr h3 { margin: 0; font-size: 15px; color: var(--accent); }
.modal-body { padding: 16px 18px; overflow-y: auto; font-size: 13px; }
.detail-block { margin-bottom: 12px; }
.detail-lbl { font-size: 11px; text-transform: uppercase; color: var(--accent2); font-weight: 800; margin-bottom: 4px; letter-spacing: 0.4px; }
.detail-pre { background: var(--card2); border: 1px solid var(--border); border-radius: 8px; padding: 10px; font-family: ui-monospace, monospace; font-size: 12px; white-space: pre-wrap; word-break: break-word; direction: ltr; margin: 0; color: var(--text); }
.backdrop { display: none; position: fixed; inset: 0; background: rgba(0,0,0,0.6); z-index: 35; }
.backdrop.open { display: block; }
.load-more { text-align: center; padding: 14px; }
.empty-box { text-align: center; padding: 32px; color: var(--muted); background: var(--card); border-radius: 12px; border: 1px solid var(--border); }
@media (max-width: 960px) {
  .sidebar { position: fixed; top: 0; bottom: 0; inset-inline-start: 0; transform: translateX(-105%); }
  html[dir="rtl"] .sidebar { transform: translateX(105%); }
  .sidebar.open { transform: translateX(0) !important; }
  .menu-btn { display: inline-flex; align-items: center; justify-content: center; }
}
@media (max-width: 640px) {
  .content { padding: 10px; } .topbar { padding: 10px 12px; }
  .kpis { grid-template-columns: repeat(2, 1fr); gap: 8px; }
  .exec-grid { grid-template-columns: 1fr; } .cards-grid { grid-template-columns: 1fr; }
  .ctrl-row > select { flex: 1 1 45%; } .search-input, .excl-input { flex: 1 1 100%; }
  .topbar-actions .hide-mob { display: none; }
}
</style>
</head>
<body>
<div class="backdrop" id="backdrop" onclick="toggleSidebar(false)"></div>
<div class="app-shell">
  <aside class="sidebar" id="sidebar">
    <div class="brand-box">
      <div class="logo-mark" aria-hidden="true">
        <svg width="26" height="26" viewBox="0 0 24 24" fill="none">
          <defs>
            <linearGradient id="dsGrad" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stop-color="#B83B5E"/>
              <stop offset="100%" stop-color="#FF8C24"/>
            </linearGradient>
          </defs>
          <path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.1 12 22.5C16.6 21.1 20 16.8 20 11.5V5.5L12 2Z" stroke="url(#dsGrad)" stroke-width="1.8" fill="rgba(184,59,94,0.12)"/>
          <line x1="12" y1="3.2" x2="12" y2="21.5" stroke="#B83B5E" stroke-width="1.2" opacity="0.8"/>
          <path d="M7 9H9.5V12H8M7 15H9.5" stroke="#B83B5E" stroke-width="1.3" stroke-linecap="round"/>
          <circle cx="15.5" cy="9" r="1.2" fill="#FF8C24"/>
          <path d="M14.5 13H17M15.5 16H17.5" stroke="#FF8C24" stroke-width="1.4" stroke-linecap="round"/>
          <circle cx="17.5" cy="13" r="1" fill="#FFA94D"/>
        </svg>
      </div>
      <div>
        <div class="brand-name"><span class="brand-dex">Dex</span><span class="brand-sect">Sect</span> <span class="brand-ver">v__VERSION__</span></div>
        <div class="brand-sub" title="__TARGET_NAME__">__TARGET_NAME__</div>
      </div>
    </div>
    <div class="nav-scroll" id="navList"></div>
    <div class="sidebar-foot">
      <button onclick="toggleTheme()" id="themeBtn">__BTN_THEME__</button>
    </div>
  </aside>

  <div class="main">
    <header class="topbar">
      <div class="topbar-left">
        <button class="menu-btn" onclick="toggleSidebar(true)" aria-label="Menu">☰</button>
        <div>
          <div class="topbar-title" id="pageHeaderTitle">__REPORT_TITLE__</div>
          <div class="topbar-meta">__PROFILE_LABEL__: <strong>__PROFILE__</strong> &bull; __GEN_LABEL__: __GENERATED__</div>
        </div>
      </div>
      <div class="topbar-actions">
        <button class="btn-accent btn-sm" onclick="exportFiltered('json')">__BTN_EXPORT_JSON__</button>
        <button class="btn-sm hide-mob" onclick="exportFiltered('csv')">__BTN_CSV__</button>
        <button class="btn-sm hide-mob" onclick="exportFiltered('txt')">__BTN_TXT__</button>
      </div>
    </header>

    <main class="content">
      <div id="execView"></div>
      <div id="explorerView" style="display:none">
        <div class="controls-panel">
          <div class="ctrl-row">
            <input class="search-input" type="text" id="searchBox" placeholder="__SEARCH_PH__" oninput="resetAndRender()">
            <input class="excl-input" type="text" id="excludeBox" placeholder="__EXCLUDE_PH__" oninput="resetAndRender()">
            <span class="toggle-pill" id="regexToggle" onclick="toggleRegex()"><code>.*</code> __REGEX_LBL__</span>
            <div class="view-seg">
              <button id="vBtnTable" onclick="setViewMode('table')">__VIEW_TABLE__</button>
              <button id="vBtnCards" onclick="setViewMode('cards')">__VIEW_CARDS__</button>
              <button id="vBtnGrouped" onclick="setViewMode('grouped')">__VIEW_GROUPED__</button>
            </div>
          </div>
          <div class="ctrl-row">
            <select id="scopeFilter" onchange="resetAndRender()">
              <option value="">__ALL_SCOPES__</option>
              <option value="app">__SCOPE_APP__</option>
              <option value="third_party">__SCOPE_3P__</option>
            </select>
            <select id="unitFilter" onchange="resetAndRender()"><option value="">__ALL_UNITS__</option></select>
            <select id="layerFilter" onchange="resetAndRender()"><option value="">__ALL_LAYERS__</option></select>
            <select id="sortFilter" onchange="resetAndRender()">
              <option value="id">__SORT_ID__</option>
              <option value="hits">__SORT_HITS__</option>
              <option value="title">__SORT_TITLE__</option>
              <option value="source">__SORT_SOURCE__</option>
            </select>
            <div class="col-menu-wrap" id="colMenuWrap">
              <button onclick="toggleColMenu()" id="colMenuBtn">__COLS_BTN__ ▾</button>
              <div class="col-dropdown" id="colDropdown"></div>
            </div>
            <button class="btn-sm" onclick="clearAllFilters()">__CLEAR_BTN__</button>
          </div>
          <div class="cid-bar" id="cidBar"></div>
        </div>

        <div class="status-bar">
          <span id="statusNote"></span>
          <div>
            <button class="btn-sm" onclick="exportFiltered('csv')">__BTN_CSV__</button>
            <button class="btn-sm" onclick="exportFiltered('txt')">__BTN_TXT__</button>
          </div>
        </div>
        <div class="sub-note" id="subNote" style="display:none"></div>

        <div id="resultsContainer"></div>
        <div id="loadMoreWrap" class="load-more" style="display:none">
          <button onclick="loadMore()">__LOAD_MORE__</button>
        </div>
      </div>
    </main>
  </div>
</div>

<div class="modal-bg" id="detailModal" onclick="if(event.target===this) closeModal()">
  <div class="modal">
    <div class="modal-hdr">
      <h3 id="modalTitle">__DETAILS_TITLE__</h3>
      <button class="btn-sm" onclick="closeModal()">__CLOSE_BTN__</button>
    </div>
    <div class="modal-body" id="modalBody"></div>
  </div>
</div>

<script>
const REPORT = __DEXSECT_JSON__;
const UI = REPORT.locale.ui;
const CAT = REPORT.catalog_specs || {};
let activeKey = "executive";
let viewMode = window.innerWidth <= 768 ? "cards" : "table";
let useRegex = false;
let selectedCids = new Set();
let currentFiltered = [];
let pageLimit = 100;

const COLS = [
  { key: "unit", label: UI.col_unit, on: true },
  { key: "scope", label: UI.col_scope, on: true },
  { key: "layer", label: UI.col_layer, on: true },
  { key: "title", label: UI.col_title, on: true },
  { key: "hits", label: UI.col_hits, on: true },
  { key: "source", label: UI.col_source, on: true },
];

function esc(s) {
  return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}

function toggleSidebar(open) {
  document.getElementById("sidebar").classList.toggle("open", open);
  document.getElementById("backdrop").classList.toggle("open", open);
}

function toggleTheme() {
  const root = document.documentElement;
  root.setAttribute("data-theme", root.getAttribute("data-theme") === "dark" ? "light" : "dark");
}

function getSectionRows(key) {
  if (key === "all_findings") {
    return REPORT.sections.filter(s => Array.isArray(s.rows) && s.rows.length).flatMap(s => s.rows);
  }
  const s = REPORT.sections.find(x => x.key === key);
  return s ? (s.rows || []) : [];
}

function init() {
  const allRows = getSectionRows("all_findings");
  const nav = document.getElementById("navList");

  let htmlNav = `<div class="nav-label">${esc(UI.nav_overview)}</div>`;
  htmlNav += navItemHtml("executive", REPORT.sections[0].title, REPORT.units.length);
  htmlNav += navItemHtml("all_findings", UI.all_findings, allRows.length);
  htmlNav += `<div class="nav-label">${esc(UI.nav_domains)}</div>`;
  REPORT.sections.slice(1).forEach(s => {
    htmlNav += navItemHtml(s.key, s.title, s.count);
  });
  nav.innerHTML = htmlNav;

  const uSel = document.getElementById("unitFilter");
  REPORT.units.forEach(u => {
    const o = document.createElement("option");
    o.value = u.id;
    o.textContent = `[${u.id}] ${u.name}`;
    uSel.appendChild(o);
  });

  const colDrop = document.getElementById("colDropdown");
  colDrop.innerHTML = COLS.map((c, idx) =>
    `<label class="col-opt"><input type="checkbox" ${c.on ? "checked" : ""} onchange="toggleCol(${idx}, this.checked)"> ${esc(c.label)}</label>`
  ).join("");

  document.addEventListener("click", (e) => {
    const wrap = document.getElementById("colMenuWrap");
    if (wrap && !wrap.contains(e.target)) {
      document.getElementById("colDropdown").classList.remove("open");
    }
  });

  renderExecutive();
  updateViewButtons();
  switchSection("executive");
}

function navItemHtml(key, title, count) {
  return `<div class="nav-item" data-key="${esc(key)}" onclick="switchSection('${esc(key)}')">
    <span>${esc(title)}</span><span class="nav-cnt">${count}</span>
  </div>`;
}

function switchSection(key) {
  activeKey = key;
  selectedCids.clear();
  pageLimit = 100;
  document.querySelectorAll(".nav-item").forEach(el => el.classList.toggle("active", el.dataset.key === key));
  toggleSidebar(false);

  const isExec = key === "executive";
  document.getElementById("execView").style.display = isExec ? "block" : "none";
  document.getElementById("explorerView").style.display = isExec ? "none" : "block";

  const secObj = REPORT.sections.find(s => s.key === key);
  document.getElementById("pageHeaderTitle").textContent = key === "all_findings" ? UI.all_findings : (secObj ? secObj.title : UI.report_title);

  if (!isExec) {
    populateDynamicFilters();
    renderExplorer();
  }
}

function renderExecutive() {
  const ex = REPORT.executive;
  const kpiCards = REPORT.kpis.map(k =>
    `<div class="kpi"><div class="kpi-val">${esc(k.val)}</div><div class="kpi-lbl">${esc(k.lbl)}</div></div>`
  ).join("");

  const appCnt = ex.counts.scope_app || 0;
  const tpCnt = ex.counts.scope_third_party || 0;
  const totScope = Math.max(1, appCnt + tpCnt);
  const appPct = Math.round((appCnt * 100) / totScope);
  const tpPct = 100 - appPct;

  const domBars = REPORT.sections.slice(1).filter(s => s.count > 0);
  const maxDom = Math.max(1, ...domBars.map(s => s.count));
  const barsHtml = domBars.map(s => {
    const w = Math.max(4, Math.round((s.count * 100) / maxDom));
    return `<div class="bar-row" onclick="switchSection('${esc(s.key)}')">
      <div class="bar-head"><span class="bar-lbl">${esc(s.title)}</span><span>${s.count}</span></div>
      <div class="bar-track"><div class="bar-fill" style="width:${w}%"></div></div>
    </div>`;
  }).join("");

  const certsHtml = (ex.certs || []).slice(0, 10).map(c =>
    `<div class="kv"><span class="kv-k">[${esc(c.unit)}] ${esc(c.title)}</span><span class="kv-v mono">${esc(c.value)}</span></div>`
  ).join("") || `<div class="kv"><span class="kv-k">-</span><span>No cert data</span></div>`;

  const elfHtml = (ex.elf_hardening || []).map(e =>
    `<div class="kv"><span class="kv-k">${esc(e.lib)}</span><span class="kv-v mono">${esc(e.value)}</span></div>`
  ).join("") || `<div class="kv"><span class="kv-k">-</span><span>No native .so files</span></div>`;

  const domChips = (ex.top_domains || []).map(d => `<span class="chip">${esc(d)}</span>`).join("") || "-";
  const unprotHtml = (ex.unprotected_sample || []).slice(0, 12).map(a =>
    `<div class="kv"><span class="mono">${esc(a)}</span></div>`
  ).join("") || `<div class="kv"><span>None</span></div>`;

  document.getElementById("execView").innerHTML = `
    <div class="kpis">${kpiCards}</div>
    <div class="exec-grid">
      <div class="card">
        <h3>${esc(UI.exec_identity)}</h3>
        <div class="kv"><span class="kv-k">${esc(UI.lbl_package)}</span><span class="kv-v mono">${esc(ex.package)}</span></div>
        <div class="kv"><span class="kv-k">${esc(UI.lbl_version)}</span><span class="kv-v mono">${esc(ex.version)}</span></div>
        <div class="kv"><span class="kv-k">${esc(UI.lbl_sdk)}</span><span class="kv-v mono">${esc(ex.sdk)}</span></div>
        <div class="kv"><span class="kv-k">${esc(UI.lbl_stack)}</span><span class="kv-v mono">${esc((ex.stacks || []).join(" | "))}</span></div>
        ${certsHtml}
      </div>
      <div class="card">
        <h3>${esc(UI.exec_surface)}</h3>
        <div class="kv"><span class="kv-k">Flags</span><span class="kv-v mono">${esc(ex.security_flags)}</span></div>
        <div class="kv"><span class="kv-k">${esc(UI.lbl_unprotected)}</span><span class="kv-v mono">${ex.counts.unprotected_exported}</span></div>
        <div class="kv"><span class="kv-k">${esc(UI.lbl_secrets)}</span><span class="kv-v mono">${ex.counts.secrets}</span></div>
        <div class="kv"><span class="kv-k">${esc(UI.lbl_custom_rules)}</span><span class="kv-v mono">${ex.counts.custom_rules}</span></div>
        <div style="margin-top:10px;">
          <div class="bar-head"><span>${esc(UI.exec_scope_split)}</span><span>app ${appPct}% / 3rd-party ${tpPct}%</span></div>
          <div class="ratio-bar"><div class="ratio-app" style="width:${appPct}%"></div><div class="ratio-3p" style="width:${tpPct}%"></div></div>
        </div>
        ${elfHtml}
      </div>
      <div class="card">
        <h3>${esc(UI.nav_domains)}</h3>
        ${barsHtml}
      </div>
      <div class="card">
        <h3>${esc(UI.exec_domains)} (${ex.counts.clean_domains})</h3>
        <div class="chip-list">${domChips}</div>
        <h3 style="margin-top:14px">${esc(UI.lbl_unprotected)} (${ex.counts.unprotected_exported})</h3>
        ${unprotHtml}
      </div>
    </div>
  `;
}

function populateDynamicFilters() {
  const rows = getSectionRows(activeKey);
  const lSel = document.getElementById("layerFilter");
  lSel.innerHTML = `<option value="">${esc(UI.all_layers)}</option>`;
  [...new Set(rows.map(r => r.layer).filter(Boolean))].sort().forEach(ly => {
    const o = document.createElement("option"); o.value = ly; o.textContent = ly; lSel.appendChild(o);
  });

  const cidCounts = {};
  rows.forEach(r => { cidCounts[r.catalog_id] = (cidCounts[r.catalog_id] || 0) + 1; });
  const bar = document.getElementById("cidBar");
  const entries = Object.entries(cidCounts).sort((a, b) => a[0].localeCompare(b[0]));
  if (entries.length === 0) {
    bar.innerHTML = "";
    return;
  }
  bar.innerHTML = `<span style="font-size:11.5px;color:var(--muted)">${esc(UI.quick_id_hint)}</span>` +
    entries.map(([cid, cnt]) =>
      `<span class="cid-chip ${selectedCids.has(cid) ? "selected" : ""}" onclick="toggleCid('${esc(cid)}')" title="${esc(CAT[cid]?.name || cid)}">${esc(cid)} (${cnt})</span>`
    ).join("");
}

function toggleCid(cid) {
  if (selectedCids.has(cid)) selectedCids.delete(cid);
  else selectedCids.add(cid);
  populateDynamicFilters();
  resetAndRender();
}

function toggleRegex() {
  useRegex = !useRegex;
  document.getElementById("regexToggle").classList.toggle("on", useRegex);
  resetAndRender();
}

function setViewMode(mode) {
  viewMode = mode;
  updateViewButtons();
  renderExplorer();
}

function updateViewButtons() {
  document.getElementById("vBtnTable").classList.toggle("active", viewMode === "table");
  document.getElementById("vBtnCards").classList.toggle("active", viewMode === "cards");
  document.getElementById("vBtnGrouped").classList.toggle("active", viewMode === "grouped");
}

function toggleColMenu() {
  document.getElementById("colDropdown").classList.toggle("open");
}

function toggleCol(idx, checked) {
  COLS[idx].on = checked;
  renderExplorer();
}

function clearAllFilters() {
  document.getElementById("searchBox").value = "";
  document.getElementById("excludeBox").value = "";
  document.getElementById("scopeFilter").value = "";
  document.getElementById("unitFilter").value = "";
  document.getElementById("layerFilter").value = "";
  selectedCids.clear();
  useRegex = false;
  document.getElementById("regexToggle").classList.remove("on");
  populateDynamicFilters();
  resetAndRender();
}

function resetAndRender() { pageLimit = 100; renderExplorer(); }
function loadMore() { pageLimit += 200; renderExplorer(); }
function renderExplorer() {
  const rows = getSectionRows(activeKey);
  const qRaw = document.getElementById("searchBox").value.trim();
  const exclRaw = document.getElementById("excludeBox").value.trim().toLowerCase();
  const scopeVal = document.getElementById("scopeFilter").value;
  const unitVal = document.getElementById("unitFilter").value;
  const layerVal = document.getElementById("layerFilter").value;
  const sortVal = document.getElementById("sortFilter").value;

  let rx = null;
  if (qRaw && useRegex) {
    try { rx = new RegExp(qRaw, "i"); } catch (e) { rx = null; }
  }
  const qLow = qRaw.toLowerCase();
  const exclTerms = exclRaw ? exclRaw.split(",").map(s => s.trim()).filter(Boolean) : [];

  currentFiltered = rows.filter(r => {
    if (selectedCids.size > 0 && !selectedCids.has(r.catalog_id)) return false;
    if (scopeVal && (r.scope || "app") !== scopeVal) return false;
    if (unitVal && r.unit_id !== unitVal) return false;
    if (layerVal && r.layer !== layerVal) return false;
    const blob = `${r.catalog_id} ${r.title} ${r.value} ${r.file_path} ${r.class_name}`.toLowerCase();
    if (qRaw) {
      if (rx) { if (!rx.test(blob)) return false; }
      else if (!blob.includes(qLow)) return false;
    }
    for (const ex of exclTerms) {
      if (blob.includes(ex)) return false;
    }
    return true;
  });

  if (sortVal === "hits") currentFiltered.sort((a, b) => (b.hits || 1) - (a.hits || 1));
  else if (sortVal === "title") currentFiltered.sort((a, b) => String(a.title).localeCompare(String(b.title)));
  else if (sortVal === "source") currentFiltered.sort((a, b) => String(a.file_path).localeCompare(String(b.file_path)));

  const shown = currentFiltered.slice(0, pageLimit);
  const secObj = REPORT.sections.find(s => s.key === activeKey);
  const secTitle = activeKey === "all_findings" ? UI.all_findings : (secObj?.title || "");
  document.getElementById("statusNote").textContent = UI.showing_note
    .replace("{shown}", shown.length)
    .replace("{filtered}", currentFiltered.length)
    .replace("{section}", secTitle);

  const subNoteEl = document.getElementById("subNote");
  const subParts = [];
  if (secObj && secObj.hidden > 0 && UI.noise_hidden) {
    subParts.push(UI.noise_hidden.replace("{n}", secObj.hidden));
  }
  if (rows.length >= 2500 && UI.capped_note) {
    subParts.push(UI.capped_note.replace("{cap}", "2500"));
  }
  if (subParts.length > 0) {
    subNoteEl.textContent = subParts.join(" · ");
    subNoteEl.style.display = "block";
  } else {
    subNoteEl.style.display = "none";
  }

  const container = document.getElementById("resultsContainer");
  const loadWrap = document.getElementById("loadMoreWrap");

  if (shown.length === 0) {
    container.innerHTML = `<div class="empty-box">${esc(UI.empty_rows)}</div>`;
    loadWrap.style.display = "none";
    return;
  }

  loadWrap.style.display = (viewMode !== "grouped" && currentFiltered.length > shown.length) ? "block" : "none";

  if (viewMode === "table") {
    let ths = `<th>${esc(UI.col_id)}</th>`;
    if (COLS[0].on) ths += `<th>${esc(COLS[0].label)}</th>`;
    if (COLS[1].on) ths += `<th>${esc(COLS[1].label)}</th>`;
    if (COLS[2].on) ths += `<th>${esc(COLS[2].label)}</th>`;
    if (COLS[3].on) ths += `<th>${esc(COLS[3].label)}</th>`;
    ths += `<th>${esc(UI.col_value)}</th>`;
    if (COLS[4].on) ths += `<th>${esc(COLS[4].label)}</th>`;
    if (COLS[5].on) ths += `<th>${esc(COLS[5].label)}</th>`;

    const trs = shown.map((r, i) => {
      const loc = r.file_path ? `${r.file_path.split("/").pop()}${r.line_no ? ":" + r.line_no : ""}` : "-";
      const sc = r.scope || "app";
      let tds = `<td><span class="badge">${esc(r.catalog_id)}</span></td>`;
      if (COLS[0].on) tds += `<td><span class="pill">${esc(r.unit_id)}</span></td>`;
      if (COLS[1].on) tds += `<td><span class="pill ${sc === "app" ? "sc-app" : "sc-3p"}">${esc(sc)}</span></td>`;
      if (COLS[2].on) tds += `<td><span class="pill">${esc(r.layer || "-")}</span></td>`;
      if (COLS[3].on) tds += `<td>${esc(r.title || "-")}</td>`;
      tds += `<td><div class="mono val-clamp">${esc(r.value)}</div></td>`;
      if (COLS[4].on) tds += `<td><span class="pill">×${r.hits || 1}</span></td>`;
      if (COLS[5].on) tds += `<td class="mono">${esc(loc)}</td>`;
      return `<tr onclick="openModal(${i})">${tds}</tr>`;
    }).join("");

    container.innerHTML = `<div class="table-wrap"><table><thead><tr>${ths}</tr></thead><tbody>${trs}</tbody></table></div>`;
  } else if (viewMode === "cards") {
    container.innerHTML = `<div class="cards-grid">` + shown.map((r, i) => {
      const loc = r.file_path ? `${r.file_path.split("/").pop()}${r.line_no ? ":" + r.line_no : ""}` : "-";
      const sc = r.scope || "app";
      return `<div class="f-card" onclick="openModal(${i})">
        <div class="f-card-top">
          <span class="badge">${esc(r.catalog_id)}</span>
          <div class="f-card-pills">
            <span class="pill ${sc === "app" ? "sc-app" : "sc-3p"}">${esc(sc)}</span>
            <span class="pill">${esc(r.layer || "-")}</span>
            <span class="pill">×${r.hits || 1}</span>
          </div>
        </div>
        <div class="f-card-title">${esc(r.title || "-")}</div>
        <div class="f-card-val mono">${esc(r.value)}</div>
        <div class="f-card-foot"><span class="mono">${esc(loc)}</span><span>[${esc(r.unit_id)}]</span></div>
      </div>`;
    }).join("") + `</div>`;
  } else {
    const groups = {};
    currentFiltered.forEach((r, idx) => {
      if (!groups[r.catalog_id]) groups[r.catalog_id] = [];
      groups[r.catalog_id].push({ r, idx });
    });
    container.innerHTML = Object.entries(groups).sort((a, b) => a[0].localeCompare(b[0])).map(([cid, list]) => {
      const spec = CAT[cid] || {};
      const body = list.slice(0, 80).map(({ r, idx }) => {
        const loc = r.file_path ? `${r.file_path.split("/").pop()}${r.line_no ? ":" + r.line_no : ""}` : "-";
        return `<div class="grp-row" onclick="openModal(${idx})">
          <span class="mono" style="flex:1">${esc(r.value)}</span>
          <span class="pill">${esc(r.layer || "-")}</span>
          <span class="pill">×${r.hits || 1}</span>
          <span class="mono" style="color:var(--muted)">${esc(loc)}</span>
        </div>`;
      }).join("");
      const moreNote = list.length > 80 ? `<div style="font-size:11.5px;color:var(--muted);padding-top:6px">Showing 80 of ${list.length}. Switch to Table/Cards or Export to see all.</div>` : "";
      return `<details class="grp-box" open>
        <summary class="grp-sum">
          <div class="grp-sum-left"><span class="badge">${esc(cid)}</span><span>${esc(spec.name || cid)}</span><span class="grp-desc">${esc(spec.description || "")}</span></div>
          <span class="nav-cnt">${list.length}</span>
        </summary>
        <div class="grp-body">${body}${moreNote}</div>
      </details>`;
    }).join("");
  }
}

function openModal(filteredIdx) {
  const r = currentFiltered[filteredIdx];
  if (!r) return;
  const spec = CAT[r.catalog_id] || {};
  document.getElementById("modalTitle").innerHTML = `<span class="badge">${esc(r.catalog_id)}</span> ${esc(r.title || spec.name || "")}`;
  document.getElementById("modalBody").innerHTML = `
    <div class="detail-block"><div class="detail-lbl">${esc(UI.catalog_desc)}</div><div><strong>${esc(spec.name || r.catalog_id)}</strong> — ${esc(spec.description || "-")}</div></div>
    <div class="detail-block"><div class="detail-lbl">${esc(UI.col_value)} <button class="btn-sm" onclick="copyText(currentFiltered[${filteredIdx}].value, this)">${esc(UI.btn_copy)}</button></div><pre class="detail-pre">${esc(r.value)}</pre></div>
    <div class="detail-block"><div class="detail-lbl">${esc(UI.col_source)}</div><pre class="detail-pre">${esc((r.file_path || "-") + (r.line_no ? ":" + r.line_no : ""))}</pre></div>
    <div class="detail-block"><div class="detail-lbl">${esc(UI.class_method)}</div><pre class="detail-pre">Unit: ${esc(r.unit_id)} | Scope: ${esc(r.scope || "app")} | Confidence: ${esc(r.confidence || "high")} | Layer: ${esc(r.layer || "-")} | Hits: ${r.hits || 1}\nClass: ${esc(r.class_name || "-")} | Method: ${esc(r.method_name || "-")}</pre></div>
    <div class="detail-block"><div class="detail-lbl">${esc(UI.extra_meta)}</div><pre class="detail-pre">${esc(JSON.stringify(r.extra || {}, null, 2))}</pre></div>
  `;
  document.getElementById("detailModal").classList.add("open");
}

function closeModal() { document.getElementById("detailModal").classList.remove("open"); }

function fallbackCopy(txt, btn) {
  try {
    const ta = document.createElement("textarea");
    ta.value = txt;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    if (ok) {
      btn.textContent = UI.btn_copied;
      setTimeout(() => btn.textContent = UI.btn_copy, 1200);
    }
  } catch (e) {}
}

function copyText(txt, btn) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(() => {
      btn.textContent = UI.btn_copied;
      setTimeout(() => btn.textContent = UI.btn_copy, 1200);
    }).catch(() => fallbackCopy(txt, btn));
  } else {
    fallbackCopy(txt, btn);
  }
}

function exportFiltered(fmt) {
  const data = activeKey === "executive" ? REPORT.executive : currentFiltered;
  let content = "", mime = "text/plain", ext = fmt;
  if (fmt === "json") {
    content = JSON.stringify(data, null, 2);
    mime = "application/json";
  } else if (fmt === "csv") {
    const rows = Array.isArray(data) ? data : [];
    const header = ["catalog_id","unit_id","scope","confidence","layer","title","value","hits","file_path","line_no"];
    const q = v => `"${String(v ?? "").replace(/"/g, '""')}"`;
    content = [header.join(","), ...rows.map(r => header.map(h => q(r[h])).join(","))].join("\n");
    mime = "text/csv";
  } else {
    const rows = Array.isArray(data) ? data : [];
    content = [...new Set(rows.map(r => r.value))].join("\n");
  }
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([content], { type: mime }));
  a.download = `dexsect_${activeKey}.${ext}`;
  a.click();
}

init();
</script>
</body>
</html>
"""


def generate_analysis_reports(
    state: WorkspaceState,
    db: FindingsDB,
    summary_data: Dict[str, Any],
    out_dir: Path,
    formats: List[str],
    lang: str = "en",
    include_noise: bool = False,
    full_json: bool = False,
) -> Dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: Dict[str, Path] = {}
    loc = load_locale(lang)
    ui_t = loc["ui"]
    kpi_t = loc["kpis"]
    sec_t = loc["sections"]
    cat_specs = _load_catalog_specs()

    units = state.get_units()
    dom_counts = db.counts_by_domain()
    cat_counts = db.counts_by_catalog()
    total_findings = sum(dom_counts.values())
    html_row_cap = 2500

    sections_spec = [
        ("overview", sec_t["overview"], ["APP-*", "BND-*", "SIG-*"]),
        ("permissions", sec_t["permissions"], ["PER-*"]),
        ("components", sec_t["components"], ["ACT-*", "SRV-*", "REC-*", "PRO-*"]),
        ("intents", sec_t["intents"], ["INT-*"]),
        ("network", sec_t["network"], ["URL-*", "NET-*", "NAPI-*", "CFG-*"]),
        ("code", sec_t["code"], ["COD-*", "KOT-*", "REF-*", "DEX-*"]),
        ("security", sec_t["security"], ["SEC-*", "CUSTOM-*"]),
        ("native_fw", sec_t["native_fw"], ["NAT-*", "FLT-*", "RN-*", "UNT-*", "WEB-*", "XAM-*"]),
        ("assets_db", sec_t["assets_db"], ["AST-*", "DB-*"]),
    ]

    exec_data = _build_executive_data(state, db, include_noise=include_noise)

    section_rows_html: Dict[str, List[Dict[str, Any]]] = {}
    section_hidden: Dict[str, int] = {}
    section_rows_json: Dict[str, List[Dict[str, Any]]] = {}

    for key, _title, patterns in sections_spec:
        raw = db.query_findings(catalog_ids=patterns, limit=None if full_json else 5000)
        cleaned, hidden_cnt = _clean_and_collapse(raw, include_noise=include_noise)
        section_hidden[key] = hidden_cnt
        section_rows_html[key] = cleaned[:html_row_cap]
        section_rows_json[key] = raw if full_json else cleaned[:html_row_cap]

    if "json" in formats or "all" in formats:
        json_path = out_dir / "ANALYSIS_REPORT.json"
        payload = {
            "dexsect_version": __version__,
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "lang": loc["lang"],
            "include_noise": include_noise,
            "full_json": full_json,
            "target": state.data.get("target_input"),
            "input_kind": state.data.get("input_kind"),
            "workspace_root": str(state.root),
            "total_findings": total_findings,
            "executive_summary": exec_data,
            "counts_by_domain": dom_counts,
            "counts_by_catalog": cat_counts,
            "inspection_meta": summary_data,
            "sections": section_rows_json,
        }
        json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        generated["json"] = json_path

    if "md" in formats or "all" in formats:
        md_t = loc.get("md", {})
        dom_t = loc.get("domains", {})
        md_path = out_dir / "ANALYSIS_REPORT.md"
        md = [
            f"# {md_t.get('title', 'DexSect Static Analysis Report')}",
            "",
            f"- **{md_t.get('target', 'Target')}:** `{_clean_md(state.data.get('target_input'))}` (`{state.data.get('input_kind')}`)",
            f"- **{md_t.get('pkg_ver', 'Package / Version')}:** `{_clean_md(exec_data['package'])}` (`{_clean_md(exec_data['version'])}`)",
            f"- **{md_t.get('sdk', 'SDK')}:** `{_clean_md(exec_data['sdk'])}`",
            f"- **{md_t.get('flags', 'Flags')}:** `{_clean_md(exec_data['security_flags'])}`",
            f"- **{md_t.get('profile', 'Profile')}:** `{summary_data.get('profile', 'standard')}` | **{md_t.get('total_findings', 'Total Findings')}:** `{total_findings}`",
            f"- **{md_t.get('scope_split', 'Scope Split')}:** `app={exec_data['counts']['scope_app']}` | `third_party={exec_data['counts']['scope_third_party']}`",
            "",
            f"## {md_t.get('top_domains', 'Top Clean Domains')}",
            "",
            ", ".join(f"`{_clean_md(d)}`" for d in exec_data["top_domains"][:30]) or f"_{md_t.get('none', 'None')}_",
            "",
            f"## {md_t.get('findings_by_domain', 'Findings by Domain')}",
            "",
            f"| {md_t.get('col_domain', 'Domain')} | {md_t.get('col_count', 'Count')} |",
            "| :--- | :---: |",
        ]
        for dom, cnt in dom_counts.items():
            md.append(f"| **{dom_t.get(dom, dom)}** | {cnt} |")

        for key, title, _pats in sections_spec:
            rows = section_rows_html.get(key, [])
            md.extend(["", f"## {title} ({len(rows)} {md_t.get('items_unit', 'unique items')})", ""])
            if not rows:
                md.append(f"_{md_t.get('no_findings', 'No findings in this section.')}_")
                continue
            md.extend([
                f"| {ui_t['col_id']} | {ui_t['col_unit']} | {ui_t['col_scope']} | {ui_t['col_layer']} | {ui_t['col_title']} | {ui_t['col_value']} | {ui_t['col_hits']} | {ui_t['col_source']} |",
                "| :--- | :---: | :---: | :--- | :--- | :--- | :---: | :--- |",
            ])
            for r in rows[:100]:
                val = _clean_md(r["value"]).replace("|", "\\|").replace("\n", " ")[:110]
                ttl = _clean_md(r.get("title") or "-").replace("|", "\\|").replace("\n", " ")
                loc_str = f"{Path(r['file_path']).name}:{r['line_no']}" if r.get("file_path") else "-"
                md.append(
                    f"| `{r['catalog_id']}` | `{r['unit_id']}` | `{r.get('scope', 'app')}` | `{r.get('layer') or '-'}` | "
                    f"{ttl} | `{val}` | {r.get('hits', 1)} | `{_clean_md(loc_str)}` |"
                )
        md_path.write_text(_clean_md("\n".join(md) + "\n"), encoding="utf-8")
        generated["md"] = md_path

    if "html" in formats or "all" in formats:
        html_path = out_dir / "ANALYSIS_REPORT.html"
        target_name = Path(str(state.data.get("target_input", "App"))).name
        kpis = [
            {"lbl": kpi_t["total_findings"], "val": str(total_findings)},
            {"lbl": kpi_t["units"], "val": str(len(units))},
            {"lbl": kpi_t["permissions"], "val": str(dom_counts.get("Permissions", 0))},
            {"lbl": ui_t["lbl_unprotected"], "val": str(exec_data["counts"]["unprotected_exported"])},
            {"lbl": kpi_t["network"], "val": str(exec_data["counts"]["clean_domains"])},
            {"lbl": ui_t["lbl_jni"], "val": str(exec_data["counts"]["jni_functions"])},
            {"lbl": ui_t["lbl_secrets"], "val": str(exec_data["counts"]["secrets"])},
            {"lbl": kpi_t["security"], "val": str(dom_counts.get("Security Indicators", 0))},
        ]
        embedded_data = {
            "locale": loc,
            "catalog_specs": cat_specs,
            "kpis": kpis,
            "executive": exec_data,
            "units": [{"id": u.unit_id, "name": u.name, "role": u.role, "depth": u.depth, "stack": u.primary_stack} for u in units],
            "sections": [
                {"key": "executive", "title": sec_t.get("executive", "Executive Summary"), "count": len(units), "is_exec": True, "rows": []},
                *[
                    {"key": k, "title": t, "count": len(section_rows_html[k]), "hidden": section_hidden[k], "rows": section_rows_html[k]}
                    for k, t, _ in sections_spec
                ],
            ],
        }
        safe_json = json.dumps(embedded_data, ensure_ascii=False).replace("</", "<\\/")

        replacements = {
            "__LANG__": _esc(loc["lang"]),
            "__DIR__": _esc(loc["dir"]),
            "__PAGE_TITLE__": _esc(f"{ui_t['report_title']} - {target_name}"),
            "__VERSION__": _esc(__version__),
            "__TARGET_NAME__": _esc(target_name),
            "__REPORT_TITLE__": _esc(ui_t["report_title"]),
            "__PROFILE_LABEL__": _esc(ui_t["subtitle_profile"]),
            "__PROFILE__": _esc(summary_data.get("profile", "standard")),
            "__GEN_LABEL__": _esc(ui_t["subtitle_generated"]),
            "__GENERATED__": _esc(time.strftime("%Y-%m-%d %H:%M:%S")),
            "__BTN_EXPORT_JSON__": _esc(ui_t["btn_export_json"]),
            "__BTN_THEME__": _esc(ui_t["btn_theme"]),
            "__BTN_CSV__": _esc(ui_t["export_csv"]),
            "__BTN_TXT__": _esc(ui_t["export_txt"]),
            "__SEARCH_PH__": _esc(ui_t["search_placeholder"]),
            "__EXCLUDE_PH__": _esc(ui_t["exclude_placeholder"]),
            "__REGEX_LBL__": _esc(ui_t["regex_label"]),
            "__VIEW_TABLE__": _esc(ui_t["view_table"]),
            "__VIEW_CARDS__": _esc(ui_t["view_cards"]),
            "__VIEW_GROUPED__": _esc(ui_t["view_grouped"]),
            "__ALL_SCOPES__": _esc(ui_t["all_scopes"]),
            "__SCOPE_APP__": _esc(ui_t["scope_app"]),
            "__SCOPE_3P__": _esc(ui_t["scope_3p"]),
            "__ALL_UNITS__": _esc(ui_t["all_units"]),
            "__ALL_LAYERS__": _esc(ui_t["all_layers"]),
            "__SORT_ID__": _esc(ui_t["sort_id"]),
            "__SORT_HITS__": _esc(ui_t["sort_hits"]),
            "__SORT_TITLE__": _esc(ui_t["sort_title"]),
            "__SORT_SOURCE__": _esc(ui_t["sort_source"]),
            "__COLS_BTN__": _esc(ui_t["columns_btn"]),
            "__CLEAR_BTN__": _esc(ui_t["clear_filters"]),
            "__LOAD_MORE__": _esc(ui_t["btn_load_more"]),
            "__DETAILS_TITLE__": _esc(ui_t["details_title"]),
            "__CLOSE_BTN__": _esc(ui_t["close_btn"]),
            "__DEXSECT_JSON__": safe_json,
        }
        doc = HTML_TEMPLATE
        for k, v in replacements.items():
            doc = doc.replace(k, v)
        html_path.write_text(doc, encoding="utf-8")
        generated["html"] = html_path

    return generated
