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
from ..inspectors.text_scanner import BOILERPLATE_HOST_SET
from ..storage.findings_db import FindingsDB


BOILERPLATE_DOMAINS = set(BOILERPLATE_HOST_SET) | {"javax.xml.org"}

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
        row_hits = int(r.get("hits", 1) or 1)
        if not include_noise and _is_boilerplate_row(r):
            hidden += row_hits
            continue
        key = (r["catalog_id"], r["unit_id"], r.get("scope", "app"), r["value"])
        if key not in grouped:
            entry = dict(r)
            entry["hits"] = row_hits
            grouped[key] = entry
        else:
            grouped[key]["hits"] += row_hits
    return list(grouped.values()), hidden


def _fair_cap_buckets(buckets: List[List[Dict[str, Any]]], cap: int) -> List[Dict[str, Any]]:
    """Combine per-prefix buckets up to cap without starving later catalog prefixes."""
    total_avail = sum(len(b) for b in buckets)
    if total_avail <= cap:
        out: List[Dict[str, Any]] = []
        for b in buckets:
            out.extend(b)
        return out

    n_b = max(1, len(buckets))
    base_quota = max(1, cap // n_b)
    selected_per_bucket: List[List[Dict[str, Any]]] = []
    leftovers: List[List[Dict[str, Any]]] = []
    used = 0

    for b in buckets:
        take = b[:base_quota]
        rem = b[base_quota:]
        selected_per_bucket.append(take)
        leftovers.append(rem)
        used += len(take)

    rem_slots = cap - used
    idx_off = [0] * len(leftovers)
    while rem_slots > 0:
        progressed = False
        for bi, rem in enumerate(leftovers):
            if rem_slots <= 0:
                break
            if idx_off[bi] < len(rem):
                selected_per_bucket[bi].append(rem[idx_off[bi]])
                idx_off[bi] += 1
                rem_slots -= 1
                progressed = True
        if not progressed:
            break

    merged: List[Dict[str, Any]] = []
    for chunk in selected_per_bucket:
        merged.extend(chunk)
    return merged[:cap]


def _build_executive_data(
    state: WorkspaceState,
    db: FindingsDB,
    include_noise: bool,
) -> Dict[str, Any]:
    units = state.get_units()

    def _first_val(cid: str) -> str:
        res = db.query_findings(catalog_ids=[cid], limit=1)
        return res[0]["value"] if res else "-"

    pkg_rows = db.query_findings(catalog_ids=["APP-001"])
    pkg = ", ".join(dict.fromkeys(r["value"] for r in pkg_rows if r.get("value"))) or "-"
    ver = f"{_first_val('APP-003')} ({_first_val('APP-004')})"
    sdk = f"min={_first_val('APP-005')} / target={_first_val('APP-006')}"
    flags = _first_val("SEC-001")

    certs = [
        {"unit": r["unit_id"], "title": r["title"], "value": r["value"]}
        for r in db.query_findings(catalog_ids=["SIG-002", "SIG-004", "SIG-006", "SIG-007"], limit=40)
    ]
    unprotected = db.query_findings(catalog_ids=["SEC-008"], unique_only=True, limit=200)
    if not unprotected:
        unprotected = db.query_findings(catalog_ids=["ACT-005"], unique_only=True, limit=200)
    secrets = db.query_findings(catalog_ids=["CFG-004", "CFG-005"], unique_only=True, limit=100)
    custom_hits = db.query_findings(catalog_ids=["CUSTOM-*"], limit=200)
    jni_hits = db.query_findings(catalog_ids=["NAT-005"], limit=200)
    elf_hard = db.query_findings(catalog_ids=["NAT-003"], limit=100)

    raw_domains = db.query_report_findings("NET-001", include_noise=include_noise, limit=500)
    seen_dom_vals = set()
    clean_domains = []
    for r in raw_domains:
        dv = r["value"]
        if not include_noise and (r.get("scope") == "boilerplate" or dv.lower() in BOILERPLATE_DOMAINS):
            continue
        if dv not in seen_dom_vals:
            seen_dom_vals.add(dv)
            clean_domains.append(dv)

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
            "clean_domains": max(len(clean_domains), db.count_distinct_values("NET-001", include_noise=include_noise)),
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
        "coverage": db.coverage_summary(),
    }


def _load_template(name: str) -> str:
    from importlib.resources import files
    return files("dexsect.reporting").joinpath("templates", name).read_text(encoding="utf-8")


HTML_TEMPLATE = _load_template("analysis_report.html")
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
        buckets: List[List[Dict[str, Any]]] = []
        hidden_tot = 0
        for pat in patterns:
            pat_rows = db.query_report_findings(pat, include_noise=include_noise, limit=html_row_cap)
            pat_clean, pat_hidden = _clean_and_collapse(pat_rows, include_noise=include_noise)
            hidden_tot += pat_hidden
            buckets.append(pat_clean)
        capped = _fair_cap_buckets(buckets, html_row_cap)
        section_hidden[key] = hidden_tot
        section_rows_html[key] = capped
        if full_json:
            section_rows_json[key] = db.query_findings(catalog_ids=patterns, limit=None)
        else:
            section_rows_json[key] = capped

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
            "coverage": exec_data.get("coverage", {}),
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
            f"- **Coverage Ledger:** `events={exec_data.get('coverage', {}).get('total_events', 0)}` | `dropped={exec_data.get('coverage', {}).get('total_dropped', 0)}`",
            "- **Signature Verification:** `presence_only` (certificates/schemes extracted; cryptographic digest not verified)",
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
