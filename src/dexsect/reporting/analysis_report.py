import html
import json
import time
from pathlib import Path
from typing import Any, Dict, List

from .. import __version__
from ..core.context import WorkspaceState
from ..core.i18n import load_locale
from ..storage.findings_db import FindingsDB


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def generate_analysis_reports(
    state: WorkspaceState,
    db: FindingsDB,
    summary_data: Dict[str, Any],
    out_dir: Path,
    formats: List[str],
    lang: str = "en",
) -> Dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: Dict[str, Path] = {}
    loc = load_locale(lang)
    ui_t = loc["ui"]
    kpi_t = loc["kpis"]
    sec_t = loc["sections"]

    units = state.get_units()
    dom_counts = db.counts_by_domain()
    cat_counts = db.counts_by_catalog()
    total_findings = sum(dom_counts.values())
    row_cap = 1500

    sections_spec = [
        ("overview", sec_t["overview"], ["APP-*", "BND-*", "SIG-*"]),
        ("permissions", sec_t["permissions"], ["PER-*"]),
        ("components", sec_t["components"], ["ACT-*", "SRV-*", "REC-*", "PRO-*"]),
        ("intents", sec_t["intents"], ["INT-*"]),
        ("network", sec_t["network"], ["URL-*", "NET-*", "NAPI-*", "CFG-*"]),
        ("code", sec_t["code"], ["COD-*", "KOT-*", "REF-*", "DEX-*"]),
        ("security", sec_t["security"], ["SEC-*"]),
        ("native_fw", sec_t["native_fw"], ["NAT-*", "FLT-*", "RN-*", "UNT-*", "WEB-*", "XAM-*"]),
        ("assets_db", sec_t["assets_db"], ["AST-*", "DB-*"]),
    ]

    section_rows: Dict[str, List[Dict[str, Any]]] = {}
    for key, _title, patterns in sections_spec:
        section_rows[key] = db.query_findings(catalog_ids=patterns, limit=row_cap)

    if "json" in formats or "all" in formats:
        json_path = out_dir / "ANALYSIS_REPORT.json"
        payload = {
            "dexsect_version": __version__,
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "lang": loc["lang"],
            "target": state.data.get("target_input"),
            "input_kind": state.data.get("input_kind"),
            "workspace_root": str(state.root),
            "total_findings": total_findings,
            "counts_by_domain": dom_counts,
            "counts_by_catalog": cat_counts,
            "inspection_meta": summary_data,
            "sections": section_rows,
        }
        json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        generated["json"] = json_path

    if "md" in formats or "all" in formats:
        md_path = out_dir / "ANALYSIS_REPORT.md"
        md = [
            "# DexSect Static Analysis Report",
            "",
            f"- **Target:** `{state.data.get('target_input')}` (`{state.data.get('input_kind')}`)",
            f"- **Workspace:** `{state.root}`",
            f"- **Profile:** `{summary_data.get('profile', 'standard')}`",
            f"- **Total Findings:** `{total_findings}`",
            f"- **Generated:** `{time.strftime('%Y-%m-%d %H:%M:%S')}`",
            "",
            "## Findings by Domain",
            "",
            "| Domain | Count |",
            "| :--- | :---: |",
        ]
        for dom, cnt in dom_counts.items():
            md.append(f"| **{dom}** | {cnt} |")

        md.extend(["", "## Units Analyzed", "", "| ID | Name | Role | Stack |", "| :--- | :--- | :--- | :--- |"])
        for u in units:
            md.append(f"| `{u.unit_id}` | `{u.name}` | `{u.role}` | {u.primary_stack or '-'} |")

        for key, title, _pats in sections_spec:
            rows = section_rows.get(key, [])
            md.extend(["", f"## {title} ({len(rows)} loaded)", ""])
            if not rows:
                md.append("_No findings in this section._")
                continue
            md.extend(["| Catalog ID | Unit | Layer | Title | Value | Location |", "| :--- | :---: | :--- | :--- | :--- | :--- |"])
            for r in rows[:100]:
                val = str(r["value"]).replace("|", "\\|").replace("\n", " ")[:120]
                loc_str = f"{Path(r['file_path']).name}:{r['line_no']}" if r.get("file_path") else "-"
                md.append(f"| `{r['catalog_id']}` | `{r['unit_id']}` | `{r.get('layer') or '-'}` | {r.get('title') or '-'} | `{val}` | `{loc_str}` |")
            if len(rows) > 100:
                md.append(f"\n> Showing first 100 of {len(rows)} rows. Query full dataset via `dexsect query {state.root.name} --domain ...`")

        md_path.write_text("\n".join(md) + "\n", encoding="utf-8")
        generated["md"] = md_path

    if "html" in formats or "all" in formats:
        html_path = out_dir / "ANALYSIS_REPORT.html"

        embedded_data = {
            "locale": loc,
            "row_cap": row_cap,
            "meta": {
                "target": Path(str(state.data.get("target_input", "App"))).name,
                "target_full": state.data.get("target_input"),
                "kind": state.data.get("input_kind"),
                "workspace": str(state.root),
                "profile": summary_data.get("profile", "standard"),
                "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
                "total_findings": total_findings,
                "units_count": len(units),
            },
            "units": [
                {"id": u.unit_id, "name": u.name, "role": u.role, "depth": u.depth, "stack": u.primary_stack}
                for u in units
            ],
            "sections": [
                {"key": k, "title": t, "count": len(section_rows[k]), "capped": len(section_rows[k]) >= row_cap, "rows": section_rows[k]}
                for k, t, _ in sections_spec
            ],
        }
        safe_json = json.dumps(embedded_data, ensure_ascii=False).replace("</", "<\\/")

        kpi_cards = [
            (kpi_t["total_findings"], str(total_findings)),
            (kpi_t["units"], str(len(units))),
            (kpi_t["domains"], str(len(dom_counts))),
            (kpi_t["catalog_ids"], str(len(cat_counts))),
            (kpi_t["permissions"], str(dom_counts.get("Permissions", 0))),
            (kpi_t["components"], str(dom_counts.get("Components", 0))),
            (kpi_t["network"], str(dom_counts.get("Network & URLs", 0))),
            (kpi_t["security"], str(dom_counts.get("Security Indicators", 0))),
        ]
        kpi_html = "".join(
            f'<div class="kpi"><div class="kpi-val">{_esc(v)}</div><div class="kpi-lbl">{_esc(k)}</div></div>'
            for k, v in kpi_cards
        )

        html_doc = f"""<!DOCTYPE html>
<html lang="{_esc(loc['lang'])}" dir="{_esc(loc['dir'])}" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">
<title>{_esc(ui_t['report_title'])} - {_esc(Path(str(state.data.get('target_input', 'App'))).name)}</title>
<style>
:root[data-theme="dark"] {{
  --bg: #0b0f17; --card: #131924; --card2: #1a2232; --border: #283347;
  --text: #e6edf3; --muted: #8b9bb4; --accent: #38bdf8; --accent2: #818cf8;
  --badge-bg: rgba(56,189,248,0.14); --hover: #1b2434;
}}
:root[data-theme="light"] {{
  --bg: #f4f7fb; --card: #ffffff; --card2: #f8fafc; --border: #dbe3ef;
  --text: #0f172a; --muted: #64748b; --accent: #0284c7; --accent2: #4f46e5;
  --badge-bg: rgba(2,132,199,0.1); --hover: #f1f5f9;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, Tahoma, Arial, sans-serif;
  background: var(--bg); color: var(--text); line-height: 1.5;
}}
header {{
  padding: 14px 18px; border-bottom: 1px solid var(--border);
  background: linear-gradient(135deg, var(--card) 0%, var(--card2) 100%);
  display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
}}
.brand {{ display: flex; align-items: center; gap: 12px; min-width: 0; }}
.logo {{
  width: 40px; height: 40px; flex-shrink: 0; border-radius: 10px;
  background: linear-gradient(135deg, var(--accent), var(--accent2));
  display: flex; align-items: center; justify-content: center;
  box-shadow: 0 4px 14px rgba(56,189,248,0.25);
}}
.brand-text h1 {{ margin: 0; font-size: 17px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
.ver-pill {{
  font-size: 11px; padding: 2px 8px; border-radius: 999px;
  background: var(--badge-bg); color: var(--accent); font-weight: 700;
}}
.brand-text p {{ margin: 4px 0 0; font-size: 12px; color: var(--muted); word-break: break-word; }}
.controls {{ display: flex; gap: 8px; flex-wrap: wrap; }}
button, select, input {{
  background: var(--card); color: var(--text); border: 1px solid var(--border);
  border-radius: 8px; padding: 8px 12px; font-size: 13px; min-height: 38px;
}}
button {{ cursor: pointer; font-weight: 600; transition: border-color 0.15s; }}
button:hover {{ border-color: var(--accent); }}
.btn-primary {{ background: var(--accent); color: #06121e; border-color: var(--accent); }}
.container {{ max-width: 1380px; margin: 0 auto; padding: 14px; }}
.kpis {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 10px; margin-bottom: 14px;
}}
.kpi {{
  background: var(--card); border: 1px solid var(--border); border-radius: 10px;
  padding: 12px; border-inline-start: 3px solid var(--accent);
}}
.kpi-val {{ font-size: 22px; font-weight: 800; color: var(--accent); }}
.kpi-lbl {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
.tabs {{
  display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px;
}}
.tab {{
  padding: 8px 13px; border-radius: 999px; border: 1px solid var(--border);
  background: var(--card); cursor: pointer; font-size: 12.5px; font-weight: 600;
  white-space: nowrap; user-select: none;
}}
.tab.active {{ background: var(--accent); color: #06121e; border-color: var(--accent); }}
.toolbar {{
  display: grid; grid-template-columns: 1fr auto auto auto; gap: 8px;
  margin-bottom: 10px; background: var(--card); padding: 10px;
  border-radius: 10px; border: 1px solid var(--border);
}}
.meta-note {{ font-size: 12px; color: var(--muted); margin-bottom: 8px; }}
.table-wrap {{
  background: var(--card); border: 1px solid var(--border);
  border-radius: 10px; overflow: hidden;
}}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{
  padding: 10px 12px; border-bottom: 1px solid var(--border);
  text-align: start; vertical-align: top;
}}
th {{ background: var(--card2); font-weight: 700; color: var(--muted); font-size: 12px; }}
tr:hover {{ background: var(--hover); }}
.badge {{
  display: inline-block; padding: 2px 7px; border-radius: 5px;
  font-family: ui-monospace, monospace; font-size: 11px; font-weight: 700;
  background: var(--badge-bg); color: var(--accent); direction: ltr;
}}
.pill {{
  display: inline-block; padding: 2px 6px; border-radius: 4px;
  font-size: 11px; background: var(--card2); border: 1px solid var(--border);
  color: var(--muted);
}}
.val-box {{ display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }}
.mono {{
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  word-break: break-word; font-size: 12px; direction: ltr; text-align: left;
}}
.copy-btn {{
  padding: 3px 8px; font-size: 11px; min-height: 24px; flex-shrink: 0;
  border-radius: 5px; background: var(--card2);
}}
.load-more-wrap {{ text-align: center; padding: 14px; }}
.empty-box {{ text-align: center; padding: 28px; color: var(--muted); }}

/* Mobile-First Responsive Card Mode */
@media (max-width: 768px) {{
  .container {{ padding: 10px; }}
  header {{ padding: 12px; }}
  .brand-text h1 {{ font-size: 15px; }}
  .kpis {{ grid-template-columns: repeat(2, 1fr); gap: 8px; }}
  .tabs {{
    flex-wrap: nowrap; overflow-x: auto; padding-bottom: 6px;
    -webkit-overflow-scrolling: touch; scrollbar-width: none;
  }}
  .tabs::-webkit-scrollbar {{ display: none; }}
  .toolbar {{ grid-template-columns: 1fr 1fr; }}
  .toolbar input {{ grid-column: 1 / -1; }}
  .table-wrap {{ background: transparent; border: none; }}
  table, thead, tbody, th, td, tr {{ display: block; width: 100%; }}
  thead {{ display: none; }}
  tbody tr {{
    background: var(--card); border: 1px solid var(--border);
    border-radius: 10px; margin-bottom: 10px; padding: 10px 12px;
  }}
  tbody td {{
    border: none; padding: 4px 0; display: flex; justify-content: space-between;
    align-items: flex-start; gap: 8px;
  }}
  tbody td::before {{
    content: attr(data-label); font-size: 11px; font-weight: 700;
    color: var(--muted); flex-shrink: 0;
  }}
  tbody td.val-cell {{ display: block; padding-top: 6px; }}
  tbody td.val-cell::before {{ display: block; margin-bottom: 4px; }}
}}
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo" aria-hidden="true">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#06121e" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
        <polygon points="12 2 21 7 21 17 12 22 3 17 3 7 12 2"></polygon>
        <circle cx="12" cy="12" r="3"></circle>
      </svg>
    </div>
    <div class="brand-text">
      <h1>{_esc(ui_t['report_title'])} <span class="ver-pill">DexSect v{__version__}</span></h1>
      <p>
        <strong>{_esc(ui_t['subtitle_target'])}:</strong> {_esc(Path(str(state.data.get('target_input', 'App'))).name)} &nbsp;|&nbsp;
        <strong>{_esc(ui_t['subtitle_profile'])}:</strong> {_esc(summary_data.get('profile', 'standard'))} &nbsp;|&nbsp;
        <strong>{_esc(ui_t['subtitle_generated'])}:</strong> {_esc(time.strftime('%Y-%m-%d %H:%M:%S'))}
      </p>
    </div>
  </div>
  <div class="controls">
    <button class="btn-primary" onclick="exportFilteredJSON()">{_esc(ui_t['btn_export_json'])}</button>
    <button onclick="toggleTheme()">{_esc(ui_t['btn_theme'])}</button>
  </div>
</header>

<div class="container">
  <div class="kpis">{kpi_html}</div>
  <div class="tabs" id="tabs"></div>
  <div class="toolbar">
    <input type="text" id="searchBox" placeholder="{_esc(ui_t['search_placeholder'])}" oninput="resetAndRender()">
    <select id="unitFilter" onchange="resetAndRender()"><option value="">{_esc(ui_t['all_units'])}</option></select>
    <select id="layerFilter" onchange="resetAndRender()"><option value="">{_esc(ui_t['all_layers'])}</option></select>
    <select id="limitFilter" onchange="changePageSize()">
      <option value="100">{_esc(ui_t['show_limit'])} 100</option>
      <option value="300">{_esc(ui_t['show_limit'])} 300</option>
      <option value="1500">{_esc(ui_t['show_limit'])} 1500</option>
    </select>
  </div>
  <div class="meta-note" id="countNote"></div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>{_esc(ui_t['col_id'])}</th>
          <th>{_esc(ui_t['col_unit'])}</th>
          <th>{_esc(ui_t['col_layer'])}</th>
          <th>{_esc(ui_t['col_title'])}</th>
          <th>{_esc(ui_t['col_value'])}</th>
          <th>{_esc(ui_t['col_source'])}</th>
        </tr>
      </thead>
      <tbody id="tbody"></tbody>
    </table>
    <div id="emptyBox" class="empty-box" style="display:none">{_esc(ui_t['empty_rows'])}</div>
    <div id="loadMoreWrap" class="load-more-wrap" style="display:none">
      <button onclick="loadMore()">{_esc(ui_t['btn_load_more'])}</button>
    </div>
  </div>
</div>

<script>
const REPORT = {safe_json};
const UI = REPORT.locale.ui;
let activeKey = REPORT.sections[0].key;
let currentFiltered = [];
let pageLimit = 100;

function esc(s) {{
  return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}}

function init() {{
  const tabs = document.getElementById("tabs");
  REPORT.sections.forEach(sec => {{
    const el = document.createElement("div");
    el.className = "tab" + (sec.key === activeKey ? " active" : "");
    el.textContent = `${{sec.title}} (${{sec.count}})`;
    el.onclick = () => {{ activeKey = sec.key; pageLimit = parseInt(document.getElementById("limitFilter").value, 10); updateTabs(); populateFilters(); renderTable(); }};
    el.dataset.key = sec.key;
    tabs.appendChild(el);
  }});
  const uSel = document.getElementById("unitFilter");
  REPORT.units.forEach(u => {{
    const o = document.createElement("option");
    o.value = u.id;
    o.textContent = `[${{u.id}}] ${{u.name}} (${{u.role}})`;
    uSel.appendChild(o);
  }});
  populateFilters();
  renderTable();
}}

function updateTabs() {{
  document.querySelectorAll(".tab").forEach(el => {{
    el.classList.toggle("active", el.dataset.key === activeKey);
  }});
}}

function populateFilters() {{
  const sec = REPORT.sections.find(s => s.key === activeKey);
  const lSel = document.getElementById("layerFilter");
  const cur = lSel.value;
  lSel.innerHTML = `<option value="">${{esc(UI.all_layers)}}</option>`;
  const layers = [...new Set((sec?.rows || []).map(r => r.layer).filter(Boolean))].sort();
  layers.forEach(ly => {{
    const o = document.createElement("option");
    o.value = ly; o.textContent = ly;
    lSel.appendChild(o);
  }});
  if (layers.includes(cur)) lSel.value = cur;
}}

function resetAndRender() {{
  pageLimit = parseInt(document.getElementById("limitFilter").value || "100", 10);
  renderTable();
}}

function changePageSize() {{
  pageLimit = parseInt(document.getElementById("limitFilter").value || "100", 10);
  renderTable();
}}

function loadMore() {{
  pageLimit += 200;
  renderTable();
}}

function copyVal(idx, btn) {{
  const text = currentFiltered[idx]?.value ?? "";
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(text).then(() => {{
      btn.textContent = UI.btn_copied;
      setTimeout(() => btn.textContent = UI.btn_copy, 1200);
    }});
  }}
}}

function renderTable() {{
  const sec = REPORT.sections.find(s => s.key === activeKey);
  const q = document.getElementById("searchBox").value.trim().toLowerCase();
  const unitVal = document.getElementById("unitFilter").value;
  const layerVal = document.getElementById("layerFilter").value;

  const rows = sec ? sec.rows : [];
  currentFiltered = rows.filter(r => {{
    if (unitVal && r.unit_id !== unitVal) return false;
    if (layerVal && r.layer !== layerVal) return false;
    if (q) {{
      const blob = `${{r.catalog_id}} ${{r.title}} ${{r.value}} ${{r.file_path}} ${{r.class_name}}`.toLowerCase();
      if (!blob.includes(q)) return false;
    }}
    return true;
  }});

  const shown = currentFiltered.slice(0, pageLimit);
  let note = UI.showing_note
    .replace("{{shown}}", shown.length)
    .replace("{{filtered}}", currentFiltered.length)
    .replace("{{section}}", sec.title);
  if (sec && sec.capped) {{
    note += " — " + UI.capped_note.replace("{{cap}}", REPORT.row_cap);
  }}
  document.getElementById("countNote").textContent = note;

  const tbody = document.getElementById("tbody");
  const emptyBox = document.getElementById("emptyBox");
  const loadWrap = document.getElementById("loadMoreWrap");

  if (shown.length === 0) {{
    tbody.innerHTML = "";
    emptyBox.style.display = "block";
    loadWrap.style.display = "none";
    return;
  }}

  emptyBox.style.display = "none";
  loadWrap.style.display = (currentFiltered.length > shown.length) ? "block" : "none";

  tbody.innerHTML = shown.map((r, i) => {{
    const loc = r.file_path ? `${{r.file_path}}${{r.line_no ? ":" + r.line_no : ""}}` : "-";
    return `<tr>
      <td data-label="${{esc(UI.col_id)}}"><span class="badge">${{esc(r.catalog_id)}}</span></td>
      <td data-label="${{esc(UI.col_unit)}}"><span class="pill">${{esc(r.unit_id)}}</span></td>
      <td data-label="${{esc(UI.col_layer)}}"><span class="pill">${{esc(r.layer || "-")}}</span></td>
      <td data-label="${{esc(UI.col_title)}}">${{esc(r.title || "-")}}</td>
      <td class="val-cell" data-label="${{esc(UI.col_value)}}">
        <div class="val-box">
          <span class="mono">${{esc(r.value)}}</span>
          <button class="copy-btn" onclick="copyVal(${{i}}, this)">${{esc(UI.btn_copy)}}</button>
        </div>
      </td>
      <td data-label="${{esc(UI.col_source)}}" class="mono">${{esc(loc)}}</td>
    </tr>`;
  }}).join("");
}}

function exportFilteredJSON() {{
  const blob = new Blob([JSON.stringify(currentFiltered, null, 2)], {{type: "application/json"}});
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `dexsect_${{activeKey}}_findings.json`;
  a.click();
}}

function toggleTheme() {{
  const root = document.documentElement;
  root.setAttribute("data-theme", root.getAttribute("data-theme") === "dark" ? "light" : "dark");
}}

init();
</script>
</body>
</html>
"""
        html_path.write_text(html_doc, encoding="utf-8")
        generated["html"] = html_path

    return generated
