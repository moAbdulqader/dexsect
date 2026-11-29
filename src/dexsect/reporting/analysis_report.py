import html
import json
import time
from pathlib import Path
from typing import Any, Dict, List

from ..core.context import WorkspaceState
from ..storage.findings_db import FindingsDB


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def generate_analysis_reports(
    state: WorkspaceState,
    db: FindingsDB,
    summary_data: Dict[str, Any],
    out_dir: Path,
    formats: List[str],
) -> Dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: Dict[str, Path] = {}

    units = state.get_units()
    dom_counts = db.counts_by_domain()
    cat_counts = db.counts_by_catalog()
    total_findings = sum(dom_counts.values())

    sections_spec = [
        ("overview", "Overview & Identity", ["APP-*", "BND-*", "SIG-*"]),
        ("permissions", "Permissions", ["PER-*"]),
        ("components", "Components", ["ACT-*", "SRV-*", "REC-*", "PRO-*"]),
        ("intents", "Intents & Deep Links", ["INT-*"]),
        ("network", "Network, URLs & Config", ["URL-*", "NET-*", "NAPI-*", "CFG-*"]),
        ("code", "Code & Recovery", ["COD-*", "KOT-*", "REF-*", "DEX-*"]),
        ("security", "Security Indicators", ["SEC-*"]),
        ("native_fw", "Native & Frameworks", ["NAT-*", "FLT-*", "RN-*", "UNT-*", "WEB-*", "XAM-*"]),
        ("assets_db", "Assets & Databases", ["AST-*", "DB-*"]),
    ]

    # Collect structured rows per section (capped safely for HTML responsiveness, full in DB)
    section_rows: Dict[str, List[Dict[str, Any]]] = {}
    for key, _title, patterns in sections_spec:
        section_rows[key] = db.query_findings(catalog_ids=patterns, limit=1500)

    # JSON Report
    if "json" in formats or "all" in formats:
        json_path = out_dir / "ANALYSIS_REPORT.json"
        payload = {
            "dexsect_version": state.data.get("dexsect_version"),
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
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

    # Markdown Report
    if "md" in formats or "all" in formats:
        md_path = out_dir / "ANALYSIS_REPORT.md"
        md = [
            "# DexSect Comprehensive Static Analysis Report",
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
            md.extend(["", f"## {title} ({len(rows)} shown)", ""])
            if not rows:
                md.append("_No findings in this section._")
                continue
            md.extend(["| Catalog ID | Unit | Layer | Title | Value | Location |", "| :--- | :---: | :--- | :--- | :--- | :--- |"])
            for r in rows[:100]:
                val = str(r["value"]).replace("|", "\\|").replace("\n", " ")[:120]
                loc = f"{Path(r['file_path']).name}:{r['line_no']}" if r.get("file_path") else "-"
                md.append(f"| `{r['catalog_id']}` | `{r['unit_id']}` | `{r.get('layer') or '-'}` | {r.get('title') or '-'} | `{val}` | `{loc}` |")
            if len(rows) > 100:
                md.append(f"\n> Showing first 100 of {len(rows)} items. Query full dataset via `dexsect query {state.root} --domain ...`")

        md_path.write_text("\n".join(md) + "\n", encoding="utf-8")
        generated["md"] = md_path

    # Self-Contained Interactive HTML5 Report
    if "html" in formats or "all" in formats:
        html_path = out_dir / "ANALYSIS_REPORT.html"

        embedded_data = {
            "meta": {
                "target": state.data.get("target_input"),
                "kind": state.data.get("input_kind"),
                "workspace": str(state.root),
                "profile": summary_data.get("profile", "standard"),
                "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
                "total_findings": total_findings,
                "units_count": len(units),
            },
            "domains": dom_counts,
            "catalog_counts": cat_counts,
            "units": [
                {"id": u.unit_id, "name": u.name, "role": u.role, "depth": u.depth, "stack": u.primary_stack}
                for u in units
            ],
            "sections": [
                {"key": k, "title": t, "count": len(section_rows[k]), "rows": section_rows[k]}
                for k, t, _ in sections_spec
            ],
        }
        safe_json = json.dumps(embedded_data, ensure_ascii=False).replace("</", "<\\/")

        kpi_cards = [
            ("Total Findings", str(total_findings)),
            ("Units / APKs", str(len(units))),
            ("Domains Hit", str(len(dom_counts))),
            ("Catalog IDs Hit", str(len(cat_counts))),
            ("Permissions", str(dom_counts.get("Permissions", 0))),
            ("Components", str(dom_counts.get("Components", 0))),
            ("Network & URLs", str(dom_counts.get("Network & URLs", 0))),
            ("Security Indicators", str(dom_counts.get("Security Indicators", 0))),
        ]
        kpi_html = "".join(
            f'<div class="kpi"><div class="kpi-val">{_esc(v)}</div><div class="kpi-lbl">{_esc(k)}</div></div>'
            for k, v in kpi_cards
        )

        html_doc = f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DexSect Analysis Report - {_esc(Path(str(state.data.get('target_input', 'App'))).name)}</title>
<style>
:root[data-theme="dark"] {{
  --bg: #0d1117; --card: #161b22; --border: #30363d; --text: #e6edf3;
  --muted: #8b949e; --accent: #58a6ff; --ok: #3fb950; --warn: #d29922; --bad: #f85149; --hover: #1f2630;
}}
:root[data-theme="light"] {{
  --bg: #f6f8fa; --card: #ffffff; --border: #d0d7de; --text: #1f2328;
  --muted: #656d76; --accent: #0969da; --ok: #1a7f37; --warn: #9a6700; --bad: #cf222e; --hover: #f3f4f6;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); }}
header {{ padding: 16px 24px; border-bottom: 1px solid var(--border); background: var(--card); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }}
.brand h1 {{ margin: 0; font-size: 20px; color: var(--accent); }}
.brand p {{ margin: 4px 0 0; font-size: 12px; color: var(--muted); word-break: break-all; }}
.controls {{ display: flex; gap: 8px; align-items: center; }}
button, select, input {{ background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 11px; font-size: 13px; }}
button {{ cursor: pointer; font-weight: 600; }}
button:hover {{ border-color: var(--accent); }}
.container {{ max-width: 1400px; margin: 0 auto; padding: 18px; }}
.kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 12px; margin-bottom: 18px; }}
.kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }}
.kpi-val {{ font-size: 24px; font-weight: 700; color: var(--accent); }}
.kpi-lbl {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
.tabs {{ display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 14px; }}
.tab {{ padding: 8px 12px; border-radius: 6px; border: 1px solid var(--border); background: var(--card); cursor: pointer; font-size: 13px; }}
.tab.active {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
.toolbar {{ display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; background: var(--card); padding: 12px; border-radius: 8px; border: 1px solid var(--border); }}
.toolbar input {{ flex: 1; min-width: 220px; }}
.table-wrap {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{ padding: 9px 11px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
th {{ background: var(--hover); position: sticky; top: 0; font-weight: 600; color: var(--muted); }}
tr:hover {{ background: var(--hover); }}
.badge {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-family: monospace; font-size: 11px; background: rgba(88,166,255,0.15); color: var(--accent); }}
.mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-word; font-size: 12px; }}
.meta-note {{ font-size: 12px; color: var(--muted); margin-bottom: 8px; }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>DexSect Static Analysis Report</h1>
    <p>Target: <strong>{_esc(state.data.get('target_input'))}</strong> | Profile: {_esc(summary_data.get('profile', 'standard'))} | Generated: {_esc(time.strftime('%Y-%m-%d %H:%M:%S'))}</p>
  </div>
  <div class="controls">
    <button onclick="exportFilteredJSON()">Export Filtered JSON</button>
    <button onclick="toggleTheme()">Toggle Theme</button>
  </div>
</header>
<div class="container">
  <div class="kpis">{kpi_html}</div>
  <div class="tabs" id="tabs"></div>
  <div class="toolbar">
    <input type="text" id="searchBox" placeholder="Search value, catalog ID, class, file path..." oninput="renderTable()">
    <select id="unitFilter" onchange="renderTable()"><option value="">All Units</option></select>
    <select id="layerFilter" onchange="renderTable()"><option value="">All Layers</option></select>
    <select id="limitFilter" onchange="renderTable()">
      <option value="200">Show 200</option>
      <option value="500">Show 500</option>
      <option value="1500">Show 1500</option>
    </select>
  </div>
  <div class="meta-note" id="countNote"></div>
  <div class="table-wrap">
    <table>
      <thead><tr><th>ID</th><th>Unit</th><th>Layer</th><th>Title</th><th>Value</th><th>Source / Line</th></tr></thead>
      <tbody id="tbody"></tbody>
    </table>
  </div>
</div>
<script>
const REPORT = {safe_json};
let activeKey = REPORT.sections[0].key;
let currentFiltered = [];

function esc(s) {{
  return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}}

function init() {{
  const tabs = document.getElementById("tabs");
  REPORT.sections.forEach(sec => {{
    const el = document.createElement("div");
    el.className = "tab" + (sec.key === activeKey ? " active" : "");
    el.textContent = `${{sec.title}} (${{sec.count}})`;
    el.onclick = () => {{ activeKey = sec.key; updateTabs(); populateFilters(); renderTable(); }};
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
  lSel.innerHTML = '<option value="">All Layers</option>';
  const layers = [...new Set((sec?.rows || []).map(r => r.layer).filter(Boolean))].sort();
  layers.forEach(ly => {{
    const o = document.createElement("option");
    o.value = ly; o.textContent = ly;
    lSel.appendChild(o);
  }});
  if (layers.includes(cur)) lSel.value = cur;
}}

function renderTable() {{
  const sec = REPORT.sections.find(s => s.key === activeKey);
  const q = document.getElementById("searchBox").value.trim().toLowerCase();
  const unitVal = document.getElementById("unitFilter").value;
  const layerVal = document.getElementById("layerFilter").value;
  const lim = parseInt(document.getElementById("limitFilter").value || "200", 10);

  let rows = sec ? sec.rows : [];
  currentFiltered = rows.filter(r => {{
    if (unitVal && r.unit_id !== unitVal) return false;
    if (layerVal && r.layer !== layerVal) return false;
    if (q) {{
      const blob = `${{r.catalog_id}} ${{r.title}} ${{r.value}} ${{r.file_path}} ${{r.class_name}}`.toLowerCase();
      if (!blob.includes(q)) return false;
    }}
    return true;
  }});

  const shown = currentFiltered.slice(0, lim);
  document.getElementById("countNote").textContent =
    `Showing ${{shown.length}} of ${{currentFiltered.length}} matching rows in "${{sec.title}}" (Full dataset stored in 10_Analysis/findings.db).`;

  const tbody = document.getElementById("tbody");
  tbody.innerHTML = shown.map(r => {{
    const loc = r.file_path ? `${{r.file_path}}${{r.line_no ? ":" + r.line_no : ""}}` : "-";
    return `<tr>
      <td><span class="badge">${{esc(r.catalog_id)}}</span></td>
      <td>${{esc(r.unit_id)}}</td>
      <td>${{esc(r.layer || "-")}}</td>
      <td>${{esc(r.title || "-")}}</td>
      <td class="mono">${{esc(r.value)}}</td>
      <td class="mono">${{esc(loc)}}</td>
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
