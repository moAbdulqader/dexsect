import html
import json
from typing import Any, Dict

from .. import __version__


def _esc(v: Any) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


DIFF_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DexSect Differential Report</title>
<style>
:root[data-theme="dark"] { --bg:#090d14; --card:#131b29; --card2:#192335; --border:#243147; --text:#edf2f7; --muted:#8b9db8; --accent:#06b6d4; --add:#10b981; --rem:#ef4444; }
:root[data-theme="light"] { --bg:#f1f5f9; --card:#ffffff; --card2:#f8fafc; --border:#dbe4ef; --text:#0f172a; --muted:#64748b; --accent:#0284c7; --add:#059669; --rem:#dc2626; }
* { box-sizing:border-box; }
body { margin:0; font-family: system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); padding:14px; }
.wrap { max-width:1200px; margin:0 auto; }
.hdr { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:14px; display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:12px; }
.brand { display:flex; align-items:center; gap:12px; }
.logo { width:38px; height:38px; border-radius:10px; background:linear-gradient(135deg,#06b6d4,#6366f1); display:flex; align-items:center; justify-content:center; flex-shrink:0; }
.hdr h1 { margin:0 0 4px; font-size:17px; color:var(--accent); }
.hdr p { margin:2px 0; font-size:12px; color:var(--muted); word-break:break-all; }
.kpis { display:grid; grid-template-columns:repeat(auto-fit, minmax(140px, 1fr)); gap:10px; margin-bottom:12px; }
.kpi { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px; }
.val { font-size:22px; font-weight:800; }
.add { color:var(--add); } .rem { color:var(--rem); }
.toolbar { display:flex; gap:8px; flex-wrap:wrap; background:var(--card); border:1px solid var(--border); border-radius:10px; padding:10px; margin-bottom:12px; }
input, select, button { background:var(--card2); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 11px; font-size:13px; min-height:36px; }
input { flex:1; min-width:200px; }
button { cursor:pointer; font-weight:600; }
.sec { background:var(--card); border:1px solid var(--border); border-radius:12px; margin-bottom:10px; overflow:hidden; }
.sec summary { padding:12px 15px; background:var(--card2); cursor:pointer; font-weight:700; font-size:14px; display:flex; justify-content:space-between; list-style:none; }
.sec-body { padding:10px 15px; }
.row { display:flex; gap:10px; align-items:flex-start; padding:8px 0; border-bottom:1px dashed var(--border); font-size:12.5px; }
.row:last-child { border-bottom:none; }
.tag { padding:2px 8px; border-radius:5px; font-weight:700; font-family:monospace; flex-shrink:0; font-size:11px; }
.t-add { background:rgba(16,185,129,0.15); color:var(--add); }
.t-rem { background:rgba(239,68,68,0.15); color:var(--rem); }
.mono { font-family: ui-monospace, monospace; word-break:break-word; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div class="brand">
      <div class="logo">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#04131d" stroke-width="2.4"><polygon points="12 2 21 7 21 17 12 22 3 17 3 7 12 2"></polygon><circle cx="12" cy="12" r="3"></circle></svg>
      </div>
      <div>
        <h1>DexSect Differential Report (v__VERSION__)</h1>
        <p><strong>Baseline (-):</strong> __BASELINE__</p>
        <p><strong>Target (+):</strong> __TARGET__</p>
      </div>
    </div>
    <button onclick="document.documentElement.setAttribute('data-theme', document.documentElement.getAttribute('data-theme')==='dark'?'light':'dark')">Theme</button>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="val add">+__ADDED__</div><div>Added Items</div></div>
    <div class="kpi"><div class="val rem">-__REMOVED__</div><div>Removed Items</div></div>
    <div class="kpi"><div class="val">__SCOPE__</div><div>Scope Filter</div></div>
  </div>
  <div class="toolbar">
    <input type="text" id="qBox" placeholder="Search added/removed findings..." oninput="render()">
    <select id="chgFilter" onchange="render()">
      <option value="">All Changes (+ & -)</option>
      <option value="add">Added Only (+)</option>
      <option value="rem">Removed Only (-)</option>
    </select>
  </div>
  <div id="sections"></div>
</div>
<script>
const DIFF = __DIFF_JSON__;
function esc(s) { return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"); }
function render() {
  const q = document.getElementById("qBox").value.trim().toLowerCase();
  const cf = document.getElementById("chgFilter").value;
  const root = document.getElementById("sections");
  root.innerHTML = "";
  Object.values(DIFF.sections).forEach(sec => {
    const addRows = cf === "rem" ? [] : sec.added.filter(x => !q || `${x.catalog_id} ${x.title} ${x.value}`.toLowerCase().includes(q));
    const remRows = cf === "add" ? [] : sec.removed.filter(x => !q || `${x.catalog_id} ${x.title} ${x.value}`.toLowerCase().includes(q));
    if (!addRows.length && !remRows.length) return;
    const htmlRows = [
      ...addRows.map(x => `<div class="row"><span class="tag t-add">+ ${esc(x.catalog_id)}</span><span class="mono"><strong>${esc(x.title)}:</strong> ${esc(x.value)}</span></div>`),
      ...remRows.map(x => `<div class="row"><span class="tag t-rem">- ${esc(x.catalog_id)}</span><span class="mono"><strong>${esc(x.title)}:</strong> ${esc(x.value)}</span></div>`),
    ].join("");
    root.innerHTML += `<details class="sec" open><summary><span>${esc(sec.title)}</span><span>+${addRows.length} / -${remRows.length}</span></summary><div class="sec-body">${htmlRows}</div></details>`;
  });
}
render();
</script>
</body>
</html>
"""


def generate_diff_html(diff_data: Dict[str, Any]) -> str:
    safe_json = json.dumps(diff_data, ensure_ascii=False).replace("</", "<\\/")
    doc = DIFF_HTML_TEMPLATE
    for k, v in {
        "__VERSION__": _esc(__version__),
        "__BASELINE__": _esc(diff_data.get("baseline")),
        "__TARGET__": _esc(diff_data.get("target")),
        "__ADDED__": str(diff_data["summary"]["total_added"]),
        "__REMOVED__": str(diff_data["summary"]["total_removed"]),
        "__SCOPE__": _esc(", ".join(diff_data.get("scope_filter", ["all"]))),
        "__DIFF_JSON__": safe_json,
    }.items():
        doc = doc.replace(k, v)
    return doc
