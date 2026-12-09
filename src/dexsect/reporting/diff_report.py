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
:root[data-theme="dark"] {
  --bg:#111015; --card:#1B1823; --card2:#231F2D; --border:#35293A;
  --text:#F5EFE6; --muted:#A39AA8; --accent:#FF8C24; --accent2:#B83B5E;
  --add:#34D399; --rem:#F87171; --grid:rgba(184,59,94,0.06);
}
:root[data-theme="light"] {
  --bg:#FAF7F2; --card:#FFFFFF; --card2:#F4EFE8; --border:#E5D9CF;
  --text:#1B1622; --muted:#6E6273; --accent:#EA580C; --accent2:#9E2A4B;
  --add:#059669; --rem:#DC2626; --grid:rgba(158,42,75,0.04);
}
* { box-sizing:border-box; }
body {
  margin:0; font-family: system-ui, -apple-system, sans-serif; background:var(--bg);
  background-image: linear-gradient(to right, var(--grid) 1px, transparent 1px), linear-gradient(to bottom, var(--grid) 1px, transparent 1px);
  background-size: 34px 34px; color:var(--text); padding:14px;
}
.wrap { max-width:1200px; margin:0 auto; }
.hdr { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:14px; display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:12px; }
.brand { display:flex; align-items:center; gap:12px; }
.logo {
  width:42px; height:42px; border-radius:10px; flex-shrink:0;
  background: radial-gradient(circle at 70% 35%, rgba(255,140,36,0.22), rgba(184,59,94,0.18) 70%, transparent);
  border: 1px solid rgba(184, 59, 94, 0.55); display:flex; align-items:center; justify-content:center;
}
.hdr h1 { margin:0 0 4px; font-size:18px; }
.dex { color:var(--accent); } .sect { color:var(--text); }
.ver { font-size:11px; color:var(--muted); font-weight:600; }
.hdr p { margin:2px 0; font-size:12px; color:var(--muted); word-break:break-all; }
.kpis { display:grid; grid-template-columns:repeat(auto-fit, minmax(140px, 1fr)); gap:10px; margin-bottom:12px; }
.kpi { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px; border-top:3px solid var(--accent); }
.val { font-size:22px; font-weight:800; }
.add { color:var(--add); } .rem { color:var(--rem); }
.toolbar { display:flex; gap:8px; flex-wrap:wrap; background:var(--card); border:1px solid var(--border); border-radius:10px; padding:10px; margin-bottom:12px; }
input, select, button { background:var(--card2); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 11px; font-size:13px; min-height:36px; }
input { flex:1; min-width:200px; }
input:focus, select:focus { outline:none; border-color:var(--accent); }
button { cursor:pointer; font-weight:600; }
button:hover { border-color:var(--accent); }
.sec { background:var(--card); border:1px solid var(--border); border-radius:12px; margin-bottom:10px; overflow:hidden; }
.sec summary { padding:12px 15px; background:var(--card2); cursor:pointer; font-weight:700; font-size:14px; display:flex; justify-content:space-between; list-style:none; }
.sec-body { padding:10px 15px; }
.row { display:flex; gap:10px; align-items:flex-start; padding:8px 0; border-bottom:1px dashed var(--border); font-size:12.5px; }
.row:last-child { border-bottom:none; }
.tag { padding:2px 8px; border-radius:5px; font-weight:700; font-family:monospace; flex-shrink:0; font-size:11px; }
.t-add { background:rgba(52,211,153,0.15); color:var(--add); }
.t-rem { background:rgba(248,113,113,0.15); color:var(--rem); }
.mono { font-family: ui-monospace, monospace; word-break:break-word; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div class="brand">
      <div class="logo">
        <svg width="26" height="26" viewBox="0 0 24 24" fill="none">
          <defs><linearGradient id="dsGrad" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#B83B5E"/><stop offset="100%" stop-color="#FF8C24"/></linearGradient></defs>
          <path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.1 12 22.5C16.6 21.1 20 16.8 20 11.5V5.5L12 2Z" stroke="url(#dsGrad)" stroke-width="1.8" fill="rgba(184,59,94,0.12)"/>
          <line x1="12" y1="3.2" x2="12" y2="21.5" stroke="#B83B5E" stroke-width="1.2" opacity="0.8"/>
          <path d="M7 9H9.5V12H8M7 15H9.5" stroke="#B83B5E" stroke-width="1.3" stroke-linecap="round"/>
          <circle cx="15.5" cy="9" r="1.2" fill="#FF8C24"/>
          <path d="M14.5 13H17M15.5 16H17.5" stroke="#FF8C24" stroke-width="1.4" stroke-linecap="round"/>
        </svg>
      </div>
      <div>
        <h1><span class="dex">Dex</span><span class="sect">Sect</span> Differential Report <span class="ver">v__VERSION__</span></h1>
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
function esc(s) {
  return String(s ?? "")
    .replace(/&/g,"&amp;").replace(/</g,"&lt;")
    .replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");
}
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
