import html
import json
from typing import Any, Dict

from .. import __version__
from ..core.i18n import load_locale


def _esc(v: Any) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


def _load_template(name: str) -> str:
    from importlib.resources import files
    return files("dexsect.reporting").joinpath("templates", name).read_text(encoding="utf-8")


DIFF_HTML_TEMPLATE = _load_template("diff_report.html")
def generate_diff_html(diff_data: Dict[str, Any], lang: str = "en") -> str:
    loc = load_locale(lang)
    ui_t = loc.get("ui", {})
    diff_t = loc.get("diff", {})
    sec_t = loc.get("sections", {})
    dom_t = loc.get("domains", {})
    loc_titles = {
        "metadata": dom_t.get("Application Identity", ""),
        "permissions": sec_t.get("permissions", ""),
        "components": sec_t.get("components", ""),
        "intents": sec_t.get("intents", ""),
        "network": sec_t.get("network", ""),
        "native": dom_t.get("Native Libraries", ""),
        "frameworks": dom_t.get("Frameworks", ""),
        "security": sec_t.get("security", ""),
    }
    localized = dict(diff_data)
    localized["sections"] = {
        sk: ({**sv, "title": loc_titles[sk]} if loc_titles.get(sk) else sv)
        for sk, sv in diff_data.get("sections", {}).items()
    }
    safe_json = json.dumps(localized, ensure_ascii=False).replace("</", "<\\/")
    title_full = diff_t.get("title", "DexSect Differential Report")
    hdr_suffix = diff_t.get("hdr_suffix", "Differential Report")
    doc = DIFF_HTML_TEMPLATE
    for k, v in {
        "__LANG__": _esc(loc.get("lang", "en")),
        "__DIR__": _esc(loc.get("dir", "ltr")),
        "__TITLE__": _esc(title_full),
        "__HDR_SUFFIX__": _esc(hdr_suffix),
        "__VERSION__": _esc(__version__),
        "__LBL_BASE__": _esc(diff_t.get("baseline", "Baseline")),
        "__LBL_TGT__": _esc(diff_t.get("target", "Target")),
        "__BTN_THEME__": _esc(ui_t.get("btn_theme", "Theme")),
        "__ADDED__": str(diff_data["summary"]["total_added"]),
        "__REMOVED__": str(diff_data["summary"]["total_removed"]),
        "__LBL_ADDED__": _esc(diff_t.get("added_items", "Added Items")),
        "__LBL_REMOVED__": _esc(diff_t.get("removed_items", "Removed Items")),
        "__LBL_SCOPE__": _esc(diff_t.get("scope_filter", "Scope Filter")),
        "__SEARCH_PH__": _esc(diff_t.get("search_ph", "Search added/removed findings...")),
        "__OPT_ALL__": _esc(diff_t.get("all_changes", "All Changes (+ & -)")),
        "__OPT_ADD__": _esc(diff_t.get("added_only", "Added Only (+)")),
        "__OPT_REM__": _esc(diff_t.get("removed_only", "Removed Only (-)")),
        "__BASELINE__": _esc(diff_data.get("baseline")),
        "__TARGET__": _esc(diff_data.get("target")),
        "__SCOPE__": _esc(", ".join(diff_data.get("scope_filter", ["all"]))),
        "__DIFF_JSON__": safe_json,
    }.items():
        doc = doc.replace(k, v)
    return doc
