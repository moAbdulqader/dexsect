import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..core.context import PipelineContext
from ..reporting.diff_report import generate_diff_html
from ..storage.findings_db import FindingsDB
from .base import BaseAnalysisPlugin


DIFF_GROUPS: List[Tuple[str, str, List[str]]] = [
    ("metadata", "Identity & Signing", ["APP-001", "APP-003", "APP-004", "APP-005", "APP-006", "APP-013", "APP-014", "APP-017", "APP-019", "SIG-002", "SIG-004", "SIG-006", "SIG-007"]),
    ("permissions", "Permissions", ["PER-001", "PER-003", "PER-006", "PER-010", "PER-011"]),
    ("components", "Components & Exposure", ["ACT-001", "ACT-004", "ACT-005", "SRV-001", "SRV-002", "SRV-006", "REC-001", "REC-002", "PRO-001", "PRO-002", "PRO-003"]),
    ("intents", "Intents & Deep Links", ["INT-002", "INT-003", "INT-004"]),
    ("network", "Domains & URLs", ["NET-001", "NET-002", "URL-001", "URL-002", "URL-003", "URL-004"]),
    ("native", "Native Libs & JNI", ["NAT-001", "NAT-003", "NAT-005"]),
    ("frameworks", "Frameworks & Assets", ["FLT-001", "RN-001", "UNT-001", "WEB-001", "XAM-001", "AST-005", "DB-001", "DB-002"]),
    ("security", "Security & Config Candidates", ["CFG-001", "CFG-002", "CFG-003", "CFG-004", "CFG-005", "SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005", "SEC-006", "SEC-007", "SEC-008", "CUSTOM-*"]),
]


def _load_group_set(
    db: FindingsDB, catalog_ids: List[str], scope_filter: Optional[List[str]] = None
) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    rows = db.query_findings(catalog_ids=catalog_ids, scopes=scope_filter)
    out: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for r in rows:
        title = r.get("title") or ""
        key = (r["catalog_id"], title, r["value"])
        if key not in out:
            out[key] = {
                "catalog_id": r["catalog_id"],
                "unit_id": r.get("unit_id") or "",
                "title": title,
                "value": r["value"],
                "layer": r.get("layer") or "",
                "scope": r.get("scope") or "app",
                "file_path": r.get("file_path") or "",
                "line_no": r.get("line_no") or 0,
            }
    return out


class DiffPlugin(BaseAnalysisPlugin):
    name = "diff"
    description = "Compare two DexSect workspaces across metadata, permissions, components, URLs, native, frameworks & security"

    def compare(
        self,
        ws1_root: Path,
        ws2_root: Path,
        scope_filter: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        t0 = time.time()
        db1_path = ws1_root / "10_Analysis" / "findings.db"
        db2_path = ws2_root / "10_Analysis" / "findings.db"
        if not db1_path.is_file():
            raise FileNotFoundError(f"findings.db missing in baseline workspace: {ws1_root}")
        if not db2_path.is_file():
            raise FileNotFoundError(f"findings.db missing in target workspace: {ws2_root}")

        db1 = FindingsDB(db1_path, read_only=True)
        db2 = FindingsDB(db2_path, read_only=True)
        try:
            sections: Dict[str, Any] = {}
            tot_added = 0
            tot_removed = 0

            for gkey, gtitle, cids in DIFF_GROUPS:
                s1 = _load_group_set(db1, cids, scope_filter)
                s2 = _load_group_set(db2, cids, scope_filter)

                added_keys = sorted(set(s2.keys()) - set(s1.keys()))
                removed_keys = sorted(set(s1.keys()) - set(s2.keys()))

                added = [s2[k] for k in added_keys]
                removed = [s1[k] for k in removed_keys]
                tot_added += len(added)
                tot_removed += len(removed)

                sections[gkey] = {
                    "title": gtitle,
                    "baseline_count": len(s1),
                    "target_count": len(s2),
                    "added_count": len(added),
                    "removed_count": len(removed),
                    "added": added,
                    "removed": removed,
                }

            return {
                "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "duration_sec": round(time.time() - t0, 3),
                "baseline": str(ws1_root),
                "target": str(ws2_root),
                "scope_filter": scope_filter or ["all"],
                "summary": {"total_added": tot_added, "total_removed": tot_removed},
                "sections": sections,
            }
        finally:
            db1.close()
            db2.close()

    def execute(self, ctx: PipelineContext, **kwargs: Any) -> Dict[str, Any]:
        other_ws = Path(kwargs["target_ws"])
        return self.compare(ctx.state.root, other_ws, scope_filter=kwargs.get("scope_filter"))


def format_diff_output(diff_data: Dict[str, Any], fmt: str = "table", lang: str = "en") -> str:
    fmt = fmt.lower()
    if fmt == "html":
        return generate_diff_html(diff_data, lang=lang)
    if fmt == "json":
        return json.dumps(diff_data, indent=2, ensure_ascii=False)

    if fmt == "md":
        lines = [
            "# DexSect Workspace Diff Report",
            "",
            f"- **Baseline (`-`):** `{diff_data['baseline']}`",
            f"- **Target (`+`):** `{diff_data['target']}`",
            f"- **Added:** `{diff_data['summary']['total_added']}` | **Removed:** `{diff_data['summary']['total_removed']}`",
            "",
        ]
        for sec in diff_data["sections"].values():
            lines.append(f"## {sec['title']} (+{sec['added_count']} / -{sec['removed_count']})")
            lines.append("")
            if not sec["added"] and not sec["removed"]:
                lines.append("_No changes._\n")
                continue
            lines.append("| Change | Catalog ID | Title | Value | Layer |")
            lines.append("| :---: | :--- | :--- | :--- | :--- |")
            for it in sec["added"][:200]:
                val = str(it["value"]).replace("|", "\\|").replace("\n", " ")[:120]
                lines.append(f"| `+` | `{it['catalog_id']}` | {it['title']} | `{val}` | `{it['layer']}` |")
            for it in sec["removed"][:200]:
                val = str(it["value"]).replace("|", "\\|").replace("\n", " ")[:120]
                lines.append(f"| `-` | `{it['catalog_id']}` | {it['title']} | `{val}` | `{it['layer']}` |")
            lines.append("")
        return "\n".join(lines)

    lines = [
        "=" * 78,
        "DEXSECT :: WORKSPACE DIFFERENTIAL ANALYSIS",
        "=" * 78,
        f"Baseline (-) : {diff_data['baseline']}",
        f"Target   (+) : {diff_data['target']}",
        f"Changes      : +{diff_data['summary']['total_added']} added | -{diff_data['summary']['total_removed']} removed",
        "-" * 78,
    ]
    for sec in diff_data["sections"].values():
        if not sec["added"] and not sec["removed"]:
            lines.append(f"[{sec['title']}] No changes (count={sec['target_count']})")
            continue
        lines.append(f"\n[{sec['title']}] (+{sec['added_count']} / -{sec['removed_count']})")
        for it in sec["added"][:60]:
            lines.append(f"  + [{it['catalog_id']}] {it['title']}: {str(it['value'])[:100]}")
        if len(sec["added"]) > 60:
            lines.append(f"  ... (+{len(sec['added']) - 60} more added)")
        for it in sec["removed"][:60]:
            lines.append(f"  - [{it['catalog_id']}] {it['title']}: {str(it['value'])[:100]}")
        if len(sec["removed"]) > 60:
            lines.append(f"  ... (-{len(sec['removed']) - 60} more removed)")
    lines.append("=" * 78)
    return "\n".join(lines)
