import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Set

from ..core.context import PipelineContext
from ..storage.findings_db import FindingsDB
from .base import BaseAnalysisPlugin


QUOTED_LIB_RE = re.compile(r'^["\']([^"\']+)["\']$')


class TracePlugin(BaseAnalysisPlugin):
    name = "trace"
    description = "Correlate an artifact, class, URL, permission, or JNI symbol across Manifest, Java, Smali, and Native layers"

    def trace_target(self, ws_root: Path, query: str, limit: int = 150) -> Dict[str, Any]:
        t0 = time.time()
        db_path = ws_root / "10_Analysis" / "findings.db"
        if not db_path.is_file():
            raise FileNotFoundError(f"findings.db missing in workspace: {ws_root}")

        db = FindingsDB(db_path, read_only=True)
        try:
            direct = db.query_findings(text_query=query, limit=limit)
            related_classes: Set[str] = set()
            related_libs: Set[str] = set()

            for r in direct:
                if r.get("class_name"):
                    related_classes.add(r["class_name"])
                val = str(r.get("value", ""))
                cid = r["catalog_id"]
                if cid in ("ACT-001", "ACT-004", "ACT-005", "SRV-001", "REC-001", "PRO-001") and "." in val:
                    related_classes.add(val.split(" ", 1)[0])
                elif cid == "NAT-005":
                    sig = val.split("(", 1)[0].strip()
                    if "." in sig:
                        related_classes.add(sig.rsplit(".", 1)[0])
                elif cid == "REF-002":
                    raw_arg = val.split("|", 1)[0].strip()
                    qm = QUOTED_LIB_RE.match(raw_arg)
                    if qm:
                        lib_tok = qm.group(1).strip()
                        if lib_tok:
                            lib_base = Path(lib_tok).name
                            related_libs.add(f"lib{lib_base}.so" if not lib_base.endswith(".so") else lib_base)
                elif cid in ("NAT-001", "NAT-002") and r.get("title"):
                    related_libs.add(Path(r.get("file_path") or val).name)

            manifest_links: List[Dict[str, Any]] = []
            intent_links: List[Dict[str, Any]] = []
            java_links: List[Dict[str, Any]] = []
            native_links: List[Dict[str, Any]] = []
            network_links: List[Dict[str, Any]] = []
            meta_res_links: List[Dict[str, Any]] = []

            seen_ids: Set[int] = {r["id"] for r in direct}

            def _route(row: Dict[str, Any]) -> None:
                cid = row["catalog_id"]
                lyr = str(row.get("layer") or "").lower()
                if cid.startswith(("ACT-", "SRV-", "REC-", "PRO-", "PER-", "SIG-")):
                    manifest_links.append(row)
                elif cid.startswith("INT-"):
                    intent_links.append(row)
                elif cid.startswith("NAT-") or (cid.startswith(("STR-", "CUSTOM-")) and lyr == "native"):
                    native_links.append(row)
                elif cid.startswith(("URL-", "NET-", "NAPI-", "CFG-")):
                    network_links.append(row)
                elif cid.startswith(("APP-", "BND-", "RES-", "AST-", "DB-", "FLT-", "RN-", "UNT-", "WEB-", "XAM-")) or (
                    cid.startswith(("STR-", "SEC-", "CUSTOM-")) and lyr in ("resources", "assets", "framework")
                ):
                    meta_res_links.append(row)
                else:
                    java_links.append(row)

            for r in direct:
                _route(r)

            for cls in sorted(related_classes)[:25]:
                for r in db.query_findings(text_query=cls, limit=80):
                    if r["id"] not in seen_ids:
                        seen_ids.add(r["id"])
                        _route(r)

            for lib in sorted(related_libs)[:15]:
                lib_stem = lib.removeprefix("lib").removesuffix(".so")
                tokens = [lib]
                if len(lib_stem) >= 3:
                    tokens.append(lib_stem)
                for q_tok in tokens:
                    if not q_tok:
                        continue
                    for r in db.query_findings(catalog_ids=["NAT-*", "REF-002"], text_query=q_tok, limit=80):
                        if r["id"] not in seen_ids:
                            seen_ids.add(r["id"])
                            _route(r)

            return {
                "query": query,
                "workspace": str(ws_root),
                "duration_sec": round(time.time() - t0, 3),
                "direct_hits": len(direct),
                "correlated_classes": sorted(related_classes)[:30],
                "correlated_libs": sorted(related_libs)[:20],
                "layers": {
                    "manifest_and_permissions": manifest_links[:limit],
                    "intents_and_deeplinks": intent_links[:limit],
                    "java_smali_and_security": java_links[:limit],
                    "native_and_jni": native_links[:limit],
                    "network_and_configs": network_links[:limit],
                    "metadata_and_resources": meta_res_links[:limit],
                },
            }
        finally:
            db.close()

    def execute(self, ctx: PipelineContext, **kwargs: Any) -> Dict[str, Any]:
        return self.trace_target(ctx.state.root, kwargs["query"], limit=kwargs.get("limit", 150))


def format_trace_output(trace_data: Dict[str, Any], fmt: str = "tree") -> str:
    if fmt.lower() == "json":
        return json.dumps(trace_data, indent=2, ensure_ascii=False)

    lines = [
        "=" * 78,
        f"DEXSECT :: CROSS-LAYER TRACE  ('{trace_data['query']}')",
        "=" * 78,
        f"Workspace         : {trace_data['workspace']}",
        f"Direct Hits       : {trace_data['direct_hits']} (in {trace_data['duration_sec']}s)",
        f"Related Classes   : {', '.join(trace_data['correlated_classes'][:8]) or '(none)'}",
        f"Related Libraries : {', '.join(trace_data['correlated_libs'][:8]) or '(none)'}",
        "-" * 78,
    ]

    labels = [
        ("manifest_and_permissions", "[1] MANIFEST, COMPONENTS & PERMISSIONS"),
        ("intents_and_deeplinks", "[2] INTENTS & DEEP LINKS"),
        ("java_smali_and_security", "[3] JAVA / KOTLIN / SMALI & INDICATORS"),
        ("native_and_jni", "[4] NATIVE ELF (.so) & JNI BRIDGES"),
        ("network_and_configs", "[5] NETWORK, URLS & CONFIGURATIONS"),
        ("metadata_and_resources", "[6] METADATA, RESOURCES, ASSETS & FRAMEWORKS"),
    ]
    for key, title in labels:
        items = trace_data["layers"].get(key, [])
        lines.append(f"\n{title} ({len(items)})")
        if not items:
            lines.append("  (none)")
            continue
        for r in items[:25]:
            loc = f"{Path(r['file_path']).name}:{r['line_no']}" if r.get("file_path") else "-"
            lines.append(f"  ├─ [{r['catalog_id']} | u:{r['unit_id']} | {r.get('scope', 'app')}] {r.get('title')}: {str(r['value'])[:100]}  ({loc})")
        if len(items) > 25:
            lines.append(f"  └─ ... ({len(items) - 25} more items)")
    lines.append("=" * 78)
    return "\n".join(lines)
