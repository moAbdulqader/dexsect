import json
from pathlib import Path
from typing import Any, Dict, List

from .. import __version__
from ..core.context import WorkspaceState
from ..storage.findings_db import FindingsDB


HIGH_SEVERITY_CIDS = {"SEC-001", "SEC-003", "SEC-004", "SEC-008", "ACT-005", "CFG-004", "CFG-005", "SIG-006"}
MEDIUM_SEVERITY_CIDS = {"SEC-002", "SEC-005", "SEC-006", "SEC-007", "PER-011", "REF-001", "REF-003", "NAT-003", "COD-GAP-001", "COD-GAP-002"}


def _sarif_level(cid: str, value: str) -> str:
    low = value.lower()
    if cid == "SEC-001" and ("debuggable=true" in low or "cleartext=true" in low):
        return "error"
    if cid == "SIG-006" and low == "true":
        return "error"
    if cid in HIGH_SEVERITY_CIDS or cid.startswith("CUSTOM-"):
        return "warning"
    if cid in MEDIUM_SEVERITY_CIDS:
        return "warning"
    return "note"


def generate_sarif_report(state: WorkspaceState, db: FindingsDB, out_path: Path, include_noise: bool = False) -> Path:
    cat_specs: Dict[str, Dict[str, Any]] = {}
    cat_file = Path(__file__).resolve().parent.parent / "catalog" / "EXTRACTION_CATALOG.json"
    if cat_file.is_file():
        try:
            for it in json.loads(cat_file.read_text(encoding="utf-8")).get("items", []):
                cat_specs[it["id"]] = it
        except Exception:
            pass

    target_cids = [
        "SEC-*", "ACT-005", "SRV-002", "REC-002", "PRO-003",
        "CFG-004", "CFG-005", "PER-011", "SIG-006",
        "REF-001", "REF-003", "NAT-003", "COD-GAP-*", "CUSTOM-*",
    ]
    rows = db.query_findings(catalog_ids=target_cids, limit=5000)
    if not include_noise:
        rows = [r for r in rows if r.get("scope") != "boilerplate"]

    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    ws_root_str = str(state.root)

    for r in rows:
        cid = r["catalog_id"]
        lvl = _sarif_level(cid, r["value"])
        if cid not in rules_map:
            spec = cat_specs.get(cid, {})
            rules_map[cid] = {
                "id": cid,
                "name": spec.get("name", r.get("title") or cid).replace(" ", ""),
                "shortDescription": {"text": spec.get("name", r.get("title") or cid)},
                "fullDescription": {"text": spec.get("description", r.get("title") or cid)},
                "defaultConfiguration": {"level": lvl},
                "properties": {
                    "domain": r.get("domain", ""),
                    "reliability": spec.get("reliability", r.get("confidence", "high")),
                },
            }

        raw_fp = r.get("file_path") or "workspace.json"
        try:
            rel_uri = Path(raw_fp).relative_to(state.root).as_posix()
        except Exception:
            rel_uri = raw_fp.replace(ws_root_str, "").lstrip("/\\") or "workspace.json"

        line_no = max(1, int(r.get("line_no") or 1))
        results.append({
            "ruleId": cid,
            "level": lvl,
            "message": {"text": f"[{r.get('title') or cid}] {r['value']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": rel_uri},
                    "region": {"startLine": line_no},
                }
            }],
            "properties": {
                "unit_id": r["unit_id"],
                "scope": r.get("scope", "app"),
                "layer": r.get("layer", ""),
                "confidence": r.get("confidence", "high"),
            },
        })

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "DexSect",
                    "version": __version__,
                    "informationUri": "https://github.com/moAbdulqader/dexsect",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False), encoding="utf-8")
    return out_path
