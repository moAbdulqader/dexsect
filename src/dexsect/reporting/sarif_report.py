import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import quote

from .. import __version__
from ..core.context import WorkspaceState
from ..storage.findings_db import FindingsDB


HIGH_SEVERITY_CIDS = {
    "SEC-001", "SEC-003", "SEC-004", "SEC-008",
    "ACT-005", "SRV-002", "REC-002", "PRO-003",
    "CFG-004", "CFG-005", "SIG-006",
}
MEDIUM_SEVERITY_CIDS = {
    "SEC-002", "SEC-005", "SEC-006", "SEC-007",
    "PER-011", "REF-001", "REF-003", "NAT-003",
    "COD-GAP-001", "COD-GAP-002",
}

CWE_MAP: Dict[str, List[str]] = {
    "SEC-001": ["security", "CWE-489", "CWE-319"],
    "SEC-002": ["security", "CWE-295", "CWE-319"],
    "SEC-003": ["security", "CWE-295"],
    "SEC-004": ["security", "CWE-749", "CWE-79"],
    "SEC-005": ["security", "CWE-327"],
    "SEC-006": ["security", "CWE-919"],
    "SEC-007": ["security", "CWE-502", "CWE-926"],
    "SEC-008": ["security", "CWE-926"],
    "ACT-005": ["security", "CWE-926"],
    "SRV-002": ["security", "CWE-926"],
    "REC-002": ["security", "CWE-926"],
    "PRO-003": ["security", "CWE-926"],
    "CFG-004": ["security", "CWE-798"],
    "CFG-005": ["security", "CWE-798", "CWE-200"],
    "SIG-006": ["security", "CWE-347"],
    "NAT-003": ["security", "CWE-693"],
    "PER-011": ["security", "CWE-276"],
    "REF-001": ["security", "CWE-470"],
    "REF-003": ["security", "CWE-749"],
}

PRIORITY_CRITICAL_GROUP = [
    "SIG-006", "SEC-001", "SEC-003", "SEC-004", "SEC-008",
    "ACT-005", "SRV-002", "REC-002", "PRO-003", "CFG-004", "CFG-005",
]
PRIORITY_HIGH_GROUP = ["SEC-002", "SEC-007", "CUSTOM-*"]
PRIORITY_OTHER_GROUP = ["SEC-005", "SEC-006", "PER-011", "REF-001", "REF-003", "NAT-003", "COD-GAP-*"]
MAX_SARIF_RESULTS = 5000


def _is_actionable_sarif_row(row: Dict[str, Any]) -> bool:
    cid = row["catalog_id"]
    low = str(row.get("value", "")).lower()
    if cid == "SIG-006":
        return low == "true"
    if cid in ("SRV-002", "REC-002"):
        return "(perm=none)" in low
    if cid == "PRO-003":
        return ("perm=none" in low) or ("read=none" in low) or ("write=none" in low)
    if cid == "SEC-001":
        return (
            ("debuggable=true" in low)
            or ("cleartext=true" in low)
            or ("testonly=true" in low)
            or ("allowbackup=true" in low)
        )
    if cid == "NAT-003":
        return ("nx=false" in low) or ("relro=false" in low) or ("pie=false" in low)
    return True


def _sarif_level(cid: str, value: str) -> str:
    low = value.lower()
    if cid == "SEC-001":
        if "debuggable=true" in low or "cleartext=true" in low:
            return "error"
        if "testonly=true" in low:
            return "warning"
        return "note"
    if cid == "SIG-006" and low == "true":
        return "error"
    if cid in HIGH_SEVERITY_CIDS or cid.startswith("CUSTOM-"):
        return "warning"
    if cid in MEDIUM_SEVERITY_CIDS:
        return "warning"
    return "note"


def _fetch_actionable_bucket(
    db: FindingsDB,
    cids: List[str],
    include_noise: bool,
    cap: int,
) -> List[Dict[str, Any]]:
    raw = db.query_findings(catalog_ids=cids, limit=None)
    out: List[Dict[str, Any]] = []
    for r in raw:
        if not include_noise and r.get("scope") == "boilerplate":
            continue
        if _is_actionable_sarif_row(r):
            out.append(r)
            if len(out) >= cap:
                break
    return out


def generate_sarif_report(
    state: WorkspaceState,
    db: FindingsDB,
    out_path: Path,
    include_noise: bool = False,
) -> Path:
    cat_specs: Dict[str, Dict[str, Any]] = {}
    cat_file = Path(__file__).resolve().parent.parent / "catalog" / "EXTRACTION_CATALOG.json"
    if cat_file.is_file():
        try:
            for it in json.loads(cat_file.read_text(encoding="utf-8")).get("items", []):
                cat_specs[it["id"]] = it
        except Exception:
            pass

    crit_rows = _fetch_actionable_bucket(db, PRIORITY_CRITICAL_GROUP, include_noise, 3000)
    high_rows = _fetch_actionable_bucket(db, PRIORITY_HIGH_GROUP, include_noise, 2000)
    other_rows = _fetch_actionable_bucket(db, PRIORITY_OTHER_GROUP, include_noise, 2500)
    actionable = crit_rows + high_rows + other_rows

    truncated = len(actionable) > MAX_SARIF_RESULTS
    rows = actionable[:MAX_SARIF_RESULTS]

    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    ws_root_str = str(state.root)

    for r in rows:
        cid = r["catalog_id"]
        lvl = _sarif_level(cid, r["value"])
        if cid not in rules_map:
            spec = cat_specs.get(cid, {})
            raw_rname = spec.get("name", r.get("title") or cid)
            clean_rname = re.sub(r"[^A-Za-z0-9]", "", raw_rname) or cid
            tags = CWE_MAP.get(cid, ["security"] if cid.startswith("CUSTOM-") else ["static-analysis"])
            rules_map[cid] = {
                "id": cid,
                "name": clean_rname,
                "shortDescription": {"text": raw_rname},
                "fullDescription": {"text": spec.get("description", r.get("title") or cid)},
                "defaultConfiguration": {"level": lvl},
                "properties": {
                    "domain": r.get("domain", ""),
                    "reliability": spec.get("reliability", r.get("confidence", "high")),
                    "tags": tags,
                },
            }

        raw_fp = r.get("file_path") or "workspace.json"
        try:
            rel_uri = Path(raw_fp).relative_to(state.root).as_posix()
        except Exception:
            rel_uri = raw_fp.replace(ws_root_str, "").lstrip("/\\").replace("\\", "/") or "workspace.json"
        encoded_uri = quote(rel_uri, safe="/:")

        fp_basis = f"{cid}|{r.get('unit_id', '')}|{rel_uri}|{r.get('class_name', '')}|{r.get('value', '')}"
        partial_fp = hashlib.sha256(fp_basis.encode("utf-8", errors="replace")).hexdigest()[:32]

        line_no = max(1, int(r.get("line_no") or 1))
        results.append({
            "ruleId": cid,
            "level": lvl,
            "message": {"text": f"[{r.get('title') or cid}] {r['value']}" + (" [verification=presence_only]" if (cid.startswith("SIG-") and "presence_only" not in str(r.get("value", ""))) else "")},
            "partialFingerprints": {"primaryLocationLineHash": partial_fp},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": encoded_uri},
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

    run_obj: Dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "DexSect",
                "version": __version__,
                "informationUri": "https://github.com/moAbdulqader/dexsect",
                "rules": list(rules_map.values()),
            }
        },
        "results": results,
    }
    if truncated:
        run_obj["invocations"] = [{
            "executionSuccessful": True,
            "toolExecutionNotifications": [{
                "level": "note",
                "message": {
                    "text": f"SARIF output capped at {MAX_SARIF_RESULTS} prioritized results (total actionable={len(actionable)})."
                },
            }],
        }]

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [run_obj],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False), encoding="utf-8")
    return out_path
