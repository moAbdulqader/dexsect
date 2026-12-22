import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from ..core.context import ArtifactUnit, PipelineContext
from ..core.platform_utils import get_config_dir
from ..core.utils import collect_java_roots as _collect_java_roots
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult
from .text_scanner import classify_code_scope


TEXT_EXTS = {
    ".java", ".kt", ".smali", ".xml", ".json", ".js", ".mjs", ".cjs",
    ".ts", ".tsx", ".jsx", ".cs", ".dart", ".asm",
    ".html", ".htm", ".properties", ".yml", ".yaml", ".txt", ".env",
}
MAX_RULE_FILE_BYTES = 15 * 1024 * 1024


def resolve_rule_tokens(raw_tokens: List[str], missing_out: Optional[List[str]] = None) -> List[Path]:
    builtin_dir = Path(__file__).resolve().parent.parent / "rules"
    resolved: List[Path] = []
    for tok in raw_tokens:
        t = tok.strip()
        if not t:
            continue
        if t.lower() == "builtin":
            if builtin_dir.is_dir():
                resolved.extend(sorted(builtin_dir.glob("*.json")))
        elif t.lower().startswith("builtin:"):
            name = t.split(":", 1)[1].strip()
            if not name.endswith(".json"):
                name += ".json"
            cand = builtin_dir / name
            if cand.is_file():
                resolved.append(cand)
            elif missing_out is not None:
                missing_out.append(t)
        else:
            cand = Path(t).expanduser().resolve()
            if cand.exists():
                resolved.append(cand)
            elif missing_out is not None:
                missing_out.append(t)
    return resolved


def collect_rule_pack_files(extra_paths: List[Path]) -> List[Path]:
    rule_files: List[Path] = []
    user_rules_dir = get_config_dir() / "rules"
    if user_rules_dir.is_dir():
        rule_files.extend(sorted(user_rules_dir.glob("*.json")))
    for ep in extra_paths:
        if ep.is_file():
            rule_files.append(ep)
        elif ep.is_dir():
            rule_files.extend(sorted(ep.glob("*.json")))
    deduped: List[Path] = []
    seen_files: Set[Path] = set()
    for rf in rule_files:
        rf_res = rf.resolve()
        if rf_res not in seen_files:
            seen_files.add(rf_res)
            deduped.append(rf_res)
    return deduped


def load_rule_packs(
    extra_paths: List[Path],
    errors_out: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    compiled_rules: List[Dict[str, Any]] = []
    for rf in collect_rule_pack_files(extra_paths):
        try:
            data = json.loads(rf.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            if errors_out is not None:
                errors_out.append(f"Failed to parse rule pack '{rf}': {exc}")
            continue
        if not isinstance(data, dict) or not isinstance(data.get("rules", []), list):
            if errors_out is not None:
                errors_out.append(f"Invalid rule pack structure in '{rf}'")
            continue
        pack_name = data.get("pack_name", rf.stem)
        for raw_r in data.get("rules", []):
            if not isinstance(raw_r, dict):
                continue
            pat_str = raw_r.get("regex", "")
            if not pat_str:
                continue
            flags = re.IGNORECASE if raw_r.get("case_insensitive") else 0
            try:
                rx = re.compile(pat_str, flags)
            except re.error as exc:
                if errors_out is not None:
                    errors_out.append(
                        f"Invalid regex in rule '{raw_r.get('id', 'CUSTOM')}' ({rf.name}): {exc}"
                    )
                continue
            compiled_rules.append({
                "id": str(raw_r.get("id", "CUSTOM-001")),
                "title": str(raw_r.get("title", "Custom Match")),
                "domain": str(raw_r.get("domain", "Custom Rules")),
                "subdomain": str(raw_r.get("subdomain", pack_name)),
                "confidence": str(raw_r.get("confidence", "")).strip().lower(),
                "layers": {str(x).lower() for x in raw_r.get("layers", ["all"])},
                "regex": rx,
            })
    return compiled_rules


class CustomRulesInspector(BaseInspector):
    name = "custom_rules"
    description = "Execute user-defined JSON regex rule packs across workspace layers"
    domains = ["Custom Rules"]
    catalog_ids = ["CUSTOM-*"]
    owned_layers = ["java", "smali", "resources", "assets", "framework", "native"]

    def __init__(
        self,
        rule_paths: Optional[List[Path]] = None,
        preloaded_rules: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        self.rule_paths = rule_paths or []
        self.preloaded_rules = preloaded_rules

    def run(
        self,
        ctx: PipelineContext,
        db: FindingsDB,
        units: List[ArtifactUnit],
        profile: str,
    ) -> InspectorResult:
        t0 = time.time()
        load_errors: List[str] = []
        if self.preloaded_rules is not None:
            rules = self.preloaded_rules
        else:
            rules = load_rule_packs(self.rule_paths, errors_out=load_errors)
            for err_msg in load_errors:
                ctx.state.record_error("inspect", self.name, err_msg)
                ctx.ui.push_event("WARN", err_msg)
        if not rules:
            return InspectorResult(name=self.name, status="SKIPPED", duration_sec=0.0, findings_count=0)

        app_pkgs: Dict[str, str] = {
            r["unit_id"]: r["value"] for r in db.query_findings(catalog_ids=["APP-001"])
        }
        findings: List[FindingItem] = []

        for unit in units:
            dec = Path(unit.decode_dir) if unit.decode_dir else None
            java_dir = Path(unit.java_dir) if unit.java_dir else None
            fw_dir = Path(unit.frameworks_dir) if unit.frameworks_dir else None
            nat_dir = Path(unit.native_dir) if unit.native_dir else None
            app_pkg = app_pkgs.get(unit.unit_id, "")

            roots: List[Tuple[str, Path]] = []
            if java_dir:
                for jroot in _collect_java_roots(java_dir):
                    roots.append(("java", jroot))
            if dec and dec.is_dir() and not dec.is_symlink():
                for sub, lyr in (("res", "resources"), ("assets", "assets"), ("unknown", "assets")):
                    cand = dec / sub
                    if cand.is_dir() and not cand.is_symlink():
                        roots.append((lyr, cand))
                for sdir in sorted(dec.iterdir()):
                    if not sdir.is_symlink() and sdir.is_dir() and sdir.name.startswith("smali"):
                        roots.append(("smali", sdir))
            if fw_dir and fw_dir.is_dir() and not fw_dir.is_symlink():
                roots.append(("framework", fw_dir))
            if nat_dir and nat_dir.is_dir() and not nat_dir.is_symlink():
                roots.append(("native", nat_dir))

            for layer, root_p in roots:
                active_for_layer = [r for r in rules if "all" in r["layers"] or layer in r["layers"]]
                if not active_for_layer:
                    continue
                for root, dirs, files in os.walk(root_p):
                    if layer == "java":
                        dirs[:] = [
                            d for d in sorted(dirs)
                            if not d.startswith("sources.partial_") and d != "embedded_dex"
                            and not (Path(root) / d).is_symlink()
                        ]
                    else:
                        dirs[:] = [d for d in sorted(dirs) if not (Path(root) / d).is_symlink()]
                    for fn in sorted(files):
                        fp = Path(root) / fn
                        if fp.is_symlink() or fp.suffix.lower() not in TEXT_EXTS:
                            continue
                        try:
                            if fp.stat().st_size > MAX_RULE_FILE_BYTES:
                                continue
                            lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
                        except OSError:
                            continue

                        cls_name = ""
                        scope = "app"
                        if layer in ("java", "smali"):
                            try:
                                cls_name = fp.relative_to(root_p).with_suffix("").as_posix().replace("/", ".")
                                scope = classify_code_scope(cls_name, app_pkg)
                            except ValueError:
                                pass

                        for ln_no, line in enumerate(lines, start=1):
                            for rule in active_for_layer:
                                m = rule["regex"].search(line)
                                if m:
                                    val = m.group(1) if (m.lastindex and m.group(1)) else m.group(0)
                                    findings.append(FindingItem(
                                        catalog_id=rule["id"],
                                        domain=rule["domain"],
                                        subdomain=rule["subdomain"],
                                        unit_id=unit.unit_id,
                                        layer=layer,
                                        title=rule["title"],
                                        value=val[:300],
                                        file_path=str(fp),
                                        line_no=ln_no,
                                        class_name=cls_name,
                                        scope=scope,
                                        confidence=rule.get("confidence", ""),
                                    ))

        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary={"rules_loaded": len(rules), "rule_errors": len(load_errors)},
        )
