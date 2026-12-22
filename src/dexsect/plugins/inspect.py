import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from ..core.context import PipelineContext
from ..inspectors.assets_db_inspector import AssetsDbInspector
from ..inspectors.base import BaseInspector, InspectorResult, _matches_any, finding_matches_filters
from ..inspectors.bundle_inspector import BundleInspector
from ..inspectors.code_inspector import CodeInspector
from ..inspectors.custom_rules_inspector import CustomRulesInspector, collect_rule_pack_files, load_rule_packs
from ..inspectors.dex_inspector import DexInspector
from ..inspectors.manifest_inspector import ManifestInspector
from ..inspectors.native_fw_inspector import NativeFwInspector
from ..inspectors.resources_inspector import ResourcesInspector
from ..inspectors.scanner_inspector import ScannerInspector
from ..inspectors.signing_inspector import SigningInspector
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseAnalysisPlugin


def get_registered_inspectors(
    rule_paths: Optional[List[Path]] = None,
    preloaded_rules: Optional[List[Dict[str, Any]]] = None,
) -> List[BaseInspector]:
    return [
        BundleInspector(),
        SigningInspector(),
        ManifestInspector(),
        ResourcesInspector(),
        DexInspector(),
        AssetsDbInspector(),
        CodeInspector(),
        NativeFwInspector(),
        ScannerInspector(),
        CustomRulesInspector(rule_paths=rule_paths, preloaded_rules=preloaded_rules),
    ]


class _FilteredDBProxy:
    """Applies item-level --only / --skip filtering transparently on insert_findings."""

    def __init__(
        self,
        db: FindingsDB,
        inspector_name: str,
        only_filters: Set[str],
        skip_filters: Set[str],
    ) -> None:
        self._db = db
        self._ins_name = inspector_name
        self._only = only_filters
        self._skip = skip_filters

    def insert_findings(self, items: Iterable[FindingItem], rebuild_fts: bool = False) -> int:
        filtered = [
            it for it in items
            if finding_matches_filters(it, self._ins_name, self._only, self._skip)
        ]
        if not filtered:
            return 0
        return self._db.insert_findings(filtered, rebuild_fts=rebuild_fts)

    def insert_strings(self, rows: Iterable[tuple]) -> int:
        dummy = FindingItem("STR-001", "Strings & Constants", "All Layers", "", "", "", "")
        if not finding_matches_filters(dummy, self._ins_name, self._only, self._skip):
            return 0
        return self._db.insert_strings(rows)

    def record_coverage_events(self, events: Iterable[Dict[str, Any]]) -> int:
        kept: List[Dict[str, Any]] = []
        for ev in events:
            ev_c = dict(ev)
            det = str(ev_c.get("details") or "")
            if ev_c.get("reason_code") == "THIRD_PARTY_RULE_CAP" and "-" in det:
                dummy = FindingItem(det, "", "", "", "", "", "")
                if not finding_matches_filters(dummy, self._ins_name, self._only, self._skip):
                    continue
            mode_s = str(ev_c.get("mode") or "")
            if "filtered" not in mode_s:
                ev_c["mode"] = f"{mode_s}|filtered" if mode_s else "filtered"
            kept.append(ev_c)
        if not kept:
            return 0
        return self._db.record_coverage_events(kept)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._db, name)


def _compute_clear_cids(ins: BaseInspector, only_set: Set[str]) -> List[str]:
    if not only_set:
        return list(ins.catalog_ids)
    ins_and_domains = {ins.name.lower()} | {d.lower() for d in ins.domains}
    if _matches_any(only_set, ins_and_domains):
        return list(ins.catalog_ids)

    ins_cids_low = {c.lower() for c in ins.catalog_ids}
    ins_prefs_low = {c.split("-")[0].lower() for c in ins.catalog_ids if "-" in c}
    targeted: List[str] = []
    for tok in sorted(only_set):
        if tok in ins_prefs_low and "-" not in tok and not tok.endswith("*"):
            targeted.append(f"{tok.upper()}-*")
        elif _matches_any({tok}, ins_cids_low | ins_prefs_low):
            targeted.append(tok.upper())
    return targeted or list(ins.catalog_ids)


class InspectPlugin(BaseAnalysisPlugin):
    name = "inspect"
    description = "Run catalog-driven static inspectors with live progress and store provenance-backed findings in findings.db"

    def execute(
        self,
        ctx: PipelineContext,
        profile: str = "standard",
        only_filters: Optional[Set[str]] = None,
        skip_filters: Optional[Set[str]] = None,
        unit_filter: Optional[str] = None,
        rule_paths: Optional[List[Path]] = None,
        deterministic: bool = False,
    ) -> Dict[str, Any]:
        t0 = time.time()
        analysis_dir = ctx.state.root / "10_Analysis"
        analysis_dir.mkdir(parents=True, exist_ok=True)
        db_path = analysis_dir / "findings.db"
        summary_path = analysis_dir / "inspection_summary.json"

        only_set = {x.lower() for x in (only_filters or set())}
        skip_set = {x.lower() for x in (skip_filters or set())}

        units = ctx.state.get_units()
        if unit_filter:
            units = [u for u in units if u.unit_id == unit_filter]

        load_errors: List[str] = []
        loaded_rules = load_rule_packs(rule_paths or [], errors_out=load_errors)
        has_custom = bool(loaded_rules)
        inspectors = [
            ins for ins in get_registered_inspectors(rule_paths=rule_paths, preloaded_rules=loaded_rules)
            if ins.is_selected(only_set, skip_set) and (ins.name != "custom_rules" or has_custom)
        ]

        ui = ctx.ui
        owns_ui = not ui.started
        if owns_ui:
            ui.start()

        ui.begin_phase("INSPECT", f"INSPECT ({profile.upper()})", "Catalog-Engine", metric_label="Findings", stage_key="inspect")
        ui.set_meta(
            input=ctx.cfg.target_path.name,
            type=ctx.state.data.get("input_kind") or "WORKSPACE",
            output=str(ctx.state.root),
            jobs=str(len(inspectors)),
        )
        ui.update_stats(total=len(inspectors))
        ui.push_event("INFO", f"Starting {len(inspectors)} inspector(s) across {len(units)} unit(s)")
        for err_msg in load_errors:
            ctx.state.record_error("inspect", "custom_rules", err_msg)
            ui.push_event("WARN", err_msg)
        ui.render()

        db = FindingsDB(db_path)
        ins_names = {ins.name for ins in inspectors}
        if not only_set and not unit_filter:
            db.clear_all()
        else:
            for ins in inspectors:
                db.clear_inspectors_catalog_ids(
                    _compute_clear_cids(ins, only_set),
                    unit_id=unit_filter,
                    layers=getattr(ins, "owned_layers", None),
                )
            if "scanner" in ins_names or "code" in ins_names:
                db.clear_strings_index(unit_id=unit_filter)

        ctx.runtime_cache["run_scanner_with_code"] = ("code" in ins_names and "scanner" in ins_names)
        results_meta: Dict[str, Any] = {}
        try:
            for idx, ins in enumerate(inspectors, start=1):
                ui.reset_task_timer()
                ui.set_active(
                    id=f"I{idx:02d}",
                    name=ins.name,
                    role="INSPECTOR",
                    depth=str(len(units)),
                    hash=profile,
                    step=ins.description[:44],
                )
                ui.push_stream(f"Running {ins.name}: {ins.description}")
                ui.render()

                target_db: Any = (
                    _FilteredDBProxy(db, ins.name, only_set, skip_set)
                    if (only_set or skip_set)
                    else db
                )
                try:
                    # Rule errors already surfaced above when preloaded
                    res = ins.run(ctx, target_db, units, profile)
                except Exception as exc:
                    ctx.state.record_error("inspect", ins.name, str(exc))
                    ui.push_event("ERR", f"{ins.name} failed: {exc}")
                    res = InspectorResult(name=ins.name, status="FAILED")

                results_meta[ins.name] = {
                    "status": res.status,
                    "duration_sec": 0.0 if deterministic else res.duration_sec,
                    "findings_count": res.findings_count,
                    "summary": res.summary,
                }

                ui.inc_stat("success" if res.status != "FAILED" else "failed")
                ui.inc_stat("done")
                ui.inc_stat("files_indexed", res.findings_count)
                db_sz = sum(p.stat().st_size for p in (db_path, db_path.with_name(db_path.name + "-wal")) if p.is_file())
                ui.update_stats(bytes_indexed=db_sz)
                ui.push_event("OK" if res.status != "FAILED" else "FAIL", f"{ins.name}: {res.findings_count} items ({res.duration_sec}s)")
                ui.render()

            ui.set_active(id="FTS", name="Search Index", role="SQLITE", depth="-", hash="FTS5", step="REBUILD_INDEX")
            ui.push_stream("Rebuilding SQLite FTS5 full-text search index...")
            ui.render()
            if only_set or skip_set or unit_filter:
                filter_parts = []
                if only_set:
                    filter_parts.append(f"only={','.join(sorted(only_set))}")
                if skip_set:
                    filter_parts.append(f"skip={','.join(sorted(skip_set))}")
                if unit_filter:
                    filter_parts.append(f"unit={unit_filter}")
                db.record_coverage_events([{
                    "unit_id": unit_filter or "0000",
                    "phase_or_inspector": "inspect",
                    "reason_code": "PARTIAL_SCOPE_FILTER",
                    "cap_limit": 0,
                    "actual_count": len(inspectors),
                    "dropped_count": 0,
                    "mode": f"{profile}|filtered",
                    "details": " ".join(filter_parts),
                }])

            db.rebuild_fts()

            rule_file_hashes: List[str] = []
            for rf in collect_rule_pack_files(rule_paths or []):
                try:
                    rule_file_hashes.append(hashlib.sha256(rf.read_bytes()).hexdigest())
                except OSError:
                    continue

            output_hash = db.compute_findings_hash(ws_root=ctx.state.root)
            hash_obj = hashlib.sha256()
            hash_basis = {
                "dexsect_version": ctx.state.data.get("dexsect_version", ""),
                "profile": profile,
                "only": sorted(only_set),
                "skip": sorted(skip_set),
                "unit_filter": unit_filter or "",
                "unit_hashes": sorted(u.sha256 for u in units),
                "rule_hashes": sorted(rule_file_hashes),
                "output_hash": output_hash,
            }
            hash_obj.update(json.dumps(hash_basis, sort_keys=True).encode("utf-8"))
            analysis_hash = hash_obj.hexdigest()

            failed_cnt = sum(1 for m in results_meta.values() if m["status"] == "FAILED")
            stage_status = (
                "FAILED" if (results_meta and failed_cnt == len(results_meta))
                else ("PARTIAL" if failed_cnt > 0 else "COMPLETED")
            )
            real_dur = round(time.time() - t0, 3)

            payload = {
                "status": stage_status,
                "profile": profile,
                "deterministic": deterministic,
                "analysis_hash": analysis_hash,
                "output_hash": output_hash,
                "generated_at": "deterministic" if deterministic else time.strftime("%Y-%m-%d %H:%M:%S"),
                "duration_sec": 0.0 if deterministic else real_dur,
                "workspace_root": "." if deterministic else str(ctx.state.root),
                "db_path": "10_Analysis/findings.db" if deterministic else str(db_path),
                "counts_by_domain": db.counts_by_domain(),
                "schema_version": getattr(db, "schema_version", 2),
                "coverage": db.coverage_summary(),
                "counts_by_catalog": db.counts_by_catalog(),
                "inspectors": results_meta,
            }
            summary_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            ctx.state.data["extensions"]["inspect"] = {
                "summary_file": str(summary_path),
                "db_file": str(db_path),
                "profile": profile,
                "status": stage_status,
                "analysis_hash": analysis_hash,
                "output_hash": output_hash,
                "coverage_events": payload["coverage"]["total_events"],
                "updated_at": payload["generated_at"],
            }
            ctx.state.save()
            ui.finish_stage("inspect", stage_status, real_dur)
            ui.push_event("OK" if stage_status == "COMPLETED" else "WARN", f"Inspection {stage_status.lower()} in {real_dur}s")
            ui.render()
            return {**payload, "duration_sec": real_dur}
        finally:
            db.close()
            if owns_ui:
                ui.stop()
