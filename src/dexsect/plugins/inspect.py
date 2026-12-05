import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from ..core.context import PipelineContext
from ..inspectors.assets_db_inspector import AssetsDbInspector
from ..inspectors.base import BaseInspector
from ..inspectors.bundle_inspector import BundleInspector
from ..inspectors.code_inspector import CodeInspector
from ..inspectors.custom_rules_inspector import CustomRulesInspector, load_rule_packs
from ..inspectors.dex_inspector import DexInspector
from ..inspectors.manifest_inspector import ManifestInspector
from ..inspectors.native_fw_inspector import NativeFwInspector
from ..inspectors.resources_inspector import ResourcesInspector
from ..inspectors.scanner_inspector import ScannerInspector
from ..inspectors.signing_inspector import SigningInspector
from ..storage.findings_db import FindingsDB
from .base import BaseAnalysisPlugin


def get_registered_inspectors(rule_paths: Optional[List[Path]] = None) -> List[BaseInspector]:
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
        CustomRulesInspector(rule_paths=rule_paths),
    ]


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

        has_custom = bool(load_rule_packs(rule_paths or []))
        inspectors = [
            ins for ins in get_registered_inspectors(rule_paths=rule_paths)
            if ins.is_selected(only_set, skip_set) and (ins.name != 'custom_rules' or has_custom)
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
        ui.render()

        db = FindingsDB(db_path)
        if not only_set and not unit_filter:
            db.clear_all()

        ins_names = {ins.name for ins in inspectors}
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

                if only_set or unit_filter:
                    db.clear_inspectors_catalog_ids(ins.catalog_ids)

                res = ins.run(ctx, db, units, profile)
                results_meta[ins.name] = {
                    "status": res.status,
                    "duration_sec": res.duration_sec,
                    "findings_count": res.findings_count,
                    "summary": res.summary,
                }

                ui.inc_stat("success")
                ui.inc_stat("done")
                ui.inc_stat("files_indexed", res.findings_count)
                db_sz = sum(p.stat().st_size for p in (db_path, db_path.with_name(db_path.name + "-wal")) if p.is_file())
                ui.update_stats(bytes_indexed=db_sz)
                ui.push_event("OK", f"{ins.name}: {res.findings_count} items ({res.duration_sec}s)")
                ui.render()

            ui.set_active(id="FTS", name="Search Index", role="SQLITE", depth="-", hash="FTS5", step="REBUILD_INDEX")
            ui.push_stream("Rebuilding SQLite FTS5 full-text search index...")
            ui.render()
            db.rebuild_fts()

            hash_obj = hashlib.sha256()
            hash_basis = {
                "dexsect_version": ctx.state.data.get("dexsect_version", ""),
                "profile": profile,
                "only": sorted(only_set),
                "skip": sorted(skip_set),
                "unit_hashes": sorted(u.sha256 for u in units),
                "rules_count": len(load_rule_packs(rule_paths or [])),
            }
            hash_obj.update(json.dumps(hash_basis, sort_keys=True).encode("utf-8"))
            analysis_hash = hash_obj.hexdigest()

            payload = {
                "profile": profile,
                "deterministic": deterministic,
                "analysis_hash": analysis_hash,
                "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "duration_sec": round(time.time() - t0, 3),
                "workspace_root": str(ctx.state.root),
                "db_path": str(db_path),
                "counts_by_domain": db.counts_by_domain(),
                "counts_by_catalog": db.counts_by_catalog(),
                "inspectors": results_meta,
            }
            summary_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            ctx.state.data["extensions"]["inspect"] = {
                "summary_file": str(summary_path),
                "db_file": str(db_path),
                "profile": profile,
                "analysis_hash": analysis_hash,
                "updated_at": payload["generated_at"],
            }
            ctx.state.save()
            ui.finish_stage("inspect", "COMPLETED", payload["duration_sec"])
            ui.push_event("OK", f"Inspection completed in {payload['duration_sec']}s")
            ui.render()
            return payload
        finally:
            db.close()
            if owns_ui:
                ui.stop()
