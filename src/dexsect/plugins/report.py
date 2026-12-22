import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.context import PipelineContext
from ..reporting.analysis_report import generate_analysis_reports
from ..reporting.sarif_report import generate_sarif_report
from ..storage.findings_db import FindingsDB
from .base import BaseAnalysisPlugin


class ReportPlugin(BaseAnalysisPlugin):
    name = "report"
    description = "Generate mobile-first interactive HTML (i18n), Markdown, and JSON reports"

    def execute(
        self,
        ctx: PipelineContext,
        formats: Optional[List[str]] = None,
        out_dir: Optional[Path] = None,
        out_file: Optional[Path] = None,
        lang: str = "en",
        include_noise: bool = False,
        full_json: bool = False,
    ) -> Dict[str, Any]:
        t0 = time.time()
        analysis_dir = ctx.state.root / "10_Analysis"
        db_path = analysis_dir / "findings.db"
        summary_path = analysis_dir / "inspection_summary.json"
        target_out = out_file.parent if (out_file is not None) else (out_dir or ctx.state.report_dir)

        if not db_path.is_file():
            raise FileNotFoundError(
                f"findings.db not found at {db_path}. Run 'dexsect inspect <workspace>' first."
            )

        summary_data: Dict[str, Any] = {}
        if summary_path.is_file():
            try:
                summary_data = json.loads(summary_path.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                summary_data = {}

        ui = ctx.ui
        owns_ui = not ui.started
        if owns_ui:
            ui.start()

        fmts = formats or ["all"]
        ui.begin_phase("REPORT", f"REPORT ({lang.upper()})", "HTML / MD / JSON", metric_label="Reports", stage_key="report")
        ui.set_meta(input=ctx.cfg.target_path.name, type="REPORT", output=str(target_out))
        ui.update_stats(total=1)
        ui.set_active(id="RPT", name="Analysis Reports", role=lang.upper(), depth="0", hash=",".join(fmts), step="BUILD_REPORTS")
        ui.push_stream(f"Generating reports ({', '.join(fmts)} | lang={lang})...")
        ui.render()

        db = FindingsDB(db_path, read_only=True)
        try:
            single_file = out_file if (out_file is not None and len(fmts) == 1 and fmts[0] != "all") else None
            if single_file is not None:
                single_file.parent.mkdir(parents=True, exist_ok=True)
            files = generate_analysis_reports(ctx.state, db, summary_data, target_out, fmts, lang=lang, include_noise=include_noise, full_json=full_json)
            if "sarif" in fmts or "all" in fmts:
                sarif_dest = single_file if (single_file is not None and fmts[0] == "sarif") else (target_out / "ANALYSIS_REPORT.sarif")
                files["sarif"] = generate_sarif_report(ctx.state, db, sarif_dest, include_noise=include_noise)
            if single_file is not None and fmts[0] in files and fmts[0] != "sarif":
                gen_p = files[fmts[0]]
                if gen_p.resolve() != single_file.resolve():
                    gen_p.replace(single_file)
                    files[fmts[0]] = single_file
            dur = round(time.time() - t0, 3)
            ui.inc_stat("success")
            ui.inc_stat("done")
            ui.inc_stat("files_indexed", len(files))
            ui.finish_stage("report", "COMPLETED", dur)
            ui.push_event("OK", f"Generated {len(files)} report file(s) ({lang}) in {dur}s")
            ui.render()

            ctx.state.data["extensions"]["report"] = {
                "files": {k: str(v) for k, v in files.items()},
                "lang": lang,
                "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            ctx.state.save()
            return {"duration_sec": dur, "lang": lang, "files": {k: str(v) for k, v in files.items()}}
        finally:
            db.close()
            if owns_ui:
                ui.stop()
