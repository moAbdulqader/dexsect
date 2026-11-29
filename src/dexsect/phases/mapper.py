import time

from ..core.context import PipelineContext
from ..core.runner import CommandRunner
from ..reporting.unpack_map import generate_unpack_maps
from .base import BasePhase, PhaseResult


class MapPhase(BasePhase):
    name = "map"
    description = "Generate workspace.json index and UNPACK_MAP.txt / UNPACK_MAP.md"
    metric_label = "Maps"

    def run(self, ctx: PipelineContext, runner: CommandRunner, phase_idx: str) -> PhaseResult:
        t0 = time.time()
        ui = ctx.ui
        state = ctx.state

        ui.begin_phase(phase_idx, "UNPACK MAP", "Workspace-Mapper", metric_label="Maps")
        ui.update_stats(total=1)
        ui.set_active(id="MAP", name="UNPACK_MAP", role="INDEX", depth="0", hash=state.data.get("input_kind", "-"), step="WRITE_MAPS")
        ui.render()

        state.save()
        maps = generate_unpack_maps(state)

        dur = time.time() - t0
        ui.inc_stat("success")
        ui.inc_stat("done")
        ui.inc_stat("files_indexed", len(maps))
        ui.push_event("OK", f"Generated {maps['txt'].name} & {maps['md'].name}")
        ui.render()

        summary = {
            "status": "COMPLETED",
            "duration_sec": round(dur, 2),
            "txt_map": str(maps["txt"]),
            "md_map": str(maps["md"]),
        }
        state.set_phase_summary(self.name, summary)
        return PhaseResult(name=self.name, status="COMPLETED", duration_sec=dur, processed=1, succeeded=1, details=summary)
