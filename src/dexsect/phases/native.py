import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List

from ..core.context import ArtifactUnit, PipelineContext
from ..core.runner import CommandRunner
from ..core.utils import extract_strings_chunked, safe_slug
from ..parsers.elf import parse_elf
from .base import BasePhase, PhaseResult


class NativePhase(BasePhase):
    name = "native"
    description = "Unpack ELF32/64 metadata, DT_NEEDED, symbols, demangled JNI exports, and raw strings"
    metric_label = "Libs"

    def _gather_so_files(self, unit: ArtifactUnit, include_all_so: bool) -> List[Path]:
        src = Path(unit.source_path) if unit.source_path else None
        if src and src.is_file() and src.suffix.lower() == ".so":
            return [src]

        if not include_all_so and unit.custom_so_paths:
            existing = [Path(p) for p in unit.custom_so_paths if Path(p).is_file()]
            if existing:
                return existing

        dec = Path(unit.decode_dir) if unit.decode_dir else None
        if dec and (dec / "lib").is_dir():
            return sorted(p for p in (dec / "lib").rglob("*.so") if p.is_file())
        if src and src.is_dir():
            return sorted(p for p in src.rglob("*.so") if p.is_file())
        return []

    def run(self, ctx: PipelineContext, runner: CommandRunner, phase_idx: str) -> PhaseResult:
        t0 = time.time()
        cfg = ctx.cfg
        state = ctx.state
        ui = ctx.ui
        native_root = state.root / "06_Native_Libs"
        native_root.mkdir(parents=True, exist_ok=True)
        skip_strings = cfg.is_skipped("so-strings")

        units = state.get_units()
        work_items = []
        for unit in units:
            so_list = self._gather_so_files(unit, cfg.all_so)
            if so_list:
                work_items.append((unit, so_list))

        total_libs = sum(len(lst) for _, lst in work_items)
        ui.begin_phase(phase_idx, "NATIVE ELF UNPACK", "Python-ELF32/64", metric_label="Libs")
        ui.update_stats(total=total_libs)
        ui.push_event("INFO", f"Queued {total_libs} native .so library(s)")
        ui.render()

        processed = succeeded = total_jni = 0
        for unit, so_list in work_items:
            if runner.interrupted:
                break

            unit_out = native_root / f"{unit.unit_id}_{safe_slug(unit.name)}"
            lib_summaries: List[Dict[str, Any]] = []

            for so_path in so_list:
                if runner.interrupted:
                    break
                abi = so_path.parent.name if so_path.parent.name else "unknown_abi"
                lib_out = unit_out / abi / safe_slug(so_path.name)
                lib_out.mkdir(parents=True, exist_ok=True)

                ui.reset_task_timer()
                ui.set_active(
                    id=unit.unit_id, name=so_path.name, role=abi,
                    depth=str(unit.depth), hash=unit.sha256, step="ELF_SYMBOLS"
                )
                ui.push_stream(f"Unpacking ELF: {so_path.name} ({abi})")
                ui.render()

                elf = parse_elf(so_path)
                (lib_out / "elf_info.json").write_text(json.dumps(elf, indent=2), encoding="utf-8")

                jni_lines = [f"{j['symbol']} -> {j['demangled']}" for j in elf["jni_exports"]]
                (lib_out / "jni_exports.txt").write_text(
                    "\n".join(jni_lines) + ("\n" if jni_lines else ""), encoding="utf-8"
                )
                (lib_out / "exports.txt").write_text("\n".join(elf["exported_functions"]) + "\n", encoding="utf-8")
                (lib_out / "imports.txt").write_text("\n".join(elf["imported_functions"]) + "\n", encoding="utf-8")

                str_cnt = 0
                if not skip_strings:
                    ui.set_active(step="ELF_STRINGS")
                    ui.render()
                    strings = extract_strings_chunked(so_path, max_strings=40000)
                    str_cnt = len(strings)
                    (lib_out / "strings.txt").write_text("\n".join(strings) + "\n", encoding="utf-8")

                lib_summaries.append({
                    "name": so_path.name,
                    "abi": abi,
                    "size_bytes": elf["size_bytes"],
                    "valid_elf": elf["valid_elf"],
                    "machine": elf["machine"],
                    "needed_libs": elf["needed_libs"],
                    "jni_count": len(elf["jni_exports"]),
                    "exported_count": len(elf["exported_functions"]),
                    "imported_count": len(elf["imported_functions"]),
                    "strings_count": str_cnt,
                    "output_dir": str(lib_out),
                })

                processed += 1
                succeeded += 1
                total_jni += len(elf["jni_exports"])
                ui.inc_stat("success")
                ui.inc_stat("done")
                ui.inc_stat("files_indexed", 1)
                ui.inc_stat("bytes_indexed", elf["size_bytes"])
                if elf["jni_exports"]:
                    ui.push_event("FOUND", f"{so_path.name}: {len(elf['jni_exports'])} JNI symbols")
                else:
                    ui.push_event("OK", f"{so_path.name} ({elf['machine']})")
                ui.render()

            unit.native_dir = str(unit_out)
            unit.metrics["native_libs_unpacked"] = lib_summaries
            unit.phase_status["native"] = "SUCCESS"
            state.upsert_unit(unit)
            state.save()

        # Mark units without .so files as skipped cleanly
        processed_ids = {u.unit_id for u, _ in work_items}
        for unit in units:
            if unit.unit_id not in processed_ids:
                unit.phase_status["native"] = "SKIPPED_NO_SO"
                state.upsert_unit(unit)
        state.save()

        status = "INTERRUPTED" if runner.interrupted else "COMPLETED"
        dur = time.time() - t0
        summary = {
            "status": status,
            "duration_sec": round(dur, 2),
            "libs_processed": processed,
            "succeeded": succeeded,
            "total_jni_symbols": total_jni,
            "all_so_mode": cfg.all_so,
        }
        state.set_phase_summary(self.name, summary)
        state.log(self.name, f"Finished native phase: {status}")
        return PhaseResult(name=self.name, status=status, duration_sec=dur, processed=processed, succeeded=succeeded, details=summary)
