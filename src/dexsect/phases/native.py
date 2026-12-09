import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List

from ..core.context import ArtifactUnit, PipelineContext
from ..core.runner import CommandRunner
from ..core.utils import extract_strings_chunked, safe_slug
from ..parsers.elf import ELF_MAGIC, parse_elf
from .base import BasePhase, PhaseResult
from .fingerprint import FRAMEWORK_SO_PREFIXES


KNOWN_ABIS = {"arm64-v8a", "armeabi-v7a", "armeabi", "x86", "x86_64", "riscv64"}


def _is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return f.read(4) == ELF_MAGIC
    except OSError:
        return False


def _location_bucket(so_path: Path, decode_dir: Path) -> str:
    try:
        rel_parts = so_path.relative_to(decode_dir).parts
        if len(rel_parts) >= 3 and rel_parts[0] == "lib" and rel_parts[1] in KNOWN_ABIS:
            return rel_parts[1]
        if len(rel_parts) >= 2:
            return safe_slug("_".join(rel_parts[:-1]), max_len=40)
    except ValueError:
        pass
    return so_path.parent.name or "native"


class NativePhase(BasePhase):
    name = "native"
    description = "Unpack ELF32/64 metadata, DT_NEEDED, symbols, demangled JNI exports, and raw strings"
    metric_label = "Libs"

    def _gather_so_files(self, unit: ArtifactUnit, include_all_so: bool) -> List[Path]:
        src = Path(unit.source_path) if unit.source_path else None
        if src and src.is_file() and (src.suffix.lower() == ".so" or _is_elf(src)):
            return [src]

        if not include_all_so:
            if unit.custom_so_paths:
                existing = [Path(p) for p in unit.custom_so_paths if Path(p).is_file()]
                if existing:
                    return existing
            if unit.phase_status.get("fingerprint") == "SUCCESS" and not unit.custom_so_paths and unit.framework_so_paths:
                return []

        dec = Path(unit.decode_dir) if unit.decode_dir else None
        found: List[Path] = []
        scan_root = dec if (dec and dec.is_dir()) else (src if (src and src.is_dir()) else None)
        if scan_root:
            for root, _dirs, files in os.walk(scan_root):
                rel_root = Path(root).relative_to(scan_root).as_posix()
                if rel_root.startswith(("smali", "res", "META-INF")):
                    continue
                for fn in sorted(files):
                    p = Path(root) / fn
                    try:
                        fsz = p.stat().st_size
                    except OSError:
                        continue
                    if not include_all_so and any(fn.lower().startswith(pref) for pref in FRAMEWORK_SO_PREFIXES):
                        continue
                    if fn.lower().endswith(".so") or (p.suffix == "" and fsz >= 64 and _is_elf(p)):
                        found.append(p)
        return sorted(set(found))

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
        ui.push_event("INFO", f"Queued {total_libs} native ELF/.so library(s)")
        ui.render()

        if total_libs == 0:
            state.log(self.name, "No .so/ELF libraries found in lib/, assets/, jniLibs/, or unknown/.")

        processed = succeeded = total_jni = 0
        for unit, so_list in work_items:
            if runner.interrupted:
                break

            dec = Path(unit.decode_dir) if unit.decode_dir else Path(unit.source_path).parent
            unit_out = native_root / f"{unit.unit_id}_{safe_slug(unit.name)}"
            lib_summaries: List[Dict[str, Any]] = []

            for so_path in so_list:
                if runner.interrupted:
                    break
                bucket = _location_bucket(so_path, dec)
                lib_out = unit_out / bucket / safe_slug(so_path.name)
                lib_out.mkdir(parents=True, exist_ok=True)

                ui.reset_task_timer()
                ui.set_active(
                    id=unit.unit_id, name=so_path.name, role=bucket,
                    depth=str(unit.depth), hash=unit.sha256, step="ELF_SYMBOLS",
                )
                ui.push_stream(f"Unpacking ELF: {so_path.name} ({bucket})")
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
                    "location": bucket,
                    "source_path": str(so_path),
                    "size_bytes": elf["size_bytes"],
                    "valid_elf": elf["valid_elf"],
                    "machine": elf["machine"],
                    "build_id": elf["build_id"],
                    "stripped": elf["stripped"],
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
        state.log(self.name, f"Finished native phase: {status} ({processed} libs)")
        return PhaseResult(name=self.name, status=status, duration_sec=dur, processed=processed, succeeded=succeeded, details=summary)
