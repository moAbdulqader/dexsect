import json
import os
import re
import shutil
import tempfile
import time
import zipfile
from pathlib import Path
from typing import List, Optional, Tuple

from ..core.context import PipelineContext
from ..core.runner import CommandRunner
from ..core.utils import collect_java_roots, safe_copy_zip_member, safe_slug
from .base import BasePhase, PhaseResult


ROOT_DEX_RE = re.compile(r"^classes(\d*)\.dex$", re.IGNORECASE)
MAX_DEX_ENTRY_BYTES = 256 * 1024 * 1024  # 256 MB
JADX_ERR_RE = re.compile(
    r"\b(?:ERROR|WARN)\s+-\s+(?:Method load error|Code restructure failed|failed to decompile|Decompilation failed|jadx\.core\.utils\.exceptions)[^\n]*?:\s*(.+)$",
    re.IGNORECASE,
)


def _natural_dex_key(name: str) -> Tuple[int, int, str]:
    m = ROOT_DEX_RE.match(name)
    if m:
        return (0, int(m.group(1)) if m.group(1) else 1, name)
    return (1, 0, name)


def _list_dex_in_zip(apk_path: Path) -> Tuple[List[str], List[str]]:
    """Return (root_classes_dex, embedded_asset_dex) naturally sorted."""
    root_dex: List[str] = []
    embedded_dex: List[str] = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for n in zf.namelist():
                if not n.lower().endswith(".dex") or n.endswith("/"):
                    continue
                if ROOT_DEX_RE.match(n):
                    root_dex.append(n)
                else:
                    embedded_dex.append(n)
    except Exception:
        pass
    root_dex.sort(key=_natural_dex_key)
    embedded_dex.sort()
    return root_dex, embedded_dex


def _build_jadx_cmd(
    jadx_bin: str,
    src_path: Path,
    java_out: Path,
    jobs: int,
    no_res: bool = False,
    deobf: bool = False,
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    cmd = [jadx_bin, "-d", str(java_out), "-j", str(jobs), "--show-bad-code"]
    if no_res:
        cmd.append("--no-res")
    if deobf:
        cmd.append("--deobf")
    if extra_args:
        cmd.extend(extra_args)
    cmd.append(str(src_path))
    return cmd


def _count_source_files(java_out: Path) -> Tuple[int, int]:
    roots = collect_java_roots(java_out)
    if not roots:
        return 0, 0
    count = 0
    total_bytes = 0
    stack = list(roots)
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name.startswith("sources.partial_") or entry.name == "embedded_dex":
                                continue
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False) and entry.name.endswith((".java", ".kt")):
                            count += 1
                            total_bytes += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return count, total_bytes


def _extract_jadx_log_failures(log_files: List[Path], out_json: Path) -> List[str]:
    failures: List[str] = []
    seen = set()
    for lf in log_files:
        if not lf.is_file():
            continue
        try:
            for ln in lf.read_text(encoding="utf-8", errors="ignore").splitlines():
                m = JADX_ERR_RE.search(ln.strip())
                if m:
                    item = m.group(1).strip()
                    if item not in seen:
                        seen.add(item)
                        failures.append(item)
        except OSError:
            continue
    if failures:
        out_json.write_text(json.dumps(failures[:2000], indent=2), encoding="utf-8")
    elif out_json.is_file() and not out_json.is_symlink():
        try:
            out_json.unlink()
        except OSError:
            pass
    return failures


class DecompilePhase(BasePhase):
    name = "decompile"
    description = "Decompile DEX bytecode (.apk or standalone .dex) to Java/Kotlin via JADX"
    metric_label = "Java"

    def _run_per_dex_fallback(
        self,
        jadx_bin: str,
        apk_path: Path,
        dex_entries: List[str],
        java_out: Path,
        runner: CommandRunner,
        ctx: PipelineContext,
        unit_id: str,
        unit_name: str,
    ) -> Tuple[int, int, List[str]]:
        ui = ctx.ui
        ok_dex = 0
        failed_dex: List[str] = []
        total = len(dex_entries)

        with tempfile.TemporaryDirectory(prefix="dexsect_dex_") as td:
            tmp_dir = Path(td)
            with zipfile.ZipFile(apk_path, "r") as zf:
                for idx, dex_name in enumerate(dex_entries, start=1):
                    if runner.interrupted:
                        break
                    before_cnt = _count_source_files(java_out)[0]
                    dex_slug = safe_slug(Path(dex_name).stem, max_len=24)
                    dex_file = tmp_dir / f"{idx:02d}_{Path(dex_name).name}"
                    try:
                        safe_copy_zip_member(zf, dex_name, dex_file, max_bytes=MAX_DEX_ENTRY_BYTES)
                    except ValueError as exc:
                        failed_dex.append(dex_name)
                        ctx.state.record_error(self.name, f"{unit_name}::{dex_name}", str(exc))
                        continue

                    cmd = [jadx_bin, "-d", str(java_out), "-j", "1", "--show-bad-code", "--no-res"]
                    if ctx.cfg.deobf:
                        cmd.append("--deobf")
                    if ctx.cfg.jadx_args:
                        cmd.extend(ctx.cfg.jadx_args)
                    cmd.append(str(dex_file))

                    tlog = ctx.state.task_log_dir / f"decompile_{unit_id}_{safe_slug(unit_name)}_dex{idx:02d}_{dex_slug}.log"
                    ui.set_active(step=f"FALLBACK DEX {idx}/{total} ({Path(dex_name).name})")
                    ui.push_event("INFO", f"Per-DEX [{idx}/{total}]: {dex_name}")
                    ui.render()

                    rc_d = runner.run_streamed(
                        cmd, tlog, on_line=ui.push_stream, on_tick=ui.render, inject_java_xmx=True
                    )
                    after_cnt = _count_source_files(java_out)[0]
                    if rc_d == 0 or after_cnt > before_cnt:
                        ok_dex += 1
                    else:
                        failed_dex.append(dex_name)
                        ctx.state.record_error(
                            self.name, f"{unit_name}::{dex_name}",
                            f"Per-DEX fallback failed (rc={rc_d})", exit_code=rc_d, log_file=str(tlog),
                        )
                    try:
                        dex_file.unlink()
                    except OSError:
                        pass
        return ok_dex, total, failed_dex

    def _decompile_embedded_dex(
        self,
        jadx_bin: str,
        apk_path: Path,
        embedded_dex: List[str],
        java_out: Path,
        runner: CommandRunner,
        ctx: PipelineContext,
        unit_id: str,
        unit_name: str,
    ) -> None:
        if not embedded_dex:
            return
        emb_root = java_out / "embedded_dex"
        with tempfile.TemporaryDirectory(prefix="dexsect_embdex_") as td:
            tmp_dir = Path(td)
            with zipfile.ZipFile(apk_path, "r") as zf:
                for idx, dex_name in enumerate(embedded_dex, start=1):
                    if runner.interrupted:
                        break
                    slug = safe_slug(dex_name.replace("/", "_"), max_len=40)
                    dex_file = tmp_dir / f"emb_{idx}_{Path(dex_name).name}"
                    try:
                        safe_copy_zip_member(zf, dex_name, dex_file, max_bytes=MAX_DEX_ENTRY_BYTES)
                    except ValueError as exc:
                        ctx.state.record_error(self.name, f"{unit_name}::{dex_name}", str(exc))
                        continue
                    dest = emb_root / slug
                    dest.mkdir(parents=True, exist_ok=True)
                    tlog = ctx.state.task_log_dir / f"decompile_{unit_id}_embdex_{idx:02d}_{slug}.log"
                    ctx.ui.set_active(step=f"EMBED_DEX {idx}/{len(embedded_dex)}")
                    ctx.ui.render()
                    cmd = [jadx_bin, "-d", str(dest), "-j", "1", "--show-bad-code", "--no-res"]
                    if ctx.cfg.deobf:
                        cmd.append("--deobf")
                    if ctx.cfg.jadx_args:
                        cmd.extend(ctx.cfg.jadx_args)
                    cmd.append(str(dex_file))
                    rc_e = runner.run_streamed(
                        cmd, tlog, on_line=ctx.ui.push_stream, on_tick=ctx.ui.render, inject_java_xmx=True
                    )
                    if rc_e != 0 and _count_source_files(dest)[0] == 0:
                        ctx.state.record_error(
                            self.name, f"{unit_name}::{dex_name}",
                            f"Embedded DEX JADX failed (rc={rc_e})", exit_code=rc_e, log_file=str(tlog),
                        )

    def run(self, ctx: PipelineContext, runner: CommandRunner, phase_idx: str) -> PhaseResult:
        t0 = time.time()
        cfg = ctx.cfg
        state = ctx.state
        ui = ctx.ui

        jadx = cfg.tools.get("jadx")
        if not jadx or not jadx.found:
            msg = "jadx is required for decompile phase but was not found in PATH."
            state.record_error(self.name, str(cfg.target_path), msg)
            return PhaseResult(name=self.name, status="FAILED", duration_sec=time.time() - t0, failed=1)

        java_root = state.root / "04_Java_Src"
        java_root.mkdir(parents=True, exist_ok=True)
        units = state.get_units()

        ui.begin_phase(phase_idx, "DECOMPILE (JADX)", jadx.version or "jadx", metric_label="Java", stage_key="decompile")
        ui.set_meta(jobs=str(cfg.jadx_jobs))
        ui.update_stats(total=len(units))
        ui.push_event("INFO", f"Loaded {len(units)} unit(s) for JADX")
        ui.render()

        ts_tag = time.strftime("%Y%m%d_%H%M%S")
        processed = succeeded = failed = resumed = skipped = 0

        for unit in units:
            if runner.interrupted:
                break

            src = Path(unit.source_path)
            ui.reset_task_timer()
            ui.set_active(
                id=unit.unit_id, name=unit.name, role=unit.role,
                depth=str(unit.depth), hash=unit.sha256, step="CHECK_DEX",
            )
            ui.render()

            if not src.is_file() or src.is_symlink():
                skipped += 1
                processed += 1
                ui.inc_stat("skipped")
                ui.inc_stat("done")
                unit.phase_status["decompile"] = "SKIPPED_NO_FILE"
                state.upsert_unit(unit)
                ui.push_event("WARN", f"Skipped (no file source): {unit.name}")
                continue

            is_standalone_dex = src.suffix.lower() == ".dex"
            if is_standalone_dex:
                root_dex, embedded_dex = [src.name], []
            else:
                root_dex, embedded_dex = _list_dex_in_zip(src)

            if not root_dex and not embedded_dex:
                skipped += 1
                processed += 1
                ui.inc_stat("skipped")
                ui.inc_stat("done")
                unit.phase_status["decompile"] = "SKIPPED_NO_DEX"
                state.upsert_unit(unit)
                ui.push_event("WARN", f"Skipped (no DEX): {unit.name}")
                continue

            if unit.role == "MAIN":
                java_out = java_root / "01_Main_APK"
            elif unit.role == "SPLIT":
                java_out = java_root / "02_Split_APKs" / f"{unit.unit_id}_{safe_slug(unit.name)}"
            elif unit.role == "EMBEDDED":
                java_out = java_root / "03_Embedded_APKs" / f"{unit.unit_id}_{safe_slug(unit.name)}"
            else:
                java_out = java_root / f"{unit.unit_id}_{safe_slug(unit.name)}"

            marker = java_out / ".jadx_complete"
            if cfg.resume and marker.exists() and java_out.is_dir():
                j_cnt = unit.metrics.get("java_files", 0)
                j_bytes = unit.metrics.get("java_bytes", 0)
                if j_cnt == 0:
                    j_cnt, j_bytes = _count_source_files(java_out)
                resumed += 1
                processed += 1
                ui.inc_stat("resumed")
                ui.inc_stat("done")
                ui.inc_stat("files_indexed", j_cnt)
                ui.inc_stat("bytes_indexed", j_bytes)
                unit.java_dir = str(java_out)
                unit.metrics["java_files"] = j_cnt
                unit.metrics["java_bytes"] = j_bytes
                state.upsert_unit(unit)
                state.save()
                ui.push_event("INFO", f"Resumed JADX: {unit.name} ({j_cnt} files)")
                continue

            sources_sub = java_out / "sources"
            if sources_sub.exists():
                shutil.move(str(sources_sub), str(java_out / f"sources.partial_{ts_tag}"))

            java_out.mkdir(parents=True, exist_ok=True)
            cmd = _build_jadx_cmd(
                jadx.path, src, java_out, cfg.jadx_jobs,
                no_res=(not cfg.jadx_with_res), deobf=cfg.deobf, extra_args=cfg.jadx_args,
            )

            task_log = state.task_log_dir / f"decompile_{unit.unit_id}_{safe_slug(unit.name)}.log"
            ui.set_active(step=f"JADX ({len(root_dex)} DEX)")
            ui.render()
            state.log(self.name, f"JADX [{unit.unit_id}] {src} (root_dex={len(root_dex)}, embedded_dex={len(embedded_dex)})")

            rc = runner.run_streamed(
                cmd, task_log, on_line=ui.push_stream, on_tick=ui.render, inject_java_xmx=True
            )
            if runner.interrupted:
                break

            j_cnt, j_bytes = _count_source_files(java_out)

            if j_cnt == 0 and rc != 0 and cfg.jadx_with_res and not runner.interrupted:
                ui.push_event("WARN", f"JADX with-res failed (rc={rc}); retrying with --no-res...")
                nores_cmd = _build_jadx_cmd(
                    jadx.path, src, java_out, cfg.jadx_jobs,
                    no_res=True, deobf=cfg.deobf, extra_args=cfg.jadx_args,
                )
                nores_log = state.task_log_dir / f"decompile_{unit.unit_id}_{safe_slug(unit.name)}_nores.log"
                rc = runner.run_streamed(
                    nores_cmd, nores_log, on_line=ui.push_stream, on_tick=ui.render, inject_java_xmx=True
                )
                j_cnt, j_bytes = _count_source_files(java_out)

            if j_cnt == 0 and not is_standalone_dex and len(root_dex) > 1 and not runner.interrupted:
                try:
                    log_txt = task_log.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    log_txt = ""
                if "OutOfMemoryError" in log_txt or rc != 0:
                    ui.push_event("WARN", f"JADX failed on {len(root_dex)} root DEX; retrying per-DEX...")
                    state.log(self.name, f"Triggering per-DEX fallback for {unit.name} ({len(root_dex)} root DEX)")
                    ok_d, tot_d, failed_d = self._run_per_dex_fallback(
                        jadx.path, src, root_dex, java_out, runner, ctx, unit.unit_id, unit.name
                    )
                    j_cnt, j_bytes = _count_source_files(java_out)
                    if j_cnt > 0:
                        rc = 3
                        state.log(self.name, f"Per-DEX fallback finished: {ok_d}/{tot_d} OK, failed={failed_d}")

            if not runner.interrupted and embedded_dex and not cfg.is_skipped("embedded"):
                self._decompile_embedded_dex(
                    jadx.path, src, embedded_dex, java_out, runner, ctx, unit.unit_id, unit.name
                )
                j_cnt, j_bytes = _count_source_files(java_out)

            if runner.interrupted:
                break

            processed += 1
            ui.inc_stat("files_indexed", j_cnt)
            ui.inc_stat("bytes_indexed", j_bytes)
            unit.java_dir = str(java_out)
            unit.metrics["dex_count"] = len(root_dex)
            unit.metrics["embedded_dex_count"] = len(embedded_dex)
            unit.metrics["java_files"] = j_cnt
            unit.metrics["java_bytes"] = j_bytes

            unit_jadx_logs = sorted(state.task_log_dir.glob(f"decompile_{unit.unit_id}_*.log"))
            j_errs = _extract_jadx_log_failures(unit_jadx_logs, java_out / "jadx_failed_items.json")
            unit.metrics["jadx_method_warnings"] = len(j_errs)

            if rc == 0 or j_cnt > 0:
                marker.touch()
                succeeded += 1
                ui.inc_stat("success")
                unit.phase_status["decompile"] = "SUCCESS" if rc == 0 else "PARTIAL_OK"
                if rc == 0:
                    ui.push_event("OK", f"Decompiled [{unit.unit_id}] {unit.name} ({j_cnt} files)")
                else:
                    ui.push_event("WARN", f"Recovered [{unit.unit_id}] {unit.name} ({j_cnt} files)")
                    state.record_error(
                        self.name, unit.name, f"JADX partial/fallback (rc={rc}, recovered {j_cnt} files)",
                        exit_code=rc, log_file=str(task_log),
                    )
            else:
                failed += 1
                ui.inc_stat("failed")
                unit.phase_status["decompile"] = "FAILED"
                state.record_error(self.name, unit.name, f"JADX failed with exit {rc}", exit_code=rc, log_file=str(task_log))
                ui.push_event("FAIL", f"JADX failed (rc={rc}): {unit.name}")

            state.upsert_unit(unit)
            state.save()
            ui.inc_stat("done")
            ui.render()

        status = "INTERRUPTED" if runner.interrupted else ("FAILED" if failed > 0 and succeeded == 0 and resumed == 0 else "COMPLETED")
        dur = time.time() - t0
        summary = {
            "status": status,
            "duration_sec": round(dur, 2),
            "processed": processed,
            "succeeded": succeeded,
            "resumed": resumed,
            "failed": failed,
            "skipped": skipped,
            "java_files": ui.stats["files_indexed"],
            "java_bytes": ui.stats["bytes_indexed"],
        }
        state.set_phase_summary(self.name, summary)
        state.log(self.name, f"Finished decompile phase: {status}")
        return PhaseResult(
            name=self.name,
            status=status,
            duration_sec=dur,
            processed=processed,
            succeeded=succeeded + resumed,
            failed=failed,
            skipped=skipped,
            details=summary,
        )
