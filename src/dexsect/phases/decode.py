import json
import os
import shutil
import time
from collections import Counter, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Deque, Dict, List, Set, Tuple

from ..core.context import ArtifactUnit, PipelineContext
from ..core.runner import CommandRunner
from ..core.utils import compute_sha256, count_tree, safe_slug
import zipfile
from ..parsers.axml import decode_axml_bytes
from ..parsers.bundle import extract_apk_units
from .base import BasePhase, PhaseResult


@dataclass
class _DecodeJob:
    apk_path: Path
    role: str
    depth: int
    task_root: Path
    decode_dir: Path
    rel_label: str
    display_name: str


class DecodePhase(BasePhase):
    name = "decode"
    description = "Extract bundles (.apk/.xapk/.apks/.apkm) and recursively decode with Apktool"
    metric_label = "Files"

    def _index_and_discover(
        self,
        unit_id: str,
        decode_dir: Path,
        inv_file: Path,
        out_root: Path,
        ext_counter: Counter,
        parent_depth: int,
        parent_rel: str,
        do_inv: bool,
        do_embedded: bool,
        ui,
    ) -> Tuple[int, int, List[_DecodeJob]]:
        count = 0
        total_bytes = 0
        rows: List[str] = []
        found_apks: List[Path] = []
        stack = [decode_dir]

        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(Path(entry.path))
                            elif entry.is_file(follow_symlinks=False):
                                p = Path(entry.path)
                                if do_embedded and entry.name.lower().endswith(".apk"):
                                    found_apks.append(p)
                                size = entry.stat(follow_symlinks=False).st_size
                                count += 1
                                total_bytes += size
                                if do_inv:
                                    ext = p.suffix.lower().lstrip(".") or "[none]"
                                    rel = p.relative_to(out_root).as_posix()
                                    rows.append(f"{unit_id}\t{rel}\t{size}\t{ext}\n")
                                    ext_counter[ext] += 1
                                    if len(rows) >= 2000:
                                        with inv_file.open("a", encoding="utf-8") as f:
                                            f.writelines(rows)
                                        rows.clear()
                                        ui.set_active(step=f"INVENTORY ({count:,} files)")
                        except OSError:
                            continue
            except OSError:
                continue

        if do_inv and rows:
            with inv_file.open("a", encoding="utf-8") as f:
                f.writelines(rows)

        jobs: List[_DecodeJob] = []
        for apk_f in sorted(found_apks):
            h = compute_sha256(apk_f)
            slug = safe_slug(apk_f.stem)
            rel = f"03_Embedded_APKs/{parent_rel}/{slug}_{h[:8]}"
            t_root = out_root / rel
            jobs.append(
                _DecodeJob(
                    apk_path=apk_f,
                    role="EMBEDDED",
                    depth=parent_depth + 1,
                    task_root=t_root,
                    decode_dir=t_root / "decoded",
                    rel_label=rel,
                    display_name=apk_f.stem,
                )
            )
        return count, total_bytes, jobs

    def _index_files(self, unit_id: str, decode_dir: Path, inv_file: Path, out_root: Path, ext_counter: Counter) -> Tuple[int, int]:
        count = 0
        total_bytes = 0
        rows: List[str] = []
        stack = [decode_dir]

        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(Path(entry.path))
                            elif entry.is_file(follow_symlinks=False):
                                size = entry.stat(follow_symlinks=False).st_size
                                p = Path(entry.path)
                                ext = p.suffix.lower().lstrip(".") or "[none]"
                                rel = p.relative_to(out_root).as_posix()
                                rows.append(f"{unit_id}\t{rel}\t{size}\t{ext}\n")
                                ext_counter[ext] += 1
                                count += 1
                                total_bytes += size
                        except OSError:
                            continue
            except OSError:
                continue

        if rows:
            with inv_file.open("a", encoding="utf-8") as f:
                f.writelines(rows)
        return count, total_bytes

    def _discover_embedded(self, decode_dir: Path, parent_depth: int, parent_rel: str, out_root: Path) -> List[_DecodeJob]:
        found: List[Path] = []
        stack = [decode_dir]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(Path(entry.path))
                            elif entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(".apk"):
                                found.append(Path(entry.path))
                        except OSError:
                            continue
            except OSError:
                continue

        jobs: List[_DecodeJob] = []
        for apk_f in sorted(found):
            h = compute_sha256(apk_f)
            slug = safe_slug(apk_f.stem)
            rel = f"03_Embedded_APKs/{parent_rel}/{slug}_{h[:8]}"
            t_root = out_root / rel
            jobs.append(
                _DecodeJob(
                    apk_path=apk_f,
                    role="EMBEDDED",
                    depth=parent_depth + 1,
                    task_root=t_root,
                    decode_dir=t_root / "decoded",
                    rel_label=rel,
                    display_name=apk_f.stem,
                )
            )
        return jobs

    def run(self, ctx: PipelineContext, runner: CommandRunner, phase_idx: str) -> PhaseResult:
        t0 = time.time()
        cfg = ctx.cfg
        state = ctx.state
        ui = ctx.ui

        apktool = cfg.tools.get("apktool")
        if not apktool or not apktool.found:
            msg = "apktool is required for decode phase but was not found in PATH."
            state.record_error(self.name, str(cfg.target_path), msg)
            return PhaseResult(name=self.name, status="FAILED", duration_sec=time.time() - t0, failed=1)

        ui.begin_phase(phase_idx, "DECODE (APKTOOL)", apktool.version or "apktool", metric_label="Files")
        state.log(self.name, f"Started decode phase on {cfg.target_path}")

        out = state.root
        bundle_dir = out / "00_Bundle_Extracted"
        main_dir = out / "01_Main_APK"
        apk_inv = state.inv_dir / "apks.tsv"
        file_inv = state.inv_dir / "files.tsv"

        if not apk_inv.exists():
            apk_inv.write_text("ID\tROLE\tNAME\tDEPTH\tSHA256\tSTATUS\tSOURCE\tOUTPUT\n", encoding="utf-8")
        if not file_inv.exists():
            file_inv.write_text("UNIT_ID\tRELATIVE_PATH\tSIZE_BYTES\tEXTENSION\n", encoding="utf-8")

        skip_lang = cfg.is_skipped("lang-splits")
        skip_smali = cfg.is_skipped("smali")
        skip_res = cfg.is_skipped("res")
        skip_dbg = cfg.is_skipped("debug-info")
        skip_embedded = cfg.is_skipped("embedded")
        skip_inv = cfg.is_skipped("inventory")

        try:
            kind, bundle_units, bundle_meta = extract_apk_units(
                cfg.target_path, bundle_dir, skip_lang_splits=skip_lang
            )
        except Exception as exc:
            state.record_error(self.name, str(cfg.target_path), str(exc))
            ui.push_event("ERR", f"Bundle extraction failed: {exc}")
            return PhaseResult(name=self.name, status="FAILED", duration_sec=time.time() - t0, failed=1)

        state.data["input_kind"] = kind
        ui.set_meta(input=cfg.target_path.name, type=kind, output=str(out), jobs=str(cfg.jobs))
        if bundle_meta:
            (state.inv_dir / "bundle_manifest.json").write_text(
                json.dumps(bundle_meta, indent=2, ensure_ascii=False), encoding="utf-8"
            )

        queue: Deque[_DecodeJob] = deque()
        for bu in bundle_units:
            if bu.role == "MAIN":
                t_root = main_dir
                rel = "01_Main_APK"
            else:
                h_short = compute_sha256(bu.apk_path)[:8]
                rel = f"02_Split_APKs/{safe_slug(bu.display_name)}_{h_short}"
                t_root = out / rel
            queue.append(
                _DecodeJob(
                    apk_path=bu.apk_path,
                    role=bu.role,
                    depth=0,
                    task_root=t_root,
                    decode_dir=t_root / "decoded",
                    rel_label=rel,
                    display_name=bu.display_name,
                )
            )

        ui.update_stats(total=len(queue))
        ui.push_event("INFO", f"Queued {len(queue)} initial unit(s) ({kind})")
        ui.render()

        seen_in_run: Set[str] = set()
        existing_by_hash: Dict[str, ArtifactUnit] = {
            u.sha256: u for u in state.get_units() if u.sha256
        }
        ext_counter: Counter = Counter()
        ts_tag = time.strftime("%Y%m%d_%H%M%S")
        processed = succeeded = failed = resumed = duplicates = skipped = 0

        while queue and not runner.interrupted:
            job = queue.popleft()
            ui.reset_task_timer()

            if job.depth > cfg.max_depth:
                skipped += 1
                processed += 1
                ui.inc_stat("skipped")
                ui.inc_stat("done")
                ui.push_event("WARN", f"Max depth ({cfg.max_depth}) reached: {job.display_name}")
                continue

            apk_hash = compute_sha256(job.apk_path)

            if apk_hash in seen_in_run:
                duplicates += 1
                processed += 1
                ui.inc_stat("duplicates")
                ui.inc_stat("done")
                ui.push_event("WARN", f"Duplicate skipped: {job.display_name}")
                continue
            seen_in_run.add(apk_hash)

            existing_unit = existing_by_hash.get(apk_hash)
            unit_id = existing_unit.unit_id if existing_unit else state.next_unit_id()

            ui.set_active(
                id=unit_id,
                name=job.display_name,
                role=job.role,
                depth=str(job.depth),
                hash=apk_hash,
                step="CHECK_STATE",
            )
            ui.render()

            job.task_root.mkdir(parents=True, exist_ok=True)
            complete_marker = job.task_root / ".apktool_complete"
            inv_marker = job.task_root / ".inventory_complete"

            # Resume already decoded task
            if cfg.resume and complete_marker.exists() and job.decode_dir.is_dir():
                resumed += 1
                processed += 1
                ui.inc_stat("resumed")
                ui.inc_stat("done")

                f_cnt = existing_unit.metrics.get("files_count", 0) if existing_unit else 0
                b_tot = existing_unit.metrics.get("bytes_total", 0) if existing_unit else 0
                if f_cnt == 0:
                    f_cnt, b_tot = count_tree(job.decode_dir)
                ui.inc_stat("files_indexed", f_cnt)
                ui.inc_stat("bytes_indexed", b_tot)

                manifest_p = job.decode_dir / "AndroidManifest.xml"
                yml_p = job.decode_dir / "apktool.yml"
                unit = existing_unit or ArtifactUnit(
                    unit_id=unit_id,
                    role=job.role,
                    name=job.display_name,
                    depth=job.depth,
                    sha256=apk_hash,
                    source_path=str(job.apk_path),
                )
                unit.decode_dir = str(job.decode_dir)
                unit.manifest_xml = str(manifest_p) if manifest_p.is_file() else ""
                unit.apktool_yml = str(yml_p) if yml_p.is_file() else ""
                unit.phase_status["decode"] = "PARTIAL_NORES" if (existing_unit and existing_unit.phase_status.get("decode") == "PARTIAL_NORES") else "SUCCESS"
                unit.metrics["files_count"] = f_cnt
                unit.metrics["bytes_total"] = b_tot
                state.upsert_unit(unit)
                existing_by_hash[apk_hash] = unit
                state.save()

                ui.push_event("INFO", f"Resumed: {job.display_name} ({f_cnt} files)")
                if not skip_embedded:
                    emb = self._discover_embedded(job.decode_dir, job.depth, job.rel_label, out)
                    if emb:
                        queue.extend(emb)
                        ui.inc_stat("total", len(emb))
                        ui.push_event("FOUND", f"Queued {len(emb)} embedded APK(s)")
                ui.render()
                continue

            if job.decode_dir.exists():
                backup = job.decode_dir.with_name(f"{job.decode_dir.name}.partial_{ts_tag}")
                shutil.move(str(job.decode_dir), str(backup))

            cmd = [
                apktool.path,
                "d",
                "--keep-broken-res",
                "--match-original",
                "--verbose",
                "--jobs",
                str(cfg.jobs),
            ]
            if skip_smali:
                cmd.append("--no-src")
            else:
                cmd.append("--all-src")
            if skip_res:
                cmd.append("--no-res")
            if skip_dbg:
                cmd.append("--no-debug-info")
            cmd.extend(["-o", str(job.decode_dir), str(job.apk_path)])

            task_log = state.task_log_dir / f"decode_{unit_id}_{safe_slug(job.display_name)}.log"
            ui.set_active(step="APKTOOL_DECODE")
            ui.render()
            state.log(self.name, f"Decoding [{unit_id}] {job.apk_path}")

            rc = runner.run_streamed(
                cmd,
                task_log,
                on_line=ui.push_stream,
                on_tick=ui.render,
                inject_java_xmx=True,
            )

            if runner.interrupted:
                break

            # Automatic --no-res fallback if Apktool failed due to resource obfuscation (e.g., AndResGuard)
            res_fallback_used = False
            if rc != 0 and not skip_res:
                ui.push_event("WARN", f"Apktool res failed (rc={rc}); retrying with --no-res fallback...")
                state.log(self.name, f"Retrying [{unit_id}] with --no-res fallback")
                if job.decode_dir.exists():
                    shutil.rmtree(job.decode_dir, ignore_errors=True)
                fb_cmd = [x for x in cmd if x not in ("--keep-broken-res",)]
                fb_cmd.insert(2, "--no-res")
                fb_log = state.task_log_dir / f"decode_{unit_id}_{safe_slug(job.display_name)}_nores.log"
                rc = runner.run_streamed(
                    fb_cmd, fb_log, on_line=ui.push_stream, on_tick=ui.render, inject_java_xmx=True
                )
                if runner.interrupted:
                    break
                if rc == 0 and job.decode_dir.is_dir():
                    res_fallback_used = True
                    # Ensure readable AndroidManifest.xml via pure-Python AXML decoder
                    m_out = job.decode_dir / "AndroidManifest.xml"
                    try:
                        if m_out.is_file():
                            m_out.write_text(decode_axml_bytes(m_out.read_bytes()), encoding="utf-8")
                        elif zipfile.is_zipfile(job.apk_path):
                            with zipfile.ZipFile(job.apk_path, "r") as zf:
                                if "AndroidManifest.xml" in zf.namelist():
                                    m_out.write_text(decode_axml_bytes(zf.read("AndroidManifest.xml")), encoding="utf-8")
                    except Exception:
                        pass
                    state.record_error(
                        self.name, job.display_name,
                        "Apktool resources failed; recovered smali/assets/lib/manifest via --no-res fallback",
                        exit_code=0, log_file=str(task_log),
                    )

            processed += 1
            manifest_p = job.decode_dir / "AndroidManifest.xml"
            yml_p = job.decode_dir / "apktool.yml"

            unit = existing_unit or ArtifactUnit(
                unit_id=unit_id,
                role=job.role,
                name=job.display_name,
                depth=job.depth,
                sha256=apk_hash,
                source_path=str(job.apk_path),
            )
            unit.decode_dir = str(job.decode_dir) if job.decode_dir.is_dir() else ""
            unit.manifest_xml = str(manifest_p) if manifest_p.is_file() else ""
            unit.apktool_yml = str(yml_p) if yml_p.is_file() else ""

            if rc == 0 and job.decode_dir.is_dir():
                complete_marker.touch()
                succeeded += 1
                ui.inc_stat("success")
                unit.phase_status["decode"] = "PARTIAL_NORES" if res_fallback_used else "SUCCESS"
                ui.push_event("OK", f"Decoded [{unit_id}] {job.display_name}")

                do_inv = (not skip_inv) and (not inv_marker.exists())
                ui.set_active(step="INVENTORY & SCAN")
                f_cnt, b_tot, emb = self._index_and_discover(
                    unit_id, job.decode_dir, file_inv, out, ext_counter,
                    job.depth, job.rel_label, do_inv=do_inv, do_embedded=(not skip_embedded), ui=ui,
                )
                if do_inv:
                    inv_marker.touch()

                unit.metrics["files_count"] = f_cnt
                unit.metrics["bytes_total"] = b_tot
                ui.inc_stat("files_indexed", f_cnt)
                ui.inc_stat("bytes_indexed", b_tot)

                with apk_inv.open("a", encoding="utf-8") as f:
                    f.write(
                        f"{unit_id}\t{job.role}\t{job.display_name}\t{job.depth}\t"
                        f"{apk_hash}\tSUCCESS\t{job.apk_path}\t{job.decode_dir}\n"
                    )

                if emb:
                    queue.extend(emb)
                    ui.inc_stat("total", len(emb))
                    ui.push_event("FOUND", f"Queued {len(emb)} embedded APK(s)")
            else:
                failed += 1
                ui.inc_stat("failed")
                unit.phase_status["decode"] = "FAILED"
                state.record_error(self.name, job.display_name, f"Apktool exited with {rc}", exit_code=rc, log_file=str(task_log))
                ui.push_event("FAIL", f"Apktool exit {rc}: {job.display_name}")
                with apk_inv.open("a", encoding="utf-8") as f:
                    f.write(
                        f"{unit_id}\t{job.role}\t{job.display_name}\t{job.depth}\t"
                        f"{apk_hash}\tFAILED\t{job.apk_path}\t{job.decode_dir}\n"
                    )

            state.upsert_unit(unit)
            existing_by_hash[apk_hash] = unit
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
            "duplicates": duplicates,
            "skipped": skipped,
            "files_indexed": ui.stats["files_indexed"],
            "bytes_indexed": ui.stats["bytes_indexed"],
            "top_extensions": dict(ext_counter.most_common(20)),
        }
        state.set_phase_summary(self.name, summary)
        state.log(self.name, f"Finished decode phase: {status}")
        return PhaseResult(
            name=self.name,
            status=status,
            duration_sec=dur,
            processed=processed,
            succeeded=succeeded + resumed,
            failed=failed,
            skipped=skipped + duplicates,
            details=summary,
        )
