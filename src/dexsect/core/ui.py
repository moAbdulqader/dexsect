import atexit
import os
import re
import shutil
import sys
import threading
import time
import unicodedata
import weakref
from collections import deque
from typing import Deque, Dict, List, Optional

from .platform_utils import enable_windows_vt100
from .theme import BrandColors
from .utils import format_bytes, format_duration


ANSI_RE = re.compile(r"(\033\[[0-9;]*m)")

Colors = BrandColors


def _char_display_width(ch: str) -> int:
    if not ch:
        return 0
    if unicodedata.combining(ch) or unicodedata.category(ch) in ("Cf", "Mn", "Me"):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def visible_len(text: str) -> int:
    return sum(_char_display_width(ch) for ch in ANSI_RE.sub("", text))


def ansi_clip(text: str, max_visible: int) -> str:
    if max_visible <= 0:
        return ""
    tokens = ANSI_RE.split(text)
    total_vis = sum(_char_display_width(ch) for idx, tok in enumerate(tokens) if idx % 2 == 0 for ch in tok)
    if total_vis <= max_visible:
        return text

    target = max(0, max_visible - 3)
    out = []
    vis = 0
    truncated = False
    has_ansi = False

    for idx, tok in enumerate(tokens):
        if idx % 2 == 1:
            out.append(tok)
            has_ansi = True
            continue
        if vis >= target:
            truncated = True
            continue
        buf: List[str] = []
        for ch in tok:
            cw = _char_display_width(ch)
            if vis + cw > target:
                truncated = True
                break
            buf.append(ch)
            vis += cw
        out.append("".join(buf))

    if truncated and max_visible >= 3:
        out.append("...")
    if has_ansi:
        out.append("\033[0m")
    return "".join(out)


def _atexit_stop(ref: "weakref.ref[TerminalDashboard]") -> None:
    inst = ref()
    if inst is not None:
        inst.stop()


class TerminalDashboard:
    SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    ASCII_SPINNER = ["|", "/", "-", "\\"]

    def __init__(self, version: str, quiet: bool = False, no_color: bool = False) -> None:
        enable_windows_vt100()
        self.version = version
        self.quiet = quiet
        self.is_tty = (not quiet) and sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        self.c = BrandColors(enabled=self.is_tty and not no_color)
        self.lock = threading.RLock()
        self.started = False
        self.pipeline_start = time.time()
        self.phase_start = time.time()
        self.task_start = time.time()
        self.spin_idx = 0
        self._last_render_ts = 0.0
        self._stop_event = threading.Event()
        self._ticker_thread: Optional[threading.Thread] = None

        self.stage_order: List[str] = []
        self.stage_states: Dict[str, Dict[str, str]] = {}
        self.current_stage_key: str = ""

        self.meta: Dict[str, str] = {
            "phase_idx": "1/1",
            "phase_name": "INIT",
            "engine": "-",
            "input": "-",
            "type": "-",
            "output": "-",
            "jobs": "2",
            "metric_label": "Files",
        }
        self.stats: Dict[str, int] = {
            "total": 0,
            "done": 0,
            "success": 0,
            "failed": 0,
            "resumed": 0,
            "duplicates": 0,
            "skipped": 0,
            "files_indexed": 0,
            "bytes_indexed": 0,
        }
        self.active: Dict[str, str] = {
            "id": "-",
            "name": "Initializing...",
            "role": "-",
            "depth": "0",
            "hash": "-",
            "step": "IDLE",
        }
        self.stream_lines: Deque[str] = deque(maxlen=8)
        self.events: Deque[str] = deque(maxlen=6)
        self._atexit_cb = lambda ref=weakref.ref(self): _atexit_stop(ref)
        atexit.register(self._atexit_cb)

    def _ticker_loop(self) -> None:
        while not self._stop_event.wait(0.25):
            if self.started and self.is_tty:
                self.render(force=True)

    def start(self) -> None:
        if self.started or self.quiet:
            return
        self.pipeline_start = time.time()
        self.started = True
        self._stop_event.clear()
        if self.is_tty:
            sys.stdout.write("\033[?1049h\033[?25l\033[2J\033[H")
            sys.stdout.flush()
            self._ticker_thread = threading.Thread(target=self._ticker_loop, daemon=True)
            self._ticker_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._ticker_thread and threading.current_thread() is not self._ticker_thread:
            self._ticker_thread.join(timeout=0.5)
        self._ticker_thread = None
        if self.is_tty and self.started:
            try:
                sys.stdout.write("\033[?25h\033[?1049l")
                sys.stdout.flush()
            except Exception:
                pass
        self.started = False
        try:
            atexit.unregister(self._atexit_cb)
        except Exception:
            pass

    def set_pipeline_stages(self, stages: List[str]) -> None:
        with self.lock:
            self.stage_order = list(stages)
            for s in stages:
                self.stage_states.setdefault(s, {"status": "PENDING", "elapsed": ""})

    def finish_stage(self, stage_key: str, status: str, duration_sec: float) -> None:
        with self.lock:
            self.stage_states[stage_key] = {
                "status": status.upper(),
                "elapsed": f"{int(duration_sec)}s" if duration_sec >= 1 else "<1s",
            }
        self.render(force=True)

    def begin_phase(
        self,
        phase_idx: str,
        phase_name: str,
        engine: str,
        metric_label: str = "Files",
        stage_key: Optional[str] = None,
    ) -> None:
        with self.lock:
            self.phase_start = time.time()
            self.task_start = time.time()
            self.meta["phase_idx"] = phase_idx
            self.meta["phase_name"] = phase_name
            self.meta["engine"] = engine
            self.meta["metric_label"] = metric_label

            inferred = (stage_key or phase_name.split()[0]).lower()
            for known in self.stage_order:
                if known == inferred or known in phase_name.lower():
                    inferred = known
                    break
            self.current_stage_key = inferred
            if not self.stage_order:
                self.stage_order = [inferred]
            elif inferred not in self.stage_order:
                self.stage_order.append(inferred)
            self.stage_states[inferred] = {"status": "RUNNING", "elapsed": ""}

            for k in self.stats:
                self.stats[k] = 0
            self.stream_lines.clear()

        if not self.is_tty and not self.quiet:
            print(f"\n=== [{phase_idx}] {phase_name} ===", flush=True)
        else:
            self.render(force=True)

    def set_meta(self, **kwargs: str) -> None:
        with self.lock:
            self.meta.update(kwargs)

    def set_active(self, **kwargs: str) -> None:
        with self.lock:
            self.active.update(kwargs)

    def reset_task_timer(self) -> None:
        with self.lock:
            self.task_start = time.time()
            self.stream_lines.clear()

    def update_stats(self, **kwargs: int) -> None:
        with self.lock:
            self.stats.update(kwargs)

    def inc_stat(self, key: str, amount: int = 1) -> None:
        with self.lock:
            self.stats[key] = self.stats.get(key, 0) + amount

    def push_stream(self, line: str) -> None:
        clean = line.replace("\r", "").strip()
        if not clean:
            return
        with self.lock:
            self.stream_lines.append(clean)
        if not self.is_tty and not self.quiet:
            print(f"  > {clean}", flush=True)

    def push_event(self, level: str, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        with self.lock:
            self.events.append(f"[{ts}] [{level}] {msg}")
        if not self.is_tty and not self.quiet:
            print(f"[{ts}] [{level}] {msg}", flush=True)

    def _compute_eta(self, now: float) -> str:
        work = self.stats["success"] + self.stats["failed"]
        rem = max(0, self.stats["total"] - self.stats["done"])
        if rem == 0:
            return "00:00:00"
        if work <= 0:
            return "--:--:--"
        avg = (now - self.phase_start) / work
        return "~" + format_duration(avg * rem)

    def _format_stage_item(self, s: str, spin: str) -> str:
        c = self.c
        st = self.stage_states.get(s, {}).get("status", "PENDING")
        el = self.stage_states.get(s, {}).get("elapsed", "")
        if st == "RUNNING":
            return f"{c.ORANGE}{c.BOLD}{spin} {s}{c.RESET}"
        if st in ("COMPLETED", "SUCCESS"):
            tag = f" ({el})" if el else ""
            return f"{c.OK}✓ {s}{tag}{c.RESET}"
        if st in ("FAILED", "INTERRUPTED"):
            return f"{c.ERR}✗ {s}{c.RESET}"
        if st == "SKIPPED":
            return f"{c.MUTED}⊘ {s}{c.RESET}"
        return f"{c.MUTED}○ {s}{c.RESET}"

    def _build_header_box(self, box_w: int, use_utf8: bool) -> List[str]:
        c = self.c
        inner_w = max(20, box_w - 4)
        tl, tr, bl, br, hz, vt = ("╭", "╮", "╰", "╯", "─", "│") if use_utf8 else ("+", "+", "+", "+", "-", "|")

        title_vis = f" ◆ DexSect v{self.version} "
        title_colored = f" {c.CRIMSON}◆ {c.ORANGE}{c.BOLD}Dex{c.CREAM}{c.BOLD}Sect{c.RESET} {c.MUTED}v{self.version}{c.RESET} "
        rem_hz = max(1, (box_w - 2) - len(title_vis) - 1)
        top_line = f"{c.CRIMSON}{tl}{hz}{c.RESET}{title_colored}{c.CRIMSON}{hz * rem_hz}{tr}{c.RESET}"

        ws_name = os.path.basename(self.meta["output"].rstrip("/\\")) or self.meta["output"]
        row1_raw = ansi_clip(
            f"{c.MUTED}Target   :{c.RESET} {c.CREAM}{self.meta['input']}{c.RESET} {c.MUTED}({self.meta['type']}){c.RESET}",
            inner_w,
        )
        row2_raw = ansi_clip(
            f"{c.MUTED}Workspace:{c.RESET} {c.CREAM}{ws_name}{c.RESET}",
            inner_w,
        )

        pad1 = " " * max(0, inner_w - visible_len(row1_raw))
        pad2 = " " * max(0, inner_w - visible_len(row2_raw))

        mid1 = f"{c.CRIMSON}{vt}{c.RESET} {row1_raw}{pad1} {c.CRIMSON}{vt}{c.RESET}"
        mid2 = f"{c.CRIMSON}{vt}{c.RESET} {row2_raw}{pad2} {c.CRIMSON}{vt}{c.RESET}"
        bot_line = f"{c.CRIMSON}{bl}{hz * (box_w - 2)}{br}{c.RESET}"
        return [top_line, mid1, mid2, bot_line]

    def _render_stage_grid(self, max_w: int, spin: str) -> List[str]:
        c = self.c
        items = [self._format_stage_item(s, spin) for s in self.stage_order]
        if max_w >= 88:
            flow = f"  {c.CRIMSON}›{c.RESET}  ".join(items)
            return [f"  {c.MUTED}{'Pipeline':<10}{c.RESET}{flow}"]

        cols_per_row = 3 if max_w >= 54 else 2
        col_w = max(14, (max_w - 14) // cols_per_row)
        rows: List[str] = []
        for start_i in range(0, len(items), cols_per_row):
            chunk = items[start_i : start_i + cols_per_row]
            padded = []
            for idx, it in enumerate(chunk):
                if idx < len(chunk) - 1:
                    pad = " " * max(2, col_w - visible_len(it))
                    padded.append(it + pad)
                else:
                    padded.append(it)
            prefix = f"  {c.MUTED}{'Pipeline':<10}{c.RESET}" if start_i == 0 else " " * 12
            rows.append(prefix + "".join(padded))
        return rows

    def render(self, force: bool = False) -> None:
        if not self.is_tty or self.quiet:
            return
        with self.lock:
            now_mono = time.monotonic()
            if not force and (now_mono - self._last_render_ts) < 0.12:
                return
            self._last_render_ts = now_mono

            term = shutil.get_terminal_size((80, 24))
            cols = max(40, term.columns)
            rows = max(16, term.lines)
            max_w = cols - 1
            now = time.time()
            c = self.c

            use_utf8 = bool(sys.stdout.encoding and "utf" in sys.stdout.encoding.lower())
            spin = (self.SPINNER_FRAMES if use_utf8 else self.ASCII_SPINNER)[self.spin_idx % (10 if use_utf8 else 4)]
            self.spin_idx += 1

            box_w = min(max_w, 72)
            lines = self._build_header_box(box_w, use_utf8)

            if rows >= 22:
                lines.append("")
            lines.extend(self._render_stage_grid(max_w, spin))
            if rows >= 22:
                lines.append("")

            total = self.stats["total"]
            done = self.stats["done"]
            pct = int((done * 100) / total) if total > 0 else 0
            bar_w = max(10, min(26, max_w - 30))
            filled = int((pct / 100.0) * bar_w)
            bar_ch_on, bar_ch_off = ("█", "░") if use_utf8 else ("#", "-")
            bar = f"{c.ORANGE}{bar_ch_on * filled}{c.MUTED}{bar_ch_off * (bar_w - filled)}{c.RESET}"

            metric_lbl = self.meta.get("metric_label", "Files")
            metric_val = (
                f"{self.stats['files_indexed']:,} ({format_bytes(self.stats['bytes_indexed'])})"
                if self.stats.get("bytes_indexed", 0) > 0
                else f"{self.stats['files_indexed']:,}"
            )

            lines.extend([
                f"  {c.MUTED}{'Progress':<10}{c.RESET}[{bar}]  {c.ORANGE}{c.BOLD}{pct:3d}%{c.RESET} {c.MUTED}({done}/{total}){c.RESET}",
                f"  {c.MUTED}{'Timing':<10}{c.RESET}{c.CREAM}Elapsed {format_duration(now - self.pipeline_start)}{c.RESET}   {c.MUTED}ETA {self._compute_eta(now)}{c.RESET}",
                (
                    f"  {c.MUTED}{'Summary':<10}{c.RESET}"
                    f"{c.OK}✓ {self.stats['success']}{c.RESET}   "
                    f"{c.ERR}✗ {self.stats['failed']}{c.RESET}   "
                    f"{c.INFO}↻ {self.stats['resumed']}{c.RESET}   "
                    f"{c.MUTED}⊘ {self.stats['skipped'] + self.stats['duplicates']}   "
                    f"{metric_lbl}: {metric_val}{c.RESET}"
                ),
            ])

            if rows >= 22:
                lines.append("")

            lines.extend([
                f"  {c.MUTED}{'Active':<10}{c.RESET}{c.ORANGE}{spin} {c.CREAM}{c.BOLD}{self.active['name']}{c.RESET} {c.MUTED}({self.active['role']}){c.RESET}",
                f"            {c.MUTED}{self.active['step']}  ·  {format_duration(now - self.task_start)}{c.RESET}",
            ])

            if rows >= 22:
                lines.append("")

            avail = max(2, (rows - 1) - (len(lines) + 2))
            stream_slots = max(1, min(5, (avail * 2) // 3))
            event_slots = max(1, min(3, avail - stream_slots))

            lines.append(f"  {c.ORANGE}{c.BOLD}Live Output{c.RESET}")
            recent_stream = list(self.stream_lines)[-stream_slots:]
            for i in range(stream_slots):
                lines.append(f"  {c.MUTED}› {recent_stream[i] if i < len(recent_stream) else ''}{c.RESET}")

            lines.append(f"  {c.CRIMSON}{c.BOLD}Events{c.RESET}")
            recent_events = list(self.events)[-event_slots:]
            for i in range(event_slots):
                if i < len(recent_events):
                    ev = recent_events[i]
                    col = c.ERR if ("[FAIL]" in ev or "[ERR]" in ev) else (
                        c.OK if "[OK]" in ev else (c.ORANGE if ("[FOUND]" in ev or "[WARN]" in ev) else c.CREAM)
                    )
                    lines.append(f"  {col}{ev}{c.RESET}")
                else:
                    lines.append("")

            buf = ["\033[H"]
            for line in lines[: rows - 1]:
                buf.append(f"{ansi_clip(line, max_w)}\033[K\n")
            buf.append("\033[J")
            try:
                sys.stdout.write("".join(buf))
                sys.stdout.flush()
            except Exception:
                pass
