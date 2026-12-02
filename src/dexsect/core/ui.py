import os
import re
import shutil
import sys
import threading
import time
from collections import deque
from typing import Deque, Dict

import atexit
from .platform_utils import enable_windows_vt100
from .utils import format_bytes, format_duration


ANSI_RE = re.compile(r"(\033\[[0-9;]*m)")


class Colors:
    def __init__(self, enabled: bool = True) -> None:
        if enabled:
            self.RESET = "\033[0m"
            self.BOLD = "\033[1m"
            self.RED = "\033[91m"
            self.GREEN = "\033[92m"
            self.YELLOW = "\033[93m"
            self.BLUE = "\033[94m"
            self.MAGENTA = "\033[95m"
            self.CYAN = "\033[96m"
            self.WHITE = "\033[97m"
            self.GRAY = "\033[90m"
        else:
            for attr in ("RESET", "BOLD", "RED", "GREEN", "YELLOW", "BLUE", "MAGENTA", "CYAN", "WHITE", "GRAY"):
                setattr(self, attr, "")


def ansi_clip(text: str, max_visible: int) -> str:
    if max_visible <= 0:
        return ""
    tokens = ANSI_RE.split(text)
    total_vis = sum(len(t) for idx, t in enumerate(tokens) if idx % 2 == 0)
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
        take = target - vis
        if len(tok) <= take:
            out.append(tok)
            vis += len(tok)
        else:
            out.append(tok[:take])
            vis += take
            truncated = True

    if truncated and max_visible >= 3:
        out.append("...")
    if has_ansi:
        out.append("\033[0m")
    return "".join(out)


class TerminalDashboard:
    SPINNER_FRAMES = "|/-\\"

    def __init__(self, version: str, quiet: bool = False, no_color: bool = False) -> None:
        self.version = version
        self.quiet = quiet
        enable_windows_vt100()
        self.is_tty = (not quiet) and sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        atexit.register(self.stop)
        self.c = Colors(enabled=self.is_tty and not no_color)
        self.lock = threading.Lock()
        self.started = False
        self.pipeline_start = time.time()
        self.phase_start = time.time()
        self.task_start = time.time()
        self.spin_idx = 0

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

    def start(self) -> None:
        if self.started or self.quiet:
            return
        self.pipeline_start = time.time()
        self.started = True
        if self.is_tty:
            sys.stdout.write("\033[?1049h\033[?25l\033[2J\033[H")
            sys.stdout.flush()

    def stop(self) -> None:
        if self.is_tty and self.started:
            sys.stdout.write("\033[?25h\033[?1049l")
            sys.stdout.flush()
            self.started = False

    def begin_phase(self, phase_idx: str, phase_name: str, engine: str, metric_label: str = "Files") -> None:
        with self.lock:
            self.phase_start = time.time()
            self.task_start = time.time()
            self.meta["phase_idx"] = phase_idx
            self.meta["phase_name"] = phase_name
            self.meta["engine"] = engine
            self.meta["metric_label"] = metric_label
            for k in self.stats:
                self.stats[k] = 0
            self.stream_lines.clear()
        if not self.is_tty and not self.quiet:
            print(f"\n=== [{phase_idx}] {phase_name} ({engine}) ===", flush=True)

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
            return "Calculating..."
        avg = (now - self.phase_start) / work
        return "~" + format_duration(avg * rem)

    def render(self) -> None:
        if not self.is_tty or self.quiet:
            return
        with self.lock:
            term = shutil.get_terminal_size((80, 24))
            cols = max(40, term.columns)
            rows = max(16, term.lines)
            max_w = cols - 1
            now = time.time()
            c = self.c

            sep = "=" * min(max_w, 64)
            sub_sep = "-" * min(max_w, 64)

            total = self.stats["total"]
            done = self.stats["done"]
            pct = int((done * 100) / total) if total > 0 else 0
            bar_w = max(8, min(24, max_w - 28))
            filled = int((pct / 100.0) * bar_w)
            bar = "#" * filled + "-" * (bar_w - filled)
            spin = self.SPINNER_FRAMES[self.spin_idx % len(self.SPINNER_FRAMES)]
            self.spin_idx += 1

            metric_lbl = self.meta.get("metric_label", "Files")
            metric_val = f"{self.stats['files_indexed']} ({format_bytes(self.stats['bytes_indexed'])})" if self.stats.get("bytes_indexed", 0) > 0 else f"{self.stats['files_indexed']}"

            lines = [
                f"{c.CYAN}{c.BOLD}{sep}{c.RESET}",
                f"{c.CYAN}{c.BOLD} DEXSECT v{self.version} | Phase {self.meta['phase_idx']}: {self.meta['phase_name']}{c.RESET}",
                f"{c.CYAN}{c.BOLD}{sep}{c.RESET}",
                f"{c.GRAY}Target:{c.RESET} {self.meta['input']} ({self.meta['type']})",
                f"{c.GRAY}Work  :{c.RESET} {self.meta['output']}",
                f"{c.GRAY}Engine:{c.RESET} {self.meta['engine']} | Jobs: {self.meta['jobs']}",
                f"{c.GRAY}{sub_sep}{c.RESET}",
                f"{c.BOLD}Tasks :{c.RESET} {c.CYAN}[{bar}]{c.RESET} {pct:3d}% ({done}/{total})",
                f"{c.GRAY}Time  :{c.RESET} Total {format_duration(now - self.pipeline_start)} | Phase {format_duration(now - self.phase_start)} | ETA {self._compute_eta(now)}",
                (
                    f"{c.GREEN}OK:{self.stats['success']}{c.RESET}  "
                    f"{c.RED}FAIL:{self.stats['failed']}{c.RESET}  "
                    f"{c.BLUE}RES:{self.stats['resumed']}{c.RESET}  "
                    f"{c.YELLOW}DUP:{self.stats['duplicates']}{c.RESET}  "
                    f"{c.GRAY}SKIP:{self.stats['skipped']}{c.RESET}"
                ),
                f"{c.MAGENTA}{metric_lbl:<6}:{c.RESET} {metric_val}",
                f"{c.GRAY}{sub_sep}{c.RESET}",
                (
                    f"{c.YELLOW}{spin} [{self.active['id']}]{c.RESET} "
                    f"{c.BOLD}{self.active['name']}{c.RESET} "
                    f"({self.active['role']} D:{self.active['depth']})"
                ),
                f"{c.GRAY}Step  :{c.RESET} {c.WHITE}{self.active['step']}{c.RESET} | {format_duration(now - self.task_start)} | {self.active['hash'][:10]}",
                f"{c.GRAY}{sub_sep}{c.RESET}",
            ]

            avail = max(2, (rows - 1) - (len(lines) + 2))
            stream_slots = max(1, min(6, (avail * 2) // 3))
            event_slots = max(1, min(4, avail - stream_slots))

            lines.append(f"{c.CYAN}Live Output:{c.RESET}")
            recent_stream = list(self.stream_lines)[-stream_slots:]
            for i in range(stream_slots):
                lines.append(f" {c.GRAY}> {recent_stream[i] if i < len(recent_stream) else ''}{c.RESET}")

            lines.append(f"{c.CYAN}Events:{c.RESET}")
            recent_events = list(self.events)[-event_slots:]
            for i in range(event_slots):
                if i < len(recent_events):
                    ev = recent_events[i]
                    col = c.RED if ("[FAIL]" in ev or "[ERR]" in ev) else (
                        c.GREEN if "[OK]" in ev else (c.YELLOW if ("[FOUND]" in ev or "[WARN]" in ev) else c.WHITE)
                    )
                    lines.append(f" {col}{ev}{c.RESET}")
                else:
                    lines.append("")

            buf = ["\033[H"]
            for line in lines[: rows - 1]:
                buf.append(f"{ansi_clip(line, max_w)}\033[K\n")
            buf.append("\033[J")
            sys.stdout.write("".join(buf))
            sys.stdout.flush()
