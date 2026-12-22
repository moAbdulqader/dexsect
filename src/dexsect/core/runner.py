import os
import re
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .platform_utils import is_windows
from .utils import normalize_java_xmx


XMX_TOKEN_RE = re.compile(r"(?:^|\s)-Xmx\S+")


class CommandRunner:
    def __init__(self, java_xmx: Optional[str] = None, timeout_sec: int = 1800) -> None:
        self.java_xmx = normalize_java_xmx(java_xmx)
        self.timeout_sec = max(1, int(timeout_sec)) if timeout_sec else 0
        self._proc_lock = threading.Lock()
        self._active_proc: Optional[subprocess.Popen] = None
        self._prev_handlers: Dict[int, Any] = {}
        self.interrupted = False
        self.timed_out = False

    def install_signal_handlers(self, on_interrupt: Optional[Callable[[int], None]] = None) -> None:
        if threading.current_thread() is not threading.main_thread():
            return

        def handler(signum, frame):
            self.interrupted = True
            if on_interrupt:
                on_interrupt(signum)
            self.terminate_active()

        if signal.SIGINT not in self._prev_handlers:
            self._prev_handlers[signal.SIGINT] = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, handler)
        if hasattr(signal, "SIGTERM"):
            if signal.SIGTERM not in self._prev_handlers:
                self._prev_handlers[signal.SIGTERM] = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGTERM, handler)

    def restore_signal_handlers(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            return
        for sig, prev in list(self._prev_handlers.items()):
            try:
                signal.signal(sig, prev)
            except Exception:
                pass
        self._prev_handlers.clear()

    def terminate_active(self, force: bool = False) -> None:
        with self._proc_lock:
            proc = self._active_proc
            if proc and proc.poll() is None:
                if is_windows():
                    try:
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=5,
                        )
                    except Exception:
                        try:
                            proc.kill() if force else proc.terminate()
                        except Exception:
                            pass
                else:
                    sig = signal.SIGKILL if (force and hasattr(signal, "SIGKILL")) else signal.SIGTERM
                    try:
                        os.killpg(os.getpgid(proc.pid), sig)
                    except Exception:
                        try:
                            proc.kill() if force else proc.terminate()
                        except Exception:
                            pass

    def run_streamed(
        self,
        cmd: List[str],
        log_file: Path,
        on_line: Optional[Callable[[str], None]] = None,
        on_tick: Optional[Callable[[], None]] = None,
        cwd: Optional[Path] = None,
        inject_java_xmx: bool = False,
    ) -> int:
        if self.interrupted:
            return -1

        env = os.environ.copy()
        if inject_java_xmx and self.java_xmx:
            xmx_clean = normalize_java_xmx(self.java_xmx)
            if xmx_clean:
                existing = XMX_TOKEN_RE.sub("", env.get("JAVA_OPTS", "")).strip()
                env["JAVA_OPTS"] = f"{existing} -Xmx{xmx_clean}".strip()
                j_existing = XMX_TOKEN_RE.sub("", env.get("JADX_OPTS", "")).strip()
                env["JADX_OPTS"] = f"{j_existing} -Xmx{xmx_clean}".strip()

        self.timed_out = False
        popen_kwargs: dict = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "errors": "replace",
            "bufsize": 1,
            "cwd": str(cwd) if cwd else None,
            "env": env,
        }
        if is_windows():
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True

        log_file.parent.mkdir(parents=True, exist_ok=True)
        lf = log_file.open("w", encoding="utf-8", errors="replace")
        log_lock = threading.Lock()
        log_closed = False

        def _write_log(txt: str, force_flush: bool = False) -> None:
            with log_lock:
                if log_closed:
                    return
                lf.write(txt)
                if force_flush:
                    lf.flush()

        proc = None
        t = None
        try:
            _write_log(f"COMMAND: {' '.join(cmd)}\n")
            if inject_java_xmx and self.java_xmx:
                _write_log(f"JAVA_OPTS: {env.get('JAVA_OPTS', '')}\n")
            _write_log("-" * 60 + "\n", force_flush=True)

            proc = subprocess.Popen(cmd, **popen_kwargs)
            interrupted_early = False
            with self._proc_lock:
                self._active_proc = proc
                if self.interrupted:
                    interrupted_early = True
            if interrupted_early:
                self.terminate_active(force=True)

            def reader():
                assert proc is not None and proc.stdout is not None
                lines_since_flush = 0
                last_flush = time.monotonic()
                for raw in proc.stdout:
                    line = raw.rstrip("\r\n")
                    lines_since_flush += 1
                    now_m = time.monotonic()
                    do_flush = (lines_since_flush >= 50) or (now_m - last_flush >= 0.5)
                    if do_flush:
                        lines_since_flush = 0
                        last_flush = now_m
                    _write_log(line + "\n", force_flush=do_flush)
                    if on_line:
                        try:
                            on_line(line)
                        except Exception:
                            pass

            t = threading.Thread(target=reader, daemon=True)
            t.start()
            start_mono = time.monotonic()

            while proc.poll() is None:
                if self.interrupted:
                    self.terminate_active(force=False)
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        self.terminate_active(force=True)
                    break
                if self.timeout_sec > 0 and (time.monotonic() - start_mono) > self.timeout_sec:
                    self.timed_out = True
                    _write_log(f"\n[DEXSECT TIMEOUT] Process exceeded {self.timeout_sec}s limit; terminating.\n", force_flush=True)
                    self.terminate_active(force=False)
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        self.terminate_active(force=True)
                        try:
                            proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            pass
                    break
                if on_tick:
                    try:
                        on_tick()
                    except Exception:
                        pass
                time.sleep(0.25)

            t.join(timeout=2.0)
            return proc.returncode if proc.returncode is not None else (-9 if self.timed_out else -1)
        finally:
            with log_lock:
                log_closed = True
                try:
                    lf.flush()
                    lf.close()
                except Exception:
                    pass
            with self._proc_lock:
                self._active_proc = None
