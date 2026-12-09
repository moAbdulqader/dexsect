import os
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable, List, Optional

from .platform_utils import is_windows


class CommandRunner:
    def __init__(self, java_xmx: Optional[str] = None, timeout_sec: int = 1800) -> None:
        self.java_xmx = java_xmx
        self.timeout_sec = max(30, int(timeout_sec)) if timeout_sec else 0
        self._proc_lock = threading.Lock()
        self._active_proc: Optional[subprocess.Popen] = None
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

        signal.signal(signal.SIGINT, handler)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, handler)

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
        env = os.environ.copy()
        if inject_java_xmx and self.java_xmx:
            existing = env.get("JAVA_OPTS", "")
            if "-Xmx" not in existing:
                env["JAVA_OPTS"] = f"{existing} -Xmx{self.java_xmx}".strip()
            j_existing = env.get("JADX_OPTS", "")
            if "-Xmx" not in j_existing:
                env["JADX_OPTS"] = f"{j_existing} -Xmx{self.java_xmx}".strip()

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
        with log_file.open("w", encoding="utf-8", errors="replace") as lf:
            lf.write(f"COMMAND: {' '.join(cmd)}\n")
            if inject_java_xmx and self.java_xmx:
                lf.write(f"JAVA_OPTS: {env.get('JAVA_OPTS', '')}\n")
            lf.write("-" * 60 + "\n")
            lf.flush()

            proc = subprocess.Popen(cmd, **popen_kwargs)
            with self._proc_lock:
                self._active_proc = proc

            def reader():
                assert proc.stdout is not None
                for raw in proc.stdout:
                    line = raw.rstrip("\r\n")
                    lf.write(line + "\n")
                    lf.flush()
                    if on_line:
                        on_line(line)

            t = threading.Thread(target=reader, daemon=True)
            t.start()
            start_mono = time.monotonic()

            while proc.poll() is None:
                if self.timeout_sec > 0 and (time.monotonic() - start_mono) > self.timeout_sec:
                    self.timed_out = True
                    lf.write(f"\n[DEXSECT TIMEOUT] Process exceeded {self.timeout_sec}s limit; terminating.\n")
                    lf.flush()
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
                    on_tick()
                time.sleep(0.25)

            t.join(timeout=2.0)
            rc = proc.returncode if proc.returncode is not None else (-9 if self.timed_out else -1)

        with self._proc_lock:
            self._active_proc = None
        return rc
