import json
import os
import platform
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


SEQ_DIR_RE = re.compile(r"^(\d+)_")


def is_windows() -> bool:
    return os.name == "nt"


def is_termux() -> bool:
    return "com.termux" in os.environ.get("PREFIX", "") or Path("/data/data/com.termux").is_dir()


def enable_windows_vt100() -> None:
    if not is_windows():
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


def get_config_dir() -> Path:
    if is_windows():
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "dexsect"
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "dexsect"


def get_data_dir() -> Path:
    if is_windows():
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "dexsect"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "dexsect"


def detect_os_family() -> str:
    if is_termux():
        return "termux"
    if is_windows():
        return "windows"
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    return "linux"


class RunsRegistry:
    """Global XDG/AppData workspace index so shortcuts (01, latest) work from any directory."""

    def __init__(self, index_file: Optional[Path] = None) -> None:
        self.index_file = index_file or (get_data_dir() / "runs_index.json")

    def _load(self) -> List[Dict[str, Any]]:
        if not self.index_file.is_file():
            return []
        try:
            data = json.loads(self.index_file.read_text(encoding="utf-8", errors="replace"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save(self, entries: List[Dict[str, Any]]) -> None:
        self.index_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.index_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(entries, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.index_file)

    def register(
        self,
        ws_path: Path,
        target_input: str = "",
        package: str = "",
        version: str = "",
        status: str = "ACTIVE",
    ) -> None:
        resolved = str(ws_path.resolve())
        m = SEQ_DIR_RE.match(ws_path.name)
        seq = int(m.group(1)) if m else None
        raw_entries = self._load()
        prev = next((e for e in raw_entries if e.get("path") == resolved), {})
        entries = [e for e in raw_entries if e.get("path") != resolved]
        entries.append({
            "seq": seq,
            "name": ws_path.name,
            "path": resolved,
            "target": target_input or prev.get("target", ""),
            "package": package or prev.get("package", ""),
            "version": version or prev.get("version", ""),
            "status": status,
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "ts": time.time(),
        })
        # Keep most recent 200 runs
        self._save(entries[-200:])

    def list_runs(self, runs_root: Optional[Path] = None) -> List[Dict[str, Any]]:
        by_path: Dict[str, Dict[str, Any]] = {}
        for e in self._load():
            p = Path(e.get("path", ""))
            if p.is_dir() and (p / "workspace.json").is_file():
                by_path[str(p.resolve())] = e

        if runs_root and runs_root.is_dir():
            for d in sorted(runs_root.iterdir()):
                ws_json = d / "workspace.json"
                if d.is_dir() and ws_json.is_file():
                    rp = str(d.resolve())
                    if rp not in by_path:
                        m = SEQ_DIR_RE.match(d.name)
                        try:
                            mtime = ws_json.stat().st_mtime
                        except OSError:
                            mtime = d.stat().st_mtime
                        by_path[rp] = {
                            "seq": int(m.group(1)) if m else None,
                            "name": d.name,
                            "path": rp,
                            "target": "",
                            "package": "",
                            "version": "",
                            "status": "INDEXED",
                            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mtime)),
                            "ts": mtime,
                        }
        return sorted(by_path.values(), key=lambda x: x.get("ts", 0), reverse=True)

    def resolve_shortcut(self, raw_target: str, runs_root: Optional[Path] = None) -> Optional[Path]:
        if runs_root and runs_root.is_dir():
            local_dirs = [
                d for d in runs_root.iterdir()
                if d.is_dir() and (d / "workspace.json").is_file()
            ]
            if local_dirs:
                if raw_target.lower() == "latest":
                    def _ws_mtime(d: Path) -> float:
                        try:
                            return (d / "workspace.json").stat().st_mtime
                        except OSError:
                            return d.stat().st_mtime
                    return max(local_dirs, key=_ws_mtime).resolve()
                if raw_target.isdigit():
                    prefix = f"{int(raw_target):02d}_"
                    matches = sorted(d for d in local_dirs if d.name.startswith(prefix))
                    if matches:
                        return matches[-1].resolve()

        runs = self.list_runs(runs_root)
        if not runs:
            return None
        if raw_target.lower() == "latest":
            return Path(runs[0]["path"]).resolve()
        if raw_target.isdigit():
            want = int(raw_target)
            for r in runs:
                if r.get("seq") == want:
                    return Path(r["path"]).resolve()
            prefix = f"{want:02d}_"
            for r in runs:
                if str(r.get("name", "")).startswith(prefix):
                    return Path(r["path"]).resolve()
        return None
