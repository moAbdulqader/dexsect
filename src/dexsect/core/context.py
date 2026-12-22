import json
import os
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .. import __version__
from .config import RunConfig
from .ui import TerminalDashboard


@dataclass
class ErrorRecord:
    phase: str
    target: str
    message: str
    exit_code: Optional[int] = None
    log_file: str = ""
    timestamp: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))


@dataclass
class ArtifactUnit:
    unit_id: str
    role: str              # MAIN, SPLIT, EMBEDDED, STANDALONE
    name: str
    depth: int
    sha256: str
    source_path: str
    decode_dir: str = ""
    manifest_xml: str = ""
    apktool_yml: str = ""
    java_dir: str = ""
    frameworks_dir: str = ""
    native_dir: str = ""
    abis: List[str] = field(default_factory=list)
    frameworks: List[str] = field(default_factory=list)
    primary_stack: str = ""
    packer_hints: List[str] = field(default_factory=list)
    custom_so_paths: List[str] = field(default_factory=list)
    framework_so_paths: List[str] = field(default_factory=list)
    framework_plan: List[Dict[str, Any]] = field(default_factory=list)
    phase_status: Dict[str, str] = field(default_factory=dict)
    metrics: Dict[str, Any] = field(default_factory=dict)


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(tmp_name, target)
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise


class WorkspaceState:
    SCHEMA_VERSION = "3.0"

    def __init__(self, root: Path, target_input: str = "", input_kind: str = "") -> None:
        self.root = root
        self.state_file = root / "workspace.json"
        self.log_dir = root / "07_Logs"
        self.task_log_dir = self.log_dir / "tasks"
        self.inv_dir = root / "08_Inventory"
        self.report_dir = root / "09_Reports"

        self.session_log = self.log_dir / "session.log"
        self.error_log = self.log_dir / "errors.log"
        self.errors_json = self.log_dir / "errors.json"
        self._lock = threading.RLock()

        self.data: Dict[str, Any] = {
            "schema_version": self.SCHEMA_VERSION,
            "dexsect_version": __version__,
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "workspace_root": str(root),
            "target_input": target_input,
            "input_kind": input_kind,
            "phases": {},
            "units": {},          # keyed by unit_id
            "hash_index": {},     # sha256 -> unit_id
            "errors": [],
            "extensions": {},     # Reserved namespace for inspect/report plugins
        }

    def init_dirs(self) -> None:
        for d in (self.root, self.log_dir, self.task_log_dir, self.inv_dir, self.report_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.session_log.touch(exist_ok=True)
        self.error_log.touch(exist_ok=True)

    def load(self) -> bool:
        if not self.state_file.is_file():
            return False
        try:
            loaded = json.loads(self.state_file.read_text(encoding="utf-8", errors="replace"))
            if isinstance(loaded, dict):
                with self._lock:
                    prev_ver = loaded.get("dexsect_version")
                    self.data.update(loaded)
                    if prev_ver and prev_ver != __version__:
                        self.data["previous_dexsect_version"] = prev_ver
                    self.data["dexsect_version"] = __version__
                    self.data["schema_version"] = self.SCHEMA_VERSION
                    for dict_key in ("phases", "units", "hash_index", "extensions"):
                        if not isinstance(self.data.get(dict_key), dict):
                            self.data[dict_key] = {}
                    if not isinstance(self.data.get("errors"), list):
                        self.data["errors"] = []
                return True
        except Exception:
            return False
        return False

    def save(self) -> None:
        with self._lock:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            self.data["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            _atomic_write_text(
                self.state_file,
                json.dumps(self.data, indent=2, ensure_ascii=False),
            )
            _atomic_write_text(
                self.errors_json,
                json.dumps(self.data.get("errors", []), indent=2, ensure_ascii=False),
            )

    def log(self, phase: str, msg: str) -> None:
        with self._lock:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            ts = time.strftime("%Y-%m-%d %H:%M:%S")
            with self.session_log.open("a", encoding="utf-8") as f:
                f.write(f"[{ts}] [{phase}] {msg}\n")

    def record_error(
        self, phase: str, target: str, message: str, exit_code: Optional[int] = None, log_file: str = ""
    ) -> None:
        with self._lock:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            rec = ErrorRecord(
                phase=phase,
                target=target,
                message=message,
                exit_code=exit_code,
                log_file=log_file,
            )
            self.data["errors"].append(asdict(rec))
            with self.error_log.open("a", encoding="utf-8") as f:
                f.write(f"[{rec.timestamp}] [{phase}] target={target} rc={exit_code} | {message} | log={log_file}\n")
            self.log(phase, f"ERROR: {target} -> {message}")

    def set_phase_summary(self, phase_name: str, summary: Dict[str, Any]) -> None:
        with self._lock:
            self.data["phases"][phase_name] = summary
            self.save()

    def upsert_unit(self, unit: ArtifactUnit) -> None:
        with self._lock:
            self.data["units"][unit.unit_id] = asdict(unit)
            if unit.sha256:
                self.data["hash_index"][unit.sha256] = unit.unit_id

    def get_units(self) -> List[ArtifactUnit]:
        with self._lock:
            out: List[ArtifactUnit] = []
            valid_fields = set(ArtifactUnit.__dataclass_fields__.keys())
            for uid in sorted(self.data.get("units", {}).keys()):
                raw = self.data["units"][uid]
                if not isinstance(raw, dict):
                    continue
                filtered = {k: v for k, v in raw.items() if k in valid_fields}
                out.append(ArtifactUnit(**filtered))
            return out

    def next_unit_id(self) -> str:
        with self._lock:
            existing = self.data.get("units", {})
            if not existing:
                return "0001"
            nums = [int(k) for k in existing.keys() if k.isdigit()]
            return f"{(max(nums) + 1) if nums else 1:04d}"


class PluginRegistry:
    """Extensible registry for unpack phases and inspect/report/analysis plugins."""

    def __init__(self) -> None:
        self._unpack_phases: Dict[str, Callable[..., Any]] = {}
        self._extension_plugins: Dict[str, Callable[..., Any]] = {}

    def register_phase(self, name: str, factory: Callable[..., Any]) -> None:
        self._unpack_phases[name] = factory

    def register_extension(self, name: str, factory: Callable[..., Any]) -> None:
        self._extension_plugins[name] = factory

    def get_phase(self, name: str) -> Optional[Callable[..., Any]]:
        return self._unpack_phases.get(name)

    def get_extension(self, name: str) -> Optional[Callable[..., Any]]:
        return self._extension_plugins.get(name)

    def list_phases(self) -> List[str]:
        return list(self._unpack_phases.keys())

    def list_extensions(self) -> List[str]:
        return list(self._extension_plugins.keys())


class PipelineContext:
    def __init__(self, cfg: RunConfig, state: WorkspaceState, ui: TerminalDashboard) -> None:
        self.cfg = cfg
        self.state = state
        self.ui = ui
        self.interrupted = False
        self.overall_start = time.time()
        self.runtime_cache: Dict[str, Any] = {}
