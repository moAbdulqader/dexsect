import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .platform_utils import detect_os_family, get_config_dir
from .utils import normalize_java_xmx


USER_CONFIG_PATH = get_config_dir() / "config.json"
APKTOOL_VER_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


def get_user_config_path() -> Path:
    return get_config_dir() / "config.json"


def parse_apktool_version(version_str: str) -> Optional[Tuple[int, int, int]]:
    if not version_str:
        return None
    m = APKTOOL_VER_RE.search(version_str)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


@dataclass
class ToolInfo:
    name: str
    found: bool
    path: str = ""
    version: str = ""
    required_for: str = ""
    install_hint: str = ""
    version_tuple: Optional[Tuple[int, int, int]] = None


@dataclass
class RunConfig:
    target_path: Path
    output_dir: Path
    only_phases: List[str] = field(default_factory=list)
    skip_items: Set[str] = field(default_factory=set)
    jobs: int = 2
    jadx_jobs: int = 2
    max_depth: int = 10
    timeout_sec: int = 1800
    java_xmx: Optional[str] = None
    resume: bool = False
    deobf: bool = False
    jadx_with_res: bool = False
    jadx_args: List[str] = field(default_factory=list)
    all_so: bool = False
    quiet: bool = False
    no_color: bool = False
    tools: Dict[str, ToolInfo] = field(default_factory=dict)
    user_prefs: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.java_xmx = normalize_java_xmx(self.java_xmx)

    def is_skipped(self, item: str) -> bool:
        return item.lower() in self.skip_items


def load_user_config() -> Dict[str, Any]:
    cfg_p = get_user_config_path()
    if not cfg_p.is_file():
        return {}
    try:
        data = json.loads(cfg_p.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _resolve_custom_bin(raw: Any) -> Optional[str]:
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    p = Path(s).expanduser()
    if p.is_file():
        return str(p.resolve())
    return shutil.which(s)


def _probe_version(cmd: List[str]) -> str:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=10,
        )
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        return lines[0] if lines else "Installed"
    except Exception:
        return "Installed"


def _os_hint(hints_by_os: Dict[str, str], os_fam: str) -> str:
    return hints_by_os.get(os_fam) or hints_by_os.get("linux", "")


def discover_tools(user_prefs: Optional[Dict[str, Any]] = None) -> Dict[str, ToolInfo]:
    prefs = user_prefs or {}
    custom_paths = prefs.get("tool_paths", {}) if isinstance(prefs.get("tool_paths"), dict) else {}
    os_fam = detect_os_family()

    specs = [
        ("java", ["java", "-version"], "decode, decompile", {
            "termux": "pkg install openjdk-21",
            "linux": "sudo apt install openjdk-17-jre",
            "macos": "brew install openjdk@17",
            "windows": "winget install EclipseAdoptium.Temurin.17.JDK",
        }),
        ("apktool", ["apktool", "--version"], "decode", {
            "termux": "pkg install apktool",
            "linux": "sudo apt install apktool (or official jar wrapper)",
            "macos": "brew install apktool",
            "windows": "scoop install apktool (or choco install apktool)",
        }),
        ("jadx", ["jadx", "--version"], "decompile", {
            "termux": "pkg install jadx",
            "linux": "Install jadx release from GitHub / apt",
            "macos": "brew install jadx",
            "windows": "scoop install jadx",
        }),
        ("hbc-decompiler", ["hbc-decompiler", "--help"], "frameworks (Hermes)", {
            "linux": "pip install git+https://github.com/P1sec/hermes-dec.git",
        }),
        ("hbc-disassembler", ["hbc-disassembler", "--help"], "frameworks (Hermes)", {
            "linux": "pip install git+https://github.com/P1sec/hermes-dec.git",
        }),
        ("hbctool", ["hbctool", "--help"], "frameworks (Hermes)", {
            "linux": "pip install hbctool",
        }),
        ("js-beautify", ["js-beautify", "--version"], "frameworks (JS)", {
            "linux": "pip install jsbeautifier",
        }),
        ("readelf", ["readelf", "--version"], "native (optional)", {
            "termux": "pkg install binutils",
            "linux": "sudo apt install binutils",
            "macos": "brew install binutils",
            "windows": "Optional (built-in ELF parser handles .so)",
        }),
        ("ilspycmd", ["ilspycmd", "--version"], "frameworks (.NET)", {
            "linux": "dotnet tool install -g ilspycmd",
        }),
    ]

    found_map: Dict[str, ToolInfo] = {}
    for name, ver_cmd, req, hint_map in specs:
        bin_path = _resolve_custom_bin(custom_paths.get(name)) or shutil.which(name)
        if not bin_path and name == "hbc-decompiler":
            bin_path = shutil.which("hermes-dec.hbc-decompiler")
        hint = _os_hint(hint_map, os_fam)
        if bin_path:
            ver = (
                _probe_version([bin_path] + ver_cmd[1:])
                if name in ("java", "apktool", "jadx", "js-beautify", "readelf")
                else "Installed"
            )
            vt = parse_apktool_version(ver) if name == "apktool" else None
            found_map[name] = ToolInfo(
                name=name, found=True, path=bin_path, version=ver,
                required_for=req, install_hint=hint, version_tuple=vt,
            )
        else:
            found_map[name] = ToolInfo(name=name, found=False, required_for=req, install_hint=hint)

    blutter_env = custom_paths.get("blutter") or os.environ.get("BLUTTER_PATH")
    blutter_path: Optional[str] = None
    if blutter_env:
        b_cand = Path(str(blutter_env)).expanduser()
        if b_cand.is_file():
            blutter_path = str(b_cand.resolve())
        elif b_cand.is_dir() and (b_cand / "blutter.py").is_file():
            blutter_path = str((b_cand / "blutter.py").resolve())
        else:
            blutter_path = shutil.which(str(blutter_env))
    if not blutter_path:
        blutter_path = shutil.which("blutter")
    if not blutter_path:
        for cand in (
            Path.home() / "blutter" / "blutter.py",
            Path.home() / "tools" / "blutter" / "blutter.py",
        ):
            if cand.is_file():
                blutter_path = str(cand)
                break
    found_map["blutter"] = ToolInfo(
        name="blutter",
        found=bool(blutter_path),
        path=blutter_path or "",
        version="Installed" if blutter_path else "",
        required_for="frameworks (Flutter)",
        install_hint="Clone blutter & set BLUTTER_PATH",
    )

    il2cpp_path = (
        _resolve_custom_bin(custom_paths.get("Il2CppDumper"))
        or _resolve_custom_bin(os.environ.get("IL2CPPDUMPER_BIN"))
        or shutil.which("Il2CppDumper")
        or shutil.which("il2cppdumper")
    )
    found_map["Il2CppDumper"] = ToolInfo(
        name="Il2CppDumper",
        found=bool(il2cpp_path),
        path=il2cpp_path or "",
        version="Installed" if il2cpp_path else "",
        required_for="frameworks (Unity IL2CPP)",
        install_hint="Set IL2CPPDUMPER_BIN or add to PATH",
    )
    return found_map
