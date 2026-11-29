import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


USER_CONFIG_PATH = Path.home() / ".config" / "dexsect" / "config.json"


@dataclass
class ToolInfo:
    name: str
    found: bool
    path: str = ""
    version: str = ""
    required_for: str = ""
    install_hint: str = ""


@dataclass
class RunConfig:
    target_path: Path
    output_dir: Path
    only_phases: List[str] = field(default_factory=list)
    skip_items: Set[str] = field(default_factory=set)
    jobs: int = 2
    jadx_jobs: int = 2
    max_depth: int = 10
    java_xmx: Optional[str] = None
    resume: bool = False
    deobf: bool = False
    jadx_with_res: bool = False
    all_so: bool = False
    quiet: bool = False
    no_color: bool = False
    tools: Dict[str, ToolInfo] = field(default_factory=dict)
    user_prefs: Dict[str, Any] = field(default_factory=dict)

    def is_skipped(self, item: str) -> bool:
        return item.lower() in self.skip_items


def load_user_config() -> Dict[str, Any]:
    if not USER_CONFIG_PATH.is_file():
        return {}
    try:
        data = json.loads(USER_CONFIG_PATH.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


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


def discover_tools(user_prefs: Optional[Dict[str, Any]] = None) -> Dict[str, ToolInfo]:
    prefs = user_prefs or {}
    custom_paths = prefs.get("tool_paths", {}) if isinstance(prefs.get("tool_paths"), dict) else {}

    specs = [
        ("java", ["java", "-version"], "decode, decompile", "pkg install openjdk-17"),
        ("apktool", ["apktool", "--version"], "decode", "pkg install apktool"),
        ("jadx", ["jadx", "--version"], "decompile", "pkg install jadx"),
        ("hbc-decompiler", ["hbc-decompiler", "--help"], "frameworks (Hermes)", "pip install git+https://github.com/P1sec/hermes-dec.git"),
        ("hbc-disassembler", ["hbc-disassembler", "--help"], "frameworks (Hermes)", "pip install git+https://github.com/P1sec/hermes-dec.git"),
        ("hbctool", ["hbctool", "--help"], "frameworks (Hermes)", "pip install hbctool"),
        ("js-beautify", ["js-beautify", "--version"], "frameworks (JS)", "pip install jsbeautifier"),
        ("readelf", ["readelf", "--version"], "native (optional)", "pkg install binutils"),
        ("ilspycmd", ["ilspycmd", "--version"], "frameworks (.NET)", "Install .NET SDK + ilspycmd"),
    ]

    found_map: Dict[str, ToolInfo] = {}
    for name, ver_cmd, req, hint in specs:
        bin_path = custom_paths.get(name) or shutil.which(name)
        if not bin_path and name == "hbc-decompiler":
            bin_path = shutil.which("hermes-dec.hbc-decompiler")
        if bin_path:
            ver = (
                _probe_version([bin_path] + ver_cmd[1:])
                if name in ("java", "apktool", "jadx", "js-beautify", "readelf")
                else "Installed"
            )
            found_map[name] = ToolInfo(name=name, found=True, path=bin_path, version=ver, required_for=req, install_hint=hint)
        else:
            found_map[name] = ToolInfo(name=name, found=False, required_for=req, install_hint=hint)

    blutter_env = custom_paths.get("blutter") or os.environ.get("BLUTTER_PATH")
    blutter_path = shutil.which("blutter")
    if not blutter_path:
        for cand in (
            Path(blutter_env) if blutter_env else None,
            Path.home() / "blutter" / "blutter.py",
            Path.home() / "tools" / "blutter" / "blutter.py",
        ):
            if cand and cand.is_file():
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
        custom_paths.get("Il2CppDumper")
        or os.environ.get("IL2CPPDUMPER_BIN")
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
