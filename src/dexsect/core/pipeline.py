import sys
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .. import __version__
from ..phases.base import BasePhase, PhaseResult, bootstrap_external_target
from ..phases.decode import DecodePhase
from ..phases.decompile import DecompilePhase
from ..phases.fingerprint import FingerprintPhase
from ..phases.frameworks import FrameworksPhase
from ..phases.mapper import MapPhase
from ..phases.native import NativePhase
from .config import RunConfig
from .context import PipelineContext, PluginRegistry, WorkspaceState
from .runner import CommandRunner
from .ui import TerminalDashboard


UNPACK_PHASE_ORDER = ["decode", "decompile", "fingerprint", "frameworks", "native", "map"]


def _load_entrypoint_plugins(reg: PluginRegistry) -> None:
    try:
        from importlib.metadata import entry_points
        eps = entry_points()
        for grp, is_phase in (("dexsect.phases", True), ("dexsect.plugins", False)):
            matched = eps.select(group=grp) if hasattr(eps, "select") else eps.get(grp, [])
            for ep in matched:
                try:
                    loaded = ep.load()
                    if is_phase:
                        reg.register_phase(ep.name, loaded)
                    else:
                        reg.register_extension(ep.name, loaded)
                except Exception as exc:
                    print(f"[WARN] Failed to load plugin entry point '{ep.name}' ({grp}): {exc}", file=sys.stderr)
                    continue
    except Exception:
        pass


def build_default_registry() -> PluginRegistry:
    reg = PluginRegistry()
    reg.register_phase("decode", DecodePhase)
    reg.register_phase("decompile", DecompilePhase)
    reg.register_phase("fingerprint", FingerprintPhase)
    reg.register_phase("frameworks", FrameworksPhase)
    reg.register_phase("native", NativePhase)
    reg.register_phase("map", MapPhase)
    _load_entrypoint_plugins(reg)
    return reg


def _has_real_file(target: Path, ext: str) -> bool:
    want = ext.lower()
    for p in target.rglob("*"):
        if not p.is_symlink() and p.is_file() and p.suffix.lower() == want:
            return True
    return False


def detect_default_phases(target: Path, state: WorkspaceState) -> List[str]:
    if (target / "workspace.json").is_file() and state.load():
        if state.data.get("phases", {}).get("decode", {}).get("status") == "COMPLETED":
            return ["decompile", "fingerprint", "frameworks", "native", "map"]
        return list(UNPACK_PHASE_ORDER)

    if target.is_dir():
        is_apk_root = any(
            (target / m).exists() for m in ("AndroidManifest.xml", "apktool.yml", "lib", "assets")
        )
        if not is_apk_root:
            try:
                is_apk_root = any(
                    p.is_dir() and not p.is_symlink() and p.name.startswith("smali")
                    for p in target.iterdir()
                )
            except OSError:
                is_apk_root = False
        if is_apk_root:
            return ["fingerprint", "frameworks", "native", "map"]
        if _has_real_file(target, ".apk"):
            return ["decode", "decompile", "fingerprint", "frameworks", "native", "map"]
        if _has_real_file(target, ".dex"):
            return ["decompile", "map"]
        if _has_real_file(target, ".so"):
            return ["native", "map"]
        return ["frameworks", "map"]

    ext = target.suffix.lower()
    name_low = target.name.lower()
    if ext in (".apk", ".xapk", ".apks", ".apkm") or (ext == ".zip" and zipfile.is_zipfile(target)):
        return list(UNPACK_PHASE_ORDER)
    if ext == ".dex":
        return ["decompile", "map"]
    if name_low == "libapp.so":
        return ["frameworks", "native", "map"]
    if ext == ".so":
        return ["native", "map"]
    if name_low in ("index.android.bundle", "global-metadata.dat") or ext in (".bundle", ".hbc", ".dll"):
        return ["frameworks", "map"]
    return list(UNPACK_PHASE_ORDER)


def resolve_phases(cfg: RunConfig, target: Path, state: WorkspaceState) -> List[str]:
    if cfg.only_phases:
        selected = [p for p in cfg.only_phases if p in UNPACK_PHASE_ORDER]
    else:
        selected = detect_default_phases(target, state)

    final_list = [p for p in selected if not cfg.is_skipped(p)]
    if final_list and "map" not in final_list and not cfg.is_skipped("map") and not cfg.only_phases:
        final_list.append("map")
    return final_list


class PipelineEngine:
    def __init__(self, registry: PluginRegistry) -> None:
        self.registry = registry

    def execute(
        self,
        cfg: RunConfig,
        phase_names: List[str],
        extra_stages: Optional[List[str]] = None,
        shared_ui: Optional[TerminalDashboard] = None,
    ) -> Tuple[int, WorkspaceState, Dict[str, PhaseResult]]:
        state = WorkspaceState(root=cfg.output_dir, target_input=str(cfg.target_path))
        state.init_dirs()
        state.load()
        if not state.data.get("target_input"):
            state.data["target_input"] = str(cfg.target_path)

        ui = shared_ui or TerminalDashboard(version=__version__, quiet=cfg.quiet, no_color=cfg.no_color)

        if cfg.target_path.is_dir() and (cfg.target_path / "workspace.json").is_file() and "decode" in phase_names:
            orig_raw = state.data.get("target_input", "")
            if orig_raw:
                orig_p = Path(str(orig_raw)).expanduser()
                if orig_p.is_file() or orig_p.is_dir():
                    cfg.target_path = orig_p
                else:
                    msg = f"Original target_input not found on disk for resume: {orig_p}"
                    state.record_error("pipeline", str(orig_p), msg)
                    ui.push_event("ERR", msg)
                    state.save()
                    return 1, state, {}

        if "decode" not in phase_names:
            bootstrap_external_target(state, cfg.target_path)

        ui.set_pipeline_stages(list(phase_names) + list(extra_stages or []))
        ui.set_meta(
            input=cfg.target_path.name,
            type=state.data.get("input_kind") or "AUTO",
            output=str(cfg.output_dir),
            jobs=str(cfg.jobs),
        )

        runner = CommandRunner(java_xmx=cfg.java_xmx, timeout_sec=cfg.timeout_sec)
        ctx = PipelineContext(cfg=cfg, state=state, ui=ui)

        def on_sig(signum: int) -> None:
            ctx.interrupted = True
            ui.push_event("ERR", f"Signal {signum} received, shutting down safely...")
            state.log("pipeline", f"Interrupted by signal {signum}")

        runner.install_signal_handlers(on_interrupt=on_sig)

        results: Dict[str, PhaseResult] = {}
        total_phases = len(phase_names)
        exit_code = 0

        owns_ui = not ui.started
        if owns_ui:
            ui.start()
        try:
            for idx, pname in enumerate(phase_names, start=1):
                if runner.interrupted:
                    break
                factory = self.registry.get_phase(pname)
                if not factory:
                    continue
                phase: BasePhase = factory()
                res = phase.run(ctx, runner, f"{idx}/{total_phases}")
                results[pname] = res
                ui.finish_stage(pname, res.status, res.duration_sec)
                if res.status == "INTERRUPTED":
                    exit_code = 130
                    break
                if res.status == "FAILED":
                    exit_code = 1
                    if pname == "decode":
                        break
        finally:
            runner.restore_signal_handlers()
            state.save()
            if owns_ui:
                ui.stop()

        return exit_code, state, results
