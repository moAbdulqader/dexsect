from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List

from ..core.context import ArtifactUnit, PipelineContext, WorkspaceState
from ..core.runner import CommandRunner
from ..core.utils import compute_sha256, count_tree


@dataclass
class PhaseResult:
    name: str
    status: str  # COMPLETED, PARTIAL, SKIPPED, INTERRUPTED, FAILED
    duration_sec: float = 0.0
    processed: int = 0
    succeeded: int = 0
    failed: int = 0
    skipped: int = 0
    details: Dict[str, Any] = field(default_factory=dict)


class BasePhase(ABC):
    name: str = "base"
    description: str = ""
    metric_label: str = "Files"

    @abstractmethod
    def run(self, ctx: PipelineContext, runner: CommandRunner, phase_idx: str) -> PhaseResult:
        raise NotImplementedError


def _looks_like_decoded_apk_root(target: Path) -> bool:
    if any((target / m).exists() and not (target / m).is_symlink() for m in ("AndroidManifest.xml", "apktool.yml", "smali", "lib", "assets")):
        return True
    try:
        return any(p.is_dir() and not p.is_symlink() and p.name.startswith("smali") for p in target.iterdir())
    except OSError:
        return False


def bootstrap_external_target(state: WorkspaceState, target: Path) -> None:
    """
    Populate WorkspaceState when the user supplies an externally unpacked directory
    or a standalone file (.dex, .so, .bundle, etc.) without a prior decode run.
    """
    if state.get_units():
        return

    if target.is_dir():
        if _looks_like_decoded_apk_root(target):
            f_cnt, b_tot = count_tree(target)
            manifest_p = target / "AndroidManifest.xml"
            yml_p = target / "apktool.yml"
            unit = ArtifactUnit(
                unit_id="0001",
                role="EXTERNAL_DIR",
                name=target.name,
                depth=0,
                sha256="external_dir",
                source_path=str(target),
                decode_dir=str(target),
                manifest_xml=str(manifest_p) if (manifest_p.is_file() and not manifest_p.is_symlink()) else "",
                apktool_yml=str(yml_p) if (yml_p.is_file() and not yml_p.is_symlink()) else "",
                phase_status={"decode": "EXTERNAL"},
                metrics={"files_count": f_cnt, "bytes_total": b_tot},
            )
            state.upsert_unit(unit)
            state.data["input_kind"] = "EXTERNAL_DECODED_DIR"
            state.save()
            return

        discovered: List[Path] = []
        for entry in sorted(target.rglob("*")):
            if entry.is_symlink():
                continue
            if entry.is_file() and entry.suffix.lower() in (".apk", ".dex", ".so"):
                discovered.append(entry)
        if discovered:
            for p in discovered[:100]:
                uid = state.next_unit_id()
                unit = ArtifactUnit(
                    unit_id=uid,
                    role="STANDALONE",
                    name=p.stem,
                    depth=0,
                    sha256=compute_sha256(p),
                    source_path=str(p),
                )
                state.upsert_unit(unit)
            state.data["input_kind"] = "EXTERNAL_DIR"
            state.save()
            return

        f_cnt, b_tot = count_tree(target)
        uid = state.next_unit_id()
        unit = ArtifactUnit(
            unit_id=uid,
            role="STANDALONE",
            name=target.name,
            depth=0,
            sha256="external_dir",
            source_path=str(target),
            metrics={"files_count": f_cnt, "bytes_total": b_tot},
        )
        state.upsert_unit(unit)
        state.data["input_kind"] = "EXTERNAL_FRAMEWORK_DIR"
        state.save()
        return

    if target.is_file() and not target.is_symlink():
        uid = state.next_unit_id()
        unit = ArtifactUnit(
            unit_id=uid,
            role="STANDALONE",
            name=target.stem,
            depth=0,
            sha256=compute_sha256(target),
            source_path=str(target),
        )
        state.upsert_unit(unit)
        state.data["input_kind"] = f"STANDALONE_{target.suffix.lstrip('.').upper() or 'FILE'}"
        state.save()
