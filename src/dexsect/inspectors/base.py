from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Set

from ..core.context import ArtifactUnit, PipelineContext
from ..storage.findings_db import FindingsDB


@dataclass
class InspectorResult:
    name: str
    status: str  # COMPLETED, SKIPPED, FAILED
    duration_sec: float = 0.0
    findings_count: int = 0
    summary: Dict[str, Any] = field(default_factory=dict)


class BaseInspector(ABC):
    name: str = "base_inspector"
    description: str = ""
    domains: List[str] = []
    catalog_ids: List[str] = []

    def is_selected(self, only_filters: Set[str], skip_filters: Set[str]) -> bool:
        tokens = {self.name.lower()}
        tokens.update(d.lower() for d in self.domains)
        tokens.update(cid.lower() for cid in self.catalog_ids)
        # Prefix wildcards like ACT-*, PER-*
        prefixes = {cid.split("-")[0].lower() for cid in self.catalog_ids if "-" in cid}
        tokens.update(prefixes)

        if skip_filters and (tokens & skip_filters):
            return False
        if only_filters:
            return bool(tokens & only_filters)
        return True

    @abstractmethod
    def run(
        self,
        ctx: PipelineContext,
        db: FindingsDB,
        units: List[ArtifactUnit],
        profile: str,
    ) -> InspectorResult:
        raise NotImplementedError
