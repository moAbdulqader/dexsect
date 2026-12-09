from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from ..core.context import ArtifactUnit, PipelineContext
from ..storage.findings_db import FindingsDB


@dataclass
class InspectorResult:
    name: str
    status: str  # COMPLETED, SKIPPED, FAILED
    duration_sec: float = 0.0
    findings_count: int = 0
    summary: Dict[str, Any] = field(default_factory=dict)


def _matches_any(filters: Set[str], tokens: Set[str]) -> bool:
    for flt in filters:
        if flt in tokens:
            return True
        if flt.endswith("*"):
            pref = flt[:-1]
            if any(tok.startswith(pref) for tok in tokens):
                return True
    for tok in tokens:
        if tok.endswith("*"):
            pref = tok[:-1]
            if any(flt.startswith(pref) for flt in filters):
                return True
    return False


class BaseInspector(ABC):
    name: str = "base_inspector"
    description: str = ""
    domains: List[str] = []
    catalog_ids: List[str] = []
    owned_layers: Optional[List[str]] = None

    def is_selected(self, only_filters: Set[str], skip_filters: Set[str]) -> bool:
        tokens = {self.name.lower()}
        tokens.update(d.lower() for d in self.domains)
        tokens.update(cid.lower() for cid in self.catalog_ids)
        prefixes = {cid.split("-")[0].lower() for cid in self.catalog_ids if "-" in cid}
        tokens.update(prefixes)

        if skip_filters and _matches_any(skip_filters, tokens):
            return False
        if only_filters:
            return _matches_any(only_filters, tokens)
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
