from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from ..core.context import ArtifactUnit, PipelineContext
from ..storage.findings_db import FindingItem, FindingsDB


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


def _token_covered_by_filters(tok: str, filters: Set[str]) -> bool:
    if tok in filters:
        return True
    for flt in filters:
        if flt.endswith("*") and tok.startswith(flt[:-1]):
            return True
    return False


def finding_matches_filters(
    item: FindingItem,
    inspector_name: str,
    only_filters: Set[str],
    skip_filters: Set[str],
) -> bool:
    cid_low = item.catalog_id.lower()
    dom_low = item.domain.lower()
    ins_low = inspector_name.lower()
    pref_low = cid_low.split("-", 1)[0] if "-" in cid_low else cid_low
    item_tokens = {ins_low, cid_low, dom_low, pref_low}

    if skip_filters and _matches_any(skip_filters, item_tokens):
        return False
    if only_filters:
        return _matches_any(only_filters, item_tokens)
    return True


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

        if skip_filters:
            if _token_covered_by_filters(self.name.lower(), skip_filters):
                return False
            if self.domains and all(_token_covered_by_filters(d.lower(), skip_filters) for d in self.domains):
                return False
            if self.catalog_ids and all(_token_covered_by_filters(cid.lower(), skip_filters) for cid in self.catalog_ids):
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
