from abc import ABC, abstractmethod
from typing import Any, Dict

from ..core.context import PipelineContext


class BaseAnalysisPlugin(ABC):
    """
    Extension hook reserved for future Deep Inspection & Reporting engines.
    Future plugins (e.g., Manifest Auditor, Secret/URL Scanner, HTML Reporter)
    subclass this interface and read directly from ctx.state (workspace.json).
    """

    name: str = "base_plugin"
    description: str = ""

    @abstractmethod
    def execute(self, ctx: PipelineContext) -> Dict[str, Any]:
        """Run analysis/reporting over the unpacked WorkspaceState."""
        raise NotImplementedError
