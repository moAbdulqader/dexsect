from abc import ABC, abstractmethod
from typing import Any, Dict

from ..core.context import PipelineContext


class BaseAnalysisPlugin(ABC):
    """
    Extension hook for Inspection, Investigation & Reporting plugins.
    Plugins subclass this interface, implement execute(ctx, **kwargs),
    and can read directly from ctx.state (workspace.json) and FindingsDB.
    """

    name: str = "base_plugin"
    description: str = ""

    @abstractmethod
    def execute(self, ctx: PipelineContext, **kwargs: Any) -> Dict[str, Any]:
        """Run analysis/reporting over the unpacked WorkspaceState."""
        raise NotImplementedError
