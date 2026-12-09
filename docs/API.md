# DexSect Developer & Plugin API

DexSect is structured around stable internal data contracts so external plugins, inspectors, and report generators can integrate without modifying core unpacking phases.

## 1. Central Workspace State (`dexsect.core.context.WorkspaceState`)

Every workspace is anchored by `workspace.json` (Schema `3.0`):

```python
from pathlib import Path
from dexsect.core.context import WorkspaceState

state = WorkspaceState(root=Path("./dexsect_runs/01_com.demo_1.0-20261207"))
assert state.load()
for unit in state.get_units():
    print(unit.unit_id, unit.role, unit.decode_dir, unit.java_dir, unit.primary_stack)
```

## 2. Querying Findings Programmatically (`dexsect.storage.findings_db.FindingsDB`)

Pass `read_only=True` when querying existing workspaces on read-only mounts or concurrently:

```python
from pathlib import Path
from dexsect.storage.findings_db import FindingsDB

db = FindingsDB(
    Path("./dexsect_runs/01_com.demo_1.0-20261207/10_Analysis/findings.db"),
    read_only=True,
)
rows = db.query_findings(
    catalog_ids=["ACT-005", "SEC-*"],
    scopes=["app"],
    confidences=["high", "medium"],
    unique_only=True,
)
for r in rows:
    print(r["catalog_id"], r["value"], r["file_path"], r["line_no"])
db.close()
```

## 3. Writing a Custom Inspector (`dexsect.inspectors.base.BaseInspector`)

```python
from dexsect.inspectors.base import BaseInspector, InspectorResult
from dexsect.storage.findings_db import FindingItem

class MyInspector(BaseInspector):
    name = "my_custom"
    domains = ["Custom Rules"]
    catalog_ids = ["CUSTOM-001"]
    owned_layers = ["java"]

    def run(self, ctx, db, units, profile):
        items = [FindingItem("CUSTOM-001", "Custom Rules", "Demo", "0001", "java", "Hit", "val")]
        cnt = db.insert_findings(items)
        return InspectorResult(name=self.name, status="COMPLETED", findings_count=cnt)
```

## 4. Writing a Downstream Analysis Plugin (`dexsect.plugins.base.BaseAnalysisPlugin`)

Subclass `BaseAnalysisPlugin`, implement `execute(self, ctx: PipelineContext, **kwargs) -> Dict[str, Any]`, and register on a `PluginRegistry` instance via `registry.register_extension("my_plugin", MyPlugin)`.
