# DexSect Developer, Parser & Plugin API

DexSect keeps **zero mandatory Python dependencies** (`dependencies = []`, `~191 KB` wheel baseline). You can embed its pure-Python binary parsers directly in Python 3.10+ scripts (including Termux ARM64 and Python 3.14+) or extend the analysis pipeline without modifying core unpacking phases.

---

## 1. Standalone Pure-Python Binary Parsers (`dexsect.parsers`)

### Decode Binary Android XML (`AXML`)
```python
from pathlib import Path
from dexsect.parsers.axml import decode_axml_bytes, decode_axml_file, is_binary_axml

raw = Path("AndroidManifest.xml").read_bytes()
if is_binary_axml(raw):
    xml_text = decode_axml_bytes(raw)
# Or directly from disk with built-in 32 MB safety cap:
xml_text = decode_axml_file(Path("AndroidManifest.xml"))
```

### Inspect APK / Bundle Archives Safely (Zip-Slip & Zip-Bomb Guarded)
```python
from pathlib import Path
from dexsect.parsers.bundle import detect_archive_kind, peek_package_identity, extract_apk_units

pkg, ver = peek_package_identity(Path("app.xapk"))
kind = detect_archive_kind(Path("app.xapk"))
kind, units, metadata = extract_apk_units(Path("app.xapk"), Path("./out"), skip_lang_splits=True)
for u in units:
    print(u.role, u.display_name, u.apk_path)
```

### Parse ELF32/64 Shared Libraries & Demangle JNI Exports
```python
from pathlib import Path
from dexsect.parsers.elf import parse_elf, demangle_jni_name

info = parse_elf(Path("libnative.so"))
print(info["machine"], info["relro_level"], info["stack_canary"], info["needed_libs"])
for jni in info["jni_exports"]:
    print(jni["symbol"], "->", jni["demangled"])
print(demangle_jni_name("Java_com_example_Outer_00024Inner_init_1v2"))
```

### Parse X.509 Signing Certificates & APK Sig Block v2/v3/v3.1
```python
from pathlib import Path
from dexsect.parsers.cert import parse_cert_pure_python, extract_v2_v3_certs

schemes, der_certs = extract_v2_v3_certs(Path("app.apk"))
print("Schemes:", schemes)
for label, der in der_certs:
    parsed = parse_cert_pure_python(der)  # Pure stdlib ASN.1 DER
    if parsed:
        print(label, parsed["subject"], parsed["sha256"], parsed["verification_status"])
```

---

## 2. Central Workspace State (`dexsect.core.context.WorkspaceState`)

Every workspace is anchored by `workspace.json` (Schema `3.0`):

```python
from pathlib import Path
from dexsect.core.context import WorkspaceState

state = WorkspaceState(root=Path("./dexsect_runs/01_com.demo_1.0-20261221"))
assert state.load()
for unit in state.get_units():
    print(unit.unit_id, unit.role, unit.decode_dir, unit.java_dir, unit.primary_stack)
```

---

## 3. Querying `findings.db` v2 & Coverage Ledger (`dexsect.storage.findings_db.FindingsDB`)

Pass `read_only=True` for concurrent queries or read-only mounts. `findings.db` v2 (`PRAGMA user_version = 2`) supports automatic legacy migration, zero-false-negative substring **`LIKE`** querying by default (with explicit **`use_fts=True`** / CLI **`--fts`** for FTS5 prefix search and automatic FTS5 rebuild on migration), path-independent `output_hash`, and the **`coverage_events`** ledger:

```python
from pathlib import Path
from dexsect.storage.findings_db import FindingsDB

ws_root = Path("./dexsect_runs/01_com.demo_1.0-20261221")
db = FindingsDB(ws_root / "10_Analysis" / "findings.db", read_only=True)
try:
    print("Schema:", db.schema_version, "FTS5:", db.has_findings_fts)
    rows = db.query_findings(
        catalog_ids=["ACT-005", "SEC-*"],
        scopes=["app"],
        confidences=["high", "medium"],
        text_query="MainAct",  # Substring LIKE by default (zero false negatives)
        use_fts=False,  # Set True (CLI: --fts) for FTS5 token-prefix search
        unique_only=True,
    )
    for r in rows:
        print(r["catalog_id"], r["value"], r["file_path"], r["line_no"])

    print("Coverage:", db.coverage_summary())
    print("Domains count:", db.count_distinct_values("NET-001", include_noise=False))
    print("Output hash:", db.compute_findings_hash(ws_root=ws_root))
finally:
    db.close()
```

---

## 4. Writing a Custom Inspector (`dexsect.inspectors.base.BaseInspector`)

```python
from dexsect.inspectors.base import BaseInspector, InspectorResult
from dexsect.storage.findings_db import FindingItem

class MyInspector(BaseInspector):
    name = "my_custom"
    domains = ["Custom Rules"]
    catalog_ids = ["CUSTOM-001"]
    owned_layers = ["java"]

    def run(self, ctx, db, units, profile):
        items = [
            FindingItem("CUSTOM-001", "Custom Rules", "Demo", "0001", "java", "Hit", "val")
        ]
        cnt = db.insert_findings(items)
        return InspectorResult(name=self.name, status="COMPLETED", findings_count=cnt)
```

Register custom inspectors in `get_registered_inspectors()` (`src/dexsect/plugins/inspect.py`). Any non-`CUSTOM-*` Catalog ID must exist in `src/dexsect/catalog/EXTRACTION_CATALOG.json` (enforced by `tests/test_phase2.py`).

---

## 5. Writing a Downstream Analysis Plugin (`dexsect.plugins.base.BaseAnalysisPlugin`)

Subclass `BaseAnalysisPlugin`, implement `execute(self, ctx: PipelineContext, **kwargs) -> Dict[str, Any]`, and register on a `PluginRegistry` instance via `registry.register_extension("my_plugin", MyPlugin)`.
