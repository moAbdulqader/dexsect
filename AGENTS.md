# DexSect Agent Instructions

## Build, Lint & Test

- **Editable dev install:** `pip install --no-build-isolation -e ".[dev]"`
- **Lint:** `ruff check src tests` (configured in `pyproject.toml`: `line-length = 160`, `target-version = "py310"`, `select = ["E9", "F63", "F7", "F82", "F811"]`).
- **Tests (pytest):** `pytest -v` or `pytest --cov=dexsect --cov-report=term-missing -v` (`pyproject.toml` sets `pythonpath = ["src", "tests"]`).
- **Tests (stdlib unittest):** `PYTHONPATH=src python3 -m unittest discover -s tests -v` (`PYTHONPATH=src` is required if `dexsect` is not installed editable).
- **Single test file:** `pytest tests/test_phase2.py -v` or `PYTHONPATH=src python3 -m unittest tests.test_phase2 -v`.
- **CLI smoke check:** `PYTHONPATH=src python3 -m dexsect --version && PYTHONPATH=src python3 -m dexsect explain ACT-005`

## Architecture & Entrypoints

- **`src/` layout:** Package lives in `src/dexsect/`; CLI entrypoint is `dexsect.cli:main` (`src/dexsect/__main__.py` for `python -m dexsect`).
- **Stage A (Unpacking):** `src/dexsect/core/pipeline.py` orchestrates `UNPACK_PHASE_ORDER = ["decode", "decompile", "fingerprint", "frameworks", "native", "map"]` (`src/dexsect/phases/`), persisting state in `workspace.json` (Schema 3.0 via `WorkspaceState` in `src/dexsect/core/context.py`).
- **Stage B (Inspection):** `src/dexsect/plugins/inspect.py` (`InspectPlugin`) runs inspectors from `get_registered_inspectors()` (`src/dexsect/inspectors/`) and writes findings to `10_Analysis/findings.db` (SQLite + FTS5 in `src/dexsect/storage/findings_db.py`) and `10_Analysis/inspection_summary.json`.
- **Stage C (Reporting & Research):** `src/dexsect/reporting/` (HTML v2, Markdown, JSON, Diff HTML, SARIF 2.1.0) and `src/dexsect/plugins/` (`diff`, `trace`, `report`).
- **Pure-Python Parsers:** `src/dexsect/parsers/` (`axml.py`, `bundle.py`, `elf.py`).
- **Packaged Data:** `src/dexsect/catalog/EXTRACTION_CATALOG.json`, `src/dexsect/locales/*.json` (10 locales), `src/dexsect/rules/*.json` (must remain listed in `[tool.setuptools.package-data]` in `pyproject.toml`).
- **Local Runs:** `dexsect_runs/` in the repo root holds local analysis workspaces and is gitignored; do not treat it as source code.

## Repo-Specific Constraints

- **Zero mandatory runtime dependencies:** `pyproject.toml` has `dependencies = []`. Never add mandatory third-party Python imports under `src/dexsect/`; any optional library (e.g., `jsbeautifier`) or external binary (`apktool`, `jadx`, `blutter`, `Il2CppDumper`) must remain optional with graceful stdlib fallback.
- **Catalog ID integrity:** Every `catalog_id` on an inspector in `get_registered_inspectors()` (except `CUSTOM-*` or valid `<PREFIX>-*` wildcards) must exist in `src/dexsect/catalog/EXTRACTION_CATALOG.json` (enforced by `tests/test_phase2.py`).
- **Inspector registration:** New inspectors must be added to `get_registered_inspectors()` in `src/dexsect/plugins/inspect.py` to run in `InspectPlugin` and be validated by tests.
- **Parser safety:** `axml.py`, `bundle.py`, and `elf.py` are fuzz-tested against mutated/malformed bytes and ZIP-slip paths (`tests/test_fuzz_parsers.py`); handle corrupt inputs without unhandled exceptions.
- **Locales & formatting:** Keep technical Catalog IDs, paths, and extracted values untranslated in `src/dexsect/locales/*.json` (`tests/test_inspect.py` tests all locales). Follow `.editorconfig`: 4-space indent for `.py`, 2-space indent for `.json`/`.yml`/`.md`/`.toml`, LF line endings, Python `3.10+` compatibility.
