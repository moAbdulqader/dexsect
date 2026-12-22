# Contributing to DexSect

Thank you for contributing to **DexSect**! Please check [`docs/ROADMAP.md`](docs/ROADMAP.md) before opening large feature PRs so contributions align with the active horizon and core invariants.

## Development Setup

```bash
git clone https://github.com/moAbdulqader/dexsect.git
cd dexsect
pip install --no-build-isolation -e ".[dev]"
```

## Running Tests & Linting

DexSect keeps **zero mandatory external Python dependencies** (`dependencies = []`). All tests pass with pure Python `unittest` and `pytest`:

* **Linux / macOS / Termux:**
  ```bash
  PYTHONPATH=src:tests python3 -m unittest discover -s tests -v
  ```
* **Windows (PowerShell):**
  ```powershell
  $env:PYTHONPATH="src;tests"; python -m unittest discover -s tests -v
  ```
* **Pytest, Coverage & Ruff (Dev / CI):**
  ```bash
  pytest --cov=dexsect -v
  ruff check src tests
  ```

## Great First Contribution Areas

1. **Report Localizations (`src/dexsect/locales/*.json`):** Keep keys aligned with `en.json` across the 10 built-in locales while preserving Catalog IDs (`ACT-005`), file paths, and extracted values verbatim.
2. **Built-in Rule Packs (`src/dexsect/rules/*.json`):** Add well-scoped regex packs with low false positives and matching regression tests.
3. **Pure-Python Parser Resilience:** Add malformed-input fixtures and bounds checks for `axml.py`, `bundle.py`, `elf.py`, and `cert.py` (`tests/test_fuzz_parsers.py`).
4. **Inspectors & Documentation:** Follow [`docs/API.md`](docs/API.md). Every new non-`CUSTOM-*` Catalog ID **must** exist in `src/dexsect/catalog/EXTRACTION_CATALOG.json` (enforced by `tests/test_phase2.py`).

## PR Checklist

- Keep `dependencies = []` (any optional library must have a graceful stdlib fallback).
- Add regression tests in `tests/` (see `tests/test_audit_fixes.py`, `tests/test_p0_p1_regressions.py`, and `tests/test_v43_horizon0.py`).
- Verify `ruff check src tests` and `pytest -q` pass with zero errors.
