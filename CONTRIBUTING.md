# Contributing to DexSect

Thank you for contributing to **DexSect**!

## Development Setup

```bash
git clone https://github.com/moAbdulqader/dexsect.git
cd dexsect
pip install --no-build-isolation -e ".[dev]"
```

## Running Tests & Linting

DexSect keeps **zero mandatory external Python dependencies**. All tests must pass using pure Python `unittest` (and `pytest` in dev/CI):

```bash
PYTHONPATH=src:tests python3 -m unittest discover -s tests -v
pytest --cov=dexsect -v
ruff check src tests
```

## How to Contribute Cleanly

1. **Adding a New Report Language:**
   Copy `src/dexsect/locales/en.json` to `src/dexsect/locales/<lang>.json` and translate the UI/KPI/Section/Markdown labels (all 10 built-in locales keep full parity with `en.json`). Keep technical Catalog IDs (`ACT-005`), paths, and extracted values untouched.
2. **Adding Built-in Rule Packs:**
   Add JSON packs under `src/dexsect/rules/` following the schema in `dexsect help rules`.
3. **Adding Inspectors or Plugins:**
   See `docs/API.md`. Every new Catalog ID added to an inspector **must** exist in `src/dexsect/catalog/EXTRACTION_CATALOG.json` (enforced automatically by `tests/test_phase2.py`).
4. **Pull Requests:**
   Ensure all unit tests, malformed-input fuzz tests, and Python `3.10+` compatibility checks pass before opening a PR.
