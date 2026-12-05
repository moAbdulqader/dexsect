# Changelog

All notable changes to **DexSect** are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [4.1.0] - 2026-12-04

### Added
* **Background Live UI Ticker:** Dedicated 0.25s UI thread in `TerminalDashboard` prevents timer/spinner freezes during heavy inventory scans and SQLite FTS5 rebuilds.
* **Single-Pass Decode Inventory:** Merged `INVENTORY` and `SCAN_EMBEDDED` passes in `DecodePhase`.
* **JADX Failure Recovery (`COD-GAP-002`):** Extracts JADX method warnings/errors from task logs and inline comments, automatically scans corresponding `.smali` files in `standard` mode, and adds `--jadx-args` pass-through.
* **Catalog Reliability & Confidence (`high | medium | low`):** Added `reliability` to all 153 items in `EXTRACTION_CATALOG.json` and `confidence` column + `--confidence` filter in `FindingsDB` / `query` / `search`.
* **SARIF 2.1.0 Export:** `dexsect report <ws> --format sarif` generates OASIS SARIF 2.1.0 output compatible with GitHub Code Scanning.
* **Deterministic Reproducibility Hash:** `--deterministic` computes and stores `analysis_hash` (`SHA-256`) in `inspection_summary.json` and `workspace.json`.
* **Bundled Rule Packs & New Utilities:** Added `--rules builtin` (`crypto_audit`, `anti_analysis`, `secrets_extended`), `dexsect explain <ID>`, `dexsect pack <ws> [--minimal]`, and `--low-mem` device preset.
* **Global Standards & Quality:** Added `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `docs/API.md`, `.editorconfig`, `.gitattributes`, multi-OS CI (`ubuntu`, `macos`, `windows`), `pytest-cov`, `ruff`, and pure-Python malformed-input parser stress tests.

## [4.0.0] - 2026-12-02

### Added
* Unified DexSect visual brand identity (`theme.py`, redesigned TUI pipeline strip, branded desktop/mobile HTML v2 explorer & diff viewer).
* Cross-platform global run registry (`dexsect runs`, XDG/AppData paths, Windows VT100/process handling, `--timeout`).
* Scope isolation (`app`, `third_party`, `boilerplate`), `dexsect trace`, `dexsect diff`, `--rules` custom packs, `PT_DYNAMIC` + `DT_GNU_HASH` ELF fallback, `AXML ResourceMap`, `.js.map` SourceMap reconstruction, pure-Python ASN.1 DER cert fallback, and 10 UI report locales.

## [3.1.0] - 2026-11-30

### Added
* 152-item Official Extraction Catalog, SQLite + FTS5 `findings.db`, 9 static inspectors, `inspect`/`query`/`search`/`report`/`catalog` commands, APK Sig v2/v3 cert extraction, and Per-DEX JADX fallback.

## [3.0.0] - 2026-11-29

### Added
* Modular `src/dexsect/` package architecture with 6 named phases (`decode`, `decompile`, `fingerprint`, `frameworks`, `native`, `map`), pure-Python Binary AXML & ELF32/64 parsers, and `PluginRegistry`.
