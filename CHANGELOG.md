# Changelog

All notable changes to **DexSect** are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [4.2.0] - 2026-12-07

### Fixed & Hardened
* **Core, Cross-Platform & Lifecycle:**
  * Unified `USER_LOCALES_DIR` in `i18n.py` with `get_config_dir()` (fixing custom locales on Windows/`XDG_CONFIG_HOME`).
  * Enabled direct workspace resume (`dexsect 01 --resume`) even when `decode` was interrupted, and fixed package slug collision matching.
  * Preserved existing run metadata in `RunsRegistry` and registered runs even with `--quiet`.
  * Hardened `CommandRunner` for background threads, Windows process-tree termination (`taskkill /F /T /PID`), and POSIX `SIGKILL` timeout escalation.
  * Made `WorkspaceState.get_units()` forward/backward-compatible across schema fields, and fixed comment-aware `pure_js_beautify` + UTF-16LE 4MB chunk boundary handling.
* **Binary Parsers (`axml`, `bundle`, `elf`):**
  * Expanded AXML `ANDROID_ATTR_IDS` with verified AOSP attributes (`scheme`, `host`, `networkSecurityConfig`, `readPermission`, `compileSdkVersion`, `autoVerify`, etc.) and UTF-8 BOM support.
  * Hardened Zip-Slip protection (`is_relative_to` + drive checks) and streamed large `base.apk` manifest peeks without loading whole archives into RAM.
  * Enabled `PT_DYNAMIC` fallback for partial-stripped ELF binaries and added `_0xxxx` Unicode decoding in `demangle_jni_name()`.
* **Phases (`decode`, `decompile`, `fingerprint`, `frameworks`, `native`):**
  * Fixed `fingerprint` indentation bug so non-`lib/` `.so` libraries (`assets/`, `jniLibs/`) are discovered even when `lib/` is absent, and synchronized direct-ZIP framework detection.
  * Fixed `NativePhase` and `NativeFwInspector` to respect `--all-so False` on framework-only hybrid apps.
  * Fixed nested `03_Embedded_APKs/` double prefix, resume inventory completeness, `sources.partial_*` count pollution, Windows-safe SourceMap paths, and cross-platform `sys.executable` for `blutter`.
* **Catalog Inspection, Rules & Storage:**
  * Implemented missing catalog spec `PER-012`, `SEC-007` FileProvider exposure, `REC-005` receiver permissions, and `arrays.xml` in `RES-002`.
  * Qualified relative manifest component names (`.MainActivity`) so `scope == "app"` and cross-layer tracing work accurately.
  * Extended Smali fallback in `CodeInspector` to partially-failed JADX classes and `$` inner classes, removed the 80-line class declaration cap, and added `smali*` scanning + `CUSTOM-CRYPTO-004` to `CustomRulesInspector` / `crypto_audit.json`.
  * Fixed `--unit` and wildcard (`--only URL-*`) partial re-inspection scoping, `APP-020` layer isolation, `FindingsDB(..., read_only=True)` mode, and content-based `analysis_hash`.
* **Reporting, Trace, Diff & Locales:**
  * Fixed `TracePlugin` library stem mangling (`libzlib.so`) and substring matching in `FindingsDB.query_findings()`.
  * Prioritized high-severity items (`SEC-*`, `SIG-006`) in `sarif_report.py` before the 5,000-result cap and normalized POSIX URIs.
  * Fixed HTML Explorer table column alignment when hiding `Item`, added `file://`-compatible clipboard fallback, used SQL `counts_by_scope()`, escaped `UNPACK_MAP.md` error cells, and completed full UI/Markdown translations across all 10 built-in locales.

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
