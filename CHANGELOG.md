# Changelog

All notable changes to **DexSect** are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [4.3.0] - 2026-12-21

### Added
* **One-Command Default Pipeline (`dexsect app.apk`):** Runs Unpack -> 153-item Inspect with `builtin` rules -> HTML/MD/JSON/SARIF reports by default, while keeping `--unpack-only` / `--no-inspect`, `--no-report`, `--no-rules`, `--only`, and `default_lang` in `config.json`.
* **FindingsDB v2 & Coverage Ledger:** Added `PRAGMA user_version = 2` with automatic migration for legacy databases and a `coverage_events` table surfacing truncation caps and large-asset hash skips across CLI, `inspection_summary.json`, `ANALYSIS_REPORT.json`, `ANALYSIS_REPORT.md`, and HTML executive summary.
* **Zero-False-Negative `LIKE` Search & Optional `--fts`:** Uses full substring `LIKE` by default (`use_fts=False`) so punctuation and infix substrings are never missed, paired with explicit `--fts` / `use_fts=True` for fast SQLite FTS5 token-prefix search and automatic `findings_fts`/`strings_fts` rebuild on schema v2 migration.
* **Standalone `dexsect.parsers.cert` Module:** Extracted pure-Python ASN.1 DER X.509 and APK Sig Block v2/v3/v3.1 parsing from `signing_inspector.py` with backwards-compatible `__all__` re-exports.
* **Externalized HTML Templates:** Moved `HTML_TEMPLATE` and `DIFF_HTML_TEMPLATE` to `src/dexsect/reporting/templates/*.html` loaded via `importlib.resources`, bundled in `pyproject.toml`, and verified by an isolated wheel smoke test in CI.
* **Workspace Lifecycle & Release Automation:** Added `dexsect rm`, `dexsect gc [--dry-run] [--partials] [--keep N]`, embedded `checksums.sha256` inside `dexsect pack` archives, `dexsect verify-pack`, lazy `discover_tools()`, `.github/workflows/release.yml` (PyPI Trusted Publishing OIDC), `.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md`, `docs/ROADMAP.md`, expanded `docs/API.md` & `docs/EXTRACTION_CATALOG.md`, and updated `CITATION.cff`.

### Fixed & Hardened
* **Security:** Fixed Stored DOM XSS (`'` escaping + `data-*` delegation), CSV/formula injection (including Unicode whitespace and newline prefixes), Zip Bomb bounds across ZIP readers/copiers, `@xml/` Path Traversal (plus safe `res/xml-*`), Symlink Traversal (including pre-resolve check in `bundle.py`), SourceMap backslash normalization & collision/size limits, JVM `java_xmx` validation & `JAVA_OPTS` override, ReDoS in `CodeInspector`, SQLite virtual table & timeout guards, and `decode_axml_file()` 32 MB size cap.
* **Compatibility, Determinism & Accuracy:** Corrected Apktool `--jobs` gating to `>= 2.10.0` (with retry `last_log` tracking and unique `.partial_` backups), `CommandRunner` race/FD-leak/pipe-deadlock/short-timeout fixes, direct file output for `dexsect report --format sarif -o <file.sarif>`, `SARIF` promotion of unprotected `SRV-002`/`REC-002`/`PRO-003` to `warning` (+ `partialFingerprints` & `CWE` tags), path-independent canonical `output_hash` separated from `analysis_hash`, double-counted `unprotected_exported`, `clean_domains` 500-cap, duplicate rule errors & missing-rule warnings, comment-line domain scope poisoning, `127.0.0.1:<port>` retention, `elf.py` `STT_OBJECT` `__stack_chk_guard` & `SHT_DYNAMIC` bounds, `bundle.py` non-dict `manifest.json` & case-insensitive `.apk`, `zip://` handling in `NativePhase`/`ScannerInspector`/`WEB-001`, `embedded_dex` counting with `_build_jadx_cmd()`, `RunsRegistry` file locking & `latest` ranking parity, narrow-terminal summary header wrapping, Termux `openjdk-21` hint, localized `diff_report.py` titles without `innerHTML +=`, and `ruff F401` cleanliness.
* **Integrity, Locking & Coverage Transparency:** Hardened `verify-pack` (root-only `checksums.sha256`, bounded `safe_read_zip_bytes` / TAR cap, duplicate rejection), added Windows `msvcrt.locking` alongside POSIX `fcntl.flock`, recorded `CODE_LINE_TOO_LONG_SKIP` and `PARTIAL_SCOPE_FILTER` in `coverage_events`, and surfaced `presence_only` signature status across reports.
* **Tests:** Expanded suite from `44` to `74` passing tests (`tests/test_audit_fixes.py`, `tests/test_p0_p1_regressions.py`, `tests/test_v43_horizon0.py`).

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
