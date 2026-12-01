# DexSect

> **Modular Android Unpacking, Catalog-Driven Static Inspection & Reporting Toolkit**
> Zero mandatory Python dependencies — runs seamlessly across **Linux**, **macOS**, **Termux (Android ARM64)**, and **POSIX** environments.

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Catalog: 152 Items](https://img.shields.io/badge/Extraction%20Catalog-152%20Specs%20%7C%2018%20Domains-teal.svg)](docs/EXTRACTION_CATALOG.md)
[![Report Locales: 10 Languages](https://img.shields.io/badge/HTML%20Reports-10%20Languages%20(LTR%20%26%20RTL)-purple.svg)](#-multilingual-mobile-first-reports)

**DexSect** (*Dex + Dissect*) is an end-to-end static analysis and reverse-engineering toolkit built for security researchers, malware analysts, and Android developers. It takes an Android package—or even a single raw artifact like a `.dex`, `.so`, `.bundle`, or binary `AndroidManifest.xml`—and turns it into a cleanly organized workspace indexed by **SQLite + FTS5**, backed by a **152-item Extraction Catalog** with full file/line provenance, and viewable through a **mobile-first multilingual HTML5 dashboard** or queried directly from the command line.

---

## Table of Contents

- [Why DexSect?](#-why-dexsect)
- [Core Architecture](#-core-architecture)
- [Installation](#-installation)
- [Quick Start](#-quick-start)
- [Unpacking Pipeline & Resilience](#-unpacking-pipeline--resilience)
- [Catalog-Driven Static Inspection](#-catalog-driven-static-inspection)
- [Flexible Query, Search & Export](#-flexible-query-search--export)
- [Multilingual Mobile-First Reports](#-multilingual-mobile-first-reports)
- [Standalone Tools (Single-Artifact Mode)](#-standalone-tools-single-artifact-mode)
- [CLI Reference & Built-in Help](#-cli-reference--built-in-help)
- [Workspace Directory Layout](#-workspace-directory-layout)
- [Framework & Binary Support Matrix](#-framework-support-matrix)
- [Configuration & Extensibility](#-configuration--extensibility)
- [Testing & Verification](#-testing--verification)

---

## Why DexSect?

Inspecting modern Android applications with isolated single tools breaks down quickly:

* **Multi-APK App Bundles:** Apps distributed as `.xapk`, `.apks`, or `.apkm` split code, native libraries, and locale resources across multiple APKs.
* **Nested / Plugin APKs:** Loader applications frequently embed secondary `.apk` payloads inside `assets/` or `res/`.
* **Massive Multi-DEX OOM Failures:** Large APKs with 15+ DEX files regularly crash `jadx` with `OutOfMemoryError` on constrained RAM environments.
* **Cross-Platform Frameworks:** Business logic often lives outside Java/Kotlin inside **Flutter** (`libapp.so`), **React Native** (`index.android.bundle` / **Hermes** bytecode), **Unity** (`IL2CPP` / `Mono`), **Cordova / Ionic / Capacitor**, or **Xamarin**.
* **Modern Signing & Minified JS:** Target SDK 33+ apps use **APK Signature Scheme v2/v3** without `META-INF/*.RSA` files, and SDK bundles ship single-line minified `.min.js` files hundreds of kilobytes long.
* **Unsearchable Output Dumps:** Raw text reports bury researchers under tens of thousands of unindexed files.

**DexSect solves all of these in one unified, fault-tolerant toolkit.**

---

## Core Architecture

DexSect strictly separates **Unpacking & Preparation** (`phases/`) from **Static Inspection** (`inspectors/` via `InspectPlugin`) and **Reporting** (`reporting/` via `ReportPlugin`), coordinated around a central `workspace.json` contract:

```text
  Input (.apk / .xapk / .apks / .apkm / .dex / .so / .bundle / .xml / unpacked dir)
        │
        ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │  STAGE A :: UNPACKING PIPELINE (Named, Composable Phases)           │
  │  decode ──► decompile ──► fingerprint ──► frameworks ──► native     │
  │                                                            │        │
  │                                                  workspace.json +   │
  │                                                  UNPACK_MAP.txt/.md │
  └─────────────────────────────────────────────────────────────────────┘
        │
        ▼  (--inspect or `dexsect inspect`)
  ┌─────────────────────────────────────────────────────────────────────┐
  │  STAGE B :: 152-ITEM CATALOG ENGINE (9 Modular Inspectors)          │
  │  bundle │ signing │ manifest │ resources │ dex │ assets_db          │
  │  code   │ native_fw │ scanner                                       │
  │                     │                                               │
  │                     ▼                                               │
  │        10_Analysis/findings.db (SQLite + FTS5)                      │
  │        10_Analysis/inspection_summary.json                          │
  └─────────────────────────────────────────────────────────────────────┘
        │
        ├──► `dexsect query` / `dexsect search`  (table, values, json, jsonl, csv, tsv, md)
        │
        └──► STAGE C :: `dexsect report` (--lang en|ar|zh|es|fr|ru|pt|de|ja|tr)
             └──► ANALYSIS_REPORT.html (Mobile-First) + .md + .json
```

### Repository Structure

```text
dexsect/
├── pyproject.toml
├── LICENSE
├── README.md
├── .github/workflows/ci.yml
├── docs/
│   └── EXTRACTION_CATALOG.md        # Human-readable specification of all 152 catalog items
├── tests/
│   ├── test_parsers.py
│   ├── test_pipeline.py
│   └── test_inspect.py
└── src/dexsect/
    ├── cli.py                       # Unified CLI, auto-detect router, shortcuts & help topics
    ├── catalog/
    │   └── EXTRACTION_CATALOG.json  # Machine-readable catalog schema (v1.0.0)
    ├── locales/                     # External UI translations (en, ar, zh, es, fr, ru, pt, de, ja, tr)
    ├── core/
    │   ├── config.py                # ~/.config/dexsect/config.json & tool discovery
    │   ├── context.py               # WorkspaceState (workspace.json), ErrorRecord, PluginRegistry
    │   ├── i18n.py                  # External JSON locale loader (built-in + user custom locales)
    │   ├── pipeline.py              # Phase orchestrator & input auto-detection
    │   ├── runner.py                # Process-group subprocess runner + JAVA_OPTS/JADX_OPTS
    │   ├── ui.py                    # Flicker-free adaptive ANSI live terminal dashboard
    │   └── utils.py                 # Chunked string extractor, SHA-256, scandir counters, JS formatter
    ├── parsers/
    │   ├── axml.py                  # Pure-Python Android Binary XML (AXML) decoder
    │   ├── bundle.py                # .apk/.xapk/.apks/.apkm extractor, manifest peek & ZIP diagnostics
    │   └── elf.py                   # Pure-Python ELF32/ELF64 & JNI demangler
    ├── phases/                      # decode, decompile, fingerprint, frameworks, native, mapper
    ├── inspectors/                  # 9 catalog inspectors (bundle, signing, manifest, resources, dex, assets_db, code, native_fw, scanner)
    ├── storage/
    │   └── findings_db.py           # SQLite + FTS5 engine, deduplicated query & multi-format exporter
    ├── plugins/                     # BaseAnalysisPlugin, InspectPlugin, ReportPlugin
    └── reporting/                   # UNPACK_MAP & mobile-first HTML5/MD/JSON report generators
```

---

## Installation

### 1. System Prerequisites

**Termux (Android ARM64):**
```bash
pkg update && pkg upgrade -y
pkg install python openjdk-17 apktool jadx git -y
termux-setup-storage
```

**Debian / Ubuntu Linux:**
```bash
sudo apt update
sudo apt install -y python3 python3-pip openjdk-17-jre apktool jadx git
```

### 2. Install DexSect
```bash
git clone https://github.com/moAbdulqader/dexsect.git
cd dexsect
pip install --no-build-isolation -e .
```

### 3. Optional External Unpackers (Enhanced Stage 4 Support)
DexSect includes built-in pure-Python extractors for every supported framework, and automatically delegates to external tools when installed:
```bash
# React Native Hermes bytecode decompiler & disassembler (pure Python)
pip install --upgrade git+https://github.com/P1sec/hermes-dec.git

# High-accuracy JavaScript formatter
pip install jsbeautifier
```
*(Optional binaries also detected automatically when present in `PATH` or configured via `config.json`/env vars: `blutter`, `Il2CppDumper`, `ilspycmd`, `hbctool`, `readelf`.)*

### 4. Verify Environment Health
```bash
dexsect doctor
```

---

## Quick Start

### Unpack Only (Default Behavior)
```bash
dexsect app.apk
```
DexSect peeks the APK's package name and version before decoding, and automatically creates a clean numbered workspace inside `./dexsect_runs/`:
```text
./dexsect_runs/01_com.example.app_1.4.2-20261130/
```

### Full End-to-End Pipeline (Unpack + 152-Item Inspect + Reports)
```bash
dexsect app.apk --inspect --report
```

### Generate an Arabic (RTL) Report or Refer to Runs by Number
```bash
# Refer to run #01 simply as '01' (or use 'latest' for your most recent run)
dexsect report 01 --lang ar

# See every Catalog ID extracted in run #01
dexsect query 01 --summary
```

---

## Unpacking Pipeline & Resilience

DexSect's unpacking pipeline executes six named phases in order (`decode` -> `decompile` -> `fingerprint` -> `frameworks` -> `native` -> `map`):

* **Recursive Embedded APK Discovery:** Automatically locates secondary `.apk` files hidden inside `assets/` or `res/`, hashes them (`SHA-256`) to prevent duplicates/cycles, and decodes them recursively up to `--max-depth`.
* **Automatic Per-DEX JADX Fallback:** If `jadx` fails with `OutOfMemoryError` while loading massive multi-DEX APKs (e.g., 15+ DEX files), DexSect automatically extracts and decompiles each `classes*.dex` individually one by one—preventing memory crashes without manual intervention.
* **Granular Phase & Sub-Task Filtering (`--only` / `--skip`):**
  * Skip whole phases: `--skip decompile`, `--skip frameworks`, `--skip native`
  * Skip granular sub-tasks: `smali`, `res`, `debug-info`, `lang-splits`, `embedded`, `inventory`, `disasm`, `so-strings`
  ```bash
  # Example: Unpack XAPK skipping language-only splits and .so raw strings
  dexsect app.xapk -j 4 --skip lang-splits,so-strings

  # Example: Run only Apktool decode and Native ELF unpacking
  dexsect app.apk --only decode,native,map
  ```
* **Safe Interrupts & `--resume`:** Press `Ctrl + C` at any time to terminate child JVM/tool processes cleanly, save `workspace.json` and `UNPACK_MAP`, and resume later with `--resume`.
* **Structured Error Audit Trail:** All failed or partial tasks (such as JADX `PARTIAL_OK` runs) are logged with exit codes, target names, and exact task log paths in `07_Logs/errors.log`, `07_Logs/errors.json`, and `09_Reports/UNPACK_MAP.txt`.

---

## Catalog-Driven Static Inspection

Guided by the official **152-item Extraction Catalog (`docs/EXTRACTION_CATALOG.md`)**, `dexsect inspect` enforces two strict engineering rules:
1. **Evidence Only:** Every finding is grounded directly in unpacked files or deterministic local correlations—no guessed descriptions or external cloud lookups (`EXT-001..005` are cleanly reserved for future enrichment plugins).
2. **Full Provenance:** Findings retain `unit_id`, `layer`, `file_path`, `line_no`, `class_name`, `method_name`, and `raw_value`.

### What the 9 Inspectors Extract

| Inspector | Catalog Coverage | Key Capabilities |
| :--- | :--- | :--- |
| **`bundle`** | `BND-001..002` | Main, Split, and nested Embedded APK hierarchy, sizes, and `SHA-256` correlation |
| **`signing`** | `SIG-001..007` | Parses **both v1 (`META-INF/*.RSA/.DSA/.EC`) and v2/v3 APK Signature Block (`APK Sig Block 42`)** X.509 DER certificates (Subject, Issuer, Serial, Validity, SHA-256/SHA-1, Debug/TestKey check) |
| **`manifest`** | `APP-*`, `PER-*`, `ACT/SRV/REC/PRO-*`, `INT-*`, `SEC-001/002/008` | Package metadata, flags, permissions, duplicate permissions across splits, exported & unprotected components, deep links & `autoVerify` App Links, `network_security_config.xml` rules, and linked `FileProvider` `res/xml/*.xml` path extraction |
| **`resources`** | `RES-001..005`, `CFG-001..003` | `public.xml` IDs, `strings.xml`, localization qualifiers, `res/xml` & `res/raw`, compiled Firebase/Google/OAuth keys inside `strings.xml`, `google-services.json`, `.env`, and `.properties` |
| **`dex`** | `DEX-001..004`, `APP-020` (BuildMeta) | Binary DEX header versions (`035`/`037`) and exact class/method/field/string counts; `META-INF/*.version`, `app-metadata.properties`, and `kotlin-tooling-metadata.json` library/AGP/Compose/Kotlin versions; automatic Smali sensitive API scan when Java sources are absent |
| **`assets_db`** | `AST-001..005`, `DB-001..003` | Magic-byte inspection, `SHA-256` deduplication, ML model & nested archive detection, and read-only **SQLite** schema inspection (tables, columns, PK/FK, triggers, views, exact row counts, plus capped sample rows in `deep` mode) |
| **`code`** | `COD-*`, `COD-GAP-001`, `KOT-*`, `REF-*`, `NAPI-*`, `PER-010/011`, `SEC-003..007` | Single-pass pre-filtered scanner over decompiled Java/Kotlin: code stats, `native` declarations, Kotlin `@Metadata`, **Smali vs JADX recovery gap** (classes missing from JADX), undeclared code permissions, reflection/`DexClassLoader`, WebView/Crypto/TrustManager/Anti-Tamper indicators |
| **`native_fw`** | `NAT-001..005`, `FLT/RN/UNT/WEB/XAM` | Pure-Python ELF32/64 analysis, **ELF hardening flags (`NX`, `RELRO`, `PIE`, `Stripped`)**, **JNI `Java_*` cross-referencing** against Java `native` declarations, plus extracted hybrid framework metadata |
| **`scanner`** | `URL-*`, `NET-*`, `CFG-004/005`, `STR-*`, `NAT-006` | Multi-layer single-pass scanner across raw DEX strings, Java, Resources, Assets (without truncating long minified `.min.js` lines!), Frameworks, and Native `.so` strings for URLs, domains, IPs, emails, embedded paths, DB URIs, and secret/key candidates |

### Inspection Depth Profiles (`--profile`)
* `--profile fast`: Manifest, Signing, Bundles, DEX Headers, Basic Resources/Assets, Native ELF metadata & hardening, Frameworks.
* `--profile standard` *(default)*: Everything in `fast` + SQLite schemas, full single-pass URL/Domain/Secret/Code/API scanning, JADX recovery gap, JNI cross-referencing.
* `--profile deep`: Everything in `standard` + full class/type catalog (`COD-001`), full ELF symbol export tables (`NAT-004`), SQLite sample records (`DB-003`), UUIDs, `public.xml` complete map, and full string indexing (`STR-001`) in `findings.db` for `search --strings`.

---

## Flexible Query, Search & Export

Every inspection writes to an indexed **SQLite + FTS5** database (`10_Analysis/findings.db`), allowing instant slicing and exporting into any standard format (`table`, `values`, `json`, `jsonl`, `csv`, `tsv`, `md`):

```bash
# 1. Discover what Catalog IDs exist in a workspace
dexsect query 01 --summary

# 2. Extract specific Catalog IDs (supports wildcards like URL-*, ACT-*)
dexsect query 01 --id ACT-005
dexsect query 01 --id SIG-002,SIG-004 --format json

# 3. Filter by domain, unit, or source layer and export directly to disk
dexsect query 01 --id URL-001 --layer java,assets --unique --format values -o urls.txt
dexsect query 01 --domain Permissions --format csv -o permissions.csv
dexsect query 01 --id NAT-005 --unit 0002 --format md -o embedded_jni.md

# 4. Full-text FTS5 or regex search across all layers
dexsect search 01 firebase --format table
dexsect search latest "AIza[0-9A-Za-z\-_]{35}" --regex --format json -o keys.json

# 5. Search raw indexed string literals (when inspected with --profile deep)
dexsect search 01 "internal_token" --strings --layer java
```

---

## Multilingual Mobile-First Reports

Generate a self-contained single-file **`ANALYSIS_REPORT.html`** (no internet/CDN required), alongside **`ANALYSIS_REPORT.md`** and **`ANALYSIS_REPORT.json`**:

```bash
# Default English report
dexsect report 01

# Arabic RTL responsive report
dexsect report 01 --lang ar

# Inspect and immediately generate a Chinese or Spanish HTML report
dexsect inspect 01 --report --lang zh
```

### HTML5 Report Features
* **Mobile-First Responsive Layout:** Displays clean tables on desktop and automatically transforms rows into touch-friendly stacked cards on mobile screens (`<= 768px`) with zero horizontal scrolling.
* **Instant Client-Side Search & Filters:** Filter live by keyword, APK Unit (`0001`, `0002`...), or Source Layer (`manifest`, `java`, `dex`, `assets`, `native`, `resources`, `framework`).
* **One-Click Copy & Filtered JSON Export:** Copy any extracted value straight to clipboard or download filtered results as `.json`.
* **Dark & Light Themes:** Built-in theme toggle with branded DexSect UI.
* **10 Built-in External Locales (Zero-Code Extensibility):**
  `en` (English), `ar` (العربية — RTL), `zh` (简体中文), `es` (Español), `fr` (Français), `ru` (Русский), `pt` (Português), `de` (Deutsch), `ja` (日本語), `tr` (Türkçe).
  Add any new language simply by dropping a JSON file into `src/dexsect/locales/<lang>.json` or `~/.config/dexsect/locales/<lang>.json` without modifying Python code.

---

## Standalone Tools (Single-Artifact Mode)

DexSect works directly on individual external files without requiring a full APK workspace:

| Command | Target Example | Behavior |
| :--- | :--- | :--- |
| `dexsect decode <xml>` | `AndroidManifest.xml` | Pure-Python decoder converts Binary Android XML (AXML) to UTF-8 XML (`-o out.xml` or stdout) |
| `dexsect decode <apk>` | `app.xapk` | Runs Apktool recursive decode & bundle extraction only |
| `dexsect decompile <dex>` | `classes2.dex` | Decompiles standalone `.dex` (or `.apk`) via JADX |
| `dexsect fingerprint <target>` | `app.apk` or `./decoded` | Inspects frameworks, Hermes version & packers directly from ZIP or unpacked dir |
| `dexsect framework <file>` | `index.android.bundle` | Auto-detects Plain JS vs Hermes bytecode and beautifies/decompiles/disassembles it |
| `dexsect framework <file>` | `libapp.so` / `global-metadata.dat` | Extracts Dart packages/strings or Unity namespaces/symbols |
| `dexsect native <so>` | `libnative.so` or `./lib/` | Parses ELF32/64 headers, `DT_NEEDED`, exports/imports, demangled `Java_*` JNI & strings |
| `dexsect doctor` | — | Audits installed core tools, optional unpackers, and available locales |

---

## CLI Reference & Built-in Help

```text
dexsect [command] [target] [options]

Unpack & Pipeline Commands:
  unpack (run)   Full customizable unpack pipeline (default when passing a target directly)
  decode         Decode APK/Bundle via Apktool OR decode binary AndroidManifest.xml
  decompile      Decompile APK or standalone .dex file to Java/Kotlin via JADX
  fingerprint    Detect runtime stack, hybrid frameworks, Hermes version & packers
  framework      Unpack standalone Flutter / React Native / Unity / Web / Xamarin artifacts
  native         Unpack ELF32/64 metadata, DT_NEEDED, exports/imports, JNI & strings
  map            Regenerate UNPACK_MAP.txt and UNPACK_MAP.md from a workspace

Inspection, Query & Reporting Commands:
  inspect        Run 152-item catalog inspection into 10_Analysis/findings.db
  query          Filter, summarize (--summary), extract & export findings
  search         Fast FTS5 or regex search across findings or deep strings
  report         Generate responsive HTML (10 languages), Markdown & JSON reports
  catalog        Browse the official 152-item Extraction Catalog

Guides & Diagnostics:
  help [topic]   Detailed CLI guides (topics: query, phases, standalone, examples)
  doctor         Inspect installed system tools, locales & environment health
```

For full interactive examples inside your terminal:
```bash
dexsect --help
dexsect help query
dexsect help phases
dexsect help standalone
dexsect help examples
```

---

## Workspace Directory Layout

```text
dexsect_runs/01_com.example.app_1.0.0-20261130/
├── workspace.json             # Central state & path index (Schema 3.0)
├── 00_Bundle_Extracted/       # Extracted split APKs from .xapk/.apks/.apkm
├── 01_Main_APK/decoded/       # Decoded main APK (AndroidManifest.xml, res, smali, assets, lib)
├── 02_Split_APKs/             # Decoded split APKs
├── 03_Embedded_APKs/          # Recursively decoded embedded APKs (without sequential prefix)
├── 04_Java_Src/               # Decompiled Java/Kotlin sources (JADX)
├── 05_Frameworks/             # Unpacked Flutter / React Native / Unity / Web / Xamarin
├── 06_Native_Libs/            # ELF metadata, demangled JNI exports, symbols & strings per .so
├── 07_Logs/                   # session.log, errors.log, errors.json, tasks/*.log
├── 08_Inventory/              # apks.tsv, files.tsv, bundle_manifest.json
├── 09_Reports/                # UNPACK_MAP.txt/.md + ANALYSIS_REPORT.html/.md/.json
└── 10_Analysis/               # findings.db (SQLite + FTS5) & inspection_summary.json
```

---

## Framework & Binary Support Matrix

| Runtime / Target | Built-in Capabilities (Zero External Python Deps) | Optional Tool Integration |
| :--- | :--- | :--- |
| **Native (Java / Kotlin)** | Apktool decode, JADX decompile + Per-DEX fallback, AXML decoder, v1/v2/v3 cert parser, ELF32/64 & JNI demangler | `apktool`, `jadx`, `keytool`/`openssl`, `readelf` |
| **Flutter** | `flutter_assets` index, `package:*.dart` extraction, `libapp.so` chunked strings | `blutter` |
| **React Native (JS)** | Linear JS pretty-printer | `js-beautify` |
| **React Native (Hermes)** | HBC magic & version extraction + string table extraction | `hbc-decompiler`, `hbc-disassembler` (`hermes-dec`), `hbctool` |
| **Unity (IL2CPP)** | `global-metadata.dat` encryption & version check, C# namespaces & strings | `Il2CppDumper` |
| **Unity (Mono) / Xamarin** | `.dll` custom vs system inventory & metadata extraction | `ilspycmd` |
| **Cordova / Ionic / Capacitor** | Pure-Python JS formatting across `www/` & `public/`, `.js.map` detection | `js-beautify` |

---

## Configuration & Extensibility

### User Configuration (`~/.config/dexsect/config.json`)
Set persistent defaults, custom workspace root (`runs_dir`), JVM memory limits, or external tool paths:
```json
{
  "runs_dir": "~/dexsect_runs",
  "jobs": 4,
  "jadx_jobs": 2,
  "java_xmx": "1536m",
  "tool_paths": {
    "blutter": "/path/to/blutter/blutter.py",
    "Il2CppDumper": "/usr/local/bin/Il2CppDumper"
  }
}
```

### Plugin & Enrichment Architecture
`PluginRegistry` (`src/dexsect/core/context.py`) and `BaseAnalysisPlugin` (`src/dexsect/plugins/base.py`) let developers add custom inspectors, analyzers, or external enrichment lookups (`EXT-001..005` in `EXTRACTION_CATALOG.json`) directly on top of `workspace.json` and `findings.db` without modifying core unpacking phases.

---

## Testing & Verification

Run the automated unit test suite (requires only Python standard library):
```bash
python3 -m unittest discover -s tests -v
```

Tests verify synthetic Binary AXML decoding, ELF64 parsing & JNI demangling, `.xapk` bundle splitting, Hermes/Unity magic detection, sequential workspace numbering & shortcuts, SQLite/FTS5 querying, un-truncated minified JS scanning, embedded SQLite database inspection, and RTL/LTR multilingual HTML report generation.

---

## License

MIT License — see [LICENSE](LICENSE).