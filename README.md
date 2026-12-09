<p align="center">
  <img src="https://raw.githubusercontent.com/moAbdulqader/dexsect/main/docs/images/banner.png" alt="DexSect Banner" width="100%">
</p>

# DexSect

> **Cross-Platform Android Unpacking, Catalog-Driven Static Inspection & Reporting Toolkit**  
> Zero mandatory Python dependencies — built for **Linux**, **macOS**, **Windows**, and **Termux (Android ARM64)**.

[![Version: v4.2.0](https://img.shields.io/badge/version-4.2.0-FF8C24.svg)](https://github.com/moAbdulqader/dexsect)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![PyPI version](https://img.shields.io/pypi/v/dexsect.svg)](https://pypi.org/project/dexsect/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20mandatory-34D399.svg)](#installation)

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://github.com/moAbdulqader/dexsect/blob/main/LICENSE)
[![Catalog: 153 Items](https://img.shields.io/badge/Extraction%20Catalog-153%20Specs%20%7C%2018%20Domains-B83B5E.svg)](https://github.com/moAbdulqader/dexsect/blob/main/docs/EXTRACTION_CATALOG.md)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-FF8C24.svg)](#-multilingual-interactive-reports--sarif-210)
[![Report Locales: 10 Languages](https://img.shields.io/badge/Reports-10%20Languages%20(LTR%20%26%20RTL)-purple.svg)](#-multilingual-interactive-reports--sarif-210)

**DexSect** (*Dex + Dissect*) is a resilient, modular static reverse-engineering and binary inspection platform built for security researchers, malware analysts, DFIR teams, and Android engineers. Point it at an `.apk`, a split bundle (`.xapk`, `.apks`, `.apkm`), an externally unpacked folder, or a standalone `.dex`, `.so`, `.bundle`, or binary `AndroidManifest.xml`—and DexSect transforms it into a clean, numbered, **SQLite + FTS5** indexed workspace backed by an evidence-only **153-item Extraction Catalog**, complete with file/line provenance, confidence scoring, scope isolation (`app` vs `third_party`), cross-layer tracing (`trace`), version diffing (`diff`), built-in & custom rule packs (`--rules`), **SARIF 2.1.0** output, and an interactive desktop/mobile HTML5 dashboard in **10 full languages**.

---

## Table of Contents

- [Why DexSect?](#why-dexsect)
- [What's New in v4.2.0, v4.1.0 & v4.0.0](#whats-new-in-v420-v410--v400)
- [Architecture](#architecture)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Unpacking Pipeline & Binary Resilience](#unpacking-pipeline--binary-resilience)
- [Catalog-Driven Inspection, Confidence & Scope](#catalog-driven-inspection-confidence--scope)
- [Cross-Layer Trace, Version Diff, Rules & Sharing](#cross-layer-trace-version-diff-rules--sharing)
- [Flexible Query, Search & Export](#flexible-query-search--export)
- [Multilingual Interactive Reports & SARIF 2.1.0](#multilingual-interactive-reports--sarif-210)
- [Standalone Single-Artifact Tools](#standalone-single-artifact-tools)
- [CLI Reference & Built-in Help](#cli-reference--built-in-help)
- [Workspace Directory Layout](#workspace-directory-layout)
- [Framework & Binary Support Matrix](#framework--binary-support-matrix)
- [Configuration, Security & Extensibility](#configuration-security--extensibility)
- [Testing & Verification](#testing--verification)

---

## Why DexSect?

Real-world Android targets routinely defeat single-tool workflows:

* **Split Bundles & Nested Payloads:** Modern apps arrive fragmented across `.xapk`/`.apks`/`.apkm` archives or conceal secondary `.apk`/`.dex` payloads inside `assets/` and `res/`.
* **JADX OOM & Resource Protectors:** Large 15+ DEX apps trigger `OutOfMemoryError` in `jadx`, heavily obfuscated methods fail decompilation, and `AndResGuard` breaks `apktool`.
* **Hidden & Stripped Native Code:** Malware and SDKs hide `.so` ELF binaries inside `assets/` or `jniLibs/` (even with no `lib/` directory) or strip ELF section headers (`e_shoff = 0`) and symbols.
* **Third-Party SDK Starvation:** Tens of thousands of ad, telemetry, and boilerplate strings drown out the application's actual logic in naive scanners.
* **Cross-Platform & Minified Apps:** Business logic often resides inside **Flutter** (`libapp.so`), **React Native** (`index.android.bundle` / **Hermes** bytecode), **Unity** (`IL2CPP` / `Mono`), **Cordova / Ionic / Capacitor**, **Xamarin**, `.js.map` SourceMaps, or single-line `.min.js` bundles.

**DexSect handles every one of these failure modes out of the box using only the Python 3.10+ standard library, while seamlessly orchestrating optional external tools when installed.**

---

## What's New in v4.2.0, v4.1.0 & v4.0.0

### v4.2.0 — Production Hardening, Full Local Catalog Coverage & Precision
* **100% Local Catalog Coverage (148/148 Specs):** Completed `PER-012` (permission references across `res/` XML), `SEC-007` FileProvider exposure (`root-path` / `external-path`), `REC-005` receiver permissions, and `RES-002` `arrays.xml` parsing (`<string-array>` / `<array>`), alongside full AAPT2 `ResourceMap` attribute resolution (`scheme`, `host`, `networkSecurityConfig`, `compileSdkVersion`, `autoVerify`, `readPermission`, etc.) and UTF-8 BOM handling in `axml.py`.
* **Deep Binary & Smali Resilience:**
  * Fixed hidden `.so`/ELF discovery in `assets/`/`jniLibs/` even when `lib/` does not exist, while strictly honoring `--all-so False` on framework-only hybrid apps.
  * Enabled `PT_DYNAMIC` ELF fallback on partial-stripped `.so` binaries and added `_0xxxx` Unicode decoding (e.g. `$` for inner classes) in JNI demangling.
  * Dual-certificate inspection across **v1 + v2/v3/v3.1** signing blocks (catching v3 key-rotation certificates without duplicating identical certs).
  * Extended Smali gap fallback (`COD-GAP-001/002`) to partially-failed JADX classes and `$` inner classes with app-code priority, removed the 80-line Java import limit on class indexing, and enabled `smali*` scanning + `CUSTOM-CRYPTO-004` in `CustomRulesInspector`.
* **Precision Scope, Trace, SARIF & Cross-Platform Safety:**
  * Normalized relative manifest component names (`.MainActivity`) so `scope == "app"` and cross-layer `trace` stay accurate.
  * Fixed `TracePlugin` library correlation (`libzlib.so`) and infix substring matching in `FindingsDB`, added `read_only=True` database mode, unit-scoped `--unit` re-inspection, wildcard `--only URL-*` filtering, and content-based `analysis_hash` for rules.
  * Prioritized critical security findings (`SEC-*`, `SIG-006`) in **SARIF 2.1.0**, fixed HTML Explorer column alignment + `file://` clipboard copy, hardened Windows process-tree cleanup (`taskkill /T`), Windows-safe SourceMap paths, strict `is_relative_to()` Zip-Slip guards, and **100% UI + Markdown translation parity across all 10 built-in locales**.

### v4.1.0 — Smali Gap Recovery, Confidence Scoring & DevSecOps
* **Automatic JADX Failure Recovery (`COD-GAP-002`) & `--jadx-args`:** Captures JADX method warnings/errors into `jadx_failed_items.json` with automatic Smali fallback scanning and direct `--jadx-args` pass-through.
* **Reliability & Confidence (`--confidence high|medium|low`):** Structural certainty scoring across all 153 catalog specifications inside `findings.db`.
* **Built-in Rule Packs (`--rules builtin`):** Curated `crypto_audit`, `anti_analysis`, and `secrets_extended` packs ready immediately or composable with custom JSON packs.
* **SARIF 2.1.0, `--deterministic`, `explain`, `pack`, `--low-mem` & Live UI Ticker:** OASIS SARIF 2.1.0 export, SHA-256 `analysis_hash`, workspace archiving (`.zip`/`.tar.gz`), catalog lookup, low-RAM preset, and background 0.25s terminal dashboard ticker.

### v4.0.0 — Unified Brand Identity & Deep Investigation
* Official DexSect palette across redesigned TUI pipeline strip and responsive HTML v2 dashboard, global `dexsect runs` registry, scope isolation (`app | third_party | boilerplate`), `dexsect trace`, `dexsect diff`, `.js.map` SourceMaps, and 10 UI locales.

---

## Architecture

DexSect strictly separates **Unpacking (`phases/`)**, **Inspection (`inspectors/` via `InspectPlugin`)**, **Investigation Plugins (`diff`, `trace`)**, and **Reporting (`reporting/` via `ReportPlugin`)** around `workspace.json` and `10_Analysis/findings.db`:

```text
  Target (.apk / .xapk / .apks / .apkm / .dex / .so / .bundle / .xml / dir)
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
  │  STAGE B :: 153-ITEM CATALOG ENGINE (9 Inspectors + Custom Rules)   │
  │  bundle │ signing │ manifest │ resources │ dex │ assets_db          │
  │  code (shared scan + Smali fallback) │ native_fw │ scanner │ rules  │
  │                     │                                               │
  │                     ▼                                               │
  │        10_Analysis/findings.db (SQLite + FTS5 findings & strings)   │
  │        10_Analysis/inspection_summary.json (+ analysis_hash)        │
  └─────────────────────────────────────────────────────────────────────┘
        │
        ├──► `dexsect query` / `dexsect search`  (table, values, json, jsonl, csv, tsv, md)
        ├──► `dexsect trace` / `dexsect diff` / `dexsect pack`
        └──► STAGE C :: `dexsect report`         (HTML v2 / MD / JSON / SARIF 2.1.0)
```

### Repository Structure

```text
dexsect/
├── pyproject.toml
├── LICENSE
├── SECURITY.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── CHANGELOG.md
├── README.md
├── .editorconfig
├── .gitattributes
├── .github/workflows/ci.yml             # Multi-OS CI (Ubuntu 3.10–3.14, macOS, Windows) + Ruff + Pytest
├── docs/
│   ├── API.md                           # Developer & plugin integration guide
│   ├── EXTRACTION_CATALOG.md            # Human-readable specification of all 153 catalog items
│   └── images/banner.png                # Project cover banner
├── tests/                               # 44 unit, regression, integration & malformed-input fuzz tests
└── src/dexsect/
    ├── cli.py                           # Unified CLI, auto-detect router, shortcuts & help guides
    ├── catalog/
    │   └── EXTRACTION_CATALOG.json      # Machine-readable catalog schema (v1.1.0, 153 specs)
    ├── locales/                         # 10 full JSON translations (en, ar, zh, es, fr, ru, pt, de, ja, tr)
    ├── rules/                           # Bundled rule packs (crypto_audit, anti_analysis, secrets_extended)
    ├── core/
    │   ├── config.py                    # OS-aware tool discovery & user config.json
    │   ├── context.py                   # WorkspaceState (workspace.json), ErrorRecord, PluginRegistry
    │   ├── i18n.py                      # External JSON locale loader (built-in + custom locales)
    │   ├── pipeline.py                  # Phase orchestrator, workspace resume & input auto-detection
    │   ├── platform_utils.py            # Windows/POSIX VT100, XDG/AppData paths & global RunsRegistry
    │   ├── runner.py                    # Cross-platform subprocess runner + process-tree timeout + JAVA_OPTS
    │   ├── theme.py                     # Official DexSect brand palette & 24-bit Truecolor ANSI
    │   ├── ui.py                        # Background-ticking live terminal UI with stage strip
    │   └── utils.py                     # Chunked UTF-8/UTF-16LE strings, SHA-256, scandir, JS formatter
    ├── parsers/
    │   ├── axml.py                      # Pure-Python Binary AXML decoder (AOSP ResourceMap + BOM)
    │   ├── bundle.py                    # .apk/.xapk/.apks/.apkm extractor, streaming peek & Zip-Slip guard
    │   └── elf.py                       # Pure-Python ELF32/64 (SHT + PT_DYNAMIC fallback) & JNI demangler
    ├── phases/                          # decode, decompile, fingerprint, frameworks, native, mapper
    ├── inspectors/                      # 9 built-in catalog inspectors + custom_rules + text_scanner
    ├── storage/
    │   └── findings_db.py               # SQLite + FTS5 engine (read-write & read-only URI modes)
    ├── plugins/                         # BaseAnalysisPlugin, InspectPlugin, ReportPlugin, DiffPlugin, TracePlugin
    └── reporting/                       # UNPACK_MAP, HTML v2 dashboard, MD/JSON, Diff HTML & SARIF 2.1.0
```

---

## Installation

### 1. System Prerequisites

* **Linux (Debian / Ubuntu):**
  ```bash
  sudo apt update && sudo apt install -y python3 python3-pip openjdk-17-jre apktool jadx git
  ```
* **macOS (Homebrew):**
  ```bash
  brew install python openjdk@17 apktool jadx git
  ```
* **Windows (Winget / Scoop):**
  ```powershell
  winget install EclipseAdoptium.Temurin.17.JDK
  scoop install apktool jadx
  ```
* **Termux (Android ARM64):**
  ```bash
  pkg update && pkg upgrade -y
  pkg install python openjdk-17 apktool jadx git -y
  termux-setup-storage
  ```

### 2. Install DexSect

* **From PyPI (Recommended):**
  ```bash
  pip install dexsect
  ```

* **From Source (GitHub):**
  ```bash
  git clone https://github.com/moAbdulqader/dexsect.git
  cd dexsect
  pip install --no-build-isolation -e .
  ```
  *(For development tools `pytest`, `pytest-cov`, and `ruff`: `pip install --no-build-isolation -e ".[dev]"`.)*

### 3. Optional External Unpackers
DexSect includes built-in pure-Python extractors for every supported framework and automatically delegates to external tools when available:
```bash
# React Native Hermes bytecode decompiler & disassembler (pure Python)
pip install --upgrade git+https://github.com/P1sec/hermes-dec.git

# High-accuracy JavaScript formatter
pip install jsbeautifier
```
*(Also auto-detected when present in `PATH` or configured via `config.json`/env vars: `blutter`, `Il2CppDumper`, `ilspycmd`, `hbctool`, `readelf`.)*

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
DexSect peeks the package name and version via its binary AXML decoder before decoding, creating a numbered workspace inside `./dexsect_runs/`:
```text
./dexsect_runs/01_com.example.app_1.4.2-20261208/
```

### Full End-to-End Pipeline (Unpack + 153-Item Inspect + Reports)
```bash
dexsect app.apk --inspect --report
```

### With Built-in Rules, Deterministic Hash & Low-Memory Preset
```bash
dexsect app.apk --low-mem --inspect --rules builtin --deterministic --report
```

### List Runs & Work Using Shortcuts From Anywhere
```bash
dexsect runs
dexsect explain ACT-005
dexsect query 01 --summary
dexsect report latest --lang ar
```

---

## Unpacking Pipeline & Binary Resilience

DexSect runs six named, composable phases (`decode` -> `decompile` -> `fingerprint` -> `frameworks` -> `native` -> `map`):

* **Recursive Embedded APK & Hidden DEX Recovery:** Discovers secondary `.apk` files and hidden `assets/*.dex` payloads, deduplicates via `SHA-256`, and unpacks nested APKs cleanly up to `--max-depth`.
* **Automatic `apktool --no-res` Fallback:** If resource-obfuscated APKs (`AndResGuard`) break `apktool`, DexSect automatically retries `--no-res` and restores readable `AndroidManifest.xml` via its pure-Python AXML parser.
* **Automatic Per-DEX JADX Fallback & Error Capture:** If `jadx` hits `OutOfMemoryError` on massive multi-DEX APKs (15+ DEX files), DexSect naturally sorts root `classes*.dex` (`1..N`), extracts each DEX individually, decompiles one DEX at a time, and records failed methods in `jadx_failed_items.json`.
* **Non-Standard `.so` Discovery & Stripped ELF Recovery:** Discovers ELF binaries in `lib/`, `assets/`, `jniLibs/`, and `unknown/` (even when `lib/` is absent), and falls back to `PT_DYNAMIC` + `DT_GNU_HASH` parsing for stripped or partial-stripped `.so` binaries.
* **Granular Phase & Sub-Task Control (`--only` / `--skip`):**
  * Whole phases: `decode`, `decompile`, `fingerprint`, `frameworks`, `native`, `map`
  * Granular sub-tasks: `smali`, `res`, `debug-info`, `lang-splits`, `embedded`, `inventory`, `disasm`, `so-strings`
  ```bash
  dexsect app.xapk -j 4 --skip lang-splits,so-strings
  dexsect app.apk --only decode,native,map
  ```
* **Safe Interrupts, `--timeout`, `--low-mem` & `--resume`:** Terminates child process trees cleanly on POSIX and Windows (`taskkill /T`), enforces `--timeout` limits, tunes mobile RAM via `--low-mem`, and resumes interrupted runs via `dexsect app.apk --resume` or `dexsect 01 --resume`.

---

## Catalog-Driven Inspection, Confidence & Scope

Guided by the official **153-item Extraction Catalog (`docs/EXTRACTION_CATALOG.md`)**, `dexsect inspect` guarantees **evidence-only** extraction backed by full provenance (`unit_id`, `scope`, `confidence`, `layer`, `file_path`, `line_no`, `class_name`, `method_name`):

### Scope & Confidence Isolation
* **Scope (`app` | `third_party` | `boilerplate`):** Manifest components (`ACT-*`, `SRV-*`, `REC-*`, `PRO-*`, `INT-*`, including relative `.Activity` shorthand), Java/Kotlin/Smali classes, and correlated URLs/domains (`URL-001`, `NET-001`) are tagged against the app's `packageName`. Third-party ad SDKs are capped cleanly in `standard` mode while **`scope == "app"` is never capped**. Boilerplate XML namespaces and `localhost`/`example.com` are tagged `boilerplate`.
* **Confidence (`high` | `medium` | `low`):** Deterministic structural facts (Manifest, Certificates, DEX/ELF headers, SQLite schemas) carry `high` confidence, code/URL pattern matches carry `medium`, and heuristic candidates (Base64, secret regexes, raw strings) carry `low`.

### What the Inspectors Cover

| Inspector | Catalog IDs | Capabilities |
| :--- | :--- | :--- |
| **`bundle`** | `BND-001..002` | Main, Split & nested Embedded APK hierarchy, sizes & `SHA-256` correlation |
| **`signing`** | `SIG-001..007` | Parses **v1 (`.RSA/.DSA/.EC`) and v2/v3/v3.1 APK Signature Block (`APK Sig Block 42`)** X.509 certificates (`keytool`, `openssl`, plus built-in **pure-Python ASN.1 DER parser** with key-rotation deduplication) |
| **`manifest`** | `APP-*`, `PER-001..009`, `ACT/SRV/REC/PRO-*`, `INT-001..004`, `SEC-001/002/007/008` | Metadata, `<queries>`, `<uses-feature>`, duplicate permissions, unprotected exported components, deep links & `autoVerify` App Links, `network_security_config.xml`, and `FileProvider` `res/xml/*.xml` path exposure |
| **`resources`** | `RES-001..005`, `PER-012`, `CFG-001..003` | `public.xml`, `strings.xml`, `arrays.xml`, localization qualifiers, `res/xml` & `res/raw`, resource permission refs (`PER-012`), Firebase/Google/OAuth keys, `.env` and filtered config `.properties` |
| **`dex`** | `DEX-001..004`, `APP-020` | Binary DEX headers (`035`/`037`), class/method/field/string counts, `META-INF/*.version` / `app-metadata.properties` / `kotlin-tooling-metadata.json` metadata, plus automatic Smali sensitive API scan (`DEX-004`) when Java sources are missing |
| **`assets_db`** | `AST-001..005`, `DB-001..003` | Magic-byte inspection, `SHA-256` deduplication, ML model & nested archive detection, and read-only **SQLite** schema/row-count inspection (plus capped sample rows in `deep` mode) |
| **`code`** | `COD-*`, `COD-GAP-001..002`, `KOT-*`, `REF-*`, `NAPI-*`, `PER-010/011`, `SEC-003..007` | Single-pass shared Java scan with multi-line call capture, Kotlin `@Metadata`, **Smali vs JADX recovery gap (including `$` inner classes & partially-failed JADX classes)**, undeclared permissions, reflection/`DexClassLoader`, WebView/Crypto/TrustManager/Anti-Tamper indicators |
| **`native_fw`** | `NAT-001..005`, `FLT/RN/UNT/WEB/XAM` | ELF32/64 metadata, `BuildID`, **hardening flags (`NX`, `RELRO`, `PIE`, `Stripped`)**, **JNI `Java_*` cross-referencing** against Java `native` methods, and hybrid framework metadata |
| **`scanner`** | `URL-001..004`, `NET-001..004`, `CFG-004/005`, `STR-*`, `NAT-006` | Multi-layer scanner across raw DEX strings, Java, Resources, Assets (un-truncated `.min.js` lines), Frameworks & Native strings: HTTP/WS/FTP/`file://`/`content://`/custom schemes, RFC-validated domains, IPv4, validated IPv6, Base64 with decoded preview, secrets & DB URIs |
| **`custom_rules`** | `CUSTOM-*` | Bundled (`--rules builtin`) and user-defined JSON regex packs across Java, Smali, Resources, Assets, Frameworks & Native |

### Inspection Profiles (`--profile`)
* `--profile fast`: Manifest, Signing, Bundles, DEX Headers, Basic Resources/Assets, Native ELF metadata & hardening, Frameworks.
* `--profile standard` *(default)*: Everything in `fast` + SQLite schemas, full URL/Custom-Scheme/IP/Secret/Code/API scanning, JADX recovery gap + Smali fallback, `PER-012`, JNI cross-referencing.
* `--profile deep`: Everything in `standard` + full class catalog (`COD-001`), ELF symbol export tables (`NAT-004`), SQLite sample records (`DB-003`), UUIDs, complete `public.xml`, and full string indexing (`STR-001`) into `strings_fts` for `search --strings`.

---

## Cross-Layer Trace, Version Diff, Rules & Sharing

### 1. Cross-Layer Correlation Trace (`dexsect trace`)
Follow any class, library, URL, domain, permission, or JNI symbol across Manifest → Intents → Java/Smali → Native ELF → Network:
```bash
dexsect trace 01 MainActivity
dexsect trace 01 libvidmatecodec --format json -o trace.json
```

### 2. Version-to-Version Differential Analysis (`dexsect diff`)
Compare two APK workspaces (`01` vs `02`) across metadata, permissions, exported components, deep links, domains/URLs, native `.so`/JNI, custom rules, and security indicators:
```bash
dexsect diff 01 02
dexsect diff 01 02 --scope app --format md -o diff.md
dexsect diff 01 02 --format html -o diff_report.html
```

### 3. Built-in & Custom Rule Packs (`--rules`)
Activate all bundled packs (`crypto_audit` including Smali `CUSTOM-CRYPTO-004`, `anti_analysis`, `secrets_extended`) or pass custom JSON packs:
```bash
dexsect inspect 01 --rules builtin --report
dexsect inspect 01 --rules builtin:crypto_audit,./my_rules.json --report
dexsect query 01 --id CUSTOM-*
```

### 4. Portable Workspace Packing (`dexsect pack`)
Bundle an entire workspace—or just the compact `workspace.json`, reports, `findings.db`, and logs (`--minimal`)—for sharing across teams:
```bash
dexsect pack 01 --minimal -o case_01_minimal.zip
dexsect pack 01 --format tar.gz -o case_01_full.tar.gz
```

---

## Flexible Query, Search & Export

Query `10_Analysis/findings.db` (read-only URI safe) and export into `table`, `values`, `json`, `jsonl`, `csv`, `tsv`, or `md`:

```bash
# Explain any Catalog ID in detail
dexsect explain ACT-005

# Discover all extracted Catalog IDs & counts (including STR-001)
dexsect query 01 --summary

# Filter by Catalog ID, Scope, Confidence, Layer, or Unit
dexsect query 01 --id ACT-005 --scope app --format json -o app_exported.json
dexsect query 01 --confidence high --id SEC-* --scope app --format table
dexsect query 01 --id NET-001 --scope app --unique --format values -o app_domains.txt
dexsect query 01 --id URL-001 --layer java,assets --unique --format csv -o urls.csv
dexsect query 01 --id NAT-005 --unit 0001 --format md -o jni.md

# Substring or regex search across findings or FTS5 deep strings
dexsect search 01 firebase --scope app --format table
dexsect search latest "https://.*api" --regex --unique --format values
dexsect search 01 "api_users" --strings --unique
```

---

## Multilingual Interactive Reports & SARIF 2.1.0

Generate self-contained **`ANALYSIS_REPORT.html`**, **`ANALYSIS_REPORT.md`**, **`ANALYSIS_REPORT.json`**, and **`ANALYSIS_REPORT.sarif`** (zero internet/CDN required):

```bash
dexsect report 01
dexsect report 01 --lang ar
dexsect report 01 --format sarif -o dexsect.sarif
dexsect report 01 --include-noise --full-json
```

### HTML5 Dashboard & SARIF Features
* **DexSect Branded Desktop & Mobile UI:** Fixed navigation sidebar on desktop; smooth slide-out drawer on mobile with responsive cards (`<= 768px`).
* **Executive Overview Tab:** Visual App vs 3rd-Party scope ratio bar, clickable Domain distribution bars, Signing certificates, Clean Domains cloud, Attack Surface summary & ELF hardening table.
* **All Findings Master Explorer & 3 View Modes:** Switch seamlessly between **`Table`**, **`Cards`**, and **`Grouped by ID`** (collapsible accordions showing official Catalog descriptions).
* **Precision Controls:** Quick multi-select **Catalog ID chips**, **Scope** (`All / App Code / 3rd-Party`), **Unit**, **Layer**, aligned **Column Visibility toggles**, **Regex** search, **Exclude** filter, **Sorting**, **Detail Inspector Modal** (with confidence & `file://`-compatible copy), and one-click export of filtered results to **JSON / CSV / TXT (Values)**.
* **SARIF 2.1.0 Output:** Standards-compliant `ANALYSIS_REPORT.sarif` prioritizing high-severity security items (`SEC-*`, `SIG-006`) for GitHub Code Scanning, GitLab SAST, and VS Code SARIF Viewer.
* **10 Built-in Locales (100% UI & Markdown Parity):**  
  `en` (English), `ar` (العربية — RTL), `zh` (简体中文), `es` (Español), `fr` (Français), `ru` (Русский), `pt` (Português), `de` (Deutsch), `ja` (日本語), `tr` (Türkçe).

---

## Standalone Single-Artifact Tools

Operate directly on individual external files without needing a full APK pipeline:

| Command | Target Example | Behavior |
| :--- | :--- | :--- |
| `dexsect decode <xml>` | `AndroidManifest.xml` | Pure-Python decoder converts Binary Android XML (AXML) to UTF-8 XML (`-o out.xml` or stdout) |
| `dexsect decode <apk>` | `app.xapk` | Runs Apktool recursive decode & bundle extraction only |
| `dexsect decompile <dex>` | `classes2.dex` | Decompiles standalone `.dex` (or `.apk`) via JADX |
| `dexsect fingerprint <target>` | `app.apk` or `./decoded` | Inspects frameworks, Hermes version & packers directly from ZIP or unpacked dir |
| `dexsect framework <file>` | `index.android.bundle` | Auto-detects Plain JS vs Hermes bytecode and beautifies/decompiles/disassembles it |
| `dexsect framework <file>` | `libapp.so` / `global-metadata.dat` | Extracts Dart packages/strings/SDK version or Unity namespaces/symbols |
| `dexsect native <so>` | `libnative.so` or `./lib/` | Parses ELF32/64 headers (`SHT` + `PT_DYNAMIC`), `DT_NEEDED`, `BuildID`, hardening flags, demangled `Java_*` JNI & strings |
| `dexsect doctor` | — | Audits installed core tools, optional unpackers, OS family & available locales |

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

Inspection, Investigation & Reporting Commands:
  inspect        Run 153-item catalog inspection + optional --rules into findings.db
  query          Filter, summarize (--summary), extract & export findings
  search         Fast substring, FTS5, or regex search across findings or deep strings
  trace          Correlate a class, URL, library, permission, or JNI symbol across all layers
  diff           Compare two workspaces (Terminal, Markdown, JSON, or interactive HTML)
  report         Generate responsive HTML (10 languages), Markdown, JSON & SARIF 2.1.0 reports
  pack           Export workspace as portable .zip or .tar.gz archive (--minimal supported)
  explain        Explain any Catalog ID (domain, reliability, sources & query example)
  runs           List all recorded DexSect workspaces across runs
  catalog        Browse the official 153-item Extraction Catalog

Guides & Diagnostics:
  help [topic]   Detailed CLI guides (topics: query, phases, standalone, diff, rules, examples)
  doctor         Inspect installed system tools, locales & environment health
```

Run `dexsect --help`, `dexsect -help`, or `dexsect help <topic>` anytime in your terminal.

---

## Workspace Directory Layout

```text
dexsect_runs/01_com.example.app_1.0.0-20261208/
├── workspace.json             # Central state, paths & analysis_hash (Schema 3.0)
├── 00_Bundle_Extracted/       # Extracted split APKs from .xapk/.apks/.apkm
├── 01_Main_APK/decoded/       # Decoded main APK (AndroidManifest.xml, res, smali, assets, lib)
├── 02_Split_APKs/             # Decoded split APKs
├── 03_Embedded_APKs/          # Recursively decoded embedded APKs (clean non-duplicated paths)
├── 04_Java_Src/               # Decompiled Java/Kotlin sources (JADX + embedded_dex/ + jadx_failed_items.json)
├── 05_Frameworks/             # Unpacked Flutter / RN / Unity / Web / Xamarin + sourcemaps_src/
├── 06_Native_Libs/            # ELF metadata, demangled JNI exports, symbols & strings per .so
├── 07_Logs/                   # session.log, errors.log, errors.json, tasks/*.log
├── 08_Inventory/              # apks.tsv, files.tsv, bundle_manifest.json
├── 09_Reports/                # UNPACK_MAP.txt/.md + ANALYSIS_REPORT.html/.md/.json/.sarif
└── 10_Analysis/               # findings.db (SQLite + FTS5) & inspection_summary.json
```

---

## Framework & Binary Support Matrix

| Runtime / Target | Built-in Capabilities (Zero External Python Deps) | Optional Tool Integration |
| :--- | :--- | :--- |
| **Native (Java / Kotlin)** | Apktool decode (`--no-res` fallback), JADX decompile + Per-DEX fallback + Smali gap fallback, AXML decoder (`ResourceMap` + BOM), v1/v2/v3/v3.1 cert parser (ASN.1 DER), ELF32/64 (`SHT` + `PT_DYNAMIC`) & JNI demangler | `apktool`, `jadx`, `keytool`/`openssl`, `readelf` |
| **Flutter** | `flutter_assets` index, `package:*.dart` extraction, Dart SDK version hints, `libapp.so` UTF-8/UTF-16LE strings | `blutter` |
| **React Native (JS)** | Comment-aware linear JS pretty-printer + **`.js.map` SourceMap reconstruction** | `js-beautify` |
| **React Native (Hermes)** | HBC magic & version extraction + string table extraction | `hbc-decompiler`, `hbc-disassembler` (`hermes-dec`), `hbctool` |
| **Unity (IL2CPP)** | `global-metadata.dat` encryption & version check, C# namespaces & strings | `Il2CppDumper` |
| **Unity (Mono) / Xamarin** | `.dll` custom vs system inventory & UTF-16LE/UTF-8 metadata extraction | `ilspycmd` |
| **Cordova / Ionic / Capacitor** | Pure-Python JS formatting across `www/` & `public/`, **`.js.map` SourceMap reconstruction** | `js-beautify` |

---

## Configuration, Security & Extensibility

### User Configuration (`~/.config/dexsect/config.json` or `%APPDATA%\dexsect\config.json`)
```json
{
  "runs_dir": "~/dexsect_runs",
  "jobs": 4,
  "jadx_jobs": 2,
  "java_xmx": "1536m",
  "timeout_sec": 1800,
  "tool_paths": {
    "blutter": "/path/to/blutter/blutter.py",
    "Il2CppDumper": "/usr/local/bin/Il2CppDumper"
  }
}
```

### Security, Contributing & API
* **Security Policy:** See [SECURITY.md](https://github.com/moAbdulqader/dexsect/blob/main/SECURITY.md) for threat model details and responsible vulnerability disclosure.
* **Developer & Plugin API:** See [docs/API.md](https://github.com/moAbdulqader/dexsect/blob/main/docs/API.md) for programmatic `WorkspaceState`, `FindingsDB`, `BaseInspector`, and `BaseAnalysisPlugin` usage.
* **Contributing & Changelog:** See [CONTRIBUTING.md](https://github.com/moAbdulqader/dexsect/blob/main/CONTRIBUTING.md), [CODE_OF_CONDUCT.md](https://github.com/moAbdulqader/dexsect/blob/main/CODE_OF_CONDUCT.md), and [CHANGELOG.md](https://github.com/moAbdulqader/dexsect/blob/main/CHANGELOG.md).

---

## Testing & Verification

Run the automated suite (44 unit, integration, regression, catalog integrity & malformed-input fuzz tests):
```bash
PYTHONPATH=src:tests python3 -m unittest discover -s tests -v
```

Or with `pytest` coverage and `ruff` linting (after `pip install -e ".[dev]"`):
```bash
ruff check src tests
pytest --cov=dexsect --cov-report=term-missing -v
```

GitHub Actions CI verifies every commit across **Ubuntu (Python 3.10–3.14)**, **macOS (Python 3.12)**, and **Windows (Python 3.12)**.

---

## License

MIT License — see [LICENSE](https://github.com/moAbdulqader/dexsect/blob/main/LICENSE).