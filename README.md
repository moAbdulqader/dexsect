# DexSect

> **Cross-Platform Android Unpacking, Catalog-Driven Static Inspection & Reporting Toolkit**  
> Zero mandatory Python dependencies — built for **Linux**, **macOS**, **Windows**, and **Termux (Android ARM64)**.

[![Version: v4.0.0](https://img.shields.io/badge/version-4.0.0-FF8C24.svg)](https://github.com/moAbdulqader/dexsect)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Catalog: 152 Items](https://img.shields.io/badge/Extraction%20Catalog-152%20Specs%20%7C%2018%20Domains-B83B5E.svg)](docs/EXTRACTION_CATALOG.md)
[![Report Locales: 10 Languages](https://img.shields.io/badge/Reports-10%20Languages%20(LTR%20%26%20RTL)-purple.svg)](#-multilingual-interactive-reports)

**DexSect** (*Dex + Dissect*) is a modular static reverse-engineering and binary inspection toolkit designed for security researchers, malware analysts, and Android engineers. Give it an `.apk`, a split app bundle (`.xapk`, `.apks`, `.apkm`), an externally unpacked folder, or even a standalone `.dex`, `.so`, `.bundle`, or binary `AndroidManifest.xml`—and DexSect turns it into a clean, numbered, **SQLite + FTS5** indexed workspace backed by a **152-item Extraction Catalog** with full file/line provenance, cross-layer correlation (`trace`), version diffing (`diff`), custom rule packs (`--rules`), and an interactive mobile/desktop HTML5 dashboard.

---

## Table of Contents

- [Why DexSect?](#-why-dexsect)
- [What's New in v4.0.0](#-whats-new-in-v400)
- [Architecture](#-architecture)
- [Installation](#-installation)
- [Quick Start](#-quick-start)
- [Unpacking Pipeline & Binary Resilience](#-unpacking-pipeline--binary-resilience)
- [Catalog-Driven Inspection & Scope Isolation](#-catalog-driven-inspection--scope-isolation)
- [Cross-Layer Trace, Version Diff & Custom Rules](#-cross-layer-trace-version-diff--custom-rules)
- [Flexible Query, Search & Export](#-flexible-query-search--export)
- [Multilingual Interactive Reports](#-multilingual-interactive-reports)
- [Standalone Single-Artifact Tools](#-standalone-single-artifact-tools)
- [CLI Reference & Built-in Help](#-cli-reference--built-in-help)
- [Workspace Directory Layout](#-workspace-directory-layout)
- [Framework & Binary Support Matrix](#-framework--binary-support-matrix)
- [Configuration & Extensibility](#-configuration--extensibility)
- [Testing & Verification](#-testing--verification)

---

## Why DexSect?

Standard single-tool Android reverse engineering falls short on real-world applications:

* **Split Bundles & Nested APKs:** Modern apps arrive split across `.xapk`/`.apks`/`.apkm` containers or embed secondary `.apk`/`.dex` payloads inside `assets/` and `res/`.
* **OOM & Obfuscation Failures:** Massive 15+ DEX apps crash `jadx` with `OutOfMemoryError`, and resource protectors (`AndResGuard`) break `apktool`.
* **Hidden Native Binaries:** Many apps load `.so` ELF libraries dynamically from `assets/` or `jniLibs/` (outside `lib/`) or strip ELF section headers (`e_shoff = 0`).
* **Ad-SDK Noise Starvation:** Thousands of third-party ad/analytics SDK classes drown out the application's own logic in generic scanners.
* **Cross-Platform Logic:** Business logic often lives in **Flutter** (`libapp.so`), **React Native** (`index.android.bundle` / **Hermes** bytecode), **Unity** (`IL2CPP` / `Mono`), **Cordova / Ionic / Capacitor**, or **Xamarin**, and minified `.min.js` bundles pack hundreds of kilobytes onto a single line.

**DexSect solves every one of these cleanly in pure Python standard library + optional external tool integration.**

---

## What's New in v4.0.0

* **Unified DexSect Visual Identity:** Official Ember Orange (`#FF8C24`), Warm Cream (`#F5EFE6`), Shield Crimson (`#B83B5E`), and Obsidian (`#111015`) palette across both the redesigned **Live Terminal Dashboard** (with real-time multi-stage pipeline strip) and HTML reports.
* **Cross-Platform Global Registry (`dexsect runs`):** XDG/AppData run registry (`runs_index.json`) lets workspace shortcuts (`01`, `02`, `latest`) and `--resume` work from any directory on **Windows, Linux, macOS, and Termux**, plus `--timeout` process guards and `BrokenPipeError`-safe piping (`| head`).
* **Scope Isolation (`--scope app | third_party | boilerplate`):** Automatically classifies Manifest components, Java classes, URLs, and domains into **app code** vs **third-party SDKs** vs **boilerplate**—preventing ad SDKs from hitting scan caps or burying app logic.
* **Cross-Layer Correlation (`dexsect trace`) & Version Diffing (`dexsect diff`):** Trace classes, URLs, permissions, or JNI bridges across Manifest ↔ Intents ↔ Java ↔ Native, and compare two app versions in Terminal, Markdown, JSON, or interactive HTML.
* **Custom JSON Rule Packs (`--rules`):** Load custom researcher regex packs per layer without touching Python code.
* **Hardened Binary Parsers:**
  * `elf.py`: **`PT_DYNAMIC` + `DT_GNU_HASH` fallback** for section-stripped `.so` binaries + `NT_GNU_BUILD_ID` + `NX`/`RELRO`/`PIE` detection, plus scanning `.so`/ELF binaries in `assets/`, `jniLibs/`, and `unknown/`.
  * `axml.py`: **`RES_XML_RESOURCE_MAP` (`0x0180`)** lookup for AAPT2 empty-string attributes + dimension/fraction/color decoding.
  * `signing_inspector.py`: **v1 (`.RSA/.DSA/.EC`) + v2/v3 APK Signature Block (`APK Sig Block 42`)** parser with a **pure-Python ASN.1 DER X.509 fallback** when `keytool`/`openssl` are absent.
  * `frameworks.py` & `utils.py`: **`.js.map` SourceMap source-tree reconstruction**, Dart SDK version extraction, and **UTF-8 + UTF-16LE wide-string** extraction.
* **Decoupled Interactive HTML v2 Explorer:** Desktop sidebar + mobile responsive drawer, **3 view modes** (`Table`, `Cards`, `Grouped by ID`), quick Catalog ID chips, column customizer, regex + exclude + sort, detail modal with official Catalog specs, noise filtering, and filtered JSON/CSV/TXT export across **10 fully localized languages**.

---

## Architecture

DexSect strictly separates **Unpacking (`phases/`)**, **Inspection (`inspectors/` via `InspectPlugin`)**, **Research Plugins (`diff`, `trace`)**, and **Reporting (`reporting/` via `ReportPlugin`)** around `workspace.json` and `10_Analysis/findings.db`:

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
  │  STAGE B :: 152-ITEM CATALOG ENGINE (9 Modular Inspectors + Rules)  │
  │  bundle │ signing │ manifest │ resources │ dex │ assets_db          │
  │  code (single-pass shared scan) │ native_fw │ scanner │ custom_rules│
  │                     │                                               │
  │                     ▼                                               │
  │        10_Analysis/findings.db (SQLite + FTS5 findings & strings)   │
  │        10_Analysis/inspection_summary.json                          │
  └─────────────────────────────────────────────────────────────────────┘
        │
        ├──► `dexsect query` / `dexsect search`  (table, values, json, jsonl, csv, tsv, md)
        ├──► `dexsect trace` / `dexsect diff`    (Cross-layer tracing & version diffing)
        └──► STAGE C :: `dexsect report`         (Decoupled HTML v2 / MD / JSON in 10 locales)
```

### Repository Structure

```text
dexsect/
├── pyproject.toml
├── LICENSE
├── README.md
├── .github/workflows/ci.yml
├── docs/
│   ├── EXTRACTION_CATALOG.md            # Human-readable specification of all 152 catalog items
│   └── images/                          # Terminal & CLI preview screenshots
├── tests/                               # 21 automated unit & regression tests
└── src/dexsect/
    ├── cli.py                           # Unified CLI, auto-detect router, shortcuts & help guides
    ├── catalog/
    │   └── EXTRACTION_CATALOG.json      # Machine-readable catalog schema (v1.0.0)
    ├── locales/                         # 10 external JSON translations (en, ar, zh, es, fr, ru, pt, de, ja, tr)
    ├── core/
    │   ├── config.py                    # OS-aware tool discovery & ~/.config/dexsect/config.json
    │   ├── context.py                   # WorkspaceState (workspace.json), ErrorRecord, PluginRegistry
    │   ├── i18n.py                      # External JSON locale loader (built-in + custom locales)
    │   ├── pipeline.py                  # Phase orchestrator & input auto-detection
    │   ├── platform_utils.py            # Windows/POSIX VT100, XDG paths & global RunsRegistry
    │   ├── runner.py                    # Cross-platform subprocess runner + timeout + JAVA_OPTS
    │   ├── theme.py                     # Official DexSect brand palette & 24-bit Truecolor ANSI
    │   ├── ui.py                        # Redesigned live terminal UI with pipeline stage strip
    │   └── utils.py                     # Chunked UTF-8/UTF-16LE strings, SHA-256, scandir, JS formatter
    ├── parsers/
    │   ├── axml.py                      # Pure-Python Binary AXML decoder (with ResourceMap)
    │   ├── bundle.py                    # .apk/.xapk/.apks/.apkm extractor, manifest peek & ZIP guard
    │   └── elf.py                       # Pure-Python ELF32/64 (SHT + PT_DYNAMIC fallback) & JNI demangler
    ├── phases/                          # decode, decompile, fingerprint, frameworks, native, mapper
    ├── inspectors/                      # 9 built-in catalog inspectors + custom_rules + text_scanner
    ├── storage/
    │   └── findings_db.py               # SQLite + FTS5 engine (findings_fts & strings_fts)
    ├── plugins/                         # BaseAnalysisPlugin, InspectPlugin, ReportPlugin, DiffPlugin, TracePlugin
    └── reporting/                       # UNPACK_MAP, decoupled HTML v2 dashboard, MD/JSON & diff HTML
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
* **Windows (Scoop / Winget):**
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
```bash
git clone https://github.com/moAbdulqader/dexsect.git
cd dexsect
pip install --no-build-isolation -e .
```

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
./dexsect_runs/01_com.example.app_1.4.2-20261202/
```

### Full End-to-End Pipeline (Unpack + 152-Item Inspect + Reports)
```bash
dexsect app.apk --inspect --report
```

### List Runs & Work Using Shortcuts From Anywhere
```bash
dexsect runs
dexsect query 01 --summary
dexsect report latest --lang ar
```

---

## Unpacking Pipeline & Binary Resilience

DexSect runs six named, composable phases (`decode` -> `decompile` -> `fingerprint` -> `frameworks` -> `native` -> `map`):

* **Recursive Embedded APK & Hidden DEX Recovery:** Discovers secondary `.apk` files and hidden `assets/*.dex` payloads, prevents duplicates via `SHA-256`, and unpacks nested APKs up to `--max-depth`.
* **Automatic `apktool --no-res` Fallback:** If resource-obfuscated APKs (e.g., `AndResGuard`) break `apktool`, DexSect automatically retries `--no-res` and decodes `AndroidManifest.xml` using its pure-Python AXML parser.
* **Automatic Per-DEX JADX Fallback:** If `jadx` hits `OutOfMemoryError` on massive multi-DEX APKs (15+ DEX files), DexSect naturally sorts root `classes*.dex` (`1..N`), extracts each DEX individually, and decompiles one DEX at a time.
* **Non-Standard `.so` Discovery & Stripped ELF Recovery:** Discovers ELF binaries in `lib/`, `assets/`, `jniLibs/`, and `unknown/`, and falls back to `PT_DYNAMIC` + `DT_GNU_HASH` parsing when section headers are stripped (`e_shoff = 0`).
* **Granular Phase & Sub-Task Control (`--only` / `--skip`):**
  * Whole phases: `decode`, `decompile`, `fingerprint`, `frameworks`, `native`, `map`
  * Granular sub-tasks: `smali`, `res`, `debug-info`, `lang-splits`, `embedded`, `inventory`, `disasm`, `so-strings`
  ```bash
  dexsect app.xapk -j 4 --skip lang-splits,so-strings
  dexsect app.apk --only decode,native,map
  ```
* **Safe Interrupts, `--timeout` & `--resume`:** Terminates child process groups cleanly on POSIX/Windows, protects against infinite tool hangs (`--timeout`), and resumes automatically via `dexsect app.apk --resume`.

---

## Catalog-Driven Inspection & Scope Isolation

Guided by the official **152-item Extraction Catalog (`docs/EXTRACTION_CATALOG.md`)**, `dexsect inspect` guarantees **evidence-only** extraction backed by full provenance (`unit_id`, `scope`, `layer`, `file_path`, `line_no`, `class_name`, `method_name`):

### Scope Isolation (`app` vs `third_party` vs `boilerplate`)
* Manifest components (`ACT-*`, `SRV-*`, `REC-*`, `PRO-*`, `INT-*`), Java/Kotlin classes, and correlated URLs/domains (`URL-001`, `NET-001`) are automatically tagged by scope against the app's own `packageName`.
* **No App Starvation:** Third-party ad/analytics SDKs are capped cleanly in `standard` mode while **`scope == "app"` is never capped**, ensuring the app's core logic is always captured completely.
* Boilerplate XML namespaces (`schemas.android.com`, `www.w3.org`), Javadoc links, and `localhost`/`example.com` are tagged `boilerplate` and filtered out of clean reports by default.

### What the Inspectors Cover

| Inspector | Catalog IDs | Capabilities |
| :--- | :--- | :--- |
| **`bundle`** | `BND-001..002` | Main, Split & nested Embedded APK hierarchy, sizes & `SHA-256` correlation |
| **`signing`** | `SIG-001..007` | Parses **v1 (`.RSA/.DSA/.EC`) and v2/v3 APK Signature Block (`APK Sig Block 42`)** X.509 certificates (`keytool`, `openssl`, plus built-in **pure-Python ASN.1 DER parser**) |
| **`manifest`** | `APP-*`, `PER-*`, `ACT/SRV/REC/PRO-*`, `INT-*`, `SEC-001/002/008` | Metadata, `<queries>`, `<uses-feature>`, duplicate permissions, unprotected exported components, deep links & `autoVerify` App Links, `network_security_config.xml`, and `FileProvider` `res/xml/*.xml` path resolution |
| **`resources`** | `RES-001..005`, `CFG-001..003` | `public.xml`, `strings.xml`, localization qualifiers, `res/xml` & `res/raw`, compiled Firebase/Google/OAuth keys, `.env` and filtered config `.properties` (excluding garbled game UI localization strings) |
| **`dex`** | `DEX-001..004`, `APP-020` | Binary DEX headers (`035`/`037`), class/method/field/string counts, `META-INF/*.version` / `app-metadata.properties` / `kotlin-tooling-metadata.json` library & AGP/Compose/Kotlin versions, plus automatic Smali sensitive API scan (`DEX-004`) when Java sources are missing |
| **`assets_db`** | `AST-001..005`, `DB-001..003` | Magic-byte inspection, `SHA-256` deduplication, ML model & nested archive detection, and read-only **SQLite** schema/row-count inspection (plus capped sample rows in `deep` mode) |
| **`code`** | `COD-*`, `COD-GAP-001`, `KOT-*`, `REF-*`, `NAPI-*`, `PER-010/011`, `SEC-003..007` | Single-pass shared Java scan with 3-line multi-line call capture, Kotlin `@Metadata`, **Smali vs JADX recovery gap**, undeclared permissions, reflection/`DexClassLoader`, WebView/Crypto/TrustManager/Anti-Tamper indicators (skipping `import` lines and standard TLS 1.2/1.3) |
| **`native_fw`** | `NAT-001..005`, `FLT/RN/UNT/WEB/XAM` | ELF32/64 metadata, `BuildID`, **hardening flags (`NX`, `RELRO`, `PIE`, `Stripped`)**, **JNI `Java_*` cross-referencing** against Java `native` methods, and hybrid framework metadata |
| **`scanner`** | `URL-001..004`, `NET-001..004`, `CFG-004/005`, `STR-*`, `NAT-006` | Multi-layer scanner across raw DEX strings, Java, Resources, Assets (un-truncated `.min.js` lines), Frameworks & Native strings: HTTP/WS/FTP/`file://`/`content://`/custom schemes, RFC-validated domains (rejecting `%s` templates), IPv4, validated IPv6, Base64 with decoded preview, secrets & DB URIs |
| **`custom_rules`** | `CUSTOM-*` | User-defined JSON regex packs via `--rules` or `~/.config/dexsect/rules/*.json` |

### Inspection Profiles (`--profile`)
* `--profile fast`: Manifest, Signing, Bundles, DEX Headers, Basic Resources/Assets, Native ELF metadata & hardening, Frameworks.
* `--profile standard` *(default)*: Everything in `fast` + SQLite schemas, full URL/Custom-Scheme/IP/Secret/Code/API scanning, JADX recovery gap, JNI cross-referencing.
* `--profile deep`: Everything in `standard` + full class catalog (`COD-001`), ELF symbol export tables (`NAT-004`), SQLite sample records (`DB-003`), UUIDs, complete `public.xml`, and full string indexing (`STR-001`) into `strings_fts` for `search --strings`.

---

## Cross-Layer Trace, Version Diff & Custom Rules

### 1. Cross-Layer Correlation Trace (`dexsect trace`)
Follow any class, library, URL, domain, permission, or JNI symbol across Manifest → Intents → Java/Smali → Native ELF → Network:
```bash
dexsect trace 01 MainActivity
dexsect trace 01 libvidmatecodec --format json -o trace.json
```

### 2. Version-to-Version Differential Analysis (`dexsect diff`)
Compare two APK workspaces (`01` vs `02`) across permissions, exported components, deep links, domains/URLs, native `.so`/JNI, and security indicators:
```bash
dexsect diff 01 02
dexsect diff 01 02 --scope app --format md -o diff.md
dexsect diff 01 02 --format html -o diff_report.html
```

### 3. Custom JSON Rule Packs (`--rules`)
Create a JSON rule file (or place packs in `~/.config/dexsect/rules/`) and run alongside built-in inspectors:
```json
{
  "pack_name": "Auth & Token Audit",
  "version": "1.0",
  "rules": [
    {
      "id": "CUSTOM-001",
      "title": "Hardcoded Bearer Header",
      "domain": "Custom Rules",
      "subdomain": "Auth",
      "layers": ["java", "assets", "framework"],
      "regex": "Bearer\\s+[A-Za-z0-9._-]+",
      "case_insensitive": false
    }
  ]
}
```
```bash
dexsect inspect 01 --rules ./auth_rules.json --report
dexsect query 01 --id CUSTOM-*
```

---

## Flexible Query, Search & Export

Query `10_Analysis/findings.db` using SQLite + FTS5 and export into `table`, `values`, `json`, `jsonl`, `csv`, `tsv`, or `md`:

```bash
# Discover all extracted Catalog IDs & counts (including STR-001)
dexsect query 01 --summary

# Filter by Catalog ID, Scope, Layer, or Unit
dexsect query 01 --id ACT-005 --scope app --format json -o app_exported.json
dexsect query 01 --id NET-001 --scope app --unique --format values -o app_domains.txt
dexsect query 01 --id URL-001 --layer java,assets --unique --format csv -o urls.csv
dexsect query 01 --id NAT-005 --unit 0001 --format md -o jni.md

# Lightning-fast FTS5 or regex search across findings or deep strings
dexsect search 01 firebase --scope app --format table
dexsect search latest "https://.*api" --regex --unique --format values
dexsect search 01 "api_users" --strings --unique
```

---

## Multilingual Interactive Reports

Generate self-contained **`ANALYSIS_REPORT.html`**, **`ANALYSIS_REPORT.md`**, and **`ANALYSIS_REPORT.json`** (zero internet/CDN required):

```bash
dexsect report 01
dexsect report 01 --lang ar
dexsect report 01 --include-noise --full-json
```

### HTML5 Dashboard Features
* **DexSect Branded Desktop & Mobile UI:** Fixed navigation sidebar on desktop; smooth slide-out drawer on mobile with responsive cards (`<= 768px`).
* **Executive Overview Tab:** Visual App vs 3rd-Party scope ratio bar, clickable Domain distribution bars, Signing certificates, Clean Domains cloud, Attack Surface summary & ELF hardening table.
* **All Findings Master Explorer & 3 View Modes:** Switch seamlessly between **`Table`**, **`Cards`**, and **`Grouped by ID`** (collapsible accordions showing official Catalog descriptions).
* **Precision Controls:** Quick multi-select **Catalog ID chips**, **Scope** (`All / App Code / 3rd-Party`), **Unit**, **Layer**, **Column Visibility toggles**, **Regex** search, **Exclude** filter, **Sorting**, **Detail Inspector Modal**, and one-click export of filtered results to **JSON / CSV / TXT (Values)**.
* **10 Built-in Locales (Zero-Code Extensibility):**  
  `en` (English), `ar` (العربية — RTL), `zh` (简体中文), `es` (Español), `fr` (Français), `ru` (Русский), `pt` (Português), `de` (Deutsch), `ja` (日本語), `tr` (Türkçe).  
  Add any new language by dropping `<lang>.json` into `src/dexsect/locales/` or `~/.config/dexsect/locales/`.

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
  inspect        Run 152-item catalog inspection + optional --rules into findings.db
  query          Filter, summarize (--summary), extract & export findings
  search         Fast FTS5 or regex search across findings or deep strings
  trace          Correlate a class, URL, library, permission, or JNI symbol across all layers
  diff           Compare two workspaces (Terminal, Markdown, JSON, or interactive HTML)
  report         Generate responsive HTML (10 languages), Markdown & JSON reports
  runs           List all recorded DexSect workspaces across runs
  catalog        Browse the official 152-item Extraction Catalog

Guides & Diagnostics:
  help [topic]   Detailed CLI guides (topics: query, phases, standalone, diff, rules, examples)
  doctor         Inspect installed system tools, locales & environment health
```

Run `dexsect --help`, `dexsect -help`, or `dexsect help <topic>` (`query`, `phases`, `standalone`, `diff`, `rules`, `examples`) anytime in your terminal.

---

## Workspace Directory Layout

```text
dexsect_runs/01_com.example.app_1.0.0-20261202/
├── workspace.json             # Central state & path index (Schema 3.0)
├── 00_Bundle_Extracted/       # Extracted split APKs from .xapk/.apks/.apkm
├── 01_Main_APK/decoded/       # Decoded main APK (AndroidManifest.xml, res, smali, assets, lib)
├── 02_Split_APKs/             # Decoded split APKs
├── 03_Embedded_APKs/          # Recursively decoded embedded APKs (without sequential prefix)
├── 04_Java_Src/               # Decompiled Java/Kotlin sources (JADX + embedded_dex/)
├── 05_Frameworks/             # Unpacked Flutter / RN / Unity / Web / Xamarin + sourcemaps_src/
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
| **Native (Java / Kotlin)** | Apktool decode (`--no-res` fallback), JADX decompile + Per-DEX fallback, AXML decoder (`ResourceMap`), v1/v2/v3 cert parser (ASN.1 DER), ELF32/64 (`SHT` + `PT_DYNAMIC`) & JNI demangler | `apktool`, `jadx`, `keytool`/`openssl`, `readelf` |
| **Flutter** | `flutter_assets` index, `package:*.dart` extraction, Dart SDK version hints, `libapp.so` UTF-8/UTF-16LE strings | `blutter` |
| **React Native (JS)** | Linear JS pretty-printer + **`.js.map` SourceMap reconstruction** | `js-beautify` |
| **React Native (Hermes)** | HBC magic & version extraction + string table extraction | `hbc-decompiler`, `hbc-disassembler` (`hermes-dec`), `hbctool` |
| **Unity (IL2CPP)** | `global-metadata.dat` encryption & version check, C# namespaces & strings | `Il2CppDumper` |
| **Unity (Mono) / Xamarin** | `.dll` custom vs system inventory & UTF-16LE/UTF-8 metadata extraction | `ilspycmd` |
| **Cordova / Ionic / Capacitor** | Pure-Python JS formatting across `www/` & `public/`, **`.js.map` SourceMap reconstruction** | `js-beautify` |

---

## Configuration & Extensibility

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

### Plugin & Enrichment Architecture
`PluginRegistry` (`src/dexsect/core/context.py`) and `BaseAnalysisPlugin` (`src/dexsect/plugins/base.py`) allow downstream inspectors, analyzers, and external enrichment lookups (`EXT-001..005` in `EXTRACTION_CATALOG.json`) to consume `WorkspaceState` and `FindingsDB` cleanly without modifying unpacking phases.

---

## Testing & Verification

Run the full automated unit & regression test suite (requires only Python standard library):
```bash
python3 -m unittest discover -s tests -v
```

The test suite verifies Binary AXML decoding, `PT_DYNAMIC` section-stripped ELF64 parsing & JNI demangling, `.xapk` bundle splitting, Hermes/Unity magic detection, sequential workspace numbering & shortcuts, SQLite/FTS5 querying (`--unique`, `--summary`, `--strings`), un-truncated minified JS & SourceMap recovery, scope isolation (`app` vs `third_party` vs `boilerplate`), `diff`, `trace`, `--rules`, and RTL/LTR multilingual v4 HTML/MD reports.

---

## License

MIT License — see [LICENSE](LICENSE).