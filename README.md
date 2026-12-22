<p align="center">
  <img src="https://raw.githubusercontent.com/moAbdulqader/dexsect/main/docs/images/banner.png" alt="DexSect Banner" width="100%">
</p>

<h1 align="center">
  <img src="https://raw.githubusercontent.com/moAbdulqader/dexsect/main/favicon.png" alt="DexSect Logo" width="34" align="absmiddle" />
  DexSect
</h1>

<p align="center">
  <strong>One command turns hostile Android binaries into evidence-grade, queryable workspaces.</strong><br/>
  <strong>DexSect</strong> (<em>Dex + Dissect</em>) &mdash; Cross-Platform <strong>Android APK / XAPK / APKS / APKM Static Analysis &amp; Reverse Engineering</strong> CLI Toolkit<br/>
  Zero mandatory Python dependencies &bull; ~233 KB wheel baseline &bull; Runs on <strong>Linux, macOS, Windows &amp; Termux (ARM64)</strong>
</p>

<p align="center">
  <a href="https://github.com/moAbdulqader/dexsect"><img src="https://img.shields.io/badge/version-4.3.0-FF8C24.svg" alt="Version 4.3.0"></a>
  <a href="https://pypi.org/project/dexsect/"><img src="https://img.shields.io/pypi/v/dexsect.svg" alt="PyPI version"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+"></a>
  <a href="#installation"><img src="https://img.shields.io/badge/dependencies-zero%20mandatory-34D399.svg" alt="Zero Dependencies"></a>
  <a href="https://github.com/moAbdulqader/dexsect/blob/main/docs/EXTRACTION_CATALOG.md"><img src="https://img.shields.io/badge/Catalog-148%20Local%20%2B%205%20Future%20%3D%20153-B83B5E.svg" alt="153 Catalog Specs"></a>
  <a href="#interactive-reports--sarif-210"><img src="https://img.shields.io/badge/SARIF-2.1.0%20%2B%20CWE-FF8C24.svg" alt="SARIF 2.1.0"></a>
  <a href="#interactive-reports--sarif-210"><img src="https://img.shields.io/badge/Reports-10%20Locales%20(LTR%20%26%20RTL)-purple.svg" alt="10 Languages"></a>
  <a href="https://github.com/moAbdulqader/dexsect/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="MIT License"></a>
</p>

---

## Try It in 10 Seconds

~~~bash
pip install dexsect
dexsect app.apk
~~~

No Docker. No web server. No database setup. No 10-flag incantation.

That single command peeks the package identity, unpacks `.apk`/`.xapk`/`.apks`/`.apkm` (including nested payloads and split APKs), orchestrates external decompilers **with automatic crash/OOM recovery**, runs **153-item catalog inspection + built-in rules**, builds a **SQLite `findings.db` v2** workspace with a transparent **Coverage Ledger**, and generates offline **HTML5 (desktop + mobile), Markdown, JSON, and SARIF 2.1.0** reports:

~~~text
╭────────────────────────────────────────────────────────────────────╮
│ ◆ DexSect v4.3.0 · Run Summary                   [COMPLETED] 00:42 │
╰────────────────────────────────────────────────────────────────────╯
  Target     : app.apk (SINGLE_APK)
  Workspace  : dexsect_runs/01_com.example.app_2.4.1-20261222  [ID: 01]
  Identity   : com.example.app  v2.4.1 (241) · SDK 24 -> 35
  Stack      : Native Android (Kotlin/Java) + Flutter

  Execution Stages
  ──────────────────────────────────────────────────────────────────
  ✓ decode       COMPLETED   00:00:14  12,840 files (86.4 MB)
  ✓ decompile    COMPLETED   00:00:19  4,312 java/kt files
  ✓ fingerprint  COMPLETED   00:00:01  1 unit(s)
  ✓ frameworks   COMPLETED   00:00:03  3 unpacked
  ✓ native       COMPLETED   00:00:02  2 .so · 7 JNI
  ✓ map          COMPLETED   <1s       UNPACK_MAP.txt / .md
  ✓ inspect      COMPLETED   2.4s      6,184 findings · 16 domains · #a9f4c12e0b
  ✓ report       COMPLETED   0.5s      4 file(s) (EN)

  Analysis Highlights
  ──────────────────────────────────────────────────────────────────
  Scope Split     : app=1,940 · 3rd_party=3,890 · boilerplate=354
  Attack Surface  : Unprotected Exported=2 · Signing=Release Cert
  Intelligence    : Domains=28 · Secrets=1 · JNI=7 · CustomRules=4
  Coverage Ledger : 2 cap/skip event(s) (dropped=18)

  Next Steps
  ──────────────────────────────────────────────────────────────────
  $ dexsect query 01 --summary
  $ dexsect query 01 --id ACT-005,NET-001 --scope app --format table
  $ dexsect trace 01 MainActivity
────────────────────────────────────────────────────────────────────
~~~

*(Illustrative output format; actual counts and timings vary by target and device.)*

---

## Table of Contents

- [Why People Switch to DexSect](#why-people-switch-to-dexsect)
- [Adaptive Execution: Desktop-First, Mobile-Capable](#adaptive-execution-desktop-first-mobile-capable)
- [Installation](#installation)
- [Quick Start & One-Command Customization](#quick-start--one-command-customization)
- [Architecture](#architecture)
- [What the 10 Inspectors Cover](#what-the-10-inspectors-cover)
- [Command Reference](#command-reference)
- [Interactive Reports & SARIF 2.1.0](#interactive-reports--sarif-210)
- [Standalone Single-Artifact Tools](#standalone-single-artifact-tools)
- [Python Parser & Plugin API](#python-parser--plugin-api)
- [Configuration](#configuration)
- [What Is New in v4.3.0](#what-is-new-in-v430)
- [Verification, Security & Roadmap](#verification-security--roadmap)

---

## Why People Switch to DexSect

Most Android static tools look great on toy APKs—and break the moment you throw a real production app or malware sample at them. DexSect was built around the failure modes that actually waste hours:

| Real-World Problem | What Happens in Naive Workflows | What DexSect Does Automatically |
| :--- | :--- | :--- |
| **Massive 15+ DEX apps** | `jadx` crashes with `OutOfMemoryError` and leaves nothing | Sorts root `classes*.dex` (`1..N`), falls back to **per-DEX decompilation**, logs failed methods in `jadx_failed_items.json`, and scans matching `.smali` classes (`COD-GAP-001/002`). |
| **`AndResGuard` / broken resources** | `apktool` aborts completely | Retries automatically across `--all-src` / `--jobs` (version-gated: `--jobs >= 2.10.0`, `--all-src >= 3.0.0`) down to `--no-res`, then restores readable `AndroidManifest.xml` via pure-Python `axml.py`. |
| **Hidden or stripped `.so` native libs** | Missed outside `lib/` or unreadable with `e_shoff = 0` | Scans `assets/`, `jniLibs/`, `res/raw/`, `unknown/`, and `zip://` entries even with no `lib/` folder; parses stripped/partial-stripped ELF32/64 via `PT_DYNAMIC` + `DT_GNU_HASH` with `NX`, **Full/Partial RELRO**, `PIE`, and `Stack Canary` (`STT_OBJECT` `__stack_chk_guard`). |
| **Split APKs & nested payloads** | JNI links break; inner `.apk`/`.dex` are ignored | Recursively unpacks embedded `.apk` payloads (SHA-256 deduplicated up to `--max-depth`), decompiles `assets/*.dex`, and matches `COD-003` Java/Kotlin `external fun` & `Outer$Inner` across `MAIN`/`SPLIT` units. |
| **3rd-party SDK noise** | Thousands of ad/telemetry hits bury app logic | Tags every finding as `app`, `third_party`, or `boilerplate`—capping noisy SDK rules in `standard` mode while keeping **`scope == "app"` uncapped**. |
| **Silent truncation** | Tools quietly drop rows after arbitrary limits | Logs every cap, long-line skip (`> 2048`), >25 MB asset hash skip, and `--only`/`--skip` scope filter in the SQLite **`coverage_events` Coverage Ledger**—surfaced in CLI, JSON, Markdown, and HTML. |
| **Heavy / fragile installs** | Docker, Django, or Rust/PyO3 builds fail in minimal environments, Python 3.14+, or Termux | **Zero mandatory Python dependencies (`dependencies = []`)**—pure stdlib across Linux, macOS, Windows, and Termux ARM64 (`~233 KB` wheel). |
| **Cross-platform / minified apps** | Logic hides in Hermes, Flutter, Unity, or `.min.js` | Built-in pure-Python extractors for **Flutter**, **React Native (Plain JS & Hermes)**, **Unity (IL2CPP & Mono)**, **Cordova/Ionic/Capacitor**, **Xamarin**, and **`.js.map` SourceMap** recovery—plus optional delegation to `blutter`, `hermes-dec`, `Il2CppDumper`, and `ilspycmd`. |

---

## Adaptive Execution: Desktop-First, Mobile-Capable

DexSect is built to run at full strength on **Linux, macOS, Windows**, and **CI/CD** environments—and thanks to its small footprint and zero mandatory Python dependencies, it can also run on Android via **Termux** with adaptive limits (though mobile execution is not on par with a desktop workstation):

* **Zero mandatory Python packages:** Install with `pip install dexsect` anywhere Python `3.10+` exists (tested across `3.10`–`3.14`).
* **Auto-adapts to installed tools (`dexsect doctor`):** Automatically discovers and uses external tools (`apktool`, `jadx`, `keytool`, `openssl`, `js-beautify`, `hbc-decompiler`/`hbc-disassembler`, `hbctool`, `blutter`, `Il2CppDumper`, `ilspycmd`, and `readelf`) to deliver deeper decompilation and full analysis coverage when available. Without them, pure-Python parsers (`axml`, `bundle`, `elf`, `cert`) act as a limited fallback rather than an equivalent full pipeline.
* **Lazy tool probing:** Commands that do not need external tools (`map`, `report`, `query`, `search`, `trace`, `diff`, `pack`, `verify-pack`, `rm`, `gc`, `inspect` on existing workspaces) never invoke `discover_tools()`.
* **Configurable resource scaling:** On desktop workstations and servers, raise worker counts (`jobs`, `jadx_jobs`), JVM memory (`java_xmx`), and run `--profile deep` to take full advantage of available hardware. In constrained environments or on phones, `--low-mem` scales down automatically (`jobs=1`, `jadx_jobs=1`, `java_xmx=1024m`), skips language splits and `.so` raw string extraction, and wraps terminal summaries for narrow screens.
* **Cross-platform reliability:** Native POSIX (`fcntl.flock`) **and** Windows (`msvcrt.locking`) registry locking, atomic temp-file writes, `taskkill /F /T /PID` process-tree cleanup on Windows, POSIX `SIGKILL` escalation, and UTF-8 / RTL / CJK width handling.
* **Transparent honesty:** Signing output explicitly states **`verification=presence_only`** in `SIG-007`, HTML, Markdown, and SARIF (certificate extraction works offline today; full cryptographic signature digest verification and zero-Java `--engine pure` APK mode are scheduled for `v5.0.0` in [`docs/ROADMAP.md`](https://github.com/moAbdulqader/dexsect/blob/main/docs/ROADMAP.md)).

---

## Installation

### 1. Install DexSect (Zero Python Dependencies)

~~~bash
pip install dexsect
~~~

Or from source:

~~~bash
git clone https://github.com/moAbdulqader/dexsect.git
cd dexsect
pip install --no-build-isolation -e ".[dev]"
~~~

### 2. System Tools (for Full APK Decoding & Decompilation)

* **Linux (Debian / Ubuntu):**
  ~~~bash
  sudo apt update && sudo apt install -y python3 python3-pip openjdk-17-jre apktool jadx git
  ~~~
* **macOS (Homebrew):**
  ~~~bash
  brew install python openjdk@17 apktool jadx git
  ~~~
* **Windows (Winget / Scoop):**
  ~~~powershell
  winget install EclipseAdoptium.Temurin.17.JDK
  scoop install apktool jadx
  ~~~
* **Termux (Android ARM64):**
  ~~~bash
  pkg update && pkg upgrade -y
  pkg install python openjdk-21 apktool jadx git -y
  termux-setup-storage
  ~~~

*(Optional framework unpackers: `pip install git+https://github.com/P1sec/hermes-dec.git` for Hermes bytecode, `pip install jsbeautifier` for JS formatting; `blutter`, `Il2CppDumper`, `ilspycmd`, and `readelf` are auto-detected if installed.)*

Check your setup anytime:

~~~bash
dexsect doctor
~~~

---

## Quick Start & One-Command Customization

`dexsect app.apk` runs the full showcase pipeline out of the box—**Unpack -> 153-Item Inspect (+ built-in rules) -> HTML / Markdown / JSON / SARIF reports**—inside a numbered workspace:

~~~text
./dexsect_runs/01_com.example.app_2.4.1-20261222/
~~~

Want more control? Override only what you need:

~~~bash
# Full run with presets or custom language
dexsect app.apk --lang ar                  # Arabic RTL report
dexsect app.apk --low-mem                  # Mobile / low-RAM preset
dexsect app.apk --profile deep             # Deep classes, ELF exports, DB samples & strings_fts
dexsect app.apk --deterministic            # Path-independent analysis_hash & output_hash
dexsect app.apk --resume                   # Resume an interrupted run cleanly

# Opt out of defaults or target specific phases/sub-tasks
dexsect app.apk --unpack-only              # Stage A unpacking only (alias: --no-inspect)
dexsect app.apk --no-report                # Unpack + inspect, skip reports
dexsect app.apk --no-rules                 # Skip bundled builtin rule packs
dexsect app.apk --only decode,native,map   # Selected phases only
dexsect app.xapk --skip lang-splits,so-strings
~~~

Sub-tasks supported by `--skip`: `smali`, `res`, `debug-info`, `lang-splits`, `embedded`, `inventory`, `disasm`, `so-strings`.

Set `"default_lang": "ar"` once in `config.json` (see [Configuration](#configuration)), and a bare `dexsect app.apk` generates Arabic RTL reports automatically.

---

## Architecture

DexSect strictly separates **Unpacking (`phases/`)**, **Inspection (`inspectors/` via `InspectPlugin`)**, **Investigation (`trace`, `diff`)**, and **Reporting (`reporting/` via `ReportPlugin`)** around two versioned contracts: `workspace.json` (Schema `3.0`) and `10_Analysis/findings.db` (Schema `v2`, `PRAGMA user_version = 2`):

~~~text
  Target (.apk / .xapk / .apks / .apkm / .dex / .so / .bundle / .xml / dir)
        │
        ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │  STAGE A :: UNPACKING PIPELINE (phases/)                            │
  │  decode ──► decompile ──► fingerprint ──► frameworks ──► native     │
  │                                                            │        │
  │                                                  workspace.json +   │
  │                                                  UNPACK_MAP.txt/.md │
  └─────────────────────────────────────────────────────────────────────┘
        │
        ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │  STAGE B :: 153-ITEM CATALOG ENGINE (10 registered inspectors)      │
  │  bundle │ signing │ manifest │ resources │ dex │ assets_db          │
  │  code (shared scan + Smali fallback) │ native_fw │ scanner │ rules  │
  │                                                                     │
  │  10_Analysis/findings.db  (Schema v2: FTS5 + coverage_events)       │
  │  10_Analysis/inspection_summary.json  (analysis_hash & output_hash) │
  └─────────────────────────────────────────────────────────────────────┘
        │
        ├──► dexsect query / search / trace / diff
        ├──► dexsect pack / verify-pack / rm / gc
        └──► STAGE C :: dexsect report (HTML v2 / MD / JSON / SARIF 2.1.0)
~~~

### Workspace Directory Layout

~~~text
dexsect_runs/01_com.example.app_2.4.1-20261222/
├── workspace.json             # Central state, unit graph & hashes (Schema 3.0)
├── 00_Bundle_Extracted/       # Extracted split APKs from .xapk/.apks/.apkm
├── 01_Main_APK/decoded/       # Decoded main APK (Manifest, res, smali, assets, lib)
├── 02_Split_APKs/             # Decoded split APKs
├── 03_Embedded_APKs/          # Recursively decoded nested APKs
├── 04_Java_Src/               # JADX sources + embedded_dex/ + jadx_failed_items.json
├── 05_Frameworks/             # Flutter / RN / Unity / Web / Xamarin + sourcemaps_src/
├── 06_Native_Libs/            # ELF metadata, JNI exports, symbols & strings per .so
├── 07_Logs/                   # session.log, errors.log, errors.json, tasks/*.log
├── 08_Inventory/              # apks.tsv, files.tsv, bundle_manifest.json
├── 09_Reports/                # UNPACK_MAP.txt/.md + ANALYSIS_REPORT.html/.md/.json/.sarif
└── 10_Analysis/               # findings.db (v2 + FTS5 + coverage_events) & summary JSON
~~~

---

## What the 10 Inspectors Cover

Backed by the official **153-item Extraction Catalog** (`148` local static specs implemented + `5` future optional enrichment specs `EXT-001..005` across `18` domains — [`docs/EXTRACTION_CATALOG.md`](https://github.com/moAbdulqader/dexsect/blob/main/docs/EXTRACTION_CATALOG.md)):

| Inspector | Catalog IDs | What It Extracts |
| :--- | :--- | :--- |
| **`bundle`** | `BND-001..002` | Main, Split & nested embedded APK hierarchy, sizes & SHA-256 correlation |
| **`signing`** | `SIG-001..007` | v1 (`.RSA/.DSA/.EC`) and v2/v3/v3.1 certs via `dexsect.parsers.cert` (ASN.1 DER fallback, key-rotation dedup, explicit `verification=presence_only`) |
| **`manifest`** | `APP-*`, `PER-001..009`, `ACT/SRV/REC/PRO-*`, `INT-001..004`, `SEC-001/002/007/008` | App permission inheritance, `API <= 16` providers, `enabled="false"` filtering, nested `network_security_config`, `FileProvider` exposure (`res/xml-*` guarded), deep links & App Links |
| **`resources`** | `RES-001..005`, `PER-012`, `CFG-001..003` | `public.xml`, `strings.xml`, `arrays.xml`, real locale qualifiers (skipping `mcc*`/`mnc*`), Firebase/Google/OAuth IDs, `.env`/`.properties`, truncation tracking |
| **`dex`** | `DEX-001..004`, `APP-020` | Binary DEX headers (`035`/`037`), embedded `assets/*.dex`, build tooling metadata, Smali sensitive invocations |
| **`assets_db`** | `AST-001..005`, `DB-001..003` | Magic bytes, SHA-256 dedup (logging >25 MB skips), ML models, nested archives, read-only SQLite schemas (virtual tables skipped, 3s `progress_handler` guard) |
| **`code`** | `COD-*`, `COD-GAP-001..002`, `KOT-*`, `REF-*`, `NAPI-*`, `PER-010/011`, `SEC-003..007` | Java/Kotlin/`embedded_dex` scan, `Outer$Inner` & `external fun`, Smali fallback (`DEX-004` when JADX absent), long-line skip ledger (`> 2048`), reflection, WebView, Crypto, TrustManager & anti-tamper refs |
| **`native_fw`** | `NAT-001..005`, `FLT/RN/UNT/WEB/XAM` | ELF32/64 metadata, `BuildID`, `NX` / `RELRO` (Full/Partial) / `PIE` / `Stack Canary` / `Stripped`, cross-split JNI matching, framework artifacts (`zip://` supported) |
| **`scanner`** | `URL-001..004`, `NET-001..004`, `CFG-004/005`, `STR-*`, `NAT-006` | ULEB128 DEX strings, Java/Smali/Resources/Assets/Frameworks/Native URLs, domains, IPv4 (`127.0.0.1:<port>` kept), IPv6, Base64 previews, secret candidates & DB URIs |
| **`custom_rules`** | `CUSTOM-*` | Bundled (`crypto_audit` incl. Smali, `anti_analysis`, `secrets_extended`) and user JSON regex packs across all layers |

---

## Command Reference

List recorded workspaces anywhere with **`dexsect runs`**, then refer to them by ID (`01`) or `latest`:

~~~bash
# Query & search (default: full substring LIKE with zero false negatives; add --fts for fast FTS5 token-prefix)
dexsect explain ACT-005
dexsect query 01 --summary
dexsect query 01 --id ACT-005,SRV-002 --scope app --confidence high --format table
dexsect query 01 --id NET-001 --scope app --unique --format values -o domains.txt
dexsect query 01 --match MainAct --fts
dexsect search 01 "https://.*api" --regex --format json -o apis.json
dexsect search 01 firebase --strings --fts --unique

# Cross-layer correlation & version diffing
dexsect trace 01 MainActivity
dexsect trace 01 libnative --format json -o trace.json
dexsect diff 01 02 --scope app --format html --lang ar -o v1_vs_v2.html

# Inspect existing workspace with rules or targeted filters
dexsect inspect 01 --rules builtin,./my_rules.json --deterministic
dexsect inspect 01 --only manifest,ACT-005 --unit 0001

# Reports (HTML/MD/JSON/SARIF) — single-format -o writes directly to that file
dexsect report 01 --lang ar
dexsect report 01 --format sarif -o dexsect.sarif

# Portable archiving, tamper verification & cleanup
dexsect pack 01 --minimal -o case_01.zip            # Embeds checksums.sha256
dexsect verify-pack case_01.zip                     # Exits non-zero on any tampered/missing/extra file
dexsect gc --partials --dry-run                     # Preview cleanup of *.partial_* recovery dirs
dexsect gc --keep 5                                 # Keep newest 5 workspaces
dexsect rm 01                                       # Delete workspace and unregister from index
~~~

Built-in CLI guides: `dexsect help query`, `dexsect help phases`, `dexsect help standalone`, `dexsect help diff`, `dexsect help rules`, `dexsect help examples`, and `dexsect catalog`.

---

## Interactive Reports & SARIF 2.1.0

* **Self-Contained Offline HTML5 Dashboard:** Zero internet or CDN required. Desktop sidebar + mobile drawer, dark/light theme, `Table` / `Cards` / `Grouped by ID` views, multi-select Catalog ID chips, Scope (`app` / `third_party`), Unit & Layer filters, Regex & Exclude boxes, **Coverage Ledger** & **`presence_only` signing notice**, Detail Modal (`file://`-safe copy), and formula-safe JSON/CSV/TXT exports.
* **10 Built-in Locales (Full UI, Domains, Diff HTML & Markdown parity):** `en`, `ar` (RTL), `zh`, `es`, `fr`, `ru`, `pt`, `de`, `ja`, `tr`.
* **SARIF 2.1.0 for CI/CD:** Direct file output (`-o dexsect.sarif`), **`partialFingerprints` (`primaryLocationLineHash`)**, **`CWE` tags**, protected-component noise filtering (`SRV-002`/`REC-002`/`PRO-003` warn only when unprotected), `allowBackup`-only `SEC-001` lowered to `note`, and explicit `[verification=presence_only]` status on signing alerts.

---

## Standalone Single-Artifact Tools

Use DexSect on a single file without running a full APK unpack:

| Command | Example | Pure Python? |
| :--- | :--- | :---: |
| `dexsect decode <xml>` | `dexsect decode AndroidManifest.xml -o manifest.xml` | Yes |
| `dexsect native <so>` | `dexsect native libnative.so` | Yes |
| `dexsect fingerprint <apk>` | `dexsect fingerprint app.apk` | Yes |
| `dexsect framework <file/dir>` | `dexsect framework index.android.bundle` / `libapp.so` / `./www` | Yes (enhanced if external tools exist) |
| `dexsect decompile <dex>` | `dexsect decompile classes2.dex` | Uses `jadx` |
| `dexsect decode <apk>` | `dexsect decode app.xapk` | Uses `apktool` |

---

## Python Parser & Plugin API

Embed DexSect's zero-dependency binary parsers directly in Python ([`docs/API.md`](https://github.com/moAbdulqader/dexsect/blob/main/docs/API.md)):

~~~python
from pathlib import Path
from dexsect.parsers.axml import decode_axml_file
from dexsect.parsers.bundle import peek_package_identity
from dexsect.parsers.cert import extract_v2_v3_certs, parse_cert_pure_python
from dexsect.parsers.elf import parse_elf
from dexsect.storage.findings_db import FindingsDB

pkg, ver = peek_package_identity(Path("app.xapk"))
xml_text = decode_axml_file(Path("AndroidManifest.xml"))
elf_info = parse_elf(Path("libnative.so"))  # relro_level, stack_canary, jni_exports
schemes, der_certs = extract_v2_v3_certs(Path("app.apk"))
cert = parse_cert_pure_python(der_certs[0][1]) if der_certs else None

db = FindingsDB(Path("./dexsect_runs/01_pkg/10_Analysis/findings.db"), read_only=True)
hits = db.query_findings(catalog_ids=["ACT-005"], scopes=["app"], text_query="Main")
cov = db.coverage_summary()
db.close()
~~~

Full API & custom inspector/plugin guide: [`docs/API.md`](https://github.com/moAbdulqader/dexsect/blob/main/docs/API.md).

---

## Configuration

Create `~/.config/dexsect/config.json` (Linux / macOS / Termux) or `%APPDATA%\dexsect\config.json` (Windows) to set persistent defaults and custom tool paths:

~~~json
{
  "runs_dir": "~/dexsect_runs",
  "default_lang": "en",
  "jobs": 4,
  "jadx_jobs": 2,
  "java_xmx": "1536m",
  "timeout_sec": 1800,
  "tool_paths": {
    "blutter": "/path/to/blutter/blutter.py",
    "Il2CppDumper": "/usr/local/bin/Il2CppDumper"
  }
}
~~~

---

## What Is New in v4.3.0

* **One-command default pipeline (`dexsect app.apk`)** with opt-out flags (`--unpack-only`, `--no-report`, `--no-rules`, `--only`) and `default_lang`.
* **`findings.db` v2 (`PRAGMA user_version = 2`)** with automatic migration + FTS5 rebuild, **Coverage Ledger (`coverage_events`)** surfaced across CLI/JSON/MD/HTML, and **zero-false-negative substring `LIKE` default** paired with explicit **`--fts`** FTS5 prefix search.
* **Path-independent determinism:** canonical `output_hash` separated from `analysis_hash` (`--deterministic`).
* **Pure-Python `dexsect.parsers.cert`** extracted from `signing_inspector.py`, plus **externalized HTML templates** (`reporting/templates/*.html` via `importlib.resources` + isolated wheel smoke test in CI).
* **Hardened `SARIF 2.1.0`** (`SRV-002`/`REC-002`/`PRO-003` unprotected warnings, `partialFingerprints`, `CWE` tags, direct `-o file.sarif` output) and explicit **`presence_only`** signing disclosure in HTML, MD, and SARIF.
* **Workspace lifecycle & integrity:** `dexsect pack` (`checksums.sha256`), **`dexsect verify-pack`**, `dexsect rm`, `dexsect gc`, lazy `discover_tools()`, Windows `msvcrt.locking` + POSIX `fcntl.flock`, and `Apktool --jobs >= 2.10.0`.
* **Security & parser hardening:** Stored DOM XSS, CSV formula injection (Unicode whitespace/newline), Zip-Bomb/Zip-Slip/Symlink/`res/xml-*` Path Traversal, SourceMap limits & backslash normalization, `java_xmx` validation & override, ReDoS, SQLite virtual table & timeout guards, `elf.py` `STT_OBJECT` `__stack_chk_guard` & `SHT_DYNAMIC` bounds, `bundle.py` non-dict `manifest.json`, and `CODE_LINE_TOO_LONG_SKIP` ledgering.
* **Expanded docs, automation & tests:** `docs/ROADMAP.md`, upgraded `docs/API.md` & `docs/EXTRACTION_CATALOG.md`, updated `CITATION.cff`, `.github/workflows/release.yml` (PyPI Trusted Publishing OIDC), issue/PR templates, and **`74` passing tests** (incl. regression, security & mutation fuzz suites).

---

## Verification, Security & Roadmap

Run the full automated suite (pure stdlib `unittest` or `pytest`):

~~~bash
PYTHONPATH=src:tests python3 -m unittest discover -s tests -v
# Or with dev tools:
ruff check src tests && pytest --cov=dexsect -v
~~~

* **CI Matrix:** Ubuntu (`Python 3.10–3.14`) and Windows (`3.10`, `3.12`) on every push/PR, macOS (`3.10`, `3.12`) via manual/scheduled workflow (`ci-macos.yml`), `ruff` lint, `build` + `twine check`, and an isolated `.whl` template smoke test.
* **Security Policy:** See [`SECURITY.md`](https://github.com/moAbdulqader/dexsect/blob/main/SECURITY.md) — DexSect enforces strict bounds for untrusted binaries and never executes APK code; always analyze hostile malware in an isolated VM/container.
* **Roadmap:** See [`docs/ROADMAP.md`](https://github.com/moAbdulqader/dexsect/blob/main/docs/ROADMAP.md) — next up: `v4.3.1` (extended Hypothesis/Atheris parser fuzzing campaign), `v5.0.0` (`arsc.py`, structural `dex.py`, `--engine pure`, cryptographic signature digest verification, Golden-APK benchmarks), `v5.5.0` (Graph, Reachability, Semantic Diff, `MASVS v2`, `dexsect-action`), `v6.0.0` (`EXT-001..005` & CycloneDX SBOM), and `v6.5+` (zero-dependency `dexsect mcp` & SDK).
* **Citation & Community:** [`CITATION.cff`](https://github.com/moAbdulqader/dexsect/blob/main/CITATION.cff) | [`CONTRIBUTING.md`](https://github.com/moAbdulqader/dexsect/blob/main/CONTRIBUTING.md) | [`CODE_OF_CONDUCT.md`](https://github.com/moAbdulqader/dexsect/blob/main/CODE_OF_CONDUCT.md) | [`CHANGELOG.md`](https://github.com/moAbdulqader/dexsect/blob/main/CHANGELOG.md)

## License

MIT License — see [`LICENSE`](https://github.com/moAbdulqader/dexsect/blob/main/LICENSE).