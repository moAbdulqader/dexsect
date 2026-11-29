# DexSect

> **Modular Android Unpacking & Reverse Engineering Toolkit**  
> Designed for **Termux (Android ARM64)**, **Linux**, and **macOS** with zero mandatory Python dependencies.

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform: Termux | Linux | macOS](https://img.shields.io/badge/platform-Termux%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)](#installation)

**DexSect** (*Dex + Dissect*) automates the full Android unpacking lifecycle through modular, composable phases—handling single APKs, split bundles (`.xapk`, `.apks`, `.apkm`), recursively embedded APKs, Java/Kotlin decompilation, hybrid framework unpacking, native ELF/JNI extraction, and standalone file inspection.

---

## Table of Contents

- [Why DexSect?](#why-dexsect)
- [Architecture & Named Phases](#architecture--named-phases)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage Scenarios](#usage-scenarios)
- [Standalone Tools (Single-Artifact Mode)](#standalone-tools-single-artifact-mode)
- [CLI Reference](#cli-reference)
- [Workspace & Unpack Map Layout](#workspace--unpack-map-layout)
- [Framework Support Matrix](#framework-support-matrix)
- [Extensibility (Plugin Architecture)](#extensibility-plugin-architecture)
- [Troubleshooting](#troubleshooting)
- [Development & Testing](#development--testing)

---

## Why DexSect?

Unpacking modern Android apps with a single tool like `apktool` leaves critical layers untouched:
* **App Bundles** arrive split across `.xapk`, `.apks`, or `.apkm` containers.
* **Loader/Plugin APKs** often embed secondary `.apk` files inside `assets/` or `res/`.
* **Dalvik Bytecode (`.dex`)** must be decompiled into readable Java/Kotlin via `jadx`.
* **Cross-Platform Apps** hide business logic inside **Flutter** (`libapp.so`), **React Native** (`index.android.bundle` / Hermes bytecode), **Unity** (`IL2CPP` / `Mono`), **Cordova/Capacitor**, or **Xamarin**.
* **Native Libraries (`.so`)** written in C/C++ interact with Java through **JNI (`Java_*`)** bridges.

DexSect orchestrates all of these into one reproducible workspace indexed by `workspace.json` and summarized in `UNPACK_MAP.txt` / `UNPACK_MAP.md`.

---

## Architecture & Named Phases

DexSect separates **Unpacking & Preparation** from downstream analysis plugins using named, composable pipeline phases:

| Phase | Purpose | Engine / Method |
| :--- | :--- | :--- |
| **`decode`** | Extract `.apk`/`.xapk`/`.apks`/`.apkm`, decode resources, Manifest, and Smali recursively (including embedded APKs), and index all files | `apktool` + Python ZIP/scandir |
| **`decompile`** | Decompile `.dex` bytecode (from APKs or standalone `.dex` files) to Java/Kotlin source | `jadx` |
| **`fingerprint`** | Identify runtime stack (Kotlin/Java/Flutter/RN/Unity/Web/Xamarin), Hermes HBC version, Unity metadata encryption, packer hints, and classify `.so` libs | Pure Python (works on decoded dirs or direct ZIP) |
| **`frameworks`** | Unpack/format hybrid framework artifacts (Dart packages/strings, JS beautification, Hermes decompilation/disassembly, Unity namespaces, `.NET` DLLs) | Built-in Python + optional `hermes-dec`, `js-beautify`, `blutter`, `Il2CppDumper`, `ilspycmd` |
| **`native`** | Parse ELF32/ELF64 headers, `DT_NEEDED`, exported/imported symbols, demangled JNI (`Java_*`) functions, and strings | Pure Python ELF32/64 parser |
| **`map`** | Build central `workspace.json` index, error summary, and human-readable `UNPACK_MAP.txt` & `UNPACK_MAP.md` | Built-in Mapper |

### Repository Layout

```text
dexsect/
├── pyproject.toml
├── LICENSE
├── README.md
├── .github/workflows/ci.yml
├── tests/
│   ├── test_parsers.py
│   └── test_pipeline.py
└── src/dexsect/
    ├── cli.py                   # Unified CLI + auto-detect router + subcommands
    ├── core/
    │   ├── config.py            # User config (~/.config/dexsect/config.json) & tool discovery
    │   ├── context.py           # WorkspaceState (workspace.json), ErrorRecord, PluginRegistry
    │   ├── pipeline.py          # Phase orchestrator & target auto-detection
    │   ├── runner.py            # Streamed subprocess execution, signal handling, JAVA_OPTS
    │   ├── ui.py                # Flicker-free Termux-responsive live terminal dashboard
    │   └── utils.py             # Chunked string extraction, SHA256, scandir counters, JS formatter
    ├── parsers/
    │   ├── axml.py              # Pure-Python Android Binary XML (AXML) decoder
    │   ├── bundle.py            # .apk / .xapk / .apks / .apkm extractor
    │   └── elf.py               # Pure-Python ELF32/ELF64 & JNI demangler
    ├── phases/
    │   ├── base.py              # BasePhase & external directory/file bootstrapper
    │   ├── decode.py
    │   ├── decompile.py
    │   ├── fingerprint.py
    │   ├── frameworks.py
    │   ├── native.py
    │   └── mapper.py
    ├── plugins/
    │   └── base.py              # BaseAnalysisPlugin extension hook for future audit/report plugins
    └── reporting/
        └── unpack_map.py        # UNPACK_MAP.txt & UNPACK_MAP.md generator
```

---

## Installation

### 1. System Tools (Termux / Android ARM64)
```bash
pkg update && pkg upgrade -y
pkg install python openjdk-17 apktool jadx git -y
termux-setup-storage
```

### 2. System Tools (Debian / Ubuntu Linux)
```bash
sudo apt update
sudo apt install -y python3 python3-pip openjdk-17-jre apktool jadx git
```

### 3. Install DexSect
```bash
git clone https://github.com/<your-username>/dexsect.git
cd dexsect
pip install --no-build-isolation -e .
```

### 4. Optional Framework Unpackers
```bash
# React Native Hermes decompiler/disassembler (pure Python)
pip install --upgrade git+https://github.com/P1sec/hermes-dec.git

# High-accuracy JavaScript formatter
pip install jsbeautifier
```

### 5. Verify Environment
```bash
dexsect doctor
```

---

## Quick Start

Run the full auto-detected unpack pipeline on any APK or bundle:
```bash
dexsect /path/to/app.apk
```

View the resulting execution & artifact map:
```bash
cat dexsect_runs/app_*/09_Reports/UNPACK_MAP.txt
```

---

## Usage Scenarios

### Full Pipeline with Custom Tuning
```bash
# Unpack an XAPK bundle using 4 Apktool jobs, 3 JADX threads, skipping language-only splits
dexsect app.xapk -j 4 --jadx-jobs 3 --skip lang-splits -o ./my_analysis
```

### Selective Phase Execution (`--only` & `--skip`)
Run only the phases you need, or skip specific phases and sub-tasks:
```bash
# Run only decode, fingerprint, and native phases (skipping JADX and frameworks)
dexsect app.apk --only decode,fingerprint,native,map

# Run full pipeline without Smali disassembly and without .so string extraction
dexsect app.apk --skip smali,so-strings

# Run full pipeline skipping JADX decompilation
dexsect app.apk --skip decompile
```

**Supported `--skip` targets:**
* **Whole phases:** `decode`, `decompile`, `fingerprint`, `frameworks`, `native`, `map`
* **Granular sub-tasks:** `smali`, `res`, `debug-info`, `lang-splits`, `embedded`, `inventory`, `disasm`, `so-strings`

### Resume an Interrupted Session
Press `Ctrl + C` at any time for safe shutdown, then resume seamlessly:
```bash
dexsect app.apk -o ./my_analysis --resume
```

### Run on an Externally Unpacked Directory or Existing Workspace
```bash
# Point DexSect at a folder previously decoded by apktool outside DexSect
dexsect ./old_apktool_folder -o ./dexsect_ws

# Re-run JADX with deobfuscation on an existing DexSect workspace
dexsect decompile ./dexsect_ws --deobf

# Regenerate UNPACK_MAP.txt & UNPACK_MAP.md
dexsect map ./dexsect_ws
```

---

## Standalone Tools (Single-Artifact Mode)

DexSect can operate directly on any standalone file via **auto-detection** (`dexsect <file>`) or **explicit subcommands**:

| Command | Target Example | Behavior |
| :--- | :--- | :--- |
| `dexsect decode <xml>` | `AndroidManifest.xml` | Pure-Python decoder converts Binary Android XML (AXML) to readable UTF-8 XML (`-o out.xml` or stdout) |
| `dexsect decode <apk>` | `app.xapk` | Runs Apktool recursive decode & bundle extraction only |
| `dexsect decompile <dex>` | `classes2.dex` | Decompiles a standalone `.dex` file (or `.apk`) via JADX |
| `dexsect fingerprint <target>` | `app.apk` or `./decoded` | Inspects runtime stack, frameworks, Hermes version, and packers (reads ZIP directly without decoding!) |
| `dexsect framework <file>` | `index.android.bundle` | Auto-detects Plain JS vs Hermes bytecode and beautifies/decompiles/disassembles it |
| `dexsect framework <file>` | `libapp.so` / `global-metadata.dat` | Extracts Dart packages/strings or Unity namespaces/symbols |
| `dexsect native <so>` | `libnative.so` or `./lib/` | Extracts ELF32/64 architecture, `DT_NEEDED`, exports/imports, demangled `Java_*` JNI symbols & strings |
| `dexsect doctor` | — | Audits installed core and optional reverse-engineering tools |

---

## CLI Reference

```text
dexsect [command] [target] [options]

Commands:
  unpack (run)   Full customizable pipeline (default when target is given directly)
  decode         Decode APK/Bundle with Apktool OR decode binary XML (AXML)
  decompile      Decompile APK or standalone .dex via JADX
  fingerprint    Detect frameworks, packers, and native libraries
  framework      Unpack standalone Flutter/RN/Unity/Web/Xamarin artifacts
  native         Unpack ELF32/64 metadata, JNI symbols, exports & strings from .so
  map            Regenerate UNPACK_MAP.txt and UNPACK_MAP.md from a workspace
  doctor         Inspect installed tools and environment health

Common Options:
  -o, --output DIR       Custom output workspace directory
  --only PHASES          Comma-separated phases (decode,decompile,fingerprint,frameworks,native,map)
  --skip ITEMS           Comma-separated phases or sub-tasks to skip
  -j, --jobs 1-8         Apktool parallel jobs (default: 2)
  --jadx-jobs 1-8        JADX threads (default: 2)
  -d, --max-depth N      Max embedded APK recursion depth (default: 10)
  --java-xmx SIZE        JVM heap limit for Apktool/JADX (e.g., 1536m, 2g)
  --resume               Resume an existing workspace
  --deobf                Enable JADX --deobf
  --jadx-with-res        Include resources during JADX decompilation
  --all-so               Analyze framework .so files in addition to custom .so files
  -q, --quiet            Suppress interactive terminal UI
  --no-color             Disable ANSI colors
```

### Optional User Configuration (`~/.config/dexsect/config.json`)
You can set persistent defaults or custom tool binary paths:
```json
{
  "jobs": 4,
  "jadx_jobs": 2,
  "java_xmx": "1536m",
  "tool_paths": {
    "blutter": "/data/data/com.termux/files/home/tools/blutter/blutter.py",
    "Il2CppDumper": "/usr/local/bin/Il2CppDumper"
  }
}
```

---

## Workspace & Unpack Map Layout

```text
dexsect_runs/<target>_<timestamp>/
├── workspace.json           # Central structured index & phase state (Schema 3.0)
├── 00_Bundle_Extracted/     # Extracted split APKs (.xapk/.apks/.apkm)
├── 01_Main_APK/             # Main APK decoded tree
├── 02_Split_APKs/           # Split APK decoded trees
├── 03_Embedded_APKs/        # Recursively decoded nested APKs
├── 04_Java_Src/             # Decompiled Java/Kotlin sources (JADX)
├── 05_Frameworks/           # Unpacked Flutter / React Native / Unity / Web / Xamarin
├── 06_Native_Libs/          # ELF info, demangled JNI exports, symbols & strings per .so
├── 07_Logs/                 # session.log, errors.log, errors.json, tasks/*.log
├── 08_Inventory/            # apks.tsv, files.tsv, bundle_manifest.json
└── 09_Reports/              # UNPACK_MAP.txt & UNPACK_MAP.md
```

---

## Framework Support Matrix

| Runtime / Framework | Built-in Unpacking (Zero External Tools) | Enhanced With Optional Tools |
| :--- | :--- | :--- |
| **Native (Java/Kotlin)** | Apktool decode + JADX decompile + ELF32/64 & JNI demangling | `apktool`, `jadx`, `readelf` |
| **Flutter** | Dart `package:*.dart` index, `libapp.so` strings, `flutter_assets` index | `blutter` (full Dart AOT disassembly & object pool) |
| **React Native (JS)** | Pure-Python linear JS beautifier | `js-beautify` |
| **React Native (Hermes)** | HBC magic & version detection + string extraction | `hbc-decompiler`, `hbc-disassembler` (`hermes-dec`), `hbctool` |
| **Unity (IL2CPP)** | `global-metadata.dat` encryption check, C# namespaces & strings | `Il2CppDumper` |
| **Unity (Mono) / Xamarin** | `.dll` inventory & custom/system separation | `ilspycmd` |
| **Cordova / Ionic / Capacitor** | Pure-Python JS formatter across `www/` & `public/` | `js-beautify` |

---

## Extensibility (Plugin Architecture)

DexSect's `workspace.json` and `PluginRegistry` (`src/dexsect/plugins/base.py`) are designed so downstream **deep inspection, Manifest auditing, secret scanning, and interactive reporting plugins** can consume `WorkspaceState` directly via `BaseAnalysisPlugin` without modifying any unpacking phase.

---

## Troubleshooting

* **JADX `OutOfMemoryError` on large APKs (mobile RAM):**  
  Reduce threads and set JVM heap cap:
  ```bash
  dexsect app.apk --jadx-jobs 1 --java-xmx 1536m
  ```
* **Permission denied reading `/storage/emulated/0/Download/...` on Termux:**  
  Run `termux-setup-storage` and grant storage permission.
* **JADX partial decompilation (`PARTIAL_OK`):**  
  JADX often returns a non-zero exit code when a few obfuscated methods fail even though thousands of classes succeeded. DexSect preserves all recovered `.java` files and logs the exact JADX warning & log path inside `07_Logs/errors.json` and `UNPACK_MAP.txt`.

---

## Development & Testing

Run the unit test suite (requires only Python stdlib):
```bash
python3 -m unittest discover -s tests -v
```

---

## License

MIT License — see [LICENSE](LICENSE).
