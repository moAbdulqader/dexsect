# DexSect Strategic Roadmap (v4.3 → v7.x+)

> **Status:** Living Reference (updated at each major release)
> **Current Release:** `v4.3.0` (Horizon 0 complete)
> **Package Footprint:** `~191 KB` wheel (`v4.2.0` PyPI baseline) | **Mandatory Python Dependencies:** `[]` (stdlib only)

---

## Core Invariants (Non-Negotiable)

1. **Zero Mandatory Python Dependencies:** `dependencies = []` in `pyproject.toml`. External tools and optional libraries always degrade gracefully.
2. **Adaptive Execution & Graceful Degradation:** Missing `java`/`apktool`/`jadx` reduces depth honestly instead of crashing (full pure-Python APK mode lands in `v5.0.0`).
3. **Provenance-Backed Evidence:** Every finding records `unit_id`, `layer`, `file_path`, `line_no`, `scope`, and `confidence`. External enrichment stays isolated from raw facts.
4. **Zero Silent Loss:** Caps, truncations, and skips are recorded in SQLite `coverage_events` (**Coverage Ledger**).
5. **Hostile-Input Safety:** Untrusted APKs, XML, ELF, ZIP, and SQLite inputs enforce size caps, `is_relative_to()` / symlink guards, read-only SQLite URI modes, and process-tree termination.
6. **Termux ARM64 First-Class:** Features respect mobile RAM, storage, and narrow terminal widths.
7. **Schema Stability:** Changes to `workspace.json` or `findings.db` go through explicit versioning (`PRAGMA user_version`) and automatic migrations.

---

## Competitive Positioning Note

| Tool | Strength | Gap / DexSect Advantage |
| :--- | :--- | :--- |
| **JADX / Apktool** | Best-in-class Java & Smali/resource decoding | Require JVM; no evidence DB, diff, SARIF, or scope isolation. DexSect orchestrates them with OOM/AndResGuard recovery. |
| **MobSF** | Full web platform + dynamic analysis | Heavy Docker/Django/RAM footprint; slow in CI and impractical on Termux. DexSect is portable, local-first, and pure Python. |
| **Androguard (v5)** | Historic Python ecosystem | v5 shifts to Rust/PyO3 packages (`apkparser-ag`, `dexparser-ag`) and adds `androguard-mcp` (requiring `mcp>=1.0`). DexSect stays **pure-Python zero-dependency** everywhere (including Python 3.14+/Termux) and will ship a **zero-dependency stdio JSON-RPC `dexsect mcp`** over a pre-indexed evidence & Coverage Ledger store. |
| **APKLeaks / Quark** | Lightweight regex / Dalvik scoring | Narrow focus without Manifest/ELF/JNI/Diff/SARIF/Coverage Ledger. |

---

## Release Horizons & Exit Gates

### Horizon 0 — `v4.3.0` (Completed: Hardening, Transparency & Determinism)
- [x] `findings.db` Schema v2 (`PRAGMA user_version = 2`) with auto-migration + `coverage_events` (**Coverage Ledger**)
- [x] Zero-false-negative substring `LIKE` default with explicit `--fts` / `use_fts=True` FTS5 token-prefix search and automatic FTS5 rebuild on migration
- [x] Archive integrity verification via `dexsect verify-pack` (root-only `checksums.sha256`, bounded manifest read)
- [x] Path-independent canonical `output_hash` separated from `analysis_hash` (`--deterministic`)
- [x] `SARIF 2.1.0`: `SRV-002`/`REC-002`/`PRO-003` promoted to `warning` (guarded components excluded), `partialFingerprints`, and `CWE` tags
- [x] Extracted `dexsect.parsers.cert` from `signing_inspector.py`
- [x] Extracted HTML templates into `src/dexsect/reporting/templates/*.html` loaded via `importlib.resources` (+ wheel smoke test in CI)
- [x] Lazy `discover_tools()`, safe `_build_apktool_decode_cmd` (`--jobs >= 2.10.0`) & `_build_jadx_cmd`, `dexsect rm`/`gc`, `checksums.sha256` inside `pack`, and one-command default `dexsect app.apk`
- [x] PyPI Trusted Publishing OIDC (`release.yml`), `.github/ISSUE_TEMPLATE/`, `docs/API.md` & `docs/EXTRACTION_CATALOG.md` upgrades

### Horizon 1 — `v5.0.0` (Independent Pure-Python Core)
- `parsers/arsc.py` (`resources.arsc` decoding) + structural `parsers/dex.py` (`string_ids`, `type_ids`, `method_ids`, `class_defs`, `invoke-*`/`const-string`)
- `--engine auto|pure|tools` adaptive resource manager + direct-ZIP readers across `resources`, `assets_db`, and `native_fw`
- Cryptographic APK signature digest verification (`presence_only` vs `digest_verified`)
- Golden-APK Benchmark Suite (precision/recall, runtime, peak RAM across Termux/Linux/macOS/Windows)

### Horizon 2 — `v5.5.0` (Graph, Reachability & DevSecOps CI)
- `entities` & `edges` tables in `findings.db` + static Reachability from exported entrypoints/deep links to sensitive sinks
- Semantic `diff` (`modified_risk`), `OWASP MASVS v2` mapping, Rule Engine v2 (`dexsect rules validate`)
- `--baseline`, `--fail-on`, `dexsect context`, and official `moAbdulqader/dexsect-action` GitHub Action

### Horizon 3 — `v6.0.0` (Enrichment `EXT-001..005` & Mobile SBOM)
- Offline-first optional enrichment feeds (`dexsect update-feeds`, never auto-fetched during scans)
- Evidence-only privacy summary + `CycloneDX` Mobile SBOM export

### Horizon 4 — `v6.5.0` / `v7.0.0+` (Ecosystem & AI Agents)
- Zero-dependency `dexsect mcp` (`stdio JSON-RPC`) with workspace-scoped read-only tools
- Stable `dexsect/api.py` SDK, `dexsect batch`, and documented third-party plugin examples
