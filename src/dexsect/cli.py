import argparse
import json
import os
import re
import shlex
import shutil
import sys
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .core.config import RunConfig, discover_tools, get_user_config_path, load_user_config
from .core.context import PipelineContext, WorkspaceState
from .core.i18n import available_locales
from .core.pipeline import UNPACK_PHASE_ORDER, PipelineEngine, build_default_registry, resolve_phases
from .core.platform_utils import RunsRegistry, detect_os_family, get_config_dir
from .core.ui import Colors, TerminalDashboard
from .core.utils import format_bytes, format_duration, safe_read_zip_bytes, safe_slug
from .inspectors.custom_rules_inspector import resolve_rule_tokens
from .parsers.axml import decode_axml_file, is_binary_axml
from .parsers.bundle import peek_package_identity
from .phases.base import bootstrap_external_target
from .plugins.diff import DiffPlugin, format_diff_output
from .plugins.inspect import InspectPlugin
from .plugins.report import ReportPlugin
from .plugins.trace import TracePlugin, format_trace_output
from .storage.findings_db import FindingsDB, format_findings_output


SUBCOMMANDS = {
    "unpack", "run", "decode", "decompile",
    "fingerprint", "framework", "native", "map", "doctor",
    "inspect", "query", "search", "report", "catalog",
    "help", "runs", "diff", "trace", "explain", "pack", "verify-pack", "rm", "gc",
}

VALUE_FLAGS = {
    "-o", "--output", "--only", "--skip", "-j", "--jobs",
    "--jadx-jobs", "-d", "--max-depth", "--java-xmx",
    "--profile", "--unit", "--id", "--domain", "--layer",
    "--match", "--regex", "--format", "--limit", "--lang",
    "--timeout", "--scope", "--rules", "--jadx-args", "--confidence", "--keep",
}

SEQ_DIR_RE = re.compile(r"^(\d+)_")


def _find_first_positional(argv: List[str]) -> Optional[str]:
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            return argv[i + 1] if i + 1 < len(argv) else None
        if tok in VALUE_FLAGS:
            i += 2
            continue
        if any(tok.startswith(f + "=") for f in VALUE_FLAGS if f.startswith("--")):
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def _get_runs_root(prefs: Dict[str, Any]) -> Path:
    custom = prefs.get("runs_dir")
    if custom:
        return Path(str(custom)).expanduser().resolve()
    cwd = Path.cwd()
    if cwd.name == "dexsect_runs":
        return cwd
    return cwd / "dexsect_runs"


def _build_numbered_run_dir(target: Path, runs_root: Path) -> Path:
    max_seq = 0
    if runs_root.is_dir():
        for entry in runs_root.iterdir():
            if entry.is_dir():
                m = SEQ_DIR_RE.match(entry.name)
                if m:
                    max_seq = max(max_seq, int(m.group(1)))
    seq = max_seq + 1
    date_str = time.strftime("%Y%m%d")

    pkg, ver = peek_package_identity(target)
    pkg_slug = safe_slug(pkg, max_len=64, fallback=safe_slug(target.stem))
    ver_slug = safe_slug(ver, max_len=24, fallback="") if ver else ""
    folder_name = f"{seq:02d}_{pkg_slug}_{ver_slug}-{date_str}" if ver_slug else f"{seq:02d}_{pkg_slug}-{date_str}"
    return runs_root / folder_name


def _resolve_target_shortcut(raw_target: str, runs_root: Path) -> Path:
    p = Path(raw_target).expanduser()
    if p.exists():
        return p.resolve()
    found = RunsRegistry().resolve_shortcut(raw_target, runs_root)
    if found:
        return found
    return p.resolve()


def _short_path(path: Path, base: Optional[Path] = None) -> str:
    try:
        return str(path.relative_to(base or Path.cwd()))
    except ValueError:
        return str(path)


def _warn_unknown_locale(lang: str, quiet: bool) -> None:
    if quiet or not lang:
        return
    clean = lang.strip().lower()
    if clean not in available_locales():
        print(f"[WARN] Locale '{lang}' not found; falling back to 'en'.", file=sys.stderr)


def _register_workspace_run(state: WorkspaceState) -> None:
    pkg_hint = ""
    ver_hint = ""
    db_p = state.root / "10_Analysis" / "findings.db"
    if db_p.is_file():
        try:
            db = FindingsDB(db_p, read_only=True)
            try:
                p_rows = db.query_findings(catalog_ids=["APP-001"], limit=1)
                v_rows = db.query_findings(catalog_ids=["APP-003"], limit=1)
                if p_rows:
                    pkg_hint = p_rows[0]["value"]
                if v_rows:
                    ver_hint = v_rows[0]["value"]
            finally:
                db.close()
        except Exception:
            pass
    if not pkg_hint:
        tgt_raw = str(state.data.get("target_input", ""))
        if tgt_raw and Path(tgt_raw).is_file():
            pkg_hint, ver_hint = peek_package_identity(Path(tgt_raw))
    if not pkg_hint:
        units = state.get_units()
        if units:
            pkg_hint = units[0].name

    RunsRegistry().register(
        state.root,
        target_input=str(state.data.get("target_input", "")),
        package=pkg_hint,
        version=ver_hint,
        status="COMPLETED" if not state.data.get("errors") else "WITH_WARNINGS",
    )


def _add_common_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("-o", "--output", default=None, help="Custom output workspace directory (bypasses auto-numbering)")
    p.add_argument("-j", "--jobs", type=int, default=None, choices=range(1, 9), metavar="1-8", help="Apktool parallel jobs [default: 2]")
    p.add_argument("--jadx-jobs", type=int, default=None, choices=range(1, 9), metavar="1-8", help="JADX decompiler threads [default: 2]")
    p.add_argument("-d", "--max-depth", type=int, default=None, help="Max embedded APK recursion depth [default: 10]")
    p.add_argument("--java-xmx", default=None, help="JVM max heap size for Apktool/JADX (e.g. 1536m, 2g)")
    p.add_argument("--timeout", type=int, default=None, help="Per-tool timeout in seconds [default: 1800]")
    p.add_argument("--resume", action="store_true", help="Resume an existing interrupted workspace")
    p.add_argument("--deobf", action="store_true", help="Enable JADX deobfuscation (--deobf)")
    p.add_argument("--jadx-with-res", action="store_true", help="Also decode resources inside JADX")
    p.add_argument("--jadx-args", default="", help="Extra arguments passed directly to JADX (quoted string)")
    p.add_argument("--all-so", action="store_true", help="Inspect framework .so libs in addition to custom .so libs")
    p.add_argument("--low-mem", action="store_true", help="Low-memory preset (jobs=1, java-xmx=1024m, skip lang-splits/so-strings)")
    p.add_argument("--quiet", "-q", action="store_true", help="Suppress interactive terminal dashboard")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colors")


def build_parser() -> argparse.ArgumentParser:
    locs = ", ".join(available_locales())
    top_epilog = f"""
========================================================================
HOW DEXSECT WORKS (DEFAULT BEHAVIOR & WORKSPACES)
========================================================================
  1. One-Command Default Showcase (Full Pipeline):
       dexsect app.apk
     Auto-detects input, unpacks, runs 153-item catalog inspection
     with built-in rules, and generates HTML/MD/JSON/SARIF reports in:
       ./dexsect_runs/01_<package>_<version>-<YYYYMMDD>/

  2. Focused & Custom Runs:
       dexsect app.apk --lang ar                  (Full Arabic RTL report)
       dexsect app.apk --low-mem                  (Mobile/low-RAM preset)
       dexsect app.apk --unpack-only              (Unpack Stage A only)
       dexsect app.apk --only decode,native,map   (Selected phases only)

  3. Smart Shortcuts (Work From Any Directory via Global Registry):
       dexsect runs              List all workspaces with their IDs (01, 02...)
       dexsect query 01 ...      Refer to run #01 simply as '01' or 'latest'

========================================================================
FLEXIBLE CUSTOMIZATION (--only / --skip / --profile / --scope / --rules)
========================================================================
  * Select exact unpack phases (--only):
      decode, decompile, fingerprint, frameworks, native, map
  * Skip phases or granular sub-tasks (--skip):
      smali, res, debug-info, lang-splits, embedded, inventory, disasm, so-strings
  * Low-Memory Device / Mobile Preset (--low-mem):
      dexsect big_app.apk --low-mem --inspect --report
  * Inspection Depth (--profile): fast | standard | deep
  * Scope & Confidence Filters:
      dexsect query 01 --id SEC-005 --scope app --confidence high,medium
  * Built-in & Custom Rule Packs (--rules):
      dexsect inspect 01 --rules builtin,./my_rules.json --deterministic

========================================================================
ESSENTIAL COMMAND RECIPES
========================================================================
  [Query, Explain & Export]
    dexsect explain ACT-005
    dexsect query 01 --summary
    dexsect query 01 --id ACT-005 --scope app --format json -o exported.json
    dexsect query 01 --id NET-001 --scope app --unique --format values -o domains.txt

  [Search, Trace, Diff & Share]
    dexsect search 01 firebase --scope app --format table
    dexsect trace 01 MainActivity
    dexsect diff 01 02 --format html -o diff_report.html
    dexsect pack 01 --minimal -o case_01.zip

  [Reports (Languages: {locs})]
    dexsect report 01 --lang ar
    dexsect report 01 --format sarif -o dexsect.sarif

  [Standalone Single-Artifact Tools]
    dexsect decode AndroidManifest.xml         (Binary AXML -> XML)
    dexsect decompile classes2.dex             (Standalone DEX -> Java)
    dexsect framework index.android.bundle     (Hermes / JS unpack)
    dexsect native libfoo.so                   (ELF32/64 & JNI)
    dexsect fingerprint app.apk                (Fast ZIP stack check)

========================================================================
MORE DETAILED GUIDES
========================================================================
  dexsect help query        Full query, filtering & export manual
  dexsect help phases       Complete phase & sub-task customization guide
  dexsect help standalone   Single-file tools & external folder guide
  dexsect help diff         Version diff & cross-layer tracing guide
  dexsect help rules        Built-in & custom JSON rule packs + config guide
  dexsect help examples     End-to-end real-world command cheat sheet
  dexsect <command> --help  Full flags & examples for any command
  dexsect catalog           Browse all 153 official extraction IDs
"""

    parser = argparse.ArgumentParser(
        prog="dexsect",
        description=f"DexSect v{__version__} - Cross-Platform Android Unpacking, Inspection & Reporting Toolkit",
        epilog=top_epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    for cname in ("unpack", "run"):
        sp = sub.add_parser(
            cname,
            help="Full pipeline: unpack, inspect & report APK/Bundle/Dir (default when passing a file directly)",
            epilog=(
                "Examples:\n"
                "  dexsect app.apk                                       Full pipeline (unpack + inspect + report)\n"
                "  dexsect app.apk --inspect --report                    Full pipeline + HTML/MD/JSON/SARIF\n"
                "  dexsect app.apk --inspect --report --lang ar          Full pipeline + Arabic RTL report\n"
                "  dexsect app.xapk --low-mem --inspect                  Mobile/low-RAM preset\n"
                "  dexsect app.apk --only decode,fingerprint,native,map  Run selected phases only\n"
                "  dexsect app.apk --resume                              Resume interrupted run automatically\n"
            ),
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        sp.add_argument("target", help="APK, XAPK/APKS/APKM, DEX, SO, Bundle, XML, decoded dir, run ID (01/latest), or workspace")
        sp.add_argument("--only", default="", help=f"Comma-separated phases: {','.join(UNPACK_PHASE_ORDER)}")
        sp.add_argument("--skip", default="", help="Skip phases or sub-tasks (smali,res,lang-splits,embedded,debug-info,inventory,disasm,so-strings)")
        sp.add_argument("--unpack-only", action="store_true", help="Only run Stage A unpacking (skip default inspect & reports)")
        sp.add_argument("--no-inspect", action="store_true", help="Alias for --unpack-only")
        sp.add_argument("--no-report", action="store_true", help="Run unpack + inspect, skip report generation")
        sp.add_argument("--no-rules", action="store_true", help="Skip bundled builtin rules during default inspection")
        sp.add_argument("--inspect", action="store_true", help="Force Stage B 153-item Catalog Inspection")
        sp.add_argument("--report", action="store_true", help="Force HTML/MD/JSON/SARIF reports after inspection")
        sp.add_argument("--profile", choices=["fast", "standard", "deep"], default="standard", help="Inspection depth profile [default: standard]")
        sp.add_argument("--deterministic", action="store_true", help="Record forensic reproducibility hashes (analysis_hash & output_hash)")
        sp.add_argument("--rules", default="", help="Comma-separated rule packs (defaults to 'builtin' on full run)")
        sp.add_argument("--lang", default=None, help=f"Report language ({locs}) [default: config default_lang or en]")
        _add_common_flags(sp)

    sp_dec = sub.add_parser(
        "decode",
        help="Decode APK/Bundle via Apktool OR decode binary AndroidManifest.xml",
        epilog=(
            "Examples:\n"
            "  dexsect decode app.apk\n"
            "  dexsect decode AndroidManifest.xml\n"
            "  dexsect decode AndroidManifest.xml -o readable_manifest.xml\n"
            "  dexsect decode app.xapk --skip lang-splits,smali\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_dec.add_argument("target", help=".apk, .xapk/.apks/.apkm, or binary XML file")
    sp_dec.add_argument("--skip", default="", help="Skip sub-tasks (smali,res,lang-splits,embedded,debug-info,inventory)")
    _add_common_flags(sp_dec)

    sp_jadx = sub.add_parser(
        "decompile",
        help="Decompile APK or standalone .dex file to Java/Kotlin via JADX",
        epilog=(
            "Examples:\n"
            "  dexsect decompile classes.dex\n"
            "  dexsect decompile 01 --jadx-jobs 1 --java-xmx 1536m --deobf\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_jadx.add_argument("target", help=".apk, .dex, run ID (01/latest), or workspace directory")
    _add_common_flags(sp_jadx)

    sp_fp = sub.add_parser(
        "fingerprint",
        help="Detect frameworks (Flutter/RN/Unity/Web), Hermes version, and packers",
        epilog="Examples:\n  dexsect fingerprint app.apk\n  dexsect fingerprint ./old_decoded_dir\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_fp.add_argument("target", help=".apk, .xapk, run ID, or unpacked directory")
    _add_common_flags(sp_fp)

    sp_fw = sub.add_parser(
        "framework",
        help="Unpack standalone Flutter/RN/Unity/Web/Xamarin artifacts",
        epilog="Examples:\n  dexsect framework index.android.bundle\n  dexsect framework libapp.so\n  dexsect framework global-metadata.dat\n  dexsect framework ./assets/www\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_fw.add_argument("target", help="index.android.bundle, libapp.so, global-metadata.dat, .dll, www/, or workspace")
    sp_fw.add_argument("--skip", default="", help="Skip sub-tasks (e.g. disasm)")
    _add_common_flags(sp_fw)

    sp_nat = sub.add_parser(
        "native",
        help="Unpack ELF32/64 metadata, DT_NEEDED, exports/imports, JNI & strings from .so",
        epilog="Examples:\n  dexsect native libnative.so\n  dexsect native 01 --all-so\n  dexsect native ./assets/motion/libstripped.so\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_nat.add_argument("target", help=".so file, lib/ directory, run ID, or unpacked workspace")
    sp_nat.add_argument("--skip", default="", help="Skip sub-tasks (e.g. so-strings)")
    _add_common_flags(sp_nat)

    sp_map = sub.add_parser(
        "map",
        help="Regenerate UNPACK_MAP.txt and UNPACK_MAP.md from a workspace",
        epilog="Examples:\n  dexsect map 01\n  dexsect map latest\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_map.add_argument("target", help="Workspace directory, run ID (01), or 'latest'")
    sp_map.add_argument("-q", "--quiet", action="store_true")
    sp_map.add_argument("--no-color", action="store_true")

    sp_ins = sub.add_parser(
        "inspect",
        help="Run 153-item catalog inspection into 10_Analysis/findings.db",
        epilog=(
            "Examples:\n"
            "  dexsect inspect 01 --report --lang ar\n"
            "  dexsect inspect app.apk --profile deep --deterministic --report\n"
            "  dexsect inspect 01 --only manifest,signing,ACT-005\n"
            "  dexsect inspect 01 --rules builtin --report\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_ins.add_argument("target", help="Workspace, run ID (01/latest), unpacked dir, or raw .apk/.xapk")
    sp_ins.add_argument("--profile", choices=["fast", "standard", "deep"], default="standard", help="Depth profile [default: standard]")
    sp_ins.add_argument("--only", default="", help="Run only specific inspectors, domains, or catalog IDs")
    sp_ins.add_argument("--skip", default="", help="Skip specific inspectors, domains, or catalog IDs")
    sp_ins.add_argument("--unit", default=None, help="Restrict inspection to a single unit ID (e.g. 0001)")
    sp_ins.add_argument("--report", action="store_true", help="Generate HTML/MD/JSON/SARIF reports afterward")
    sp_ins.add_argument("--deterministic", action="store_true", help="Record forensic reproducibility hash in inspection summary")
    sp_ins.add_argument("--rules", default="", help="Comma-separated rule packs (or 'builtin', 'builtin:crypto_audit')")
    sp_ins.add_argument("--lang", default=None, help=f"Report language ({locs}) [default: config default_lang or en]")
    _add_common_flags(sp_ins)

    sp_qry = sub.add_parser(
        "query",
        help="Filter, summarize, extract, and export findings from findings.db",
        epilog=(
            "Examples:\n"
            "  dexsect query 01 --summary                              List all available Catalog IDs & counts\n"
            "  dexsect query 01 --id ACT-005 --scope app               Unprotected exported activities (app only)\n"
            "  dexsect query 01 --confidence high --format table       Show high-confidence findings only\n"
            "  dexsect query 01 --id URL-001 --layer java --unique     Unique URLs from Java\n"
            "  dexsect query 01 --id NET-001 --format values -o d.txt  Export domains to plain text\n"
            "  dexsect query 01 --domain Permissions --format csv -o p.csv\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_qry.add_argument("target", help="Workspace, run ID (01/latest), or findings.db path")
    sp_qry.add_argument("--summary", action="store_true", help="List all Catalog IDs and counts present in this workspace")
    sp_qry.add_argument("--id", default="", help="Catalog ID(s) or prefixes (e.g. ACT-005,PER-001,URL-*,CUSTOM-*)")
    sp_qry.add_argument("--domain", default="", help="Filter by domain(s) (e.g. Permissions,Components)")
    sp_qry.add_argument("--unit", default="", help="Filter by unit ID(s) (e.g. 0001,0002)")
    sp_qry.add_argument("--layer", default="", help="Filter by layer(s) (manifest,java,smali,dex,native,resources,assets,framework)")
    sp_qry.add_argument("--scope", default="", help="Filter by code scope (app, third_party, boilerplate)")
    sp_qry.add_argument("--confidence", default="", help="Filter by confidence (high, medium, low)")
    sp_qry.add_argument("--match", default=None, help="Substring (LIKE) filter (add --fts for FTS5 token-prefix)")
    sp_qry.add_argument("--regex", default=None, help="Regex filter on value/title/file")
    sp_qry.add_argument("--fts", action="store_true", help="Use fast SQLite FTS5 token-prefix search for --match")
    sp_qry.add_argument("--unique", action="store_true", help="Deduplicate identical values across any output format")
    sp_qry.add_argument("--format", choices=["table", "values", "json", "jsonl", "csv", "tsv", "md"], default="table", help="Output format [default: table]")
    sp_qry.add_argument("--limit", type=int, default=200, help="Max rows (0 = unlimited) [default: 200]")
    sp_qry.add_argument("-o", "--output", default=None, help="Save extracted output directly to file")

    sp_src = sub.add_parser(
        "search",
        help="Substring (LIKE), optional FTS5 (--fts), or regex search across findings or deep strings",
        epilog=(
            "Examples:\n"
            "  dexsect search 01 firebase --scope app\n"
            "  dexsect search latest \"https://.*api\" --regex --format values\n"
            "  dexsect search 01 secret_key --strings --layer java\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_src.add_argument("target", help="Workspace, run ID (01/latest), or findings.db path")
    sp_src.add_argument("query_text", help="Text or regex pattern to search")
    sp_src.add_argument("--strings", action="store_true", help="Search raw strings_index table (from --profile deep)")
    sp_src.add_argument("--fts", action="store_true", help="Use fast SQLite FTS5 token-prefix search (default: full substring LIKE)")
    sp_src.add_argument("--regex", action="store_true", help="Interpret query_text as regular expression")
    sp_src.add_argument("--unit", default="", help="Filter by unit ID(s)")
    sp_src.add_argument("--layer", default="", help="Filter by layer(s)")
    sp_src.add_argument("--scope", default="", help="Filter by code scope (app, third_party, boilerplate)")
    sp_src.add_argument("--confidence", default="", help="Filter by confidence (high, medium, low)")
    sp_src.add_argument("--unique", action="store_true", help="Deduplicate matching values")
    sp_src.add_argument("--format", choices=["table", "values", "json", "jsonl", "csv", "tsv", "md"], default="table")
    sp_src.add_argument("--limit", type=int, default=100, help="Max rows (0 = unlimited) [default: 100]")
    sp_src.add_argument("-o", "--output", default=None, help="Save search results to file")

    sp_rpt = sub.add_parser(
        "report",
        help="Generate interactive HTML, Markdown, JSON, and SARIF 2.1.0 reports",
        epilog=(
            "Examples:\n"
            "  dexsect report 01\n"
            "  dexsect report 01 --lang ar\n"
            "  dexsect report latest --format sarif -o results.sarif\n"
            "  dexsect report 01 --include-noise --full-json\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_rpt.add_argument("target", help="Workspace, run ID (01/latest) (auto-runs inspect if findings.db missing)")
    sp_rpt.add_argument("--format", choices=["all", "html", "md", "json", "sarif"], default="all", help="Report format [default: all]")
    sp_rpt.add_argument("--include-noise", action="store_true", help="Include XML schema/boilerplate noise in reports")
    sp_rpt.add_argument("--full-json", action="store_true", help="Do not cap sections in ANALYSIS_REPORT.json")
    sp_rpt.add_argument("--lang", default=None, help=f"HTML report language ({locs}) [default: config default_lang or en]")
    sp_rpt.add_argument("--profile", choices=["fast", "standard", "deep"], default="standard", help="Profile if auto-inspect runs")
    sp_rpt.add_argument("-o", "--output", default=None, help="Custom output folder or single file path (when --format != all)")
    sp_rpt.add_argument("-q", "--quiet", action="store_true")
    sp_rpt.add_argument("--no-color", action="store_true")

    sp_diff = sub.add_parser(
        "diff",
        help="Compare two DexSect workspaces (added/removed permissions, components, URLs, native JNI)",
        epilog=(
            "Examples:\n"
            "  dexsect diff 01 02\n"
            "  dexsect diff 01 02 --scope app --format md -o diff.md\n"
            "  dexsect diff 01 02 --format html --lang ar -o diff_report.html\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_diff.add_argument("baseline", help="Baseline workspace path, run ID (01), or 'latest'")
    sp_diff.add_argument("target", help="Target/newer workspace path, run ID (02), or 'latest'")
    sp_diff.add_argument("--scope", default="", help="Filter diff by scope (app, third_party, boilerplate)")
    sp_diff.add_argument("--format", choices=["table", "md", "json", "html"], default="table")
    sp_diff.add_argument("--lang", default="en", help=f"HTML diff report language ({locs}) [default: en]")
    sp_diff.add_argument("-o", "--output", default=None, help="Save diff report to file")

    sp_trc = sub.add_parser(
        "trace",
        help="Correlate a class, URL, library, permission, or JNI method across all layers",
        epilog=(
            "Examples:\n"
            "  dexsect trace 01 MainActivity\n"
            "  dexsect trace 01 libvidmatecodec --format json -o trace.json\n"
            "  dexsect trace latest firebase\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_trc.add_argument("target", help="Workspace path, run ID (01), or 'latest'")
    sp_trc.add_argument("query_text", help="Symbol, class, URL, domain, library, or permission to trace")
    sp_trc.add_argument("--format", choices=["tree", "json"], default="tree")
    sp_trc.add_argument("--limit", type=int, default=150)
    sp_trc.add_argument("-o", "--output", default=None, help="Save trace output to file")

    sp_exp = sub.add_parser("explain", help="Explain any Catalog ID (source, reliability, query example)")
    sp_exp.add_argument("catalog_id", help="Catalog ID (e.g. ACT-005, SIG-004, NAT-005, COD-GAP-002)")

    sp_pck = sub.add_parser("pack", help="Export a workspace as a portable .zip or .tar.gz archive")
    sp_pck.add_argument("target", help="Workspace path, run ID (01), or 'latest'")
    sp_pck.add_argument("-o", "--output", default=None, help="Output archive path")
    sp_pck.add_argument("--format", choices=["zip", "tar.gz"], default="zip")
    sp_pck.add_argument("--minimal", action="store_true", help="Include only workspace.json, reports, analysis DB & logs")

    sp_vpk = sub.add_parser("verify-pack", help="Verify SHA-256 checksums.sha256 integrity inside a packed workspace archive")
    sp_vpk.add_argument("archive", help="Path to .zip or .tar.gz archive created by dexsect pack")

    sp_rm = sub.add_parser("rm", help="Delete a DexSect workspace and unregister it from runs index")
    sp_rm.add_argument("target", help="Workspace path, run ID (01), or 'latest'")

    sp_gc = sub.add_parser("gc", help="Prune stale runs index entries, .partial_* dirs, or old workspaces")
    sp_gc.add_argument("--dry-run", action="store_true", help="Show what would be removed without deleting")
    sp_gc.add_argument("--partials", action="store_true", help="Delete *.partial_* recovery directories inside workspaces")
    sp_gc.add_argument("--keep", type=int, default=None, help="Keep only the newest N workspaces in runs_dir")

    sp_runs = sub.add_parser(
        "runs",
        help="List all recorded DexSect workspaces across runs",
        epilog="Examples:\n  dexsect runs\n  dexsect runs --format json\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_runs.add_argument("--format", choices=["table", "json"], default="table")

    sp_cat = sub.add_parser(
        "catalog",
        help="Browse the official Extraction Catalog",
        epilog="Examples:\n  dexsect catalog\n  dexsect catalog --domain Security\n  dexsect catalog --id SIG --format json\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_cat.add_argument("--domain", default="", help="Filter by domain name")
    sp_cat.add_argument("--profile", choices=["fast", "standard", "deep", "future"], default=None)
    sp_cat.add_argument("--id", default="", help="Filter by ID prefix (e.g. ACT, SIG, NAT)")
    sp_cat.add_argument("--format", choices=["table", "json"], default="table")

    sp_hlp = sub.add_parser("help", help="Detailed guides (topics: query, phases, standalone, diff, rules, examples)")
    sp_hlp.add_argument("topic", nargs="?", default="overview", help="Topic: overview, query, phases, standalone, diff, rules, examples")

    sub.add_parser("doctor", help="Audit installed tools, optional unpackers, locales & environment")

    return parser


def _cmd_help_topic(topic: str) -> int:
    t = (topic or "overview").lower()
    if t == "query":
        print("""
DexSect :: Query, Search & Export Guide
====================================================================
1. Check runs, explain IDs & discover extracted Catalog IDs:
     dexsect runs
     dexsect explain ACT-005
     dexsect query 01 --summary

2. Filter by Catalog ID, Domain, Layer, Scope, or Confidence:
     dexsect query 01 --id ACT-005 --scope app
     dexsect query 01 --confidence high,medium --format table
     dexsect query 01 --id URL-001 --layer java --unique
     dexsect query 01 --id NAT-005

3. Output Formats (--format) & File Export (-o):
     table | values | json | jsonl | csv | tsv | md

4. Substring (LIKE), Optional FTS5 (--fts) & Regex Search:
     dexsect search 01 firebase --scope app
     dexsect search 01 "AIza|AKIA" --regex --format json -o keys.json
     dexsect search 01 token --strings --unique
====================================================================
""")
        return 0

    if t == "phases":
        print("""
DexSect :: Pipeline Phases & Granular Customization
====================================================================
Default Unpack Order:
  decode -> decompile -> fingerprint -> frameworks -> native -> map

1. Run ONLY selected phases (--only):
     dexsect app.apk --only decode,fingerprint,map

2. Skip phases or sub-tasks (--skip):
     Sub-tasks: smali, res, debug-info, lang-splits, embedded,
                inventory, disasm, so-strings

3. Low-Memory, Memory & JADX Tuning:
     dexsect big_app.apk --low-mem --inspect --report
     dexsect big_app.apk -j 4 --jadx-jobs 1 --java-xmx 1536m --jadx-args "--escape-unicode"
     dexsect app.apk --resume
====================================================================
""")
        return 0

    if t == "standalone":
        print("""
DexSect :: Standalone Single-Artifact Commands
====================================================================
  * Binary AndroidManifest.xml -> Plain UTF-8 XML:
      dexsect decode AndroidManifest.xml -o readable_manifest.xml
  * Standalone .dex -> Java/Kotlin (JADX):
      dexsect decompile classes2.dex
  * Standalone .so library -> ELF headers, DT_NEEDED, JNI, strings:
      dexsect native libvidmatecodec.so
  * Standalone Framework file -> Flutter/RN/Hermes/Unity/Web:
      dexsect framework index.android.bundle
      dexsect framework libapp.so
  * Fast ZIP Fingerprinting:
      dexsect fingerprint app.apk
====================================================================
""")
        return 0

    if t == "diff":
        print("""
DexSect :: Version Diff, Trace & Sharing Guide
====================================================================
1. Compare two versions:
     dexsect diff 01 02 --scope app --format html --lang ar -o diff_report.html

2. Cross-layer correlation trace:
     dexsect trace 01 MainActivity

3. Pack a workspace for sharing with colleagues:
     dexsect pack 01 --minimal -o share_case01.zip
====================================================================
""")
        return 0

    if t == "rules":
        rules_dir = get_config_dir() / "rules"
        locs_dir = get_config_dir() / "locales"
        print(f"""
DexSect :: Bundled & Custom Rule Packs, Config & Locales
====================================================================
1. Built-in Rule Packs:
     dexsect inspect 01 --rules builtin --report
     dexsect inspect 01 --rules builtin:crypto_audit,builtin:anti_analysis

2. Custom JSON Rules (anywhere or inside {rules_dir}):
     dexsect inspect 01 --rules ./my_rules.json --report
     dexsect query 01 --id CUSTOM-*

3. User Config ({get_user_config_path()}) & Custom Locales ({locs_dir}):
     dexsect report 01 --lang ar
     dexsect report 01 --format sarif -o dexsect.sarif
====================================================================
""")
        return 0

    if t == "examples":
        print("""
DexSect :: Complete End-to-End Cheat Sheet
====================================================================
  dexsect app.apk                                     (One-command full run)
  dexsect app.apk --low-mem --lang ar                 (Mobile + Arabic RTL)
  dexsect app.apk --unpack-only                       (Stage A unpack only)
  dexsect inspect 01 --rules builtin --deterministic  (Reproducible inspect)
  dexsect report 01 --format sarif -o dexsect.sarif   (Direct SARIF file)
  dexsect query 01 --summary
  dexsect query 01 --id SEC-005 --scope app --confidence high,medium
  dexsect diff 01 02 --format html --lang ar -o v1_vs_v2.html
  dexsect trace 01 MainActivity
  dexsect pack 01 --minimal -o case01_minimal.zip
  dexsect gc --partials --dry-run
  dexsect rm 01
====================================================================
""")
        return 0

    build_parser().print_help()
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    cat_path = Path(__file__).resolve().parent / "catalog" / "EXTRACTION_CATALOG.json"
    if not cat_path.is_file():
        print("[ERROR] Catalog not found.", file=sys.stderr)
        return 1
    try:
        items = json.loads(cat_path.read_text(encoding="utf-8")).get("items", [])
    except Exception as exc:
        print(f"[ERROR] Failed to load catalog JSON: {exc}", file=sys.stderr)
        return 1
    want = args.catalog_id.strip().upper()
    match = next((x for x in items if x["id"].upper() == want), None)
    if not match:
        partial = [x for x in items if want in x["id"].upper() or want.lower() in x["name"].lower()]
        if not partial:
            print(f"[ERROR] Unknown Catalog ID: {args.catalog_id}. Run 'dexsect catalog' to list all IDs.", file=sys.stderr)
            return 1
        print(f"Did you mean one of ({len(partial)}):")
        for x in partial[:15]:
            print(f"  {x['id']:<12} {x['name']} ({x['domain']})")
        return 0

    print("=" * 68)
    print(f"Catalog ID  : {match['id']} — {match['name']}")
    print("=" * 68)
    print(f"Domain      : {match['domain']} / {match['subdomain']}")
    print(f"Reliability : {match.get('reliability', 'high')}")
    print(f"Profile     : {match['profile']}  |  Storage: {match['storage']}")
    print(f"Method      : {match['extraction_type']} ({match['method']})")
    print(f"Sources     : {', '.join(match['source_files'])}")
    print(f"Provenance  : {', '.join(match['provenance_fields'])}")
    print(f"Description : {match['description']}")
    print("-" * 68)
    print(f"Query Usage : dexsect query 01 --id {match['id']} --format table")
    print("=" * 68)
    return 0


def _cmd_pack(args: argparse.Namespace, runs_root: Path) -> int:
    ws = _resolve_target_shortcut(args.target, runs_root)
    if not (ws.is_dir() and (ws / "workspace.json").is_file()):
        print(f"[ERROR] Valid DexSect workspace not found: {args.target}", file=sys.stderr)
        return 1
    ext = "tar.gz" if args.format == "tar.gz" else "zip"
    suffix = "_minimal" if args.minimal else ""
    out_file = Path(args.output).expanduser().resolve() if args.output else (ws.parent / f"{ws.name}{suffix}.{ext}")
    out_file.parent.mkdir(parents=True, exist_ok=True)

    keep_roots = {"workspace.json", "07_Logs", "08_Inventory", "09_Reports", "10_Analysis"}
    ws_res = ws.resolve()
    files_to_pack = []
    for root, dirs, files in os.walk(ws, followlinks=False):
        dirs[:] = [d for d in sorted(dirs) if not (Path(root) / d).is_symlink()]
        for fn in sorted(files):
            p = Path(root) / fn
            if p.is_symlink() or not p.is_file():
                continue
            try:
                if not p.resolve().is_relative_to(ws_res):
                    continue
            except OSError:
                continue
            rel = p.relative_to(ws)
            if args.minimal and rel.parts[0] not in keep_roots:
                continue
            files_to_pack.append((p, rel))

    import hashlib
    import io

    checksum_lines: List[str] = []
    for p, rel in files_to_pack:
        h = hashlib.sha256()
        with p.open("rb") as fh:
            while True:
                chunk = fh.read(256 * 1024)
                if not chunk:
                    break
                h.update(chunk)
        checksum_lines.append(f"{h.hexdigest()}  {ws.name}/{rel.as_posix()}")
    checksum_bytes = ("\n".join(checksum_lines) + ("\n" if checksum_lines else "")).encode("utf-8")

    if args.format == "tar.gz":
        with tarfile.open(out_file, "w:gz") as tf:
            for p, rel in files_to_pack:
                tf.add(p, arcname=f"{ws.name}/{rel.as_posix()}", recursive=False)
            ti = tarfile.TarInfo(name=f"{ws.name}/checksums.sha256")
            ti.size = len(checksum_bytes)
            ti.mtime = int(time.time())
            tf.addfile(ti, io.BytesIO(checksum_bytes))
    else:
        with zipfile.ZipFile(out_file, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for p, rel in files_to_pack:
                zf.write(p, arcname=f"{ws.name}/{rel.as_posix()}")
            zf.writestr(f"{ws.name}/checksums.sha256", checksum_bytes)

    sz = out_file.stat().st_size
    print(f"[OK] Packed {len(files_to_pack)} files -> {out_file} ({sz / (1024 * 1024):.2f} MB)")
    return 0


def _cmd_verify_pack(args: argparse.Namespace) -> int:
    import hashlib

    arch = Path(args.archive).expanduser().resolve()
    if not arch.is_file() or arch.is_symlink():
        print(f"[ERROR] Archive not found: {args.archive}", file=sys.stderr)
        return 1

    max_entry = 512 * 1024 * 1024
    max_manifest = 16 * 1024 * 1024
    expected: Dict[str, str] = {}
    actual: Dict[str, str] = {}
    manifest_name = ""

    def _safe_arc_name(raw_name: str) -> bool:
        norm = raw_name.replace("\\", "/")
        p = Path(norm)
        return bool(norm) and not p.is_absolute() and ".." not in p.parts

    def _is_root_manifest(norm_name: str) -> bool:
        parts = Path(norm_name).parts
        return (len(parts) == 1 and parts[0] == "checksums.sha256") or (
            len(parts) == 2 and parts[1] == "checksums.sha256"
        )

    def _hash_stream(fh, entry_name: str) -> str:
        h = hashlib.sha256()
        tot = 0
        while True:
            chunk = fh.read(256 * 1024)
            if not chunk:
                break
            tot += len(chunk)
            if tot > max_entry:
                raise ValueError(f"Archive entry exceeds safe size limit: {entry_name}")
            h.update(chunk)
        return h.hexdigest()

    try:
        low_name = arch.name.lower()
        if low_name.endswith(".zip") or zipfile.is_zipfile(arch):
            with zipfile.ZipFile(arch, "r") as zf:
                infos = [zi for zi in zf.infolist() if not zi.is_dir()]
                for zi in infos:
                    nm = zi.filename.replace("\\", "/")
                    if not _safe_arc_name(nm):
                        print(f"[FAIL] Unsafe path inside archive: {nm}", file=sys.stderr)
                        return 1
                    if _is_root_manifest(nm):
                        if manifest_name:
                            print(f"[FAIL] Duplicate checksums.sha256 manifest in {arch.name}", file=sys.stderr)
                            return 1
                        manifest_name = nm
                        raw_m = safe_read_zip_bytes(zf, zi, max_bytes=max_manifest).decode("utf-8", errors="replace")
                        for ln in raw_m.splitlines():
                            ln = ln.strip()
                            if ln and "  " in ln:
                                dig, rel_p = ln.split("  ", 1)
                                expected[rel_p.replace("\\", "/")] = dig.lower()
                    else:
                        with zf.open(zi, "r") as fh:
                            actual[nm] = _hash_stream(fh, nm)
        elif low_name.endswith((".tar.gz", ".tgz")):
            with tarfile.open(arch, "r:gz") as tf:
                for ti in tf.getmembers():
                    if ti.isdir():
                        continue
                    nm = ti.name.replace("\\", "/")
                    if not _safe_arc_name(nm) or ti.issym() or ti.islnk():
                        print(f"[FAIL] Unsafe member inside tar archive: {nm}", file=sys.stderr)
                        return 1
                    fh = tf.extractfile(ti)
                    if fh is None:
                        continue
                    if _is_root_manifest(nm):
                        if manifest_name:
                            print(f"[FAIL] Duplicate checksums.sha256 manifest in {arch.name}", file=sys.stderr)
                            return 1
                        manifest_name = nm
                        raw_bytes = fh.read(max_manifest + 1)
                        if len(raw_bytes) > max_manifest:
                            raise ValueError(f"Manifest exceeds safe size limit: {nm}")
                        raw_m = raw_bytes.decode("utf-8", errors="replace")
                        for ln in raw_m.splitlines():
                            ln = ln.strip()
                            if ln and "  " in ln:
                                dig, rel_p = ln.split("  ", 1)
                                expected[rel_p.replace("\\", "/")] = dig.lower()
                    else:
                        actual[nm] = _hash_stream(fh, nm)
        else:
            print(f"[ERROR] Unsupported archive format: {arch.name}", file=sys.stderr)
            return 1
    except Exception as exc:
        print(f"[FAIL] Failed to verify archive '{arch.name}': {exc}", file=sys.stderr)
        return 1

    if not manifest_name:
        print(f"[FAIL] Missing checksums.sha256 manifest in {arch.name}", file=sys.stderr)
        return 1

    mismatched = [k for k, v in expected.items() if k in actual and actual[k] != v]
    missing = [k for k in expected if k not in actual]
    extra = [k for k in actual if k not in expected]
    if mismatched or missing or extra:
        print(
            f"[FAIL] Integrity check failed for {arch.name}: "
            f"mismatched={len(mismatched)}, missing={len(missing)}, extra={len(extra)}",
            file=sys.stderr,
        )
        return 1

    print(f"[OK] Verified {len(expected)} file(s) in {arch.name} (SHA-256 match).")
    return 0


def _cmd_rm(args: argparse.Namespace, runs_root: Path) -> int:
    ws = _resolve_target_shortcut(args.target, runs_root)
    if not (ws.is_dir() and not ws.is_symlink() and (ws / "workspace.json").is_file()):
        print(f"[ERROR] Valid DexSect workspace not found: {args.target}", file=sys.stderr)
        return 1
    shutil.rmtree(ws)
    RunsRegistry().remove(ws)
    print(f"[OK] Removed workspace: {ws}")
    return 0


def _cmd_gc(args: argparse.Namespace, runs_root: Path) -> int:
    if args.keep is not None and args.keep < 0:
        print("[ERROR] --keep must be >= 0", file=sys.stderr)
        return 1
    reg = RunsRegistry()
    pruned = 0
    if args.dry_run:
        raw = reg._load()
        pruned = sum(
            1 for e in raw
            if not (Path(e.get("path", "")).is_dir() and (Path(e.get("path", "")) / "workspace.json").is_file())
        )
    else:
        pruned = reg.prune_missing()

    partials_removed = 0
    if args.partials and runs_root.is_dir():
        for ws in sorted(runs_root.iterdir()):
            if not ws.is_dir() or ws.is_symlink() or not (ws / "workspace.json").is_file():
                continue
            for root, dirs, _files in os.walk(ws, followlinks=False):
                for d in list(dirs):
                    if ".partial_" in d:
                        dp = Path(root) / d
                        if not dp.is_symlink():
                            partials_removed += 1
                            if not args.dry_run:
                                shutil.rmtree(dp, ignore_errors=True)
                        dirs.remove(d)

    ws_removed = 0
    if args.keep is not None:
        all_runs = [r for r in reg.list_runs(runs_root) if Path(r["path"]).is_dir()]
        stale = all_runs[args.keep:]
        for r in stale:
            wp = Path(r["path"])
            if wp.is_dir() and not wp.is_symlink() and (wp / "workspace.json").is_file():
                ws_removed += 1
                if not args.dry_run:
                    shutil.rmtree(wp, ignore_errors=True)
                    reg.remove(wp)

    tag = "[DRY-RUN] " if args.dry_run else "[OK] "
    print(f"{tag}GC summary: stale_index={pruned}, partial_dirs={partials_removed}, old_workspaces={ws_removed}")
    return 0


def _cmd_runs(args: argparse.Namespace, runs_root: Path) -> int:
    runs = RunsRegistry().list_runs(runs_root)
    if args.format == "json":
        print(json.dumps(runs, indent=2, ensure_ascii=False))
        return 0
    if not runs:
        print("No DexSect workspaces recorded yet.")
        return 0
    print(f"DexSect Workspaces ({len(runs)})")
    print("=" * 96)
    print(f"{'ID':<5} {'Workspace Name':<44} {'Updated':<20} {'Path'}")
    print("-" * 96)
    for r in runs:
        seq = f"{r['seq']:02d}" if r.get("seq") is not None else "-"
        print(f"{seq:<5} {str(r.get('name', '-'))[:43]:<44} {str(r.get('updated_at', '-')):<20} {r.get('path')}")
    print("=" * 96)
    print("Tip: Pass ID (e.g. '01') or 'latest' to query/search/trace/diff/pack/inspect/report from anywhere!")
    return 0


def _cmd_doctor() -> int:
    prefs = load_user_config()
    tools = discover_tools(prefs)
    cfg_p = get_user_config_path()
    print(f"DexSect v{__version__} :: System & Tools Diagnostic")
    print("=" * 68)
    print(f"Python      : {sys.version.split()[0]} ({sys.executable})")
    print(f"OS Family   : {detect_os_family()} ({os.uname().sysname} {os.uname().machine})" if hasattr(os, "uname") else f"OS Family   : {detect_os_family()}")
    print(f"User Config : {cfg_p} ({'found' if cfg_p.is_file() else 'not set'})")
    print(f"Locales     : {', '.join(available_locales())}")
    print("-" * 68)
    print(f"{'Tool':<18} {'Status':<10} {'Required For':<24} {'Version / Hint'}")
    print("-" * 68)
    for name, info in tools.items():
        status = "OK" if info.found else "MISSING"
        detail = info.version if info.found else info.install_hint
        print(f"{name:<18} {status:<10} {info.required_for:<24} {detail}")
    print("=" * 68)
    core_ok = all(tools[k].found for k in ("java", "apktool", "jadx"))
    print("Core tools ready! All unpack & inspection features are operational." if core_ok else "Warning: Core tools missing.")
    return 0 if core_ok else 1


def _cmd_catalog(args: argparse.Namespace) -> int:
    cat_path = Path(__file__).resolve().parent / "catalog" / "EXTRACTION_CATALOG.json"
    if not cat_path.is_file():
        print(f"[ERROR] Catalog file not found: {cat_path}", file=sys.stderr)
        return 1
    try:
        data = json.loads(cat_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[ERROR] Failed to parse catalog JSON: {exc}", file=sys.stderr)
        return 1
    items = data.get("items", [])

    if args.domain:
        items = [x for x in items if args.domain.lower() in x["domain"].lower()]
    if args.profile:
        items = [x for x in items if x["profile"] == args.profile]
    if args.id:
        items = [x for x in items if x["id"].lower().startswith(args.id.lower())]

    if args.format == "json":
        print(json.dumps({"total": len(items), "items": items}, indent=2, ensure_ascii=False))
        return 0

    print(f"DexSect Extraction Catalog v{data.get('catalog_version')} ({len(items)} items)")
    print("-" * 108)
    print(f"{'ID':<12} {'Rel':<7} {'Profile':<9} {'Storage':<11} {'Domain':<22} {'Name'}")
    print("-" * 108)
    for x in items:
        print(f"{x['id']:<12} {x.get('reliability', 'high'):<7} {x['profile']:<9} {x['storage']:<11} {x['domain'][:21]:<22} {x['name']}")
    return 0


def _resolve_db_path(target: Path) -> Optional[Path]:
    if target.is_file() and target.suffix == ".db":
        return target
    cand = target / "10_Analysis" / "findings.db"
    if cand.is_file():
        return cand
    return None


def _cmd_query(args: argparse.Namespace, runs_root: Path) -> int:
    if args.limit < 0:
        print("[ERROR] --limit must be >= 0", file=sys.stderr)
        return 1
    target = _resolve_target_shortcut(args.target, runs_root)
    db_path = _resolve_db_path(target)
    if not db_path:
        print(f"[ERROR] findings.db not found for '{args.target}'. Run 'dexsect inspect {args.target}' first.", file=sys.stderr)
        return 1

    db = FindingsDB(db_path, read_only=True)
    try:
        if args.summary:
            sum_rows = db.summary_by_catalog()
            if args.format == "json":
                print(json.dumps(sum_rows, indent=2, ensure_ascii=False))
                return 0
            print(f"Available Findings in: {_short_path(target)}")
            print("=" * 64)
            print(f"{'Catalog ID':<12} {'Count':<8} {'Domain'}")
            print("-" * 64)
            total = 0
            for r in sum_rows:
                total += r["cnt"]
                print(f"{r['catalog_id']:<12} {r['cnt']:<8} {r['domain']}")
            print("-" * 64)
            print(f"Total: {total} findings across {len(sum_rows)} Catalog IDs")
            m = SEQ_DIR_RE.match(target.name)
            ws_ref = m.group(1) if m else _short_path(target)
            print(f"Tip  : dexsect query {ws_ref} --id <CATALOG_ID>")
            return 0

        cids = [x.strip().upper() for x in args.id.split(",") if x.strip()]
        doms = [x.strip() for x in args.domain.split(",") if x.strip()]
        uids = [x.strip() for x in args.unit.split(",") if x.strip()]
        lyrs = [x.strip() for x in args.layer.split(",") if x.strip()]
        scps = [x.strip() for x in args.scope.split(",") if x.strip()]
        confs = [x.strip() for x in args.confidence.split(",") if x.strip()]
        lim = None if args.limit == 0 else args.limit

        try:
            rows = db.query_findings(
                catalog_ids=cids or None,
                domains=doms or None,
                unit_ids=uids or None,
                layers=lyrs or None,
                scopes=scps or None,
                confidences=confs or None,
                text_query=args.match,
                regex_pattern=args.regex,
                limit=lim,
                unique_only=args.unique,
                use_fts=bool(getattr(args, "fts", False)),
            )
        except re.error as exc:
            print(f"[ERROR] Invalid regex pattern: {exc}", file=sys.stderr)
            return 1
    finally:
        db.close()

    rendered = format_findings_output(rows, args.format)
    if args.output:
        out_p = Path(args.output).expanduser().resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text((rendered + "\n") if rendered else "", encoding="utf-8")
        print(f"[OK] Exported {len(rows)} rows ({args.format}) -> {out_p}")
    else:
        if rows or args.format not in ("values", "jsonl"):
            print(rendered)
    return 0


def _cmd_search(args: argparse.Namespace, runs_root: Path) -> int:
    if args.limit < 0:
        print("[ERROR] --limit must be >= 0", file=sys.stderr)
        return 1
    target = _resolve_target_shortcut(args.target, runs_root)
    db_path = _resolve_db_path(target)
    if not db_path:
        print(f"[ERROR] findings.db not found for '{args.target}'. Run 'dexsect inspect {args.target}' first.", file=sys.stderr)
        return 1

    uids = [x.strip() for x in args.unit.split(",") if x.strip()]
    lyrs = [x.strip() for x in args.layer.split(",") if x.strip()]
    scps = [x.strip() for x in args.scope.split(",") if x.strip()]
    confs = [x.strip() for x in args.confidence.split(",") if x.strip()]
    lim = None if args.limit == 0 else args.limit

    db = FindingsDB(db_path, read_only=True)
    try:
        try:
            if args.strings:
                rows = db.search_strings(
                    text_query=None if args.regex else args.query_text,
                    regex_pattern=args.query_text if args.regex else None,
                    unit_ids=uids or None,
                    layers=lyrs or None,
                    limit=lim,
                    unique_only=args.unique,
                    use_fts=bool(getattr(args, "fts", False)),
                )
                for r in rows:
                    r.setdefault("catalog_id", "STR-001")
                    r.setdefault("domain", "Strings & Constants")
                    r.setdefault("title", "String")
                    r.setdefault("scope", "app")
                    r.setdefault("confidence", "low")
            else:
                rows = db.query_findings(
                    unit_ids=uids or None,
                    layers=lyrs or None,
                    scopes=scps or None,
                    confidences=confs or None,
                    text_query=None if args.regex else args.query_text,
                    regex_pattern=args.query_text if args.regex else None,
                    limit=lim,
                    unique_only=args.unique,
                    use_fts=bool(getattr(args, "fts", False)),
                )
        except re.error as exc:
            print(f"[ERROR] Invalid regex pattern: {exc}", file=sys.stderr)
            return 1
    finally:
        db.close()

    rendered = format_findings_output(rows, args.format)
    if args.output:
        out_p = Path(args.output).expanduser().resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text((rendered + "\n") if rendered else "", encoding="utf-8")
        print(f"[OK] Saved {len(rows)} search results ({args.format}) -> {out_p}")
    else:
        if rows or args.format not in ("values", "jsonl"):
            print(rendered)
    return 0


def _cmd_diff(args: argparse.Namespace, runs_root: Path) -> int:
    ws1 = _resolve_target_shortcut(args.baseline, runs_root)
    ws2 = _resolve_target_shortcut(args.target, runs_root)
    for w in (ws1, ws2):
        if not (w.is_dir() and (w / "10_Analysis" / "findings.db").is_file()):
            print(f"[ERROR] Inspected workspace (with findings.db) not found: {w}", file=sys.stderr)
            return 1
    lang = getattr(args, "lang", "en")
    if args.format == "html":
        _warn_unknown_locale(lang, False)
    scps = [s.strip() for s in args.scope.split(",") if s.strip()] or None
    diff_data = DiffPlugin().compare(ws1, ws2, scope_filter=scps)
    rendered = format_diff_output(diff_data, args.format, lang=lang)
    if args.output:
        op = Path(args.output).expanduser().resolve()
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(rendered + "\n", encoding="utf-8")
        print(f"[OK] Saved diff ({args.format}) -> {op}")
    else:
        print(rendered)
    return 0


def _cmd_trace(args: argparse.Namespace, runs_root: Path) -> int:
    if args.limit <= 0:
        print("[ERROR] --limit must be > 0", file=sys.stderr)
        return 1
    ws = _resolve_target_shortcut(args.target, runs_root)
    if not (ws.is_dir() and (ws / "10_Analysis" / "findings.db").is_file()):
        print(f"[ERROR] Inspected workspace (with findings.db) not found: {ws}", file=sys.stderr)
        return 1
    tdata = TracePlugin().trace_target(ws, args.query_text, limit=args.limit)
    rendered = format_trace_output(tdata, args.format)
    if args.output:
        op = Path(args.output).expanduser().resolve()
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(rendered + "\n", encoding="utf-8")
        print(f"[OK] Saved trace ({args.format}) -> {op}")
    else:
        print(rendered)
    return 0


def _handle_binary_xml(target: Path, output: Optional[str]) -> int:
    try:
        raw = target.read_bytes()
        decoded_xml = decode_axml_file(target)
    except Exception as exc:
        print(f"[ERROR] Failed to decode XML {target}: {exc}", file=sys.stderr)
        return 1
    kind = "Binary AXML" if is_binary_axml(raw) else "Plain XML"
    if output:
        out_p = Path(output).expanduser().resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(decoded_xml, encoding="utf-8")
        print(f"[OK] Decoded {kind} -> {out_p}")
    else:
        sys.stdout.write(decoded_xml)
    return 0


def _resolve_output_dir(target: Path, explicit_out: Optional[str], runs_root: Path, resume: bool = False) -> Path:
    if explicit_out:
        return Path(explicit_out).expanduser().resolve()
    if target.is_dir() and (target / "workspace.json").is_file():
        return target
    if resume:
        pkg, ver = peek_package_identity(target)
        pkg_slug = safe_slug(pkg, max_len=64, fallback=safe_slug(target.stem))
        slug_rx = re.compile(rf"^\d+_{re.escape(pkg_slug)}(?:_|-|$)")
        runs = [r for r in RunsRegistry().list_runs(runs_root) if Path(r["path"]).is_dir()]
        target_str = str(target)
        for r in runs:
            if r.get("target") == target_str:
                return Path(r["path"])
        if pkg:
            for r in runs:
                if r.get("package") == pkg and (not ver or r.get("version") == ver):
                    return Path(r["path"])
            for r in runs:
                if r.get("package") == pkg:
                    return Path(r["path"])
        for r in runs:
            rp = Path(r["path"])
            if slug_rx.match(rp.name):
                return rp
    return _build_numbered_run_dir(target, runs_root)


def _resolve_default_pipeline_actions(args: argparse.Namespace) -> tuple:
    """Return (run_inspect, run_report, default_to_builtin_rules) for unpack/run."""
    is_unpack_cmd = getattr(args, "command", "") in ("unpack", "run")
    has_only = bool((getattr(args, "only", "") or "").strip())
    unpack_only = bool(getattr(args, "unpack_only", False)) or bool(getattr(args, "no_inspect", False))
    explicit_inspect = bool(getattr(args, "inspect", False))
    explicit_report = bool(getattr(args, "report", False))
    no_report = bool(getattr(args, "no_report", False))
    no_rules = bool(getattr(args, "no_rules", False))
    raw_rules = (getattr(args, "rules", "") or "").strip()

    if unpack_only:
        return False, False, False
    if explicit_report:
        run_ins, run_rpt = True, True
    elif explicit_inspect:
        run_ins, run_rpt = True, False
    elif is_unpack_cmd and not has_only:
        run_ins, run_rpt = True, (not no_report)
    else:
        return False, False, False

    use_builtin = (
        run_ins
        and (not raw_rules)
        and (not no_rules)
        and is_unpack_cmd
        and (not has_only or explicit_inspect or explicit_report)
    )
    return run_ins, run_rpt, use_builtin


def _gather_summary_highlights(state: WorkspaceState) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    units = state.get_units()
    if units:
        info["units_count"] = len(units)
        stacks = list(dict.fromkeys(u.primary_stack for u in units if u.primary_stack))
        info["stack"] = " | ".join(stacks[:2]) if stacks else "-"
        info["total_files"] = sum(int(u.metrics.get("files_count", 0) or 0) for u in units)
        info["total_bytes"] = sum(int(u.metrics.get("bytes_total", 0) or 0) for u in units)
        info["total_java"] = sum(int(u.metrics.get("java_files", 0) or 0) for u in units)
    db_p = state.root / "10_Analysis" / "findings.db"
    if db_p.is_file():
        try:
            db = FindingsDB(db_p, read_only=True)
            try:
                def _first(cid: str) -> str:
                    r = db.query_findings(catalog_ids=[cid], limit=1)
                    return r[0]["value"] if r else "-"

                info["package"] = _first("APP-001")
                vname, vcode = _first("APP-003"), _first("APP-004")
                info["version"] = f"{vname} ({vcode})" if vcode != "-" else vname
                info["sdk"] = f"{_first('APP-005')} -> {_first('APP-006')}"
                info["scopes"] = db.counts_by_scope()
                unp_rows = db.query_findings(catalog_ids=["SEC-008"], unique_only=True, limit=500)
                if not unp_rows:
                    unp_rows = db.query_findings(catalog_ids=["ACT-005"], unique_only=True, limit=500)
                info["unprotected"] = len(unp_rows)
                info["secrets"] = len(db.query_findings(catalog_ids=["CFG-004", "CFG-005"], unique_only=True, limit=500))
                info["domains"] = db.count_distinct_values("NET-001", include_noise=False)
                info["jni"] = len(db.query_findings(catalog_ids=["NAT-005"], limit=500))
                info["custom_hits"] = len(db.query_findings(catalog_ids=["CUSTOM-*"], limit=500))
                cov = db.coverage_summary()
                info["coverage_events"] = cov["total_events"]
                info["coverage_dropped"] = cov["total_dropped"]
                info["debug_cert"] = any(
                    str(r.get("value", "")).lower() == "true"
                    for r in db.query_findings(catalog_ids=["SIG-006"], limit=20)
                )
            finally:
                db.close()
        except Exception:
            pass
    return info


def _print_clean_summary(
    state: WorkspaceState,
    results: Dict[str, Any],
    ins_res: Optional[Dict[str, Any]],
    rpt_res: Optional[Dict[str, Any]],
    elapsed: float,
    no_color: bool,
) -> None:
    c = Colors(enabled=sys.stdout.isatty() and not os.environ.get("NO_COLOR") and not no_color)
    use_utf8 = bool(sys.stdout.encoding and "utf" in sys.stdout.encoding.lower())
    cols = shutil.get_terminal_size((76, 24)).columns
    w = max(52, min(cols - 2, 74))

    ws_short = _short_path(state.root)
    m = SEQ_DIR_RE.match(state.root.name)
    ws_ref = m.group(1) if m else str(state.root)
    hi = _gather_summary_highlights(state)

    any_failed = any(p.status == "FAILED" for p in (results or {}).values()) or (
        bool(ins_res) and ins_res.get("status") == "FAILED"
    )
    overall_lbl = "FAILED" if any_failed else "COMPLETED"
    overall_col = c.ERR if any_failed else c.OK

    tl, tr, bl, br, hz, vt, sep_ch = (
        ("╭", "╮", "╰", "╯", "─", "│", "─") if use_utf8 else ("+", "+", "+", "+", "-", "|", "-")
    )
    ok_ico, fail_ico, warn_ico = ("✓", "✗", "!") if use_utf8 else ("+", "x", "!")

    print("")
    print(f"{c.CRIMSON}{tl}{hz * (w - 2)}{tr}{c.RESET}")
    head_suffix = " · Summary" if w < 60 else " · Run Summary"
    head_left = f" ◆ DexSect v{__version__}{head_suffix}"
    head_right = f"[{overall_lbl}] {format_duration(elapsed)} "
    gap = max(1, (w - 2) - len(head_left) - len(head_right))
    print(
        f"{c.CRIMSON}{vt}{c.RESET} {c.CRIMSON}◆ {c.ORANGE}{c.BOLD}Dex{c.CREAM}{c.BOLD}Sect{c.RESET} "
        f"{c.MUTED}v{__version__}{head_suffix}{c.RESET}{' ' * gap}"
        f"{overall_col}{c.BOLD}[{overall_lbl}]{c.RESET} {c.CREAM}{format_duration(elapsed)}{c.RESET} {c.CRIMSON}{vt}{c.RESET}"
    )
    print(f"{c.CRIMSON}{bl}{hz * (w - 2)}{br}{c.RESET}")

    # 1. Target & Identity Overview
    tgt_name = Path(str(state.data.get("target_input") or state.root.name)).name
    kind = state.data.get("input_kind") or "WORKSPACE"
    print(f"  {c.MUTED}{'Target':<11}:{c.RESET} {c.CREAM}{tgt_name}{c.RESET} {c.MUTED}({kind}){c.RESET}")
    print(f"  {c.MUTED}{'Workspace':<11}:{c.RESET} {c.CREAM}{ws_short}{c.RESET}  {c.ORANGE}[ID: {ws_ref}]{c.RESET}")
    if hi.get("package") and hi["package"] != "-":
        print(
            f"  {c.MUTED}{'Identity':<11}:{c.RESET} {c.CREAM}{hi['package']}{c.RESET}  "
            f"{c.MUTED}v{hi.get('version', '-')} · SDK {hi.get('sdk', '-')}{c.RESET}"
        )
    if hi.get("stack") and hi["stack"] != "-":
        print(f"  {c.MUTED}{'Stack':<11}:{c.RESET} {c.INFO}{hi['stack']}{c.RESET}")

    # 2. Execution Stages Table
    if results or ins_res:
        print(f"\n  {c.ORANGE}{c.BOLD}Execution Stages{c.RESET}")
        print(f"  {c.CRIMSON}{sep_ch * (w - 4)}{c.RESET}")
        for pname, pres in (results or {}).items():
            st = pres.status
            ico, scol = (ok_ico, c.OK) if st == "COMPLETED" else ((fail_ico, c.ERR) if st == "FAILED" else (warn_ico, c.WARN))
            metric = ""
            if pname == "decode" and pres.details:
                metric = f"{pres.details.get('files_indexed', 0):,} files ({format_bytes(pres.details.get('bytes_indexed', 0))})"
            elif pname == "decompile" and pres.details:
                metric = f"{pres.details.get('java_files', 0):,} java/kt files"
            elif pname == "fingerprint":
                metric = f"{hi.get('units_count', 1)} unit(s)"
            elif pname == "native" and pres.details:
                metric = f"{pres.details.get('libs_processed', 0)} .so · {pres.details.get('total_jni_symbols', 0)} JNI"
            elif pname == "frameworks" and pres.details:
                metric = f"{pres.details.get('succeeded', 0)} unpacked"
            elif pname == "map":
                metric = "UNPACK_MAP.txt / .md"
            print(f"  {scol}{ico}{c.RESET} {c.CREAM}{pname:<12}{c.RESET} {scol}{st:<11}{c.RESET} {c.MUTED}{format_duration(pres.duration_sec):<9}{c.RESET} {metric}")

        if ins_res:
            st = ins_res.get("status", "COMPLETED")
            ico, scol = (ok_ico, c.OK) if st == "COMPLETED" else ((fail_ico, c.ERR) if st == "FAILED" else (warn_ico, c.WARN))
            tot_f = sum(ins_res.get("counts_by_domain", {}).values())
            dom_n = len(ins_res.get("counts_by_domain", {}))
            ah = str(ins_res.get("analysis_hash", ""))[:10]
            print(f"  {scol}{ico}{c.RESET} {c.CREAM}{'inspect':<12}{c.RESET} {scol}{st:<11}{c.RESET} {c.MUTED}{ins_res.get('duration_sec', 0):<6}s   {c.RESET}{tot_f:,} findings · {dom_n} domains · #{ah}")

        if rpt_res:
            print(f"  {c.OK}{ok_ico}{c.RESET} {c.CREAM}{'report':<12}{c.RESET} {c.OK}{'COMPLETED':<11}{c.RESET} {c.MUTED}{rpt_res.get('duration_sec', 0):<6}s   {c.RESET}{len(rpt_res.get('files', {}))} file(s) ({rpt_res.get('lang', 'en').upper()})")

    # 3. Analysis Highlights (when findings.db exists)
    if hi.get("scopes") is not None:
        sc = hi["scopes"]
        unp = hi.get("unprotected", 0)
        sec_n = hi.get("secrets", 0)
        unp_col = c.WARN if unp > 0 else c.OK
        sec_col = c.WARN if sec_n > 0 else c.OK
        dbg_col = c.ERR if hi.get("debug_cert") else c.OK
        dbg_txt = "YES (Debug/TestKey)" if hi.get("debug_cert") else "Release Cert"

        print(f"\n  {c.ORANGE}{c.BOLD}Analysis Highlights{c.RESET}")
        print(f"  {c.CRIMSON}{sep_ch * (w - 4)}{c.RESET}")
        print(
            f"  {c.MUTED}Scope Split     :{c.RESET} "
            f"{c.OK}app={sc.get('app', 0):,}{c.RESET} · "
            f"{c.INFO}3rd_party={sc.get('third_party', 0):,}{c.RESET} · "
            f"{c.MUTED}boilerplate={sc.get('boilerplate', 0):,}{c.RESET}"
        )
        print(
            f"  {c.MUTED}Attack Surface  :{c.RESET} "
            f"Unprotected Exported={unp_col}{unp}{c.RESET} · "
            f"Signing={dbg_col}{dbg_txt}{c.RESET}"
        )
        extra_bits = [
            f"Domains={c.CREAM}{hi.get('domains', 0)}{c.RESET}",
            f"Secrets={sec_col}{sec_n}{c.RESET}",
            f"JNI={c.CREAM}{hi.get('jni', 0)}{c.RESET}",
        ]
        if hi.get("custom_hits", 0) > 0:
            extra_bits.append(f"CustomRules={c.WARN}{hi['custom_hits']}{c.RESET}")
        print(f"  {c.MUTED}Intelligence    :{c.RESET} " + " · ".join(extra_bits))
        if hi.get("coverage_events", 0) > 0:
            print(f"  {c.MUTED}Coverage Ledger :{c.RESET} {c.WARN}{hi['coverage_events']} cap/skip event(s) (dropped={hi.get('coverage_dropped', 0):,}){c.RESET}")

    # 4. Key Output Artifacts
    print(f"\n  {c.ORANGE}{c.BOLD}Output Artifacts{c.RESET}")
    print(f"  {c.CRIMSON}{sep_ch * (w - 4)}{c.RESET}")
    if (state.report_dir / "UNPACK_MAP.txt").is_file():
        print(f"  {c.MUTED}*{c.RESET} {'Unpack Map':<13}: {c.CREAM}{_short_path(state.report_dir / 'UNPACK_MAP.txt', state.root)}{c.RESET}")
    if (state.root / "10_Analysis" / "findings.db").is_file():
        print(f"  {c.MUTED}*{c.RESET} {'Findings DB':<13}: {c.CREAM}10_Analysis/findings.db{c.RESET}")
    if rpt_res:
        for k, p in rpt_res["files"].items():
            print(f"  {c.MUTED}*{c.RESET} {f'Report {k.upper()}':<13}: {c.CREAM}{_short_path(Path(p), state.root)}{c.RESET}")

    err_cnt = len(state.data.get("errors", []))
    if err_cnt:
        print(f"  {c.WARN}! {'Warnings':<13}: {err_cnt} logged -> 07_Logs/errors.log{c.RESET}")

    # 5. Next Commands
    print(f"\n  {c.ORANGE}{c.BOLD}Next Steps{c.RESET}")
    print(f"  {c.CRIMSON}{sep_ch * (w - 4)}{c.RESET}")
    if ins_res or (state.root / "10_Analysis" / "findings.db").is_file():
        print(f"  {c.MUTED}${c.RESET} dexsect query {ws_ref} --summary")
        print(f"  {c.MUTED}${c.RESET} dexsect query {ws_ref} --id ACT-005,NET-001 --scope app --format table")
        print(f"  {c.MUTED}${c.RESET} dexsect trace {ws_ref} <class_or_lib>")
        if not rpt_res:
            print(f"  {c.MUTED}${c.RESET} dexsect report {ws_ref} --lang ar")
    else:
        print(f"  {c.MUTED}${c.RESET} dexsect inspect {ws_ref} --report")
        print(f"  {c.MUTED}${c.RESET} cat {ws_short}/09_Reports/UNPACK_MAP.txt")
    print(f"{c.CRIMSON}{hz * w}{c.RESET}\n")


def _main_impl(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    raw_argv = ["--help" if tok == "-help" else tok for tok in raw_argv]

    if not raw_argv:
        build_parser().print_help()
        return 0

    first_pos = _find_first_positional(raw_argv)
    if first_pos is not None and first_pos not in SUBCOMMANDS:
        raw_argv = ["unpack"] + raw_argv

    parser = build_parser()
    args = parser.parse_args(raw_argv)

    if args.command == "help":
        return _cmd_help_topic(args.topic)
    if args.command == "doctor":
        return _cmd_doctor()
    if args.command == "catalog":
        return _cmd_catalog(args)
    if args.command == "explain":
        return _cmd_explain(args)

    prefs = load_user_config()
    runs_root = _get_runs_root(prefs)

    if args.command == "runs":
        return _cmd_runs(args, runs_root)
    if args.command == "pack":
        return _cmd_pack(args, runs_root)
    if args.command == "verify-pack":
        return _cmd_verify_pack(args)
    if args.command == "rm":
        return _cmd_rm(args, runs_root)
    if args.command == "gc":
        return _cmd_gc(args, runs_root)
    if args.command == "query":
        return _cmd_query(args, runs_root)
    if args.command == "search":
        return _cmd_search(args, runs_root)
    if args.command == "diff":
        return _cmd_diff(args, runs_root)
    if args.command == "trace":
        return _cmd_trace(args, runs_root)

    target = _resolve_target_shortcut(args.target, runs_root)
    if not target.exists():
        print(f"[ERROR] Target not found: {args.target}", file=sys.stderr)
        return 1

    if args.command in ("decode", "unpack", "run") and target.is_file() and target.suffix.lower() == ".xml":
        return _handle_binary_xml(target, getattr(args, "output", None))

    tools: Dict[str, Any] = {}

    if args.command == "map":
        if not target.is_dir() or not (target / "workspace.json").is_file():
            print(f"[ERROR] Valid DexSect workspace not found at: {target}", file=sys.stderr)
            return 1
        t0_map = time.time()
        cfg = RunConfig(target_path=target, output_dir=target, only_phases=["map"], quiet=args.quiet, no_color=args.no_color, tools=tools, user_prefs=prefs)
        rc, state, results = PipelineEngine(build_default_registry()).execute(cfg, ["map"])
        _register_workspace_run(state)
        if not args.quiet:
            _print_clean_summary(state, results, None, None, time.time() - t0_map, args.no_color)
        return rc

    if args.command == "report":
        if not target.is_dir() or not (target / "workspace.json").is_file():
            print(f"[ERROR] Valid DexSect workspace not found at: {target}", file=sys.stderr)
            return 1
        eff_lang = args.lang or prefs.get("default_lang", "en")
        _warn_unknown_locale(eff_lang, args.quiet)
        state = WorkspaceState(root=target)
        state.load()
        cfg = RunConfig(target_path=target, output_dir=target, quiet=args.quiet, no_color=args.no_color, tools=tools, user_prefs=prefs)
        ui = TerminalDashboard(version=__version__, quiet=args.quiet, no_color=args.no_color)
        ctx = PipelineContext(cfg=cfg, state=state, ui=ui)
        ins_res = None
        if not (target / "10_Analysis" / "findings.db").is_file():
            ins_res = InspectPlugin().execute(ctx, profile=args.profile)
            if ins_res.get("status") == "FAILED":
                _register_workspace_run(state)
                if not args.quiet:
                    _print_clean_summary(state, {}, ins_res, None, ins_res.get("duration_sec", 0.0), args.no_color)
                return 1
        custom_out_dir = None
        custom_out_file = None
        if args.output:
            cand_out = Path(args.output).expanduser().resolve()
            if args.format != "all" and not cand_out.is_dir() and cand_out.suffix.lower() == f".{args.format}":
                custom_out_file = cand_out
            else:
                custom_out_dir = cand_out
        rpt_res = ReportPlugin().execute(
            ctx, formats=[args.format], out_dir=custom_out_dir, out_file=custom_out_file, lang=eff_lang,
            include_noise=args.include_noise, full_json=args.full_json,
        )
        _register_workspace_run(state)
        if not args.quiet:
            _print_clean_summary(state, {}, ins_res, rpt_res, rpt_res["duration_sec"], args.no_color)
        return 0

    if args.command == "inspect":
        eff_ins_lang = args.lang or prefs.get("default_lang", "en")
        if args.report:
            _warn_unknown_locale(eff_ins_lang, args.quiet)
        output_dir = _resolve_output_dir(target, args.output, runs_root, getattr(args, "resume", False))
        is_ws = target.is_dir() and (target / "workspace.json").is_file()
        state = WorkspaceState(root=output_dir, target_input=str(target))
        unpack_results: Dict[str, Any] = {}
        t0 = time.time()
        low_mem = getattr(args, "low_mem", False)
        if is_ws:
            state.load()
        else:
            if target.is_file() and target.suffix.lower() in (".apk", ".xapk", ".apks", ".apkm", ".zip"):
                tools = discover_tools(prefs)
                eff_max_depth = args.max_depth if args.max_depth is not None else prefs.get("max_depth", 10)
                eff_timeout = args.timeout if args.timeout is not None else prefs.get("timeout_sec", 1800)
                if eff_max_depth < 0 or eff_timeout < 0:
                    print("[ERROR] --max-depth and --timeout must be >= 0", file=sys.stderr)
                    return 1
                try:
                    cfg_u = RunConfig(
                        target_path=target, output_dir=output_dir,
                        jobs=args.jobs if args.jobs is not None else (1 if low_mem else prefs.get("jobs", 2)),
                        jadx_jobs=args.jadx_jobs if args.jadx_jobs is not None else (1 if low_mem else prefs.get("jadx_jobs", 2)),
                        max_depth=eff_max_depth,
                        timeout_sec=eff_timeout,
                        java_xmx=args.java_xmx or ("1024m" if low_mem else prefs.get("java_xmx")),
                        resume=args.resume, deobf=args.deobf, jadx_with_res=args.jadx_with_res,
                        jadx_args=shlex.split(getattr(args, "jadx_args", "") or ""),
                        all_so=args.all_so, quiet=args.quiet, no_color=args.no_color,
                        tools=tools, user_prefs=prefs,
                    )
                except ValueError as exc:
                    print(f"[ERROR] {exc}", file=sys.stderr)
                    return 1
                if low_mem:
                    cfg_u.skip_items.update(["lang-splits", "so-strings"])
                phases = resolve_phases(cfg_u, target, state)
                rc, state, unpack_results = PipelineEngine(build_default_registry()).execute(cfg_u, phases)
                if rc != 0:
                    return rc
            else:
                state.init_dirs()
                bootstrap_external_target(state, target)

        cfg = RunConfig(target_path=target, output_dir=output_dir, quiet=args.quiet, no_color=args.no_color, tools=tools, user_prefs=prefs)
        ui = TerminalDashboard(version=__version__, quiet=args.quiet, no_color=args.no_color)
        ui.set_pipeline_stages(["inspect", "report"] if args.report else ["inspect"])
        ui.start()
        rpt_res = None
        try:
            ctx = PipelineContext(cfg=cfg, state=state, ui=ui)
            only_set = {x.strip().lower() for x in args.only.split(",") if x.strip()}
            skip_set = {x.strip().lower() for x in args.skip.split(",") if x.strip()}
            missing_rules: List[str] = []
            r_paths = resolve_rule_tokens([x for x in getattr(args, "rules", "").split(",") if x.strip()], missing_out=missing_rules)
            for mr in missing_rules:
                warn_m = f"Rule pack not found: {mr}"
                state.record_error("inspect", "custom_rules", warn_m)
                ui.push_event("WARN", warn_m)
            ins_res = InspectPlugin().execute(
                ctx, profile=args.profile, only_filters=only_set, skip_filters=skip_set,
                unit_filter=args.unit, rule_paths=r_paths, deterministic=getattr(args, "deterministic", False),
            )
            if args.report and ins_res.get("status") != "FAILED":
                rpt_res = ReportPlugin().execute(ctx, formats=["all"], lang=eff_ins_lang)
        finally:
            ui.stop()

        _register_workspace_run(state)
        if not args.quiet:
            _print_clean_summary(state, unpack_results, ins_res, rpt_res, time.time() - t0, args.no_color)
        return 1 if ins_res.get("status") == "FAILED" else 0

    resume = getattr(args, "resume", False)
    explicit_out = getattr(args, "output", None)
    output_dir = _resolve_output_dir(target, explicit_out, runs_root, resume)

    is_existing_ws = output_dir.is_dir() and (output_dir / "workspace.json").is_file()
    if args.command in ("unpack", "run") and output_dir.exists() and not resume and not is_existing_ws:
        print(f"[ERROR] Output directory already exists: {output_dir}\n        Use --resume or -o.", file=sys.stderr)
        return 1
    if resume and not output_dir.exists():
        print(f"[ERROR] Cannot resume; directory does not exist: {output_dir}", file=sys.stderr)
        return 1

    only_raw = getattr(args, "only", "")
    skip_raw = getattr(args, "skip", "")
    only_phases = [p.strip().lower() for p in only_raw.split(",") if p.strip()]
    skip_items = {s.strip().lower() for s in skip_raw.split(",") if s.strip()}
    low_mem = getattr(args, "low_mem", False)
    if low_mem:
        skip_items.update(["lang-splits", "so-strings"])

    if args.command == "decode":
        only_phases = ["decode"] if "map" in skip_items else ["decode", "map"]
    elif args.command == "decompile":
        only_phases = ["decompile"] if "map" in skip_items else ["decompile", "map"]
    elif args.command == "fingerprint":
        only_phases = ["fingerprint"] if "map" in skip_items else ["fingerprint", "map"]
    elif args.command == "framework":
        only_phases = ["frameworks"] if "map" in skip_items else ["frameworks", "map"]
    elif args.command == "native":
        only_phases = ["native"] if "map" in skip_items else ["native", "map"]

    invalid_only = [p for p in only_phases if p not in UNPACK_PHASE_ORDER]
    if invalid_only:
        print(f"[ERROR] Unknown phase(s): {', '.join(invalid_only)}", file=sys.stderr)
        return 1

    raw_jobs = getattr(args, "jobs", None)
    raw_jjobs = getattr(args, "jadx_jobs", None)
    raw_depth = getattr(args, "max_depth", None)
    raw_timeout = getattr(args, "timeout", None)
    eff_depth = raw_depth if raw_depth is not None else prefs.get("max_depth", 10)
    eff_timeout = raw_timeout if raw_timeout is not None else prefs.get("timeout_sec", 1800)
    if eff_depth < 0 or eff_timeout < 0:
        print("[ERROR] --max-depth and --timeout must be >= 0", file=sys.stderr)
        return 1

    try:
        cfg = RunConfig(
            target_path=target,
            output_dir=output_dir,
            only_phases=only_phases,
            skip_items=skip_items,
            jobs=raw_jobs if raw_jobs is not None else (1 if low_mem else prefs.get("jobs", 2)),
            jadx_jobs=raw_jjobs if raw_jjobs is not None else (1 if low_mem else prefs.get("jadx_jobs", 2)),
            max_depth=eff_depth,
            timeout_sec=eff_timeout,
            java_xmx=getattr(args, "java_xmx", None) or ("1024m" if low_mem else prefs.get("java_xmx")),
            resume=resume,
            deobf=getattr(args, "deobf", False),
            jadx_with_res=getattr(args, "jadx_with_res", False),
            jadx_args=shlex.split(getattr(args, "jadx_args", "") or ""),
            all_so=getattr(args, "all_so", False),
            quiet=getattr(args, "quiet", False),
            no_color=getattr(args, "no_color", False),
            tools=tools,
            user_prefs=prefs,
        )
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    probe_state = WorkspaceState(root=output_dir, target_input=str(target))
    phases_to_run = resolve_phases(cfg, target, probe_state)
    if any(p in phases_to_run for p in ("decode", "decompile", "frameworks")):
        tools = discover_tools(prefs)
        cfg.tools = tools
    if not phases_to_run:
        print("[ERROR] No phases left to run.", file=sys.stderr)
        return 1

    if "decode" in phases_to_run and (not tools.get("apktool") or not tools["apktool"].found or not tools.get("java") or not tools["java"].found):
        print("[ERROR] 'decode' phase requires java and apktool. Run 'dexsect doctor'.", file=sys.stderr)
        return 1
    if "decompile" in phases_to_run and (not tools.get("jadx") or not tools["jadx"].found or not tools.get("java") or not tools["java"].found):
        print("[ERROR] 'decompile' phase requires java and jadx. Run 'dexsect doctor'.", file=sys.stderr)
        return 1

    t0 = time.time()
    run_inspect, run_report, default_builtin = _resolve_default_pipeline_actions(args)
    eff_run_lang = getattr(args, "lang", None) or prefs.get("default_lang", "en")
    if run_report:
        _warn_unknown_locale(eff_run_lang, cfg.quiet)
    extra_stages = []
    if run_inspect:
        extra_stages.append("inspect")
    if run_report:
        extra_stages.append("report")

    shared_ui = TerminalDashboard(version=__version__, quiet=cfg.quiet, no_color=cfg.no_color)
    shared_ui.start()
    ins_res = None
    rpt_res = None
    try:
        rc, state, results = PipelineEngine(build_default_registry()).execute(
            cfg, phases_to_run, extra_stages=extra_stages, shared_ui=shared_ui
        )
        if rc == 0 and run_inspect:
            ctx = PipelineContext(cfg=cfg, state=state, ui=shared_ui)
            raw_rule_tokens = [x for x in getattr(args, "rules", "").split(",") if x.strip()]
            if not raw_rule_tokens and default_builtin:
                raw_rule_tokens = ["builtin"]
            missing_rules: List[str] = []
            r_paths = resolve_rule_tokens(raw_rule_tokens, missing_out=missing_rules)
            for mr in missing_rules:
                warn_m = f"Rule pack not found: {mr}"
                state.record_error("inspect", "custom_rules", warn_m)
                shared_ui.push_event("WARN", warn_m)
            ins_res = InspectPlugin().execute(
                ctx, profile=getattr(args, "profile", "standard"),
                rule_paths=r_paths, deterministic=getattr(args, "deterministic", False),
            )
            if ins_res.get("status") == "FAILED":
                rc = 1
            elif run_report:
                rpt_res = ReportPlugin().execute(ctx, formats=["all"], lang=eff_run_lang)
    finally:
        shared_ui.stop()

    _register_workspace_run(state)
    if not cfg.quiet:
        _print_clean_summary(state, results, ins_res, rpt_res, time.time() - t0, cfg.no_color)
    return rc


def main(argv: Optional[List[str]] = None) -> int:
    try:
        return _main_impl(argv)
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except Exception:
            pass
        return 0


if __name__ == "__main__":
    sys.exit(main())
