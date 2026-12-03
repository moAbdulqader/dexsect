import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .core.config import USER_CONFIG_PATH, RunConfig, discover_tools, load_user_config
from .core.context import PipelineContext, WorkspaceState
from .core.i18n import available_locales
from .core.pipeline import UNPACK_PHASE_ORDER, PipelineEngine, build_default_registry, resolve_phases
from .core.platform_utils import RunsRegistry, detect_os_family, get_config_dir
from .core.ui import Colors, TerminalDashboard
from .core.utils import format_duration, safe_slug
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
    "help", "runs", "diff", "trace",
}

VALUE_FLAGS = {
    "-o", "--output", "--only", "--skip", "-j", "--jobs",
    "--jadx-jobs", "-d", "--max-depth", "--java-xmx",
    "--profile", "--unit", "--id", "--domain", "--layer",
    "--match", "--regex", "--format", "--limit", "--lang",
    "--timeout", "--scope", "--rules",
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
    p.add_argument("--all-so", action="store_true", help="Inspect framework .so libs in addition to custom .so libs")
    p.add_argument("--quiet", "-q", action="store_true", help="Suppress interactive terminal dashboard")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colors")


def build_parser() -> argparse.ArgumentParser:
    locs = ", ".join(available_locales())
    top_epilog = f"""
========================================================================
HOW DEXSECT WORKS (DEFAULT BEHAVIOR & WORKSPACES)
========================================================================
  1. Default Unpack:
       dexsect app.apk
     Auto-detects input (.apk/.xapk/.apks/.apkm/.dex/.so/.xml/dir) and
     unpacks into a sequentially numbered workspace:
       ./dexsect_runs/01_<package>_<version>-<YYYYMMDD>/
     (By default, only unpacking + UNPACK_MAP run for speed & clarity.)

  2. Full Pipeline (Unpack + 152-Item Inspect + HTML/MD/JSON Reports):
       dexsect app.apk --inspect --report
       dexsect app.apk --inspect --report --lang ar --profile standard

  3. Smart Shortcuts (Work From Any Directory via Global Registry):
       dexsect runs              List all workspaces with their IDs (01, 02...)
       dexsect query 01 ...      Refer to run #01 simply as '01' or 'latest'

========================================================================
FLEXIBLE CUSTOMIZATION (--only / --skip / --profile / --scope / --rules)
========================================================================
  * Select exact unpack phases (--only):
      decode, decompile, fingerprint, frameworks, native, map
      Example: dexsect app.apk --only decode,native,map

  * Skip whole phases OR granular sub-tasks (--skip):
      Sub-tasks: smali, res, debug-info, lang-splits, embedded,
                 inventory, disasm, so-strings
      Example: dexsect app.xapk --skip lang-splits,smali,so-strings

  * Inspection Depth Profiles (--profile):
      fast     Manifest, signing certs, bundles, DEX headers, ELF metadata
      standard (Default) Adds full single-pass URL/secret/API/SQLite/JNI scan
      deep     Adds full class map, ELF symbol tables, DB samples & FTS5 strings

  * Scope Filtering (--scope app | third_party):
      Isolate the app's own code from ad/analytics SDK noise:
      dexsect query 01 --id SEC-005 --scope app
      dexsect diff 01 02 --scope app

  * Custom Rule Packs (--rules):
      dexsect inspect 01 --rules my_rules.json --report

========================================================================
ESSENTIAL COMMAND RECIPES
========================================================================
  [Query & Export]
    dexsect query 01 --summary
    dexsect query 01 --id ACT-005 --format json -o unprotected.json
    dexsect query 01 --id NET-001 --format values -o domains.txt
    dexsect query 01 --id URL-001 --layer java,assets --unique

  [Search & Cross-Layer Trace]
    dexsect search 01 firebase --format table
    dexsect search 01 "https://.*api" --regex --format values
    dexsect trace 01 MainActivity

  [Compare Two Versions]
    dexsect diff 01 02 --format html -o diff_report.html

  [Reports (Languages: {locs})]
    dexsect report 01 --lang ar
    dexsect report 01 --include-noise --full-json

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
  dexsect help rules        Writing custom JSON rule packs & user config
  dexsect help examples     End-to-end real-world command cheat sheet
  dexsect <command> --help  Full flags & examples for any command
  dexsect catalog           Browse all 152 official extraction IDs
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
            help="Unpack APK/Bundle/Dir (default when passing a file directly)",
            epilog=(
                "Examples:\n"
                "  dexsect app.apk                                       Unpack only\n"
                "  dexsect app.apk --inspect --report                    Full pipeline + English HTML/MD/JSON\n"
                "  dexsect app.apk --inspect --report --lang ar          Full pipeline + Arabic RTL report\n"
                "  dexsect app.xapk -j 4 --skip lang-splits,so-strings   Custom fast bundle unpack\n"
                "  dexsect app.apk --only decode,fingerprint,native,map  Run selected phases only\n"
                "  dexsect big.apk --jadx-jobs 1 --java-xmx 1536m        Tune memory for large multi-DEX\n"
                "  dexsect app.apk --resume                              Resume interrupted run automatically\n"
            ),
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        sp.add_argument("target", help="APK, XAPK/APKS/APKM, DEX, SO, Bundle, XML, decoded dir, run ID (01/latest), or workspace")
        sp.add_argument("--only", default="", help=f"Comma-separated phases: {','.join(UNPACK_PHASE_ORDER)}")
        sp.add_argument("--skip", default="", help="Skip phases or sub-tasks (smali,res,lang-splits,embedded,debug-info,inventory,disasm,so-strings)")
        sp.add_argument("--inspect", action="store_true", help="Run 152-item static Catalog Inspection after unpacking")
        sp.add_argument("--report", action="store_true", help="Generate HTML/MD/JSON reports after inspection")
        sp.add_argument("--profile", choices=["fast", "standard", "deep"], default="standard", help="Inspection depth profile [default: standard]")
        sp.add_argument("--rules", default="", help="Comma-separated custom JSON rule pack file(s)/dir(s)")
        sp.add_argument("--lang", default="en", help=f"Report language ({locs}) [default: en]")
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
        help="Run 152-item catalog inspection into 10_Analysis/findings.db",
        epilog=(
            "Examples:\n"
            "  dexsect inspect 01 --report --lang ar\n"
            "  dexsect inspect app.apk --profile deep --report\n"
            "  dexsect inspect 01 --only manifest,signing,ACT-005\n"
            "  dexsect inspect 01 --skip scanner --unit 0001\n"
            "  dexsect inspect 01 --rules ./my_rules.json --report\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_ins.add_argument("target", help="Workspace, run ID (01/latest), unpacked dir, or raw .apk/.xapk")
    sp_ins.add_argument("--profile", choices=["fast", "standard", "deep"], default="standard", help="Depth profile [default: standard]")
    sp_ins.add_argument("--only", default="", help="Run only specific inspectors, domains, or catalog IDs")
    sp_ins.add_argument("--skip", default="", help="Skip specific inspectors, domains, or catalog IDs")
    sp_ins.add_argument("--unit", default=None, help="Restrict inspection to a single unit ID (e.g. 0001)")
    sp_ins.add_argument("--report", action="store_true", help="Generate HTML/MD/JSON reports afterward")
    sp_ins.add_argument("--rules", default="", help="Comma-separated custom JSON rule pack file(s)/dir(s)")
    sp_ins.add_argument("--lang", default="en", help=f"Report language ({locs}) [default: en]")
    _add_common_flags(sp_ins)

    sp_qry = sub.add_parser(
        "query",
        help="Filter, summarize, extract, and export findings from findings.db",
        epilog=(
            "Examples:\n"
            "  dexsect query 01 --summary                              List all available Catalog IDs & counts\n"
            "  dexsect query 01 --id ACT-005                           Unprotected exported activities\n"
            "  dexsect query 01 --id SEC-005 --scope app               Crypto calls in app code only\n"
            "  dexsect query 01 --id URL-001 --layer java --unique     Unique URLs from Java\n"
            "  dexsect query 01 --id NET-001 --format values -o d.txt  Export domains to plain text\n"
            "  dexsect query 01 --domain Permissions --format csv -o p.csv\n"
            "  dexsect query 01 --id NAT-005 --format json\n"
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
    sp_qry.add_argument("--match", default=None, help="Substring / FTS5 filter")
    sp_qry.add_argument("--regex", default=None, help="Regex filter on value/title/file")
    sp_qry.add_argument("--unique", action="store_true", help="Deduplicate identical values across any output format")
    sp_qry.add_argument("--format", choices=["table", "values", "json", "jsonl", "csv", "tsv", "md"], default="table", help="Output format [default: table]")
    sp_qry.add_argument("--limit", type=int, default=200, help="Max rows (0 = unlimited) [default: 200]")
    sp_qry.add_argument("-o", "--output", default=None, help="Save extracted output directly to file")

    sp_src = sub.add_parser(
        "search",
        help="Fast FTS5 or regex search across all extracted findings or deep strings",
        epilog=(
            "Examples:\n"
            "  dexsect search 01 firebase\n"
            "  dexsect search 01 firebase --scope app --format table\n"
            "  dexsect search latest \"https://.*api\" --regex --format values\n"
            "  dexsect search 01 secret_key --strings --layer java\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_src.add_argument("target", help="Workspace, run ID (01/latest), or findings.db path")
    sp_src.add_argument("query_text", help="Text or regex pattern to search")
    sp_src.add_argument("--strings", action="store_true", help="Search raw strings_index table (from --profile deep)")
    sp_src.add_argument("--regex", action="store_true", help="Interpret query_text as regular expression")
    sp_src.add_argument("--unit", default="", help="Filter by unit ID(s)")
    sp_src.add_argument("--layer", default="", help="Filter by layer(s)")
    sp_src.add_argument("--scope", default="", help="Filter by code scope (app, third_party, boilerplate)")
    sp_src.add_argument("--unique", action="store_true", help="Deduplicate matching values")
    sp_src.add_argument("--format", choices=["table", "values", "json", "jsonl", "csv", "tsv", "md"], default="table")
    sp_src.add_argument("--limit", type=int, default=100, help="Max rows (0 = unlimited) [default: 100]")
    sp_src.add_argument("-o", "--output", default=None, help="Save search results to file")

    sp_rpt = sub.add_parser(
        "report",
        help="Generate interactive mobile-first HTML, Markdown, and JSON reports",
        epilog=(
            "Examples:\n"
            "  dexsect report 01\n"
            "  dexsect report 01 --lang ar\n"
            "  dexsect report latest --include-noise --full-json\n"
            "  dexsect report 01 --format html -o ./out_reports\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_rpt.add_argument("target", help="Workspace, run ID (01/latest) (auto-runs inspect if findings.db missing)")
    sp_rpt.add_argument("--format", choices=["all", "html", "md", "json"], default="all", help="Report format [default: all]")
    sp_rpt.add_argument("--include-noise", action="store_true", help="Include XML schema/boilerplate noise in reports")
    sp_rpt.add_argument("--full-json", action="store_true", help="Do not cap sections in ANALYSIS_REPORT.json")
    sp_rpt.add_argument("--lang", default="en", help=f"HTML report language ({locs}) [default: en]")
    sp_rpt.add_argument("--profile", choices=["fast", "standard", "deep"], default="standard", help="Profile if auto-inspect runs")
    sp_rpt.add_argument("-o", "--output", default=None, help="Custom output folder for reports")
    sp_rpt.add_argument("-q", "--quiet", action="store_true")
    sp_rpt.add_argument("--no-color", action="store_true")

    sp_diff = sub.add_parser(
        "diff",
        help="Compare two DexSect workspaces (added/removed permissions, components, URLs, native JNI)",
        epilog=(
            "Examples:\n"
            "  dexsect diff 01 02\n"
            "  dexsect diff 01 02 --scope app --format md -o diff.md\n"
            "  dexsect diff 01 02 --format html -o diff_report.html\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_diff.add_argument("baseline", help="Baseline workspace path, run ID (01), or 'latest'")
    sp_diff.add_argument("target", help="Target/newer workspace path, run ID (02), or 'latest'")
    sp_diff.add_argument("--scope", default="", help="Filter diff by scope (app, third_party, boilerplate)")
    sp_diff.add_argument("--format", choices=["table", "md", "json", "html"], default="table")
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

    sp_runs = sub.add_parser(
        "runs",
        help="List all recorded DexSect workspaces across runs",
        epilog="Examples:\n  dexsect runs\n  dexsect runs --format json\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp_runs.add_argument("--format", choices=["table", "json"], default="table")

    sp_cat = sub.add_parser(
        "catalog",
        help="Browse the official 152-item Extraction Catalog",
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
1. Check all runs & discover what Catalog IDs were extracted:
     dexsect runs
     dexsect query 01 --summary
     dexsect query latest --summary

2. Filter by Catalog ID (--id), Domain (--domain), Layer, or Scope:
     dexsect query 01 --id ACT-005                    # Unprotected exported activities
     dexsect query 01 --id PER-001                    # Requested permissions
     dexsect query 01 --id SIG-002,SIG-004            # Signing cert subject & SHA256
     dexsect query 01 --id URL-001 --layer java       # URLs specifically from Java
     dexsect query 01 --id SEC-005 --scope app        # Crypto calls in app code only
     dexsect query 01 --id NAT-005                    # JNI native bridge functions
     dexsect query 01 --domain "Security Indicators"  # All security indicators

3. Output Formats (--format) & File Export (-o):
     --format table    Readable terminal table (default)
     --format values   Unique raw values line-by-line (ideal for piping/wordlists)
     --format json     Full structured JSON with file/line/class/scope provenance
     --format jsonl    One JSON object per line
     --format csv/tsv  Spreadsheet-ready export
     --format md       Markdown table
     --unique          Deduplicate identical values in any format

4. Fast Full-Text (FTS5) & Regex Search:
     dexsect search 01 firebase --scope app
     dexsect search 01 "AIza|AKIA" --regex --format json -o keys.json
     dexsect search 01 token --strings                # Searches 100k indexed strings (requires --profile deep)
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
     dexsect app.apk --only decode,native,map

2. Skip whole phases OR granular sub-tasks (--skip):
     Whole phases : decode, decompile, fingerprint, frameworks, native, map
     Sub-tasks    :
       smali       Skip Baksmali disassembly in Apktool (faster decode)
       res         Skip resource decoding in Apktool
       debug-info  Omit .local/.param/.line directives in Smali
       lang-splits Skip split_config.<lang>.apk inside .xapk/.apks
       embedded    Do not unpack nested APKs found inside assets/
       inventory   Skip files.tsv indexing
       disasm      Skip Hermes .hasm disassembly
       so-strings  Skip extracting raw strings from .so files

   Examples:
     dexsect app.xapk --skip lang-splits,so-strings
     dexsect app.apk --skip smali --inspect --report

3. Memory & Timeout Tuning:
     dexsect big_app.apk -j 4 --jadx-jobs 1 --java-xmx 1536m --timeout 3600
     dexsect app.apk --resume
====================================================================
""")
        return 0

    if t == "standalone":
        print("""
DexSect :: Standalone Single-Artifact Commands
====================================================================
DexSect works on individual files outside full APK pipelines:

  * Binary AndroidManifest.xml -> Plain UTF-8 XML:
      dexsect decode AndroidManifest.xml
      dexsect decode AndroidManifest.xml -o readable_manifest.xml

  * Standalone .dex -> Java/Kotlin (JADX):
      dexsect decompile classes2.dex

  * Standalone .so library -> ELF headers, DT_NEEDED, JNI, strings:
      dexsect native libvidmatecodec.so

  * Standalone Framework file -> Flutter/RN/Hermes/Unity/Web:
      dexsect framework index.android.bundle
      dexsect framework libapp.so
      dexsect framework global-metadata.dat
      dexsect framework ./www

  * Fast ZIP Fingerprinting (without decoding APK first):
      dexsect fingerprint app.apk

  * Existing externally-unpacked apktool folder:
      dexsect ./old_apktool_folder --inspect --report
====================================================================
""")
        return 0

    if t == "diff":
        print("""
DexSect :: Version Diff & Cross-Layer Tracing Guide
====================================================================
1. Compare two versions of an app (Permissions, Components, URLs, Native JNI):
     dexsect diff 01 02
     dexsect diff 01 02 --scope app
     dexsect diff 01 02 --format md -o diff.md
     dexsect diff 01 02 --format html -o diff_report.html

2. Cross-layer correlation trace (Manifest <-> Intents <-> Java <-> Native):
     dexsect trace 01 MainActivity
     dexsect trace 01 libdecrypter
     dexsect trace latest firebase --format json -o trace.json
====================================================================
""")
        return 0

    if t == "rules":
        rules_dir = get_config_dir() / "rules"
        locs_dir = get_config_dir() / "locales"
        print(f"""
DexSect :: Custom Rule Packs, Config & Custom Locales
====================================================================
1. Custom JSON Rule Pack Format (save anywhere or in {rules_dir}):
   {{
     "pack_name": "My Security Audit Rules",
     "version": "1.0",
     "rules": [
       {{
         "id": "CUSTOM-001",
         "title": "Hardcoded Bearer Token",
         "domain": "Custom Rules",
         "subdomain": "Auth",
         "layers": ["java", "assets", "framework"],
         "regex": "Bearer\\\\s+[A-Za-z0-9._-]+",
         "case_insensitive": false
       }}
     ]
   }}

   Run with:
     dexsect inspect 01 --rules ./my_rules.json --report
     dexsect query 01 --id CUSTOM-*

2. Persistent User Config ({USER_CONFIG_PATH}):
   {{
     "runs_dir": "~/dexsect_runs",
     "jobs": 4,
     "jadx_jobs": 2,
     "java_xmx": "1536m",
     "timeout_sec": 1800
   }}

3. Custom HTML Report Languages:
   Drop any <lang>.json file into {locs_dir} and run:
     dexsect report 01 --lang <lang>
====================================================================
""")
        return 0

    if t == "examples":
        print("""
DexSect :: Complete End-to-End Cheat Sheet
====================================================================
# Full unpack + standard inspection + English & Arabic HTML reports:
  dexsect app.apk --inspect --report
  dexsect report 01 --lang ar

# Large multi-DEX APK on limited RAM:
  dexsect big_app.apk -j 4 --jadx-jobs 1 --java-xmx 1536m --inspect --report

# Inspect app code only (excluding 3rd-party ad SDK noise):
  dexsect query 01 --id SEC-003,SEC-004,SEC-005 --scope app --format table

# Compare v1 vs v2 and export interactive HTML diff:
  dexsect diff 01 02 --format html -o v1_vs_v2.html

# Trace everything connected to a native library or class:
  dexsect trace 01 MainActivity

# Deep inspection (indexes 100k strings & full symbol tables):
  dexsect inspect 01 --profile deep --report
  dexsect search 01 "api_secret" --strings

# Export clean domains & attack surface:
  dexsect query 01 --summary
  dexsect query 01 --id NET-001 --format values -o domains.txt
  dexsect query 01 --id ACT-005,PRO-007 --format json -o surface.json
====================================================================
""")
        return 0

    build_parser().print_help()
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
    print("Tip: Pass ID (e.g. '01') or 'latest' to query/search/trace/diff/inspect/report from anywhere!")
    return 0


def _cmd_doctor() -> int:
    prefs = load_user_config()
    tools = discover_tools(prefs)
    print(f"DexSect v{__version__} :: System & Tools Diagnostic")
    print("=" * 68)
    print(f"Python      : {sys.version.split()[0]} ({sys.executable})")
    print(f"OS Family   : {detect_os_family()} ({os.uname().sysname} {os.uname().machine})" if hasattr(os, "uname") else f"OS Family   : {detect_os_family()}")
    print(f"User Config : {USER_CONFIG_PATH} ({'found' if USER_CONFIG_PATH.is_file() else 'not set'})")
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
    data = json.loads(cat_path.read_text(encoding="utf-8"))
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
    print("-" * 100)
    print(f"{'ID':<10} {'Profile':<9} {'Storage':<11} {'Domain':<22} {'Name'}")
    print("-" * 100)
    for x in items:
        print(f"{x['id']:<10} {x['profile']:<9} {x['storage']:<11} {x['domain'][:21]:<22} {x['name']}")
    return 0


def _resolve_db_path(target: Path) -> Optional[Path]:
    if target.is_file() and target.suffix == ".db":
        return target
    cand = target / "10_Analysis" / "findings.db"
    if cand.is_file():
        return cand
    return None


def _cmd_query(args: argparse.Namespace, runs_root: Path) -> int:
    target = _resolve_target_shortcut(args.target, runs_root)
    db_path = _resolve_db_path(target)
    if not db_path:
        print(f"[ERROR] findings.db not found for '{args.target}'. Run 'dexsect inspect {args.target}' first.", file=sys.stderr)
        return 1

    db = FindingsDB(db_path)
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
        lim = None if args.limit == 0 else args.limit

        rows = db.query_findings(
            catalog_ids=cids or None,
            domains=doms or None,
            unit_ids=uids or None,
            layers=lyrs or None,
            scopes=scps or None,
            text_query=args.match,
            regex_pattern=args.regex,
            limit=lim,
            unique_only=args.unique,
        )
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
    target = _resolve_target_shortcut(args.target, runs_root)
    db_path = _resolve_db_path(target)
    if not db_path:
        print(f"[ERROR] findings.db not found for '{args.target}'. Run 'dexsect inspect {args.target}' first.", file=sys.stderr)
        return 1

    uids = [x.strip() for x in args.unit.split(",") if x.strip()]
    lyrs = [x.strip() for x in args.layer.split(",") if x.strip()]
    scps = [x.strip() for x in args.scope.split(",") if x.strip()]
    lim = None if args.limit == 0 else args.limit

    db = FindingsDB(db_path)
    try:
        if args.strings:
            rows = db.search_strings(
                text_query=None if args.regex else args.query_text,
                regex_pattern=args.query_text if args.regex else None,
                unit_ids=uids or None,
                layers=lyrs or None,
                limit=lim, unique_only=args.unique,
            )
            for r in rows:
                r.setdefault("catalog_id", "STR-001")
                r.setdefault("domain", "Strings & Constants")
                r.setdefault("title", "String")
                r.setdefault("scope", "app")
        else:
            rows = db.query_findings(
                unit_ids=uids or None,
                layers=lyrs or None,
                scopes=scps or None,
                text_query=None if args.regex else args.query_text,
                regex_pattern=args.query_text if args.regex else None,
                limit=lim,
                unique_only=args.unique,
            )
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
    scps = [s.strip() for s in args.scope.split(",") if s.strip()] or None
    diff_data = DiffPlugin().compare(ws1, ws2, scope_filter=scps)
    rendered = format_diff_output(diff_data, args.format)
    if args.output:
        op = Path(args.output).expanduser().resolve()
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(rendered + "\n", encoding="utf-8")
        print(f"[OK] Saved diff ({args.format}) -> {op}")
    else:
        print(rendered)
    return 0


def _cmd_trace(args: argparse.Namespace, runs_root: Path) -> int:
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
        pkg, _ = peek_package_identity(target)
        pkg_slug = safe_slug(pkg, max_len=64, fallback=safe_slug(target.stem))
        for r in RunsRegistry().list_runs(runs_root):
            rp = Path(r["path"])
            if rp.is_dir() and (f"_{pkg_slug}" in rp.name or r.get("target") == str(target)):
                return rp
    return _build_numbered_run_dir(target, runs_root)


def _print_clean_summary(
    state: WorkspaceState,
    results: Dict[str, Any],
    ins_res: Optional[Dict[str, Any]],
    rpt_res: Optional[Dict[str, Any]],
    elapsed: float,
    no_color: bool,
) -> None:
    c = Colors(enabled=sys.stdout.isatty() and not os.environ.get("NO_COLOR") and not no_color)
    ws_short = _short_path(state.root)
    m = SEQ_DIR_RE.match(state.root.name)
    pkg_hint = ""
    units = state.get_units()
    if units:
        pkg_hint = units[0].name
    RunsRegistry().register(
        state.root,
        target_input=str(state.data.get("target_input", "")),
        package=pkg_hint,
        version="",
        status="COMPLETED" if not state.data.get("errors") else "WITH_WARNINGS",
    )
    ws_ref = m.group(1) if m else str(state.root)

    print("")
    print(f"{c.CRIMSON}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{c.RESET}")
    print(f"{c.CRIMSON}◆ {c.ORANGE}{c.BOLD}Dex{c.CREAM}{c.BOLD}Sect{c.RESET} {c.MUTED}v{__version__}{c.RESET}  {c.CRIMSON}│{c.RESET}  {c.OK}Completed in {format_duration(elapsed)}{c.RESET}")
    print(f"{c.CRIMSON}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{c.RESET}")
    print(f"{c.MUTED}Workspace :{c.RESET} {c.CREAM}{ws_short}{c.RESET}")

    if results:
        print(f"\n{c.ORANGE}{c.BOLD}Pipeline Summary:{c.RESET}")
        for pname, pres in results.items():
            col = c.OK if pres.status == "COMPLETED" else (c.ERR if pres.status == "FAILED" else c.WARN)
            extra = ""
            if pname == "decode" and pres.details:
                extra = f"({pres.details.get('files_indexed', 0)} files)"
            elif pname == "decompile" and pres.details:
                extra = f"({pres.details.get('java_files', 0)} java files)"
            elif pname == "native" and pres.details:
                extra = f"({pres.details.get('libs_processed', 0)} libs, {pres.details.get('total_jni_symbols', 0)} JNI)"
            print(f"  - {pname:<12} {col}{pres.status:<11}{c.RESET} {format_duration(pres.duration_sec)} {c.MUTED}{extra}{c.RESET}")

    if ins_res:
        tot_f = sum(ins_res["counts_by_domain"].values())
        dom_n = len(ins_res["counts_by_domain"])
        print(f"  - {'inspect':<12} {c.OK}{'COMPLETED':<11}{c.RESET} {ins_res['duration_sec']}s {c.MUTED}({tot_f} findings across {dom_n} domains){c.RESET}")

    print(f"\n{c.ORANGE}{c.BOLD}Key Outputs:{c.RESET}")
    if (state.report_dir / "UNPACK_MAP.txt").is_file():
        print(f"  * Unpack Map  : {_short_path(state.report_dir / 'UNPACK_MAP.txt', state.root)}")
    if (state.root / "10_Analysis" / "findings.db").is_file():
        print(f"  * Findings DB : 10_Analysis/findings.db")
    if rpt_res:
        for k, p in rpt_res["files"].items():
            print(f"  * Report {k.upper():<4} : {_short_path(Path(p), state.root)}")

    err_cnt = len(state.data.get("errors", []))
    if err_cnt:
        print(f"  * {c.WARN}Warnings/Errs: {err_cnt} logged -> 07_Logs/errors.log{c.RESET}")

    print(f"\n{c.ORANGE}{c.BOLD}Next Steps:{c.RESET}")
    if ins_res or (state.root / "10_Analysis" / "findings.db").is_file():
        print(f"  dexsect query {ws_ref} --summary")
        print(f"  dexsect query {ws_ref} --id ACT-005,NET-001 --scope app --format table")
        print(f"  dexsect search {ws_ref} <keyword>")
        print(f"  dexsect trace {ws_ref} <class_or_lib>")
        if not rpt_res:
            print(f"  dexsect report {ws_ref} --lang ar")
    else:
        print(f"  dexsect inspect {ws_ref} --report")
        print(f"  cat {ws_short}/09_Reports/UNPACK_MAP.txt")
    print(f"{c.CRIMSON}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{c.RESET}")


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

    prefs = load_user_config()
    runs_root = _get_runs_root(prefs)

    if args.command == "runs":
        return _cmd_runs(args, runs_root)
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

    tools = discover_tools(prefs)

    if args.command == "map":
        if not target.is_dir() or not (target / "workspace.json").is_file():
            print(f"[ERROR] Valid DexSect workspace not found at: {target}", file=sys.stderr)
            return 1
        cfg = RunConfig(target_path=target, output_dir=target, only_phases=["map"], quiet=args.quiet, no_color=args.no_color, tools=tools, user_prefs=prefs)
        rc, state, results = PipelineEngine(build_default_registry()).execute(cfg, ["map"])
        if not args.quiet:
            _print_clean_summary(state, results, None, None, 0.0, args.no_color)
        return rc

    if args.command == "report":
        if not target.is_dir() or not (target / "workspace.json").is_file():
            print(f"[ERROR] Valid DexSect workspace not found at: {target}", file=sys.stderr)
            return 1
        state = WorkspaceState(root=target)
        state.load()
        cfg = RunConfig(target_path=target, output_dir=target, quiet=args.quiet, no_color=args.no_color, tools=tools, user_prefs=prefs)
        ui = TerminalDashboard(version=__version__, quiet=args.quiet, no_color=args.no_color)
        ctx = PipelineContext(cfg=cfg, state=state, ui=ui)
        ins_res = None
        if not (target / "10_Analysis" / "findings.db").is_file():
            ins_res = InspectPlugin().execute(ctx, profile=args.profile)
        custom_out = Path(args.output).expanduser().resolve() if args.output else None
        rpt_res = ReportPlugin().execute(
            ctx, formats=[args.format], out_dir=custom_out, lang=args.lang,
            include_noise=args.include_noise, full_json=args.full_json,
        )
        if not args.quiet:
            _print_clean_summary(state, {}, ins_res, rpt_res, rpt_res["duration_sec"], args.no_color)
        return 0

    if args.command == "inspect":
        output_dir = _resolve_output_dir(target, args.output, runs_root, getattr(args, "resume", False))
        is_ws = target.is_dir() and (target / "workspace.json").is_file()
        state = WorkspaceState(root=output_dir, target_input=str(target))
        unpack_results: Dict[str, Any] = {}
        t0 = time.time()
        if is_ws:
            state.load()
        else:
            if target.is_file() and target.suffix.lower() in (".apk", ".xapk", ".apks", ".apkm", ".zip"):
                cfg_u = RunConfig(
                    target_path=target, output_dir=output_dir,
                    jobs=args.jobs or prefs.get("jobs", 2),
                    jadx_jobs=args.jadx_jobs or prefs.get("jadx_jobs", 2),
                    max_depth=args.max_depth or prefs.get("max_depth", 10),
                    timeout_sec=args.timeout or prefs.get("timeout_sec", 1800),
                    java_xmx=args.java_xmx or prefs.get("java_xmx"),
                    resume=args.resume, deobf=args.deobf, jadx_with_res=args.jadx_with_res,
                    all_so=args.all_so, quiet=args.quiet, no_color=args.no_color,
                    tools=tools, user_prefs=prefs,
                )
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
            r_paths = [Path(x.strip()).expanduser().resolve() for x in getattr(args, "rules", "").split(",") if x.strip()]
            ins_res = InspectPlugin().execute(
                ctx, profile=args.profile, only_filters=only_set, skip_filters=skip_set,
                unit_filter=args.unit, rule_paths=r_paths,
            )
            if args.report:
                rpt_res = ReportPlugin().execute(ctx, formats=["all"], lang=args.lang)
        finally:
            ui.stop()

        if not args.quiet:
            _print_clean_summary(state, unpack_results, ins_res, rpt_res, time.time() - t0, args.no_color)
        return 0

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

    cfg = RunConfig(
        target_path=target,
        output_dir=output_dir,
        only_phases=only_phases,
        skip_items=skip_items,
        jobs=getattr(args, "jobs", None) or prefs.get("jobs", 2),
        jadx_jobs=getattr(args, "jadx_jobs", None) or prefs.get("jadx_jobs", 2),
        max_depth=getattr(args, "max_depth", None) or prefs.get("max_depth", 10),
        timeout_sec=getattr(args, "timeout", None) or prefs.get("timeout_sec", 1800),
        java_xmx=getattr(args, "java_xmx", None) or prefs.get("java_xmx"),
        resume=resume,
        deobf=getattr(args, "deobf", False),
        jadx_with_res=getattr(args, "jadx_with_res", False),
        all_so=getattr(args, "all_so", False),
        quiet=getattr(args, "quiet", False),
        no_color=getattr(args, "no_color", False),
        tools=tools,
        user_prefs=prefs,
    )

    probe_state = WorkspaceState(root=output_dir, target_input=str(target))
    phases_to_run = resolve_phases(cfg, target, probe_state)
    if not phases_to_run:
        print("[ERROR] No phases left to run.", file=sys.stderr)
        return 1

    if "decode" in phases_to_run and (not tools["apktool"].found or not tools["java"].found):
        print("[ERROR] 'decode' phase requires java and apktool. Run 'dexsect doctor'.", file=sys.stderr)
        return 1
    if "decompile" in phases_to_run and (not tools["jadx"].found or not tools["java"].found):
        print("[ERROR] 'decompile' phase requires java and jadx. Run 'dexsect doctor'.", file=sys.stderr)
        return 1

    t0 = time.time()
    run_inspect = getattr(args, "inspect", False) or getattr(args, "report", False)
    run_report = getattr(args, "report", False)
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
            r_paths = [Path(x.strip()).expanduser().resolve() for x in getattr(args, "rules", "").split(",") if x.strip()]
            ins_res = InspectPlugin().execute(ctx, profile=getattr(args, "profile", "standard"), rule_paths=r_paths)
            if run_report:
                rpt_res = ReportPlugin().execute(ctx, formats=["all"], lang=getattr(args, "lang", "en"))
    finally:
        shared_ui.stop()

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
