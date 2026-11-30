import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import List, Optional

from . import __version__
from .core.config import USER_CONFIG_PATH, RunConfig, discover_tools, load_user_config
from .core.context import PipelineContext, WorkspaceState
from .core.pipeline import UNPACK_PHASE_ORDER, PipelineEngine, build_default_registry, resolve_phases
from .core.ui import TerminalDashboard
from .core.utils import format_duration
from .parsers.axml import decode_axml_file, is_binary_axml
from .phases.base import bootstrap_external_target
from .plugins.inspect import InspectPlugin
from .plugins.report import ReportPlugin
from .storage.findings_db import FindingsDB, format_findings_output


SUBCOMMANDS = {
    "unpack", "run", "decode", "decompile",
    "fingerprint", "framework", "native", "map", "doctor",
    "inspect", "query", "search", "report", "catalog",
}

VALUE_FLAGS = {
    "-o", "--output", "--only", "--skip", "-j", "--jobs",
    "--jadx-jobs", "-d", "--max-depth", "--java-xmx",
    "--profile", "--unit", "--id", "--domain", "--layer",
    "--match", "--regex", "--format", "--limit",
}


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


def _add_common_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("-o", "--output", default=None, help="Output workspace directory")
    p.add_argument("-j", "--jobs", type=int, default=None, choices=range(1, 9), metavar="1-8", help="Apktool parallel jobs")
    p.add_argument("--jadx-jobs", type=int, default=None, choices=range(1, 9), metavar="1-8", help="JADX decompiler threads")
    p.add_argument("-d", "--max-depth", type=int, default=None, help="Max embedded APK recursion depth")
    p.add_argument("--java-xmx", default=None, help="JVM max heap size for Apktool/JADX (e.g., 1536m, 2g)")
    p.add_argument("--resume", action="store_true", help="Resume an existing interrupted workspace")
    p.add_argument("--deobf", action="store_true", help="Enable JADX deobfuscation")
    p.add_argument("--jadx-with-res", action="store_true", help="Also decode resources inside JADX")
    p.add_argument("--all-so", action="store_true", help="Inspect framework .so libs in addition to custom .so libs")
    p.add_argument("--quiet", "-q", action="store_true", help="Suppress interactive terminal dashboard")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colors")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dexsect",
        description="DexSect - Modular Android Unpacking, Deep Inspection & Reporting Toolkit",
        epilog=(
            "Examples:\n"
            "  dexsect app.apk                                     Unpack everything\n"
            "  dexsect app.apk --inspect --report                  Unpack + inspect + HTML/MD/JSON report\n"
            "  dexsect inspect ./dexsect_runs/app_*                Run deep static catalog inspection\n"
            "  dexsect query ./ws --id ACT-005 --format json       Extract specific catalog IDs to JSON\n"
            "  dexsect search ./ws firebase --format table         Fast FTS5 search across findings\n"
            "  dexsect report ./ws                                 Generate interactive HTML/MD/JSON report\n"
            "  dexsect catalog --domain Permissions                Browse official extraction catalog\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    # unpack / run
    for cname in ("unpack", "run"):
        sp = sub.add_parser(cname, help="Run customizable unpack pipeline (optionally chain --inspect --report)")
        sp.add_argument("target", help="APK, XAPK/APKS/APKM, DEX, SO, Bundle, decoded dir, or workspace")
        sp.add_argument("--only", default="", help=f"Comma-separated phases to run: {','.join(UNPACK_PHASE_ORDER)}")
        sp.add_argument("--skip", default="", help="Comma-separated phases or sub-tasks to skip")
        sp.add_argument("--inspect", action="store_true", help="Run Catalog Inspection plugin after unpacking")
        sp.add_argument("--report", action="store_true", help="Generate Analysis Reports (HTML/MD/JSON) after inspection")
        sp.add_argument("--profile", choices=["fast", "standard", "deep"], default="standard", help="Inspection profile")
        _add_common_flags(sp)

    # decode
    sp_dec = sub.add_parser("decode", help="Decode APK/Bundle with Apktool OR decode binary AndroidManifest.xml")
    sp_dec.add_argument("target", help=".apk, .xapk/.apks/.apkm, or binary XML file")
    sp_dec.add_argument("--skip", default="", help="Skip sub-tasks (smali,res,lang-splits,embedded,debug-info,inventory)")
    _add_common_flags(sp_dec)

    # decompile
    sp_jadx = sub.add_parser("decompile", help="Decompile APK or standalone .dex file via JADX")
    sp_jadx.add_argument("target", help=".apk, .dex, or existing decoded/workspace directory")
    _add_common_flags(sp_jadx)

    # fingerprint
    sp_fp = sub.add_parser("fingerprint", help="Fingerprint frameworks, packers, and native libraries")
    sp_fp.add_argument("target", help=".apk, .xapk, or unpacked directory")
    _add_common_flags(sp_fp)

    # framework
    sp_fw = sub.add_parser("framework", help="Unpack standalone Flutter/RN/Unity/Web/Xamarin files or folders")
    sp_fw.add_argument("target", help="index.android.bundle, libapp.so, global-metadata.dat, .dll, www/, or workspace")
    sp_fw.add_argument("--skip", default="", help="Skip sub-tasks (e.g., disasm)")
    _add_common_flags(sp_fw)

    # native
    sp_nat = sub.add_parser("native", help="Unpack ELF32/64 metadata, JNI symbols, exports & strings from .so")
    sp_nat.add_argument("target", help=".so file, lib/ directory, or unpacked workspace")
    sp_nat.add_argument("--skip", default="", help="Skip sub-tasks (e.g., so-strings)")
    _add_common_flags(sp_nat)

    # map
    sp_map = sub.add_parser("map", help="Regenerate UNPACK_MAP.txt and UNPACK_MAP.md from a workspace")
    sp_map.add_argument("target", help="Existing DexSect workspace directory")
    sp_map.add_argument("-q", "--quiet", action="store_true")
    sp_map.add_argument("--no-color", action="store_true")

    # inspect
    sp_ins = sub.add_parser("inspect", help="Run catalog-driven static inspection on an APK or unpacked workspace")
    sp_ins.add_argument("target", help="DexSect workspace, unpacked dir, or raw .apk/.xapk")
    sp_ins.add_argument("--profile", choices=["fast", "standard", "deep"], default="standard", help="Extraction depth profile")
    sp_ins.add_argument("--only", default="", help="Comma-separated inspector names, domains, or catalog IDs (e.g. manifest,signing,ACT-005)")
    sp_ins.add_argument("--skip", default="", help="Comma-separated inspector names, domains, or catalog IDs to skip")
    sp_ins.add_argument("--unit", default=None, help="Restrict inspection to a specific unit ID (e.g. 0001)")
    sp_ins.add_argument("--report", action="store_true", help="Automatically generate HTML/MD/JSON reports afterward")
    _add_common_flags(sp_ins)

    # query
    sp_qry = sub.add_parser("query", help="Filter, extract, and export specific findings from findings.db")
    sp_qry.add_argument("target", help="Inspected DexSect workspace directory (or findings.db path)")
    sp_qry.add_argument("--id", default="", help="Comma-separated catalog IDs or prefixes (e.g. ACT-005,PER-001,URL-*)")
    sp_qry.add_argument("--domain", default="", help="Comma-separated domain names (e.g. Permissions,Components)")
    sp_qry.add_argument("--unit", default="", help="Comma-separated unit IDs (e.g. 0001,0002)")
    sp_qry.add_argument("--layer", default="", help="Comma-separated layers (manifest,java,smali,native,resources,assets,framework)")
    sp_qry.add_argument("--match", default=None, help="Substring / FTS5 filter")
    sp_qry.add_argument("--regex", default=None, help="Regex filter on value/title/file")
    sp_qry.add_argument("--format", choices=["table", "values", "json", "jsonl", "csv", "tsv", "md"], default="table", help="Output format")
    sp_qry.add_argument("--limit", type=int, default=200, help="Max rows (0 for unlimited, default: 200)")
    sp_qry.add_argument("-o", "--output", default=None, help="Write extracted output directly to file")

    # search
    sp_src = sub.add_parser("search", help="Search across indexed findings or deep strings in a workspace")
    sp_src.add_argument("target", help="Inspected DexSect workspace directory")
    sp_src.add_argument("query_text", help="Search text or pattern")
    sp_src.add_argument("--strings", action="store_true", help="Search raw strings_index table (from --profile deep)")
    sp_src.add_argument("--regex", action="store_true", help="Treat query_text as regular expression")
    sp_src.add_argument("--unit", default="", help="Filter by unit ID(s)")
    sp_src.add_argument("--layer", default="", help="Filter by layer(s)")
    sp_src.add_argument("--format", choices=["table", "values", "json", "jsonl", "csv", "tsv", "md"], default="table")
    sp_src.add_argument("--limit", type=int, default=100, help="Max rows (0 for unlimited, default: 100)")
    sp_src.add_argument("-o", "--output", default=None, help="Save search results to file")

    # report
    sp_rpt = sub.add_parser("report", help="Generate interactive HTML, Markdown, and JSON analysis reports")
    sp_rpt.add_argument("target", help="DexSect workspace (auto-runs inspect if findings.db is missing)")
    sp_rpt.add_argument("--format", choices=["all", "html", "md", "json"], default="all", help="Report format(s)")
    sp_rpt.add_argument("--profile", choices=["fast", "standard", "deep"], default="standard", help="Profile if auto-inspect runs")
    sp_rpt.add_argument("-o", "--output", default=None, help="Custom directory to write reports")
    sp_rpt.add_argument("-q", "--quiet", action="store_true")
    sp_rpt.add_argument("--no-color", action="store_true")

    # catalog
    sp_cat = sub.add_parser("catalog", help="Browse the official DexSect Extraction Catalog specifications")
    sp_cat.add_argument("--domain", default="", help="Filter by domain substring")
    sp_cat.add_argument("--profile", choices=["fast", "standard", "deep", "future"], default=None)
    sp_cat.add_argument("--id", default="", help="Filter by catalog ID prefix (e.g. SIG, ACT, SEC)")
    sp_cat.add_argument("--format", choices=["table", "json"], default="table")

    # doctor
    sub.add_parser("doctor", help="Inspect installed tools, optional unpackers, and environment health")

    return parser


def _cmd_doctor() -> int:
    prefs = load_user_config()
    tools = discover_tools(prefs)
    print(f"DexSect v{__version__} :: System & Tools Diagnostic")
    print("=" * 68)
    print(f"Python      : {sys.version.split()[0]} ({sys.executable})")
    print(f"Platform    : {os.uname().sysname} {os.uname().machine}" if hasattr(os, "uname") else sys.platform)
    print(f"User Config : {USER_CONFIG_PATH} ({'found' if USER_CONFIG_PATH.is_file() else 'not set'})")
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


def _cmd_query(args: argparse.Namespace) -> int:
    target = Path(args.target).expanduser().resolve()
    db_path = _resolve_db_path(target)
    if not db_path:
        print(f"[ERROR] findings.db not found for {target}. Run 'dexsect inspect' first.", file=sys.stderr)
        return 1

    cids = [x.strip().upper() for x in args.id.split(",") if x.strip()]
    doms = [x.strip() for x in args.domain.split(",") if x.strip()]
    uids = [x.strip() for x in args.unit.split(",") if x.strip()]
    lyrs = [x.strip() for x in args.layer.split(",") if x.strip()]
    lim = None if args.limit == 0 else args.limit

    db = FindingsDB(db_path)
    try:
        rows = db.query_findings(
            catalog_ids=cids or None,
            domains=doms or None,
            unit_ids=uids or None,
            layers=lyrs or None,
            text_query=args.match,
            regex_pattern=args.regex,
            limit=lim,
        )
    finally:
        db.close()

    rendered = format_findings_output(rows, args.format)
    if args.output:
        out_p = Path(args.output).expanduser().resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered + "\n", encoding="utf-8")
        print(f"[OK] Exported {len(rows)} rows ({args.format}) -> {out_p}")
    else:
        if rows or args.format not in ('values', 'jsonl'):
            print(rendered)
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    target = Path(args.target).expanduser().resolve()
    db_path = _resolve_db_path(target)
    if not db_path:
        print(f"[ERROR] findings.db not found for {target}. Run 'dexsect inspect' first.", file=sys.stderr)
        return 1

    uids = [x.strip() for x in args.unit.split(",") if x.strip()]
    lyrs = [x.strip() for x in args.layer.split(",") if x.strip()]
    lim = None if args.limit == 0 else args.limit

    db = FindingsDB(db_path)
    try:
        if args.strings:
            rows = db.search_strings(
                text_query=None if args.regex else args.query_text,
                regex_pattern=args.query_text if args.regex else None,
                unit_ids=uids or None,
                layers=lyrs or None,
                limit=lim or 500,
            )
            for r in rows:
                r.setdefault("catalog_id", "STR-001")
                r.setdefault("domain", "Strings & Constants")
                r.setdefault("title", "String")
        else:
            rows = db.query_findings(
                unit_ids=uids or None,
                layers=lyrs or None,
                text_query=None if args.regex else args.query_text,
                regex_pattern=args.query_text if args.regex else None,
                limit=lim,
            )
    finally:
        db.close()

    rendered = format_findings_output(rows, args.format)
    if args.output:
        out_p = Path(args.output).expanduser().resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered + "\n", encoding="utf-8")
        print(f"[OK] Saved {len(rows)} search results ({args.format}) -> {out_p}")
    else:
        if rows or args.format not in ('values', 'jsonl'):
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


def _resolve_output_dir(target: Path, explicit_out: Optional[str]) -> Path:
    if explicit_out:
        return Path(explicit_out).expanduser().resolve()
    if target.is_dir() and (target / "workspace.json").is_file():
        return target
    ts = time.strftime("%Y%m%d_%H%M%S")
    return Path.cwd() / "dexsect_runs" / f"{target.stem}_{ts}"


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv:
        build_parser().print_help()
        return 0

    first_pos = _find_first_positional(raw_argv)
    if first_pos is not None and first_pos not in SUBCOMMANDS:
        raw_argv = ["unpack"] + raw_argv

    parser = build_parser()
    args = parser.parse_args(raw_argv)

    if args.command == "doctor":
        return _cmd_doctor()
    if args.command == "catalog":
        return _cmd_catalog(args)
    if args.command == "query":
        return _cmd_query(args)
    if args.command == "search":
        return _cmd_search(args)

    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        print(f"[ERROR] Target not found: {target}", file=sys.stderr)
        return 1

    if args.command in ("decode", "unpack", "run") and target.is_file() and target.suffix.lower() == ".xml":
        return _handle_binary_xml(target, getattr(args, "output", None))

    prefs = load_user_config()
    tools = discover_tools(prefs)

    if args.command == "map":
        if not target.is_dir() or not (target / "workspace.json").is_file():
            print(f"[ERROR] Valid DexSect workspace not found at: {target}", file=sys.stderr)
            return 1
        cfg = RunConfig(target_path=target, output_dir=target, only_phases=["map"], quiet=args.quiet, no_color=args.no_color, tools=tools, user_prefs=prefs)
        rc, state, _ = PipelineEngine(build_default_registry()).execute(cfg, ["map"])
        print(f"[OK] Maps regenerated: {state.report_dir / 'UNPACK_MAP.txt'}")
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
        if not (target / "10_Analysis" / "findings.db").is_file():
            InspectPlugin().execute(ctx, profile=args.profile)
        custom_out = Path(args.output).expanduser().resolve() if args.output else None
        rpt_res = ReportPlugin().execute(ctx, formats=[args.format], out_dir=custom_out)
        print("\n" + "=" * 64)
        print("DexSect Analysis Reports Generated")
        print("=" * 64)
        for k, p in rpt_res["files"].items():
            print(f"  {k.upper():<6}: {p}")
        print("=" * 64)
        return 0

    if args.command == "inspect":
        output_dir = _resolve_output_dir(target, args.output)
        is_ws = target.is_dir() and (target / "workspace.json").is_file()
        state = WorkspaceState(root=output_dir, target_input=str(target))
        if is_ws:
            state.load()
        else:
            # If user passed a raw .apk/.xapk directly to `dexsect inspect`, unpack first automatically!
            if target.is_file() and target.suffix.lower() in (".apk", ".xapk", ".apks", ".apkm", ".zip"):
                cfg_u = RunConfig(
                    target_path=target, output_dir=output_dir,
                    jobs=args.jobs or prefs.get("jobs", 2),
                    jadx_jobs=args.jadx_jobs or prefs.get("jadx_jobs", 2),
                    max_depth=args.max_depth or prefs.get("max_depth", 10),
                    java_xmx=args.java_xmx or prefs.get("java_xmx"),
                    resume=args.resume, deobf=args.deobf, jadx_with_res=args.jadx_with_res,
                    all_so=args.all_so, quiet=args.quiet, no_color=args.no_color,
                    tools=tools, user_prefs=prefs,
                )
                phases = resolve_phases(cfg_u, target, state)
                rc, state, _ = PipelineEngine(build_default_registry()).execute(cfg_u, phases)
                if rc != 0:
                    return rc
            else:
                state.init_dirs()
                bootstrap_external_target(state, target)

        cfg = RunConfig(target_path=target, output_dir=output_dir, quiet=args.quiet, no_color=args.no_color, tools=tools, user_prefs=prefs)
        ui = TerminalDashboard(version=__version__, quiet=args.quiet, no_color=args.no_color)
        ctx = PipelineContext(cfg=cfg, state=state, ui=ui)
        only_set = {x.strip().lower() for x in args.only.split(",") if x.strip()}
        skip_set = {x.strip().lower() for x in args.skip.split(",") if x.strip()}
        ins_res = InspectPlugin().execute(ctx, profile=args.profile, only_filters=only_set, skip_filters=skip_set, unit_filter=args.unit)

        rpt_files = {}
        if args.report:
            rpt_files = ReportPlugin().execute(ctx, formats=["all"]).get("files", {})

        print("\n" + "=" * 64)
        print(f"DexSect Inspection Summary (Profile: {args.profile})")
        print("=" * 64)
        for dom, cnt in ins_res["counts_by_domain"].items():
            print(f"  {dom:<24}: {cnt}")
        print("-" * 64)
        print(f"Findings DB : {ins_res['db_path']}")
        print(f"Summary JSON: {output_dir / '10_Analysis' / 'inspection_summary.json'}")
        for k, p in rpt_files.items():
            print(f"Report {k.upper():<4} : {p}")
        print(f"Elapsed     : {ins_res['duration_sec']}s")
        print("=" * 64)
        return 0

    # Standard unpack / subcommand phase pipeline
    resume = getattr(args, "resume", False)
    explicit_out = getattr(args, "output", None)
    output_dir = _resolve_output_dir(target, explicit_out)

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
    rc, state, results = PipelineEngine(build_default_registry()).execute(cfg, phases_to_run)

    run_inspect = getattr(args, "inspect", False) or getattr(args, "report", False)
    ins_res = None
    rpt_res = None
    if rc == 0 and run_inspect:
        ui = TerminalDashboard(version=__version__, quiet=cfg.quiet, no_color=cfg.no_color)
        ctx = PipelineContext(cfg=cfg, state=state, ui=ui)
        ins_res = InspectPlugin().execute(ctx, profile=getattr(args, "profile", "standard"))
        if getattr(args, "report", False):
            rpt_res = ReportPlugin().execute(ctx, formats=["all"])

    elapsed = time.time() - t0
    if not cfg.quiet:
        print("\n" + "=" * 64)
        print(f"DexSect v{__version__} :: Execution Summary")
        print("=" * 64)
        for pname, pres in results.items():
            print(f"  {pname:<12} -> {pres.status:<11} ({format_duration(pres.duration_sec)})")
        if ins_res:
            print(f"  {'inspect':<12} -> COMPLETED   ({ins_res['duration_sec']}s | {sum(ins_res['counts_by_domain'].values())} findings)")
        if rpt_res:
            print(f"  {'report':<12} -> COMPLETED   ({rpt_res['duration_sec']}s)")
            for k, p in rpt_res["files"].items():
                print(f"    * {k.upper():<5}: {p}")
        print("-" * 64)
        print(f"Workspace  : {state.root}")
        print(f"State JSON : {state.state_file}")
        if (state.report_dir / "UNPACK_MAP.txt").is_file():
            print(f"Unpack Map : {state.report_dir / 'UNPACK_MAP.txt'}")
        print(f"Errors Log : {len(state.data.get('errors', []))} recorded ({state.error_log})")
        print(f"Total Time : {format_duration(elapsed)}")
        print("=" * 64)
    return rc


if __name__ == "__main__":
    sys.exit(main())
