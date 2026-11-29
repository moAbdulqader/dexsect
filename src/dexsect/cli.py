import argparse
import os
import sys
import time
from pathlib import Path
from typing import List, Optional

from . import __version__
from .core.config import USER_CONFIG_PATH, RunConfig, discover_tools, load_user_config
from .core.context import WorkspaceState
from .core.pipeline import UNPACK_PHASE_ORDER, PipelineEngine, build_default_registry, resolve_phases
from .core.utils import format_duration
from .parsers.axml import decode_axml_file, is_binary_axml


SUBCOMMANDS = {
    "unpack", "run", "decode", "decompile",
    "fingerprint", "framework", "native", "map", "doctor",
}

VALUE_FLAGS = {
    "-o", "--output", "--only", "--skip", "-j", "--jobs",
    "--jadx-jobs", "-d", "--max-depth", "--java-xmx",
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
        description="DexSect - Modular Android Unpacking & Reverse Engineering Toolkit",
        epilog=(
            "Examples:\n"
            "  dexsect app.apk                         Full auto-detected unpack pipeline\n"
            "  dexsect app.xapk --skip lang-splits     Unpack bundle skipping language splits\n"
            "  dexsect app.apk --only decode,native    Run only decode and native phases\n"
            "  dexsect decode AndroidManifest.xml      Decode binary AXML manifest to XML\n"
            "  dexsect decompile classes.dex           Decompile standalone DEX via JADX\n"
            "  dexsect framework index.android.bundle  Unpack/beautify React Native or Hermes\n"
            "  dexsect native libfoo.so                Inspect ELF symbols, JNI, and strings\n"
            "  dexsect doctor                          Check installed tools and system health\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    # unpack / run
    for cname in ("unpack", "run"):
        sp = sub.add_parser(cname, help="Run customizable unpack pipeline (auto-detects file or folder)")
        sp.add_argument("target", help="APK, XAPK/APKS/APKM, DEX, SO, Bundle, decoded dir, or workspace")
        sp.add_argument("--only", default="", help=f"Comma-separated phases to run: {','.join(UNPACK_PHASE_ORDER)}")
        sp.add_argument(
            "--skip",
            default="",
            help="Comma-separated phases or sub-tasks to skip (e.g., decompile,smali,res,lang-splits,embedded,so-strings,disasm,debug-info,inventory,map)",
        )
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
    sp_map.add_argument("-q", "--quiet", action="store_true", help="Quiet mode")
    sp_map.add_argument("--no-color", action="store_true", help="Disable ANSI colors")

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
    if core_ok:
        print("Core tools ready! All unpack phases are operational.")
        return 0
    print("Warning: One or more core tools (java, apktool, jadx) are missing.")
    return 1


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


def _resolve_output_dir(target: Path, explicit_out: Optional[str], resume: bool) -> Path:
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

    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        print(f"[ERROR] Target not found: {target}", file=sys.stderr)
        return 1

    # Direct XML decoding support (Binary AXML -> XML)
    if args.command in ("decode", "unpack", "run") and target.is_file() and target.suffix.lower() == ".xml":
        return _handle_binary_xml(target, getattr(args, "output", None))

    prefs = load_user_config()
    tools = discover_tools(prefs)

    if args.command == "map":
        if not target.is_dir() or not (target / "workspace.json").is_file():
            print(f"[ERROR] Valid DexSect workspace (with workspace.json) not found at: {target}", file=sys.stderr)
            return 1
        cfg = RunConfig(
            target_path=target,
            output_dir=target,
            only_phases=["map"],
            quiet=args.quiet,
            no_color=args.no_color,
            tools=tools,
            user_prefs=prefs,
        )
        engine = PipelineEngine(build_default_registry())
        rc, state, _ = engine.execute(cfg, ["map"])
        print(f"[OK] Maps regenerated: {state.report_dir / 'UNPACK_MAP.txt'}")
        return rc

    resume = getattr(args, "resume", False)
    explicit_out = getattr(args, "output", None)
    output_dir = _resolve_output_dir(target, explicit_out, resume)

    # Protect non-resume existing output unless running targeted phase on existing workspace
    is_existing_ws = output_dir.is_dir() and (output_dir / "workspace.json").is_file()
    if args.command in ("unpack", "run") and output_dir.exists() and not resume and not is_existing_ws:
        print(
            f"[ERROR] Output directory already exists: {output_dir}\n"
            "        Use --resume to continue or choose another path with -o.",
            file=sys.stderr,
        )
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
        print(
            f"[ERROR] Unknown phase(s) in --only: {', '.join(invalid_only)}\n"
            f"        Valid phases: {', '.join(UNPACK_PHASE_ORDER)}",
            file=sys.stderr,
        )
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
        print("[ERROR] No phases left to run after applying --only / --skip filters.", file=sys.stderr)
        return 1

    # Check tool requirements only for selected phases
    if "decode" in phases_to_run and (not tools["apktool"].found or not tools["java"].found):
        print("[ERROR] 'decode' phase requires java and apktool in PATH. Run 'dexsect doctor'.", file=sys.stderr)
        return 1
    if "decompile" in phases_to_run and (not tools["jadx"].found or not tools["java"].found):
        print("[ERROR] 'decompile' phase requires java and jadx in PATH. Run 'dexsect doctor'.", file=sys.stderr)
        return 1

    t0 = time.time()
    engine = PipelineEngine(build_default_registry())
    rc, state, results = engine.execute(cfg, phases_to_run)
    elapsed = time.time() - t0

    if not cfg.quiet:
        print("\n" + "=" * 64)
        print(f"DexSect v{__version__} :: Execution Summary")
        print("=" * 64)
        for pname, pres in results.items():
            print(f"  {pname:<12} -> {pres.status:<11} ({format_duration(pres.duration_sec)})")
        print("-" * 64)
        err_cnt = len(state.data.get("errors", []))
        print(f"Workspace  : {state.root}")
        print(f"State JSON : {state.state_file}")
        if (state.report_dir / "UNPACK_MAP.txt").is_file():
            print(f"Unpack Map : {state.report_dir / 'UNPACK_MAP.txt'}")
        print(f"Errors Log : {err_cnt} recorded ({state.error_log})")
        print(f"Total Time : {format_duration(elapsed)}")
        print("=" * 64)

    return rc


if __name__ == "__main__":
    sys.exit(main())
