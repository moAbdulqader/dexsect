from pathlib import Path
from typing import Any, Dict, List

from ..core.context import WorkspaceState
from ..core.utils import format_bytes, format_duration


def _md_cell(val: Any) -> str:
    return str(val if val is not None else "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _md_code(val: Any) -> str:
    return str(val if val is not None else "").replace("`", "'").replace("\r", " ").replace("\n", " ")


def generate_unpack_maps(state: WorkspaceState) -> Dict[str, Path]:
    state.report_dir.mkdir(parents=True, exist_ok=True)
    data = state.data
    phases: Dict[str, Any] = data.get("phases", {})
    units = state.get_units()
    errors: List[Dict[str, Any]] = data.get("errors", [])

    txt_path = state.report_dir / "UNPACK_MAP.txt"
    md_path = state.report_dir / "UNPACK_MAP.md"

    # ---------------- TXT MAP ----------------
    t_lines = [
        "====================================================================",
        "                 DEXSECT :: EXECUTION & UNPACK MAP",
        "====================================================================",
        f"Version     : {data.get('dexsect_version')}",
        f"Schema      : {data.get('schema_version')}",
        f"Updated     : {data.get('updated_at')}",
        f"Target      : {data.get('target_input')} ({data.get('input_kind')})",
        f"Workspace   : {data.get('workspace_root')}",
        "",
        "[1] PHASE EXECUTION SUMMARY",
        "-" * 68,
    ]
    if not phases:
        t_lines.append("  (No phases recorded yet)")
    else:
        for pname, pinfo in phases.items():
            dur = format_duration(pinfo.get("duration_sec", 0))
            t_lines.append(f"  * {pname:<12} | Status: {pinfo.get('status', '-'):<11} | Time: {dur} | Info: { {k: v for k, v in pinfo.items() if k not in ('status', 'duration_sec', 'top_extensions')} }")

    t_lines.extend(["", "[2] UNPACKED ARTIFACT UNITS MAP", "-" * 68])
    for u in units:
        m = u.metrics
        t_lines.extend([
            f"  [{u.unit_id}] {u.name} (Role: {u.role} | Depth: {u.depth})",
            f"    SHA256       : {u.sha256}",
            f"    Source       : {u.source_path}",
            f"    Stack        : {u.primary_stack or '(not fingerprinted)'}",
            f"    Phase Status : {u.phase_status}",
            f"    Metrics      : files={m.get('files_count', 0)} ({format_bytes(m.get('bytes_total', 0))}), "
            f"java={m.get('java_files', 0)}, so_unpacked={len(m.get('native_libs_unpacked', []))}",
            f"    Decode Dir   : {u.decode_dir or '-'}",
            f"    Manifest XML : {u.manifest_xml or '-'}",
            f"    Java Dir     : {u.java_dir or '-'}",
            f"    Frameworks   : {u.frameworks_dir or '-'}",
            f"    Native Dir   : {u.native_dir or '-'}",
        ])
        if u.packer_hints:
            t_lines.append(f"    Packer Hints : {', '.join(u.packer_hints)}")

    t_lines.extend(["", f"[3] ERRORS & WARNINGS LOGGED ({len(errors)})", "-" * 68])
    if not errors:
        t_lines.append("  No errors recorded.")
    else:
        for e in errors:
            t_lines.append(f"  - [{e.get('phase')}] {e.get('target')} (rc={e.get('exit_code')}): {e.get('message')}")
            if e.get("log_file"):
                t_lines.append(f"      Log: {e.get('log_file')}")

    t_lines.extend([
        "",
        "[4] WORKSPACE DIRECTORY MAP",
        "-" * 68,
        "  workspace.json       -> Central structured index for inspect/report plugins",
        "  00_Bundle_Extracted/ -> Split APKs extracted from .xapk/.apks/.apkm",
        "  01_Main_APK/         -> Decoded main APK (Manifest, res, smali, assets, lib)",
        "  02_Split_APKs/       -> Decoded split APKs",
        "  03_Embedded_APKs/    -> Recursively decoded embedded APKs",
        "  04_Java_Src/         -> JADX Java/Kotlin sources",
        "  05_Frameworks/       -> Unpacked Flutter / React Native / Unity / Web artifacts",
        "  06_Native_Libs/      -> Unpacked ELF metadata, JNI exports, symbols & strings",
        "  07_Logs/             -> session.log, errors.log, errors.json, tasks/*.log",
        "  08_Inventory/        -> apks.tsv, files.tsv, bundle_manifest.json",
        "  09_Reports/          -> UNPACK_MAP.txt, UNPACK_MAP.md",
        "====================================================================",
    ])
    txt_path.write_text("\n".join(t_lines) + "\n", encoding="utf-8")

    # ---------------- MARKDOWN MAP ----------------
    md_lines = [
        "# DexSect Execution & Unpack Map",
        "",
        f"- **Version:** `{_md_code(data.get('dexsect_version'))}`",
        f"- **Target:** `{_md_code(_md_cell(data.get('target_input')))}` (`{_md_code(data.get('input_kind'))}`)",
        f"- **Workspace:** `{_md_code(_md_cell(data.get('workspace_root')))}`",
        f"- **Updated:** `{_md_code(data.get('updated_at'))}`",
        "",
        "## 1. Phases Summary",
        "",
        "| Phase | Status | Duration | Details |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for pname, pinfo in phases.items():
        dur = format_duration(pinfo.get("duration_sec", 0))
        compact = ", ".join(
            f"{k}={v}" for k, v in pinfo.items()
            if k not in ("status", "duration_sec", "top_extensions")
        )
        md_lines.append(f"| `{_md_code(pname)}` | `{_md_code(pinfo.get('status', '-'))}` | `{dur}` | {_md_cell(compact)} |")

    md_lines.extend([
        "",
        "## 2. Unpacked Units Map",
        "",
        "| ID | Name | Role | Depth | Stack | Decoded Files | Java Files | Native Libs |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    for u in units:
        m = u.metrics
        md_lines.append(
            f"| `{_md_code(u.unit_id)}` | `{_md_code(_md_cell(u.name))}` | `{_md_code(u.role)}` | {u.depth} | {_md_cell(u.primary_stack or '-')} | "
            f"{m.get('files_count', 0)} ({format_bytes(m.get('bytes_total', 0))}) | "
            f"{m.get('java_files', 0)} | {len(m.get('native_libs_unpacked', []))} |"
        )

    md_lines.extend(["", "## 3. Artifact Paths", ""])
    for u in units:
        md_lines.extend([
            f"### `[{_md_code(u.unit_id)}] {_md_code(_md_cell(u.name))}`",
            f"- **Source:** `{_md_code(_md_cell(u.source_path))}`",
            f"- **Decode Dir:** `{_md_code(_md_cell(u.decode_dir or '-'))}`",
            f"- **Manifest XML:** `{_md_code(_md_cell(u.manifest_xml or '-'))}`",
            f"- **Java Src Dir:** `{_md_code(_md_cell(u.java_dir or '-'))}`",
            f"- **Frameworks Dir:** `{_md_code(_md_cell(u.frameworks_dir or '-'))}`",
            f"- **Native Libs Dir:** `{_md_code(_md_cell(u.native_dir or '-'))}`",
            "",
        ])

    md_lines.extend([f"## 4. Errors & Warnings ({len(errors)})", ""])
    if not errors:
        md_lines.append("No errors recorded.")
    else:
        md_lines.extend(["| Phase | Target | Exit Code | Message | Log |", "| :--- | :--- | :--- | :--- | :--- |"])
        for e in errors:
            md_lines.append(
                f"| `{_md_code(_md_cell(e.get('phase')))}` | `{_md_code(_md_cell(e.get('target')))}` | `{e.get('exit_code')}` | "
                f"{_md_cell(e.get('message'))} | `{_md_code(_md_cell(e.get('log_file')))}` |"
            )

    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return {"txt": txt_path, "md": md_path}
