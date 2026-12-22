import json
import re
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from ..core.context import ArtifactUnit, PipelineContext
from ..core.runner import CommandRunner
from ..core.utils import extract_strings_chunked, pure_js_beautify, safe_copy_zip_member, safe_slug
from .base import BasePhase, PhaseResult
from .fingerprint import fingerprint_unit, inspect_hermes_bytes, inspect_unity_meta_bytes


DART_PKG_RE = re.compile(r"package:[a-zA-Z0-9_./\-]+\.dart")
UNITY_NS_RE = re.compile(r"^[A-Z][a-zA-Z0-9_]*(?:\.[A-Z][a-zA-Z0-9_]*){1,5}$")
DART_SDK_VER_RE = re.compile(r"(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?\s+\((?:stable|beta|dev)\))")
URI_SCHEME_RE = re.compile(r"^[a-zA-Z0-9+.-]+://")
WIN_BAD_CHARS_RE = re.compile(r'[<>:"|?*]')
WIN_RESERVED_RE = re.compile(r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)", re.IGNORECASE)

MAX_MAP_FILE_BYTES = 16 * 1024 * 1024       # 16 MB
MAX_SOURCEMAP_FILES = 2500
MAX_SOURCEMAP_TOTAL_BYTES = 64 * 1024 * 1024
MAX_ZIP_FW_ENTRY_BYTES = 256 * 1024 * 1024
DLL_DECOMP_CAP = 100


def _extract_sourcemaps(search_dirs: List[Path], out_dir: Path) -> int:
    recovered = 0
    total_bytes = 0
    sm_root = out_dir / "sourcemaps_src"
    sm_root_res = sm_root.resolve()
    written_paths: Set[Path] = set()

    for sdir in search_dirs:
        if not sdir.is_dir():
            continue
        for map_file in sorted(sdir.rglob("*.map")):
            if recovered >= MAX_SOURCEMAP_FILES or total_bytes >= MAX_SOURCEMAP_TOTAL_BYTES:
                return recovered
            if map_file.is_symlink() or not map_file.is_file():
                continue
            try:
                if map_file.stat().st_size > MAX_MAP_FILE_BYTES:
                    continue
                data = json.loads(map_file.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            sources = data.get("sources")
            contents = data.get("sourcesContent")
            if not isinstance(sources, list) or not isinstance(contents, list):
                continue
            for idx, src_name in enumerate(sources):
                if recovered >= MAX_SOURCEMAP_FILES or total_bytes >= MAX_SOURCEMAP_TOTAL_BYTES:
                    break
                if idx >= len(contents) or not isinstance(contents[idx], str):
                    continue
                raw_txt = contents[idx]
                if len(raw_txt) > MAX_SOURCEMAP_TOTAL_BYTES - total_bytes:
                    continue
                txt_bytes = len(raw_txt.encode("utf-8", errors="replace"))
                if total_bytes + txt_bytes > MAX_SOURCEMAP_TOTAL_BYTES:
                    continue
                clean = str(src_name).replace("\x00", "").replace("\\", "/")
                clean = URI_SCHEME_RE.sub("", clean)
                clean = clean.split("?", 1)[0].split("#", 1)[0].lstrip("/")
                parts = []
                for pt in Path(clean).parts:
                    if pt in ("..", ".", ""):
                        continue
                    safe_pt = WIN_BAD_CHARS_RE.sub("_", pt).strip(" .")
                    if WIN_RESERVED_RE.match(safe_pt):
                        safe_pt = "_" + safe_pt
                    if safe_pt and safe_pt not in ("..", "."):
                        parts.append(safe_pt)
                if not parts:
                    parts = [f"source_{idx}.js"]
                dest = (sm_root / Path(*parts)).resolve()
                if not dest.is_relative_to(sm_root_res):
                    continue
                if dest in written_paths or dest.exists():
                    alt_name = f"{dest.stem}_{safe_slug(map_file.stem, max_len=14)}_{idx}{dest.suffix}"
                    dest = (dest.parent / alt_name).resolve()
                    if not dest.is_relative_to(sm_root_res):
                        continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(raw_txt, encoding="utf-8")
                written_paths.add(dest)
                recovered += 1
                total_bytes += txt_bytes
    return recovered


def _extract_zip_entry(zf: zipfile.ZipFile, entry: str, stage_dir: Path) -> Optional[Path]:
    safe_rel = Path(entry.lstrip("/\\"))
    if safe_rel.is_absolute() or safe_rel.drive or ".." in safe_rel.parts:
        return None
    stage_res = stage_dir.resolve()
    dest = (stage_dir / safe_rel).resolve()
    if not dest.is_relative_to(stage_res):
        return None
    if dest.is_file():
        return dest
    try:
        safe_copy_zip_member(zf, entry, dest, max_bytes=MAX_ZIP_FW_ENTRY_BYTES)
        return dest
    except Exception:
        return None


def _materialize_zip_fw_plan(unit: ArtifactUnit, stage_dir: Path) -> List[Dict[str, Any]]:
    plan = [dict(fw) for fw in unit.framework_plan]
    has_zip = any(
        "zip://" in json.dumps(fw, ensure_ascii=False)
        for fw in plan
    )
    if not has_zip:
        return plan
    src = Path(unit.source_path) if unit.source_path else None
    if not src or src.is_symlink() or not src.is_file() or not zipfile.is_zipfile(src):
        return plan

    with zipfile.ZipFile(src, "r") as zf:
        zip_names = zf.namelist()
        for fw in plan:
            ftype = fw.get("framework")
            if ftype == "Flutter":
                fw["libapp_paths"] = [
                    str(_extract_zip_entry(zf, p[6:], stage_dir) or p) if p.startswith("zip://") else p
                    for p in fw.get("libapp_paths", [])
                ]
                fa = fw.get("flutter_assets")
                if isinstance(fa, str) and fa.startswith("zip://"):
                    pref = fa[6:].rstrip("/") + "/"
                    fw["flutter_assets_zip_list"] = sorted(
                        n[len(pref):] for n in zip_names if n.startswith(pref) and not n.endswith("/")
                    )
                    fw["flutter_assets"] = None
            elif ftype == "ReactNative":
                new_bundles = []
                for b in fw.get("bundles", []):
                    nb = dict(b)
                    bp = str(nb.get("path", ""))
                    if bp.startswith("zip://"):
                        extracted = _extract_zip_entry(zf, bp[6:], stage_dir)
                        if extracted:
                            nb["path"] = str(extracted)
                            map_entry = bp[6:] + ".map"
                            if map_entry in zip_names:
                                _extract_zip_entry(zf, map_entry, stage_dir)
                    new_bundles.append(nb)
                fw["bundles"] = new_bundles
            elif ftype == "Unity_IL2CPP":
                fw["libil2cpp_paths"] = [
                    str(_extract_zip_entry(zf, p[6:], stage_dir) or p) if p.startswith("zip://") else p
                    for p in fw.get("libil2cpp_paths", [])
                ]
                gm = fw.get("global_metadata")
                if isinstance(gm, str) and gm.startswith("zip://"):
                    ex_gm = _extract_zip_entry(zf, gm[6:], stage_dir)
                    fw["global_metadata"] = str(ex_gm) if ex_gm else None
            elif ftype in ("Unity_Mono", "Xamarin"):
                fw["dll_paths"] = [
                    str(_extract_zip_entry(zf, p[6:], stage_dir) or p) if p.startswith("zip://") else p
                    for p in fw.get("dll_paths", [])
                ]
            elif ftype == "WebHybrid":
                new_wds = []
                for wd in fw.get("web_dirs", []):
                    if isinstance(wd, str) and wd.startswith("zip://"):
                        pref = wd[6:].rstrip("/") + "/"
                        for nm in zip_names:
                            if nm.startswith(pref) and not nm.endswith("/") and nm.lower().endswith((".js", ".mjs", ".map", ".html", ".htm", ".json", ".xml")):
                                _extract_zip_entry(zf, nm, stage_dir)
                        cand = stage_dir / pref.rstrip("/")
                        if cand.is_dir():
                            new_wds.append(str(cand))
                    else:
                        new_wds.append(wd)
                fw["web_dirs"] = new_wds
    return plan


class FrameworksPhase(BasePhase):
    name = "frameworks"
    description = "Unpack and format Flutter, React Native (JS/Hermes), Unity, WebHybrid, and Xamarin artifacts"
    metric_label = "Artifacts"

    def _unpack_flutter(
        self, ctx: PipelineContext, runner: CommandRunner, uid: str, fw: Dict[str, Any], out_dir: Path
    ) -> Dict[str, Any]:
        out_dir.mkdir(parents=True, exist_ok=True)
        outputs: List[str] = []
        tool_used = "built-in"

        libapps = [Path(p) for p in fw.get("libapp_paths", []) if Path(p).is_file() and not Path(p).is_symlink()]
        if libapps:
            target = next((p for p in libapps if "arm64-v8a" in str(p)), libapps[0])
            ctx.ui.push_stream(f"Extracting Dart package index from {target.name}...")
            strings = extract_strings_chunked(target, max_strings=60000)
            dart_pkgs = sorted({m.group(0) for s in strings for m in DART_PKG_RE.finditer(s)})
            pkg_file = out_dir / "dart_packages.txt"
            str_file = out_dir / "libapp_strings.txt"
            pkg_file.write_text("\n".join(dart_pkgs) + "\n", encoding="utf-8")
            str_file.write_text("\n".join(strings) + "\n", encoding="utf-8")
            outputs.extend([str(pkg_file), str(str_file)])
            dart_vers = sorted({m.group(1) for s in strings for m in DART_SDK_VER_RE.finditer(s)})
            meta_f = out_dir / "flutter_metadata.json"
            meta_f.write_text(json.dumps({"dart_sdk_versions": dart_vers, "dart_packages_count": len(dart_pkgs)}, indent=2), encoding="utf-8")
            outputs.append(str(meta_f))

            blutter = ctx.cfg.tools.get("blutter")
            arm64_dir = next((p.parent for p in libapps if p.parent.name == "arm64-v8a"), None)
            if blutter and blutter.found and arm64_dir and not runner.interrupted:
                blutter_out = out_dir / "blutter_out"
                cmd = ([sys.executable, blutter.path] if blutter.path.endswith(".py") else [blutter.path]) + [
                    str(arm64_dir), str(blutter_out)
                ]
                tlog = ctx.state.task_log_dir / f"fw_{uid}_blutter.log"
                rc = runner.run_streamed(cmd, tlog, on_line=ctx.ui.push_stream, on_tick=ctx.ui.render)
                tool_used = f"blutter (rc={rc})"
                if rc == 0 and blutter_out.is_dir():
                    outputs.append(str(blutter_out))

        assets_dir = fw.get("flutter_assets")
        zip_assets_list = fw.get("flutter_assets_zip_list")
        if assets_dir and Path(assets_dir).is_dir():
            idx_file = out_dir / "flutter_assets_index.txt"
            idx_list = sorted(
                p.relative_to(assets_dir).as_posix()
                for p in Path(assets_dir).rglob("*")
                if not p.is_symlink() and p.is_file()
            )
            idx_file.write_text("\n".join(idx_list) + "\n", encoding="utf-8")
            outputs.append(str(idx_file))
        elif zip_assets_list:
            idx_file = out_dir / "flutter_assets_index.txt"
            idx_file.write_text("\n".join(zip_assets_list) + "\n", encoding="utf-8")
            outputs.append(str(idx_file))

        return {"framework": "Flutter", "tool": tool_used, "outputs": outputs}

    def _unpack_react_native(
        self, ctx: PipelineContext, runner: CommandRunner, uid: str, fw: Dict[str, Any], out_dir: Path
    ) -> Dict[str, Any]:
        out_dir.mkdir(parents=True, exist_ok=True)
        outputs: List[str] = []
        tools_used: List[str] = []

        jsb = ctx.cfg.tools.get("js-beautify")
        hbc_dec = ctx.cfg.tools.get("hbc-decompiler")
        hbc_dis = ctx.cfg.tools.get("hbc-disassembler")
        hbctool = ctx.cfg.tools.get("hbctool")
        skip_disasm = ctx.cfg.is_skipped("disasm")

        for idx, b in enumerate(fw.get("bundles", []), start=1):
            if runner.interrupted:
                break
            b_path = Path(b.get("path", ""))
            if b_path.is_symlink() or not b_path.is_file():
                continue
            fmt = b.get("format", "UNKNOWN")
            slug = safe_slug(b_path.name)

            if fmt == "PLAIN_JS_BUNDLE":
                pretty = out_dir / f"{idx:02d}_{slug}.pretty.js"
                if jsb and jsb.found:
                    tlog = ctx.state.task_log_dir / f"fw_{uid}_{slug}_jsb.log"
                    rc = runner.run_streamed([jsb.path, "-o", str(pretty), str(b_path)], tlog, on_tick=ctx.ui.render)
                    tools_used.append(f"js-beautify(rc={rc})")
                if not pretty.is_file() and not runner.interrupted:
                    raw = b_path.read_text(encoding="utf-8", errors="replace")
                    pretty.write_text(pure_js_beautify(raw), encoding="utf-8")
                    tools_used.append("built-in-js-formatter")
                if pretty.is_file():
                    outputs.append(str(pretty))

            elif fmt == "HERMES_BYTECODE":
                hver = b.get("hermes_version")
                ctx.ui.push_stream(f"Unpacking Hermes v{hver}: {b_path.name}")
                strings = extract_strings_chunked(b_path, max_strings=60000)
                s_file = out_dir / f"{idx:02d}_{slug}_strings.txt"
                s_file.write_text("\n".join(strings) + "\n", encoding="utf-8")
                outputs.append(str(s_file))

                if hbc_dec and hbc_dec.found and not runner.interrupted:
                    dec_js = out_dir / f"{idx:02d}_{slug}_decompiled.js"
                    tlog = ctx.state.task_log_dir / f"fw_{uid}_{slug}_hbcdec.log"
                    rc = runner.run_streamed([hbc_dec.path, str(b_path), str(dec_js)], tlog, on_line=ctx.ui.push_stream, on_tick=ctx.ui.render)
                    tools_used.append(f"hbc-decompiler(rc={rc})")
                    if dec_js.is_file():
                        outputs.append(str(dec_js))
                elif hbctool and hbctool.found and not runner.interrupted:
                    dis_dir = out_dir / f"{idx:02d}_{slug}_hbctool"
                    tlog = ctx.state.task_log_dir / f"fw_{uid}_{slug}_hbctool.log"
                    rc = runner.run_streamed([hbctool.path, "disasm", str(b_path), str(dis_dir)], tlog, on_line=ctx.ui.push_stream, on_tick=ctx.ui.render)
                    tools_used.append(f"hbctool(rc={rc})")
                    if dis_dir.is_dir():
                        outputs.append(str(dis_dir))

                if not skip_disasm and hbc_dis and hbc_dis.found and not runner.interrupted:
                    hasm = out_dir / f"{idx:02d}_{slug}.hasm"
                    tlog = ctx.state.task_log_dir / f"fw_{uid}_{slug}_hbcdis.log"
                    rc = runner.run_streamed([hbc_dis.path, str(b_path), str(hasm)], tlog, on_line=ctx.ui.push_stream, on_tick=ctx.ui.render)
                    tools_used.append(f"hbc-disassembler(rc={rc})")
                    if hasm.is_file():
                        outputs.append(str(hasm))

        bundle_dirs = list({
            Path(b["path"]).parent for b in fw.get("bundles", [])
            if b.get("path") and not Path(b["path"]).is_symlink() and Path(b["path"]).is_file()
        })
        sm_cnt = _extract_sourcemaps(bundle_dirs, out_dir)
        if sm_cnt > 0:
            outputs.append(str(out_dir / "sourcemaps_src"))
        return {"framework": "ReactNative", "tool": ", ".join(tools_used) or "built-in", "outputs": outputs, "sourcemaps_recovered": sm_cnt}

    def _unpack_unity_il2cpp(
        self, ctx: PipelineContext, runner: CommandRunner, uid: str, fw: Dict[str, Any], out_dir: Path
    ) -> Dict[str, Any]:
        out_dir.mkdir(parents=True, exist_ok=True)
        outputs: List[str] = []
        tool_used = "built-in"

        meta_str = fw.get("global_metadata")
        meta_info = fw.get("metadata_info", {})
        libs = [Path(p) for p in fw.get("libil2cpp_paths", []) if Path(p).is_file() and not Path(p).is_symlink()]

        if meta_str and Path(meta_str).is_file() and not Path(meta_str).is_symlink() and not meta_info.get("encrypted"):
            meta_file = Path(meta_str)
            strings = extract_strings_chunked(meta_file, max_strings=80000)
            namespaces = sorted({s for s in strings if UNITY_NS_RE.match(s)})
            ns_file = out_dir / "il2cpp_namespaces.txt"
            st_file = out_dir / "il2cpp_strings.txt"
            ns_file.write_text("\n".join(namespaces) + "\n", encoding="utf-8")
            st_file.write_text("\n".join(strings) + "\n", encoding="utf-8")
            outputs.extend([str(ns_file), str(st_file)])

            dumper = ctx.cfg.tools.get("Il2CppDumper")
            if dumper and dumper.found and libs and not runner.interrupted:
                target_so = next((p for p in libs if "arm64-v8a" in str(p)), libs[0])
                dump_dir = out_dir / "il2cpp_dump"
                dump_dir.mkdir(parents=True, exist_ok=True)
                tlog = ctx.state.task_log_dir / f"fw_{uid}_il2cpp.log"
                rc = runner.run_streamed([dumper.path, str(target_so), str(meta_file), str(dump_dir)], tlog, on_line=ctx.ui.push_stream, on_tick=ctx.ui.render)
                tool_used = f"Il2CppDumper(rc={rc})"
                if dump_dir.is_dir():
                    outputs.append(str(dump_dir))

        return {"framework": "Unity_IL2CPP", "tool": tool_used, "outputs": outputs}

    def _unpack_dotnet(
        self, ctx: PipelineContext, runner: CommandRunner, uid: str, label: str, fw: Dict[str, Any], out_dir: Path
    ) -> Dict[str, Any]:
        out_dir.mkdir(parents=True, exist_ok=True)
        outputs: List[str] = []
        tool_used = "built-in"

        dll_paths = [Path(p) for p in fw.get("dll_paths", []) if Path(p).is_file() and not Path(p).is_symlink()]
        inv = out_dir / "dll_inventory.txt"
        inv.write_text("\n".join(sorted(p.name for p in dll_paths)) + "\n", encoding="utf-8")
        outputs.append(str(inv))

        sys_pref = ("System.", "Mono.", "mscorlib", "netstandard", "Microsoft.", "UnityEngine.", "Unity.")
        custom_dlls = [p for p in dll_paths if not p.name.startswith(sys_pref)]
        ilspy = ctx.cfg.tools.get("ilspycmd")

        for dll in custom_dlls[:DLL_DECOMP_CAP]:
            if runner.interrupted:
                break
            if ilspy and ilspy.found:
                cs_out = out_dir / "decompiled_cs" / dll.stem
                cs_out.mkdir(parents=True, exist_ok=True)
                tlog = ctx.state.task_log_dir / f"fw_{uid}_{safe_slug(dll.stem)}_ilspy.log"
                rc = runner.run_streamed([ilspy.path, "-p", "-o", str(cs_out), str(dll)], tlog, on_tick=ctx.ui.render)
                tool_used = f"ilspycmd(rc={rc})"
                outputs.append(str(cs_out))

        return {
            "framework": label,
            "tool": tool_used,
            "outputs": outputs,
            "custom_dlls_total": len(custom_dlls),
            "dlls_truncated": len(custom_dlls) > DLL_DECOMP_CAP,
        }

    def _unpack_web(self, ctx: PipelineContext, runner: CommandRunner, uid: str, fw: Dict[str, Any], out_dir: Path) -> Dict[str, Any]:
        out_dir.mkdir(parents=True, exist_ok=True)
        fmt_dir = out_dir / "formatted_js"
        fmt_dir.mkdir(parents=True, exist_ok=True)
        jsb = ctx.cfg.tools.get("js-beautify")
        formatted_cnt = 0
        web_dirs = [Path(w) for w in fw.get("web_dirs", [])]
        isolate_sub = len(web_dirs) > 1

        for wd_idx, wd in enumerate(web_dirs):
            if runner.interrupted:
                break
            if not wd.is_dir() or wd.is_symlink():
                continue
            target_base = (fmt_dir / f"{wd_idx + 1:02d}_{safe_slug(wd.name)}") if isolate_sub else fmt_dir
            for fpath in sorted(wd.rglob("*")):
                if runner.interrupted:
                    break
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                if fpath.suffix.lower() in (".js", ".mjs"):
                    dest = target_base / fpath.relative_to(wd)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    if jsb and jsb.found:
                        tlog = ctx.state.task_log_dir / f"fw_{uid}_{formatted_cnt:03d}_{safe_slug(fpath.stem)}_jsb.log"
                        runner.run_streamed([jsb.path, "-o", str(dest), str(fpath)], tlog, on_tick=ctx.ui.render)
                    if not dest.is_file() and not runner.interrupted:
                        dest.write_text(pure_js_beautify(fpath.read_text(encoding="utf-8", errors="replace")), encoding="utf-8")
                    formatted_cnt += 1

        sm_cnt = _extract_sourcemaps(web_dirs, out_dir)
        outs = [str(fmt_dir)]
        if sm_cnt > 0:
            outs.append(str(out_dir / "sourcemaps_src"))
        return {"framework": "WebHybrid", "tool": "js-beautify/built-in", "outputs": outs, "js_formatted": formatted_cnt, "sourcemaps_recovered": sm_cnt}

    def _build_standalone_plan(self, unit: ArtifactUnit) -> None:
        src = Path(unit.source_path)
        if not src.exists() or src.is_symlink():
            return
        if src.is_dir():
            libapps = [str(p) for p in src.rglob("libapp.so") if not p.is_symlink() and p.is_file()]
            fa_dir = src / "flutter_assets"
            has_fa = fa_dir.is_dir() and not fa_dir.is_symlink()
            if has_fa or libapps:
                unit.framework_plan = [{
                    "framework": "Flutter",
                    "mode": "AOT_RELEASE" if libapps else "DEBUG_JIT",
                    "libapp_paths": libapps,
                    "flutter_assets": str(fa_dir) if has_fa else str(src),
                }]
            elif any(not p.is_symlink() and p.is_file() for p in src.rglob("*.js")) or any(
                not p.is_symlink() and p.is_file() for p in src.rglob("*.html")
            ):
                unit.framework_plan = [{"framework": "WebHybrid", "web_dirs": [str(src)]}]
            return

        low = src.name.lower()
        if low == "index.android.bundle" or src.suffix.lower() in (".bundle", ".hbc"):
            with src.open("rb") as f:
                b_info = inspect_hermes_bytes(f.read(16))
            b_info.update({"path": str(src), "rel_path": src.name})
            unit.framework_plan = [{"framework": "ReactNative", "bundles": [b_info]}]
        elif low == "libapp.so":
            unit.framework_plan = [{"framework": "Flutter", "mode": "AOT_RELEASE", "libapp_paths": [str(src)], "flutter_assets": None}]
        elif low == "global-metadata.dat":
            with src.open("rb") as f:
                m_info = inspect_unity_meta_bytes(f.read(8))
            unit.framework_plan = [{"framework": "Unity_IL2CPP", "libil2cpp_paths": [], "global_metadata": str(src), "metadata_info": m_info}]
        elif src.suffix.lower() == ".dll":
            unit.framework_plan = [{"framework": "Xamarin", "dll_paths": [str(src)], "blobs": []}]

    def run(self, ctx: PipelineContext, runner: CommandRunner, phase_idx: str) -> PhaseResult:
        t0 = time.time()
        state = ctx.state
        ui = ctx.ui
        fw_root = state.root / "05_Frameworks"
        fw_root.mkdir(parents=True, exist_ok=True)
        units = state.get_units()

        ui.begin_phase(phase_idx, "FRAMEWORKS UNPACK", "Hybrid-Unpackers", metric_label="Outputs", stage_key="frameworks")
        ui.update_stats(total=len(units))
        ui.render()

        processed = succeeded = skipped = 0
        for unit in units:
            if runner.interrupted:
                break

            if not unit.framework_plan and not unit.phase_status.get("fingerprint"):
                if unit.role == "STANDALONE" or Path(unit.source_path).is_dir():
                    self._build_standalone_plan(unit)
                    if not unit.framework_plan:
                        fingerprint_unit(unit)

            ui.reset_task_timer()
            ui.set_active(
                id=unit.unit_id, name=unit.name, role=unit.role,
                depth=str(unit.depth), hash=unit.sha256, step="CHECK_PLAN"
            )
            ui.render()

            if not unit.framework_plan:
                skipped += 1
                processed += 1
                ui.inc_stat("skipped")
                ui.inc_stat("done")
                unit.phase_status["frameworks"] = "SKIPPED_NATIVE"
                state.upsert_unit(unit)
                ui.push_event("INFO", f"Skipped (Native): {unit.name}")
                continue

            out_root = fw_root / f"{unit.unit_id}_{safe_slug(unit.name)}"
            fw_results: List[Dict[str, Any]] = []

            with tempfile.TemporaryDirectory(prefix="dexsect_zipfw_") as stage_td:
                eff_plan = _materialize_zip_fw_plan(unit, Path(stage_td))
                for fw in eff_plan:
                    if runner.interrupted:
                        break
                    ftype = fw.get("framework")
                    ui.set_active(step=f"UNPACK_{ftype}")
                    ui.render()

                    if ftype == "Flutter":
                        res = self._unpack_flutter(ctx, runner, unit.unit_id, fw, out_root / "flutter")
                    elif ftype == "ReactNative":
                        res = self._unpack_react_native(ctx, runner, unit.unit_id, fw, out_root / "react_native")
                    elif ftype == "Unity_IL2CPP":
                        res = self._unpack_unity_il2cpp(ctx, runner, unit.unit_id, fw, out_root / "unity_il2cpp")
                    elif ftype in ("Unity_Mono", "Xamarin"):
                        res = self._unpack_dotnet(ctx, runner, unit.unit_id, ftype, fw, out_root / ftype.lower())
                    elif ftype == "WebHybrid":
                        res = self._unpack_web(ctx, runner, unit.unit_id, fw, out_root / "web_hybrid")
                    else:
                        res = {"framework": ftype, "tool": "none", "outputs": []}

                    fw_results.append(res)
                    ui.inc_stat("files_indexed", len(res.get("outputs", [])))
                    ui.push_event("OK", f"[{unit.unit_id}] {ftype} ({res.get('tool')})")

            unit.frameworks_dir = str(out_root)
            unit.metrics["framework_outputs"] = fw_results
            unit.phase_status["frameworks"] = "SUCCESS"
            state.upsert_unit(unit)
            state.save()
            succeeded += 1
            processed += 1
            ui.inc_stat("success")
            ui.inc_stat("done")
            ui.render()

        status = "INTERRUPTED" if runner.interrupted else "COMPLETED"
        dur = time.time() - t0
        summary = {
            "status": status,
            "duration_sec": round(dur, 2),
            "processed": processed,
            "succeeded": succeeded,
            "failed": 0,
            "skipped": skipped,
        }
        state.set_phase_summary(self.name, summary)
        state.log(self.name, f"Finished frameworks phase: {status}")
        return PhaseResult(name=self.name, status=status, duration_sec=dur, processed=processed, succeeded=succeeded, skipped=skipped, details=summary)
