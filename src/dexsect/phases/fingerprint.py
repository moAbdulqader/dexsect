import os
import struct
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from ..core.context import ArtifactUnit, PipelineContext
from ..core.runner import CommandRunner
from .base import BasePhase, PhaseResult


HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
UNITY_METADATA_MAGIC = b"\xaf\x1b\xb1\xfa"

FRAMEWORK_SO_PREFIXES = (
    "libflutter.so", "libapp.so",
    "libreactnative", "libhermes", "libjsc.so", "libfbjni.so",
    "libfolly_", "libglog", "libjsi.so", "libturbomodulejsijni.so", "libfabricjni.so",
    "libunity.so", "libil2cpp.so", "libmain.so",
    "libmonodroid.so", "libmonosgen", "libxamarin",
    "libgodot_android.so", "libue4.so", "libunreal.so", "libnativescript.so",
)

PACKER_SO_SIGS = {
    "libjiagu": "Qihoo 360 Jiagu",
    "libprotectclass": "Qihoo 360",
    "libsecexe": "Bangcle / SecNeo",
    "libsecmain": "Bangcle / SecNeo",
    "libdexhelper": "Bangcle DexHelper",
    "libshella": "Tencent Legu",
    "libshellx": "Tencent Legu",
    "libtup": "Tencent Packer",
    "libbaiduprotect": "Baidu Packer",
    "libnesec": "NetEase Packer",
    "libmobisec": "Alibaba MobiSec",
    "libsgmain": "Alibaba Security Guard",
    "libpairipcore": "Google Play Pairip",
    "libijiami": "Ijiami",
    "libexec": "Ijiami",
    "libapkprotect": "APKProtect",
    "libkwscmm": "KiwiSec",
}

STRICT_PACKER_PREFIXES = {"libexec", "libtup"}


def _matches_packer_sig(so_low: str, psig: str) -> bool:
    if psig in STRICT_PACKER_PREFIXES:
        return so_low == f"{psig}.so" or so_low.startswith((f"{psig}.", f"{psig}_", f"{psig}main"))
    return psig in so_low


def inspect_hermes_bytes(hdr: bytes) -> Dict[str, Any]:
    if len(hdr) >= 12 and hdr[:8] == HERMES_MAGIC:
        return {"format": "HERMES_BYTECODE", "hermes_version": struct.unpack("<I", hdr[8:12])[0]}
    sample = hdr.decode("utf-8", errors="ignore")
    if sample and all(ch.isprintable() or ch in "\r\n\t" for ch in sample):
        return {"format": "PLAIN_JS_BUNDLE", "hermes_version": None}
    return {"format": "UNKNOWN_BINARY_BUNDLE", "hermes_version": None}


def inspect_unity_meta_bytes(hdr: bytes) -> Dict[str, Any]:
    if len(hdr) >= 8 and hdr[:4] == UNITY_METADATA_MAGIC:
        return {"encrypted": False, "metadata_version": struct.unpack("<i", hdr[4:8])[0]}
    return {"encrypted": True, "metadata_version": None}


def _is_elf_file(path: Path) -> bool:
    try:
        if path.is_symlink():
            return False
        with path.open("rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def _classify_so_name(
    so_low: str,
    rel_so: str,
    stored_path: str,
    frameworks: Set[str],
    packers: Set[str],
    flutter_libs: List[str],
    il2cpp_libs: List[str],
    fw_so: List[str],
    custom_so: List[str],
) -> None:
    for psig, plabel in PACKER_SO_SIGS.items():
        if _matches_packer_sig(so_low, psig):
            packers.add(f"{plabel} ({rel_so})")
    if so_low in ("libflutter.so", "libapp.so"):
        frameworks.add("Flutter")
        if so_low == "libapp.so":
            flutter_libs.append(stored_path)
    elif any(k in so_low for k in ("libreactnative", "libhermes", "libjsc.so")):
        frameworks.add("ReactNative")
    elif so_low in ("libunity.so", "libil2cpp.so"):
        frameworks.add("Unity")
        if so_low == "libil2cpp.so":
            il2cpp_libs.append(stored_path)
    elif any(k in so_low for k in ("libmonodroid.so", "libmonosgen", "libxamarin")):
        frameworks.add("Xamarin/.NET")
    elif so_low in ("libue4.so", "libunreal.so"):
        frameworks.add("UnrealEngine")
    elif so_low == "libgodot_android.so":
        frameworks.add("Godot")
    elif so_low == "libnativescript.so":
        frameworks.add("NativeScript")
    elif so_low.startswith("libpython3"):
        frameworks.add("Python(Chaquopy/Kivy)")

    if any(so_low.startswith(pref) for pref in FRAMEWORK_SO_PREFIXES):
        fw_so.append(rel_so)
    else:
        custom_so.append(stored_path)


def fingerprint_unit(unit: ArtifactUnit) -> None:
    dec = Path(unit.decode_dir) if unit.decode_dir else None
    src = Path(unit.source_path) if unit.source_path else None

    abis: Set[str] = set()
    frameworks: Set[str] = set()
    packers: Set[str] = set()
    custom_so: List[str] = []
    fw_so: List[str] = []
    fw_plan: List[Dict[str, Any]] = []

    flutter_libs: List[str] = []
    flutter_assets_dir: Optional[str] = None
    rn_bundles: List[Dict[str, Any]] = []
    il2cpp_libs: List[str] = []
    unity_meta_path: Optional[str] = None
    unity_meta_info: Dict[str, Any] = {}
    unity_dlls: List[str] = []
    xamarin_dlls: List[str] = []
    xamarin_blobs: List[str] = []
    web_dirs: List[str] = []
    has_kotlin = False

    if dec and not dec.is_symlink() and dec.is_dir():
        has_kotlin = (dec / "kotlin").is_dir() or (dec / "smali" / "kotlin").is_dir()

        lib_dir = dec / "lib"
        if not lib_dir.is_symlink() and lib_dir.is_dir():
            for abi_ent in sorted(os.scandir(lib_dir), key=lambda e: e.name):
                if not abi_ent.is_dir(follow_symlinks=False):
                    continue
                abis.add(abi_ent.name)
                for so_ent in sorted(os.scandir(abi_ent.path), key=lambda e: e.name):
                    if not so_ent.is_file(follow_symlinks=False) or not so_ent.name.lower().endswith(".so"):
                        continue
                    _classify_so_name(
                        so_ent.name.lower(),
                        f"lib/{abi_ent.name}/{so_ent.name}",
                        so_ent.path,
                        frameworks, packers, flutter_libs, il2cpp_libs, fw_so, custom_so,
                    )

        # Walk decoded tree outside lib/ (including assets/, jniLibs/, unknown/, res/raw/)
        for root, dirs, files in os.walk(dec):
            rel_root = Path(root).relative_to(dec).as_posix()
            if rel_root == ".":
                dirs[:] = [
                    d for d in sorted(dirs)
                    if not d.startswith(("smali", "META-INF")) and d != "lib"
                    and not (dec / d).is_symlink()
                ]
            elif rel_root == "res":
                dirs[:] = [
                    d for d in sorted(dirs)
                    if (d == "raw" or d.startswith("raw-")) and not (Path(root) / d).is_symlink()
                ]
                continue
            else:
                dirs[:] = [d for d in sorted(dirs) if not (Path(root) / d).is_symlink()]

            for fn in sorted(files):
                fpath = Path(root) / fn
                if fpath.is_symlink():
                    continue
                try:
                    fsz = fpath.stat().st_size
                except OSError:
                    continue
                if fn.lower().endswith(".so") or (fpath.suffix == "" and fsz >= 64 and _is_elf_file(fpath)):
                    _classify_so_name(
                        fn.lower(),
                        fpath.relative_to(dec).as_posix(),
                        str(fpath),
                        frameworks, packers, flutter_libs, il2cpp_libs, fw_so, custom_so,
                    )

        assets_dir = dec / "assets"
        if not assets_dir.is_symlink() and assets_dir.is_dir():
            if (assets_dir / "flutter_assets").is_dir():
                frameworks.add("Flutter")
                flutter_assets_dir = str(assets_dir / "flutter_assets")
            if (assets_dir / "www").is_dir():
                frameworks.add("Cordova/Ionic")
                web_dirs.append(str(assets_dir / "www"))
            if (assets_dir / "public").is_dir() and (
                (assets_dir / "capacitor.config.json").is_file()
                or (dec / "res" / "xml" / "config.xml").is_file()
            ):
                frameworks.add("Capacitor")
                web_dirs.append(str(assets_dir / "public"))
            if (assets_dir / "bin" / "Data").is_dir():
                frameworks.add("Unity")

            for root, dirs, files in os.walk(assets_dir):
                dirs[:] = [d for d in sorted(dirs) if not (Path(root) / d).is_symlink()]
                for fn in sorted(files):
                    fpath = Path(root) / fn
                    if fpath.is_symlink():
                        continue
                    low = fn.lower()
                    rel = fpath.relative_to(dec).as_posix()
                    if low == "index.android.bundle" or fpath.suffix.lower() in (".bundle", ".hbc"):
                        frameworks.add("ReactNative")
                        try:
                            with fpath.open("rb") as f:
                                b_info = inspect_hermes_bytes(f.read(16))
                        except OSError:
                            b_info = {"format": "UNREADABLE", "hermes_version": None}
                        b_info.update({"path": str(fpath), "rel_path": rel})
                        rn_bundles.append(b_info)
                    elif low == "global-metadata.dat":
                        frameworks.add("Unity")
                        unity_meta_path = str(fpath)
                        try:
                            with fpath.open("rb") as f:
                                unity_meta_info = inspect_unity_meta_bytes(f.read(8))
                        except OSError:
                            unity_meta_info = {}
                    elif fpath.suffix.lower() == ".dll" and "bin/data/managed" in rel.lower():
                        frameworks.add("Unity")
                        unity_dlls.append(str(fpath))

        for asm_root in (dec / "assemblies", dec / "unknown" / "assemblies"):
            if not asm_root.is_symlink() and asm_root.is_dir():
                frameworks.add("Xamarin/.NET")
                for fn in sorted(asm_root.iterdir()):
                    if not fn.is_symlink() and fn.is_file():
                        if fn.suffix.lower() == ".dll":
                            xamarin_dlls.append(str(fn))
                        elif fn.name.lower() in ("assemblies.blob", "assemblies.manifest"):
                            xamarin_blobs.append(str(fn))

    elif src and not src.is_symlink() and src.is_file() and zipfile.is_zipfile(src):
        with zipfile.ZipFile(src, "r") as zf:
            names_list = zf.namelist()
            names_low = {n.lower() for n in names_list}
            has_cap_cfg = ("assets/capacitor.config.json" in names_low) or ("res/xml/config.xml" in names_low)
            has_public = any(n.startswith("assets/public/") for n in names_low)
            if has_public and has_cap_cfg:
                frameworks.add("Capacitor")
                web_dirs.append("zip://assets/public")

            for zi in zf.infolist():
                nm = zi.filename
                low = nm.lower()
                if nm.startswith("kotlin/"):
                    has_kotlin = True
                elif low.endswith(".so") and (not low.startswith(("res/", "meta-inf/")) or low.startswith(("res/raw/", "res/raw-"))):
                    parts = nm.split("/")
                    if nm.startswith("lib/") and len(parts) >= 3:
                        abis.add(parts[1])
                    _classify_so_name(
                        parts[-1].lower(), nm, f"zip://{nm}" if not (dec and dec.is_dir()) else nm,
                        frameworks, packers, flutter_libs, il2cpp_libs, fw_so, custom_so,
                    )
                elif low.startswith("assets/flutter_assets/"):
                    frameworks.add("Flutter")
                    flutter_assets_dir = flutter_assets_dir or "zip://assets/flutter_assets"
                elif low.startswith("assets/www/"):
                    frameworks.add("Cordova/Ionic")
                    if "zip://assets/www" not in web_dirs:
                        web_dirs.append("zip://assets/www")
                elif low.startswith("assets/bin/data/"):
                    frameworks.add("Unity")
                    if low.endswith(".dll") and "bin/data/managed" in low:
                        unity_dlls.append(f"zip://{nm}")
                elif low.startswith("assemblies/"):
                    frameworks.add("Xamarin/.NET")
                    if low.endswith(".dll"):
                        xamarin_dlls.append(f"zip://{nm}")
                    elif Path(low).name in ("assemblies.blob", "assemblies.manifest"):
                        xamarin_blobs.append(f"zip://{nm}")
                elif low == "assets/index.android.bundle" or low.endswith((".bundle", ".hbc")):
                    frameworks.add("ReactNative")
                    with zf.open(zi) as zf_f:
                        b_info = inspect_hermes_bytes(zf_f.read(16))
                    b_info.update({"path": f"zip://{nm}", "rel_path": nm})
                    rn_bundles.append(b_info)
                elif low.endswith("global-metadata.dat"):
                    frameworks.add("Unity")
                    unity_meta_path = f"zip://{nm}"
                    with zf.open(zi) as zf_f:
                        unity_meta_info = inspect_unity_meta_bytes(zf_f.read(8))

    if "Flutter" in frameworks:
        fw_plan.append({
            "framework": "Flutter",
            "mode": "AOT_RELEASE" if flutter_libs else "DEBUG_JIT",
            "libapp_paths": flutter_libs,
            "flutter_assets": flutter_assets_dir,
        })
    if "ReactNative" in frameworks:
        fw_plan.append({"framework": "ReactNative", "bundles": rn_bundles})
    if "Unity" in frameworks:
        if il2cpp_libs or unity_meta_path or unity_meta_info:
            fw_plan.append({
                "framework": "Unity_IL2CPP",
                "libil2cpp_paths": il2cpp_libs,
                "global_metadata": unity_meta_path,
                "metadata_info": unity_meta_info,
            })
        if unity_dlls:
            fw_plan.append({"framework": "Unity_Mono", "dll_paths": unity_dlls})
    if "Cordova/Ionic" in frameworks or "Capacitor" in frameworks:
        fw_plan.append({"framework": "WebHybrid", "web_dirs": web_dirs})
    if "Xamarin/.NET" in frameworks:
        fw_plan.append({"framework": "Xamarin", "dll_paths": xamarin_dlls, "blobs": xamarin_blobs})

    if not frameworks:
        stack = "Native Android (Kotlin/Java)" if has_kotlin else "Native Android (Java)"
    else:
        stack = " + ".join(sorted(frameworks)) + (" + Kotlin" if has_kotlin else "")

    unit.abis = sorted(abis)
    unit.frameworks = sorted(frameworks)
    unit.primary_stack = stack
    unit.packer_hints = sorted(packers)
    unit.custom_so_paths = sorted(custom_so)
    unit.framework_so_paths = sorted(fw_so)
    unit.framework_plan = fw_plan
    unit.phase_status["fingerprint"] = "SUCCESS"


class FingerprintPhase(BasePhase):
    name = "fingerprint"
    description = "Detect runtime stack, hybrid frameworks, packers, and classify native libraries"
    metric_label = "Libs"

    def run(self, ctx: PipelineContext, runner: CommandRunner, phase_idx: str) -> PhaseResult:
        t0 = time.time()
        state = ctx.state
        ui = ctx.ui
        units = state.get_units()

        ui.begin_phase(phase_idx, "FINGERPRINT", "Python-Static-Detector", metric_label="Libs", stage_key="fingerprint")
        ui.update_stats(total=len(units))
        ui.push_event("INFO", f"Fingerprinting {len(units)} unit(s)")
        ui.render()

        succeeded = 0
        for unit in units:
            if runner.interrupted:
                break
            ui.reset_task_timer()
            ui.set_active(
                id=unit.unit_id, name=unit.name, role=unit.role,
                depth=str(unit.depth), hash=unit.sha256, step="SCAN_SIGNATURES"
            )
            ui.render()

            fingerprint_unit(unit)
            state.upsert_unit(unit)
            succeeded += 1
            total_so = len(unit.custom_so_paths) + len(unit.framework_so_paths)
            ui.inc_stat("success")
            ui.inc_stat("done")
            ui.inc_stat("files_indexed", total_so)
            ui.push_stream(f"[{unit.unit_id}] Stack: {unit.primary_stack}")
            ui.push_event("OK", f"[{unit.unit_id}] {unit.primary_stack}")
            if unit.packer_hints:
                ui.push_event("WARN", f"Packer indicator in {unit.name}")
            ui.render()

        state.save()
        status = "INTERRUPTED" if runner.interrupted else "COMPLETED"
        dur = time.time() - t0
        summary = {
            "status": status,
            "duration_sec": round(dur, 2),
            "processed": succeeded,
            "succeeded": succeeded,
            "failed": 0,
            "skipped": 0,
        }
        state.set_phase_summary(self.name, summary)
        state.log(self.name, f"Finished fingerprint phase: {status}")
        return PhaseResult(name=self.name, status=status, duration_sec=dur, processed=succeeded, succeeded=succeeded, details=summary)
