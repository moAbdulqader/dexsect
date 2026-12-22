import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from dexsect import __version__
from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.runner import CommandRunner
from dexsect.core.ui import TerminalDashboard
from dexsect.phases.base import bootstrap_external_target
from dexsect.phases.decode import _embedded_rel_path
from dexsect.phases.decompile import _count_source_files
from dexsect.phases.fingerprint import fingerprint_unit
from dexsect.phases.frameworks import _extract_sourcemaps
from dexsect.phases.native import NativePhase


class TestBatch2PhasesFixes(unittest.TestCase):
    def test_fingerprint_finds_assets_so_without_lib_dir_and_zip_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dec = root / "decoded"
            (dec / "assets" / "sub").mkdir(parents=True)
            # NO lib/ folder at all! Only hidden .so in assets/
            (dec / "assets" / "sub" / "libhidden.so").write_bytes(b"\x7fELF" + b"\x00" * 64)
            (dec / "assets" / "libjiagu.so").write_bytes(b"\x7fELF" + b"\x00" * 64)

            u = ArtifactUnit(
                unit_id="0001", role="MAIN", name="app", depth=0,
                sha256="111", source_path="app.apk", decode_dir=str(dec),
            )
            fingerprint_unit(u)
            self.assertEqual(len(u.custom_so_paths), 2)
            self.assertTrue(any("Qihoo 360 Jiagu" in p for p in u.packer_hints))

            # Direct ZIP fingerprinting without decode
            apk = root / "cap.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("assets/public/index.html", "<html></html>")
                zf.writestr("assets/capacitor.config.json", "{}")
                zf.writestr("assets/flutter_assets/AssetManifest.json", "{}")
                zf.writestr("lib/arm64-v8a/libapp.so", b"\x7fELF")

            u_zip = ArtifactUnit(
                unit_id="0002", role="MAIN", name="cap", depth=0,
                sha256="222", source_path=str(apk),
            )
            fingerprint_unit(u_zip)
            self.assertIn("Capacitor", u_zip.frameworks)
            self.assertIn("Flutter", u_zip.frameworks)
            flt_plan = next(x for x in u_zip.framework_plan if x["framework"] == "Flutter")
            self.assertEqual(flt_plan["mode"], "AOT_RELEASE")

    def test_native_phase_all_so_false_skips_framework_only_units(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dec = root / "01_Main_APK" / "decoded"
            (dec / "lib" / "arm64-v8a").mkdir(parents=True)
            (dec / "lib" / "arm64-v8a" / "libflutter.so").write_bytes(b"\x7fELF" + b"\x00" * 64)

            ws = WorkspaceState(root=root, target_input="flt.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            u = ArtifactUnit(
                unit_id="0001", role="MAIN", name="flt", depth=0,
                sha256="333", source_path="flt.apk", decode_dir=str(dec),
            )
            fingerprint_unit(u)
            self.assertEqual(u.custom_so_paths, [])
            self.assertEqual(len(u.framework_so_paths), 1)
            ws.upsert_unit(u)
            ws.save()

            cfg_no_all = RunConfig(target_path=root, output_dir=root, all_so=False, quiet=True)
            ctx = PipelineContext(cfg_no_all, ws, TerminalDashboard(__version__, quiet=True))
            res = NativePhase().run(ctx, CommandRunner(), "1/1")
            self.assertEqual(res.processed, 0)

            cfg_all = RunConfig(target_path=root, output_dir=root, all_so=True, quiet=True)
            ctx2 = PipelineContext(cfg_all, ws, TerminalDashboard(__version__, quiet=True))
            res2 = NativePhase().run(ctx2, CommandRunner(), "1/1")
            self.assertEqual(res2.processed, 1)

    def test_decompile_ignores_partial_dirs_decode_rel_and_sourcemaps_windows_safe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            java_out = root / "04_Java_Src"
            old_part = java_out / "sources.partial_20261201_000000" / "com" / "old"
            old_part.mkdir(parents=True)
            (old_part / "Stale.java").write_text("class Stale {}", encoding="utf-8")
            self.assertEqual(_count_source_files(java_out), (0, 0))

            self.assertEqual(
                _embedded_rel_path("03_Embedded_APKs/01_Main_APK/inner_1234", "sub", "abcd1234"),
                "03_Embedded_APKs/01_Main_APK/inner_1234/sub_abcd1234",
            )

            web_dir = root / "www"
            web_dir.mkdir()
            (web_dir / "bundle.js.map").write_text(json.dumps({
                "version": 3,
                "sources": ["webpack://my-app/src/App.tsx?hash=123"],
                "sourcesContent": ["export const x = 1;"],
            }), encoding="utf-8")
            cnt = _extract_sourcemaps([web_dir], root / "fw")
            self.assertEqual(cnt, 1)
            self.assertTrue((root / "fw" / "sourcemaps_src" / "my-app" / "src" / "App.tsx").is_file())

            ext_smali = root / "ext_smali"
            (ext_smali / "smali_classes2").mkdir(parents=True)
            ws2 = WorkspaceState(root=root / "ws_ext")
            ws2.init_dirs()
            bootstrap_external_target(ws2, ext_smali)
            self.assertEqual(ws2.data["input_kind"], "EXTERNAL_DECODED_DIR")


if __name__ == "__main__":
    unittest.main()
