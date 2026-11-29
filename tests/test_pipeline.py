import struct
import tempfile
import unittest
from pathlib import Path

from dexsect.cli import _find_first_positional, main as cli_main
from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.pipeline import PipelineEngine, build_default_registry, resolve_phases
from dexsect.phases.fingerprint import HERMES_MAGIC, UNITY_METADATA_MAGIC, fingerprint_unit, inspect_hermes_bytes, inspect_unity_meta_bytes
from dexsect.plugins.base import BaseAnalysisPlugin


class _DummyPlugin(BaseAnalysisPlugin):
    name = "dummy_inspector"
    description = "Test extension hook"

    def execute(self, ctx: PipelineContext):
        return {"units_seen": len(ctx.state.get_units())}


class TestPipeline(unittest.TestCase):
    def test_cli_router_shorthand(self) -> None:
        self.assertEqual(_find_first_positional(["-j", "4", "app.apk"]), "app.apk")
        self.assertEqual(_find_first_positional(["--only", "decode,map", "app.apk"]), "app.apk")
        self.assertEqual(_find_first_positional(["doctor"]), "doctor")

    def test_hermes_and_unity_magic(self) -> None:
        hdr = HERMES_MAGIC + struct.pack("<I", 96) + b"\x00\x00\x00\x00"
        res = inspect_hermes_bytes(hdr)
        self.assertEqual(res["format"], "HERMES_BYTECODE")
        self.assertEqual(res["hermes_version"], 96)

        u_plain = UNITY_METADATA_MAGIC + struct.pack("<i", 29)
        self.assertEqual(inspect_unity_meta_bytes(u_plain), {"encrypted": False, "metadata_version": 29})
        self.assertTrue(inspect_unity_meta_bytes(b"\x00\x00\x00\x00")["encrypted"])

    def test_external_dir_fingerprint_and_map(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ext_dir = root / "external_unpacked"
            (ext_dir / "assets").mkdir(parents=True)
            (ext_dir / "lib" / "arm64-v8a").mkdir(parents=True)
            (ext_dir / "AndroidManifest.xml").write_text("<manifest package='com.demo'/>", encoding="utf-8")
            (ext_dir / "assets" / "index.android.bundle").write_bytes(HERMES_MAGIC + struct.pack("<I", 94) + b"\x00" * 4)
            (ext_dir / "lib" / "arm64-v8a" / "libreactnativejni.so").write_bytes(b"\x7fELF")

            out_ws = root / "ws_out"
            cfg = RunConfig(target_path=ext_dir, output_dir=out_ws, quiet=True)
            state = WorkspaceState(root=out_ws)
            phases = resolve_phases(cfg, ext_dir, state)
            self.assertEqual(phases, ["fingerprint", "frameworks", "native", "map"])

            rc, final_state, _results = PipelineEngine(build_default_registry()).execute(cfg, ["fingerprint", "map"])
            self.assertEqual(rc, 0)
            units = final_state.get_units()
            self.assertEqual(len(units), 1)
            self.assertIn("ReactNative", units[0].frameworks)
            self.assertTrue((out_ws / "09_Reports" / "UNPACK_MAP.txt").is_file())
            self.assertTrue((out_ws / "09_Reports" / "UNPACK_MAP.md").is_file())

    def test_plugin_registry_extension_hook(self) -> None:
        reg = build_default_registry()
        reg.register_extension("inspect", _DummyPlugin)
        self.assertIn("inspect", reg.list_extensions())
        self.assertIsNotNone(reg.get_extension("inspect"))

    def test_workspace_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = WorkspaceState(root=Path(td), target_input="demo.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.upsert_unit(ArtifactUnit(unit_id="0001", role="MAIN", name="demo", depth=0, sha256="abc", source_path="demo.apk"))
            ws.record_error("decode", "demo", "sample error", exit_code=1)
            ws.save()

            ws2 = WorkspaceState(root=Path(td))
            self.assertTrue(ws2.load())
            self.assertEqual(len(ws2.get_units()), 1)
            self.assertEqual(len(ws2.data["errors"]), 1)

    def test_cli_doctor(self) -> None:
        rc = cli_main(["doctor"])
        self.assertIn(rc, (0, 1))


if __name__ == "__main__":
    unittest.main()
