import struct
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

from dexsect import __version__
from dexsect.core.config import discover_tools
from dexsect.core.context import WorkspaceState
from dexsect.core.i18n import USER_LOCALES_DIR
from dexsect.core.platform_utils import RunsRegistry, get_config_dir
from dexsect.core.runner import CommandRunner
from dexsect.core.ui import TerminalDashboard
from dexsect.core.utils import extract_strings_chunked, pure_js_beautify
from dexsect.parsers.axml import decode_axml_bytes
from dexsect.parsers.bundle import extract_apk_units, peek_package_identity
from dexsect.parsers.elf import demangle_jni_name, parse_elf


class TestBatch1CoreAndParsers(unittest.TestCase):
    def test_axml_resourcemap_extra_attrs_and_bom(self) -> None:
        bom_xml = b'\xef\xbb\xbf<manifest package="com.bom"/>'
        self.assertIn('package="com.bom"', decode_axml_bytes(bom_xml))

        strings = ["data", "", "", "", "", "myapp", "app.host"]
        pool = bytearray()
        offs = []
        for s in strings:
            offs.append(len(pool))
            b = s.encode("utf-8")
            pool.append(len(s))
            pool.append(len(b))
            pool.extend(b)
            pool.append(0)
        while len(pool) % 4:
            pool.append(0)
        s_start = 28 + len(offs) * 4
        p_chunk = struct.pack("<HHIIIIII", 0x0001, 28, s_start + len(pool), len(strings), 0, 1 << 8, s_start, 0)
        p_chunk += b"".join(struct.pack("<I", o) for o in offs) + bytes(pool)

        rmap_chunk = struct.pack("<HHIIIIII", 0x0180, 8, 28, 0, 0x01010027, 0x01010028, 0x01010527, 0x01010572)
        a1 = struct.pack("<iiiHBBI", -1, 1, 5, 8, 0, 0x03, 5)
        a2 = struct.pack("<iiiHBBI", -1, 2, 6, 8, 0, 0x03, 6)
        a3 = struct.pack("<iiiHBBI", -1, 3, -1, 8, 0, 0x01, 0x7F100001)
        a4 = struct.pack("<iiiHBBI", -1, 4, -1, 8, 0, 0x10, 34)
        elem_s = struct.pack("<HHIIiiiHHHHHH", 0x0102, 16, 36 + 80, 1, -1, -1, 0, 20, 20, 4, 0, 0, 0) + a1 + a2 + a3 + a4
        elem_e = struct.pack("<HHIIiii", 0x0103, 16, 24, 2, -1, -1, 0)
        body = p_chunk + rmap_chunk + elem_s + elem_e
        raw = struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body

        xml_out = decode_axml_bytes(raw)
        self.assertIn('android:scheme="myapp"', xml_out)
        self.assertIn('android:host="app.host"', xml_out)
        self.assertIn('android:networkSecurityConfig="@0x7f100001"', xml_out)
        self.assertIn('android:compileSdkVersion="34"', xml_out)

    def test_elf_jni_unicode_and_partial_stripped_pt_dynamic(self) -> None:
        self.assertEqual(
            demangle_jni_name("Java_com_example_Outer_00024Inner_run_1v2"),
            "com.example.Outer$Inner.run_v2()",
        )
        dynstr = b"\x00libcustom.so\x00Java_com_x_Y_fn\x00"
        dynsym = b"".join([
            struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0),
            struct.pack("<IBBHQQ", 14, (1 << 4) | 2, 0, 1, 0x2000, 16),
        ])
        dt_hash = struct.pack("<IIII", 1, 2, 0, 0)
        off_base = 64 + 2 * 56 + 64
        off_dynstr = off_base
        off_dynsym = off_dynstr + len(dynstr)
        off_hash = off_dynsym + len(dynsym)
        off_dyn = off_hash + len(dt_hash)

        dynamic = b"".join([
            struct.pack("<qQ", 1, 1),
            struct.pack("<qQ", 5, off_dynstr),
            struct.pack("<qQ", 10, len(dynstr)),
            struct.pack("<qQ", 6, off_dynsym),
            struct.pack("<qQ", 11, 24),
            struct.pack("<qQ", 4, off_hash),
            struct.pack("<qQ", 0, 0),
        ])
        total_sz = off_dyn + len(dynamic)

        ehdr = (
            b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
            + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 64 + 2 * 56, 0, 64, 56, 2, 64, 1, 0)
        )
        ph_load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total_sz, total_sz, 0x1000)
        ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, off_dyn, off_dyn, off_dyn, len(dynamic), len(dynamic), 8)
        sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        raw = ehdr + ph_load + ph_dyn + sh_null + dynstr + dynsym + dt_hash + dynamic

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "libpartial.so"
            p.write_bytes(raw)
            info = parse_elf(p)
            self.assertTrue(info["section_headers_present"])
            self.assertIn("libcustom.so", info["needed_libs"])
            self.assertEqual(info["jni_exports"][0]["demangled"], "com.x.Y.fn()")

    def test_pure_js_beautify_comments_and_utf16le_boundary(self) -> None:
        js = "// don't break on apostrophe {\n/* block ' \" } */\nfunction f(){return 1;}"
        out = pure_js_beautify(js)
        self.assertIn("function f() {\n", out)
        self.assertIn("return 1;\n", out)

        with tempfile.TemporaryDirectory() as td:
            bf = Path(td) / "big_utf16.bin"
            pad = b"\x00" * (4 * 1024 * 1024 - 10)
            wide_str = "https://boundary-utf16.example.com/v1".encode("utf-16-le")
            bf.write_bytes(pad + wide_str + b"\x00\x00")
            strs = extract_strings_chunked(bf)
            self.assertIn("https://boundary-utf16.example.com/v1", strs)

    def test_workspace_forward_compat_and_config_paths(self) -> None:
        self.assertEqual(USER_LOCALES_DIR, get_config_dir() / "locales")
        tools = discover_tools({"tool_paths": {"apktool": "/definitely/missing/apktool_xyz"}})
        self.assertNotEqual(tools["apktool"].path, "/definitely/missing/apktool_xyz")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = WorkspaceState(root=root, target_input="a.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.data["units"]["0001"] = {
                "unit_id": "0001", "role": "MAIN", "name": "a", "depth": 0,
                "sha256": "abc", "source_path": "a.apk", "unknown_future_field": 123,
            }
            ws.save()
            ws2 = WorkspaceState(root=root)
            self.assertTrue(ws2.load())
            units = ws2.get_units()
            self.assertEqual(len(units), 1)
            self.assertEqual(units[0].name, "a")

    def test_runner_thread_safety_and_ui_stop(self) -> None:
        runner = CommandRunner()
        exc_holder = []

        def worker():
            try:
                runner.install_signal_handlers()
            except Exception as e:
                exc_holder.append(e)

        t = threading.Thread(target=worker)
        t.start()
        t.join()
        self.assertEqual(exc_holder, [])

        ui = TerminalDashboard(__version__, quiet=False)
        ui.is_tty = False
        ui.start()
        self.assertTrue(ui.started)
        ui.stop()
        self.assertFalse(ui.started)

    def test_runs_registry_preserves_metadata_and_bundle_peek(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            idx_f = root / "runs.json"
            ws = root / "01_com.demo_1.0-20261207"
            ws.mkdir()
            (ws / "workspace.json").write_text("{}", encoding="utf-8")
            reg = RunsRegistry(index_file=idx_f)
            reg.register(ws, target_input="demo.apk", package="com.demo", version="1.0", status="UNPACKED")
            reg.register(ws, status="COMPLETED")
            listed = reg.list_runs()
            self.assertEqual(listed[0]["package"], "com.demo")
            self.assertEqual(listed[0]["version"], "1.0")
            self.assertEqual(listed[0]["target"], "demo.apk")

            xapk = root / "bad.xapk"
            with zipfile.ZipFile(xapk, "w") as zf:
                zf.writestr("base.apk", b"PK\x03\x04ok")
            _, units, _ = extract_apk_units(xapk, root / "ext")
            self.assertEqual(len(units), 1)
            pkg, _ = peek_package_identity(xapk)
            self.assertTrue(bool(pkg))


if __name__ == "__main__":
    unittest.main()
