import json
import struct
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from dexsect.parsers.axml import decode_axml_bytes, is_binary_axml
from dexsect.parsers.bundle import detect_archive_kind, extract_apk_units
from dexsect.parsers.elf import demangle_jni_name, parse_elf


def _build_synthetic_axml() -> bytes:
    strings = [
        "http://schemas.android.com/apk/res/android",
        "android",
        "manifest",
        "package",
        "com.test.app",
    ]
    pool_data = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(pool_data))
        b = s.encode("utf-8")
        pool_data.append(len(s))
        pool_data.append(len(b))
        pool_data.extend(b)
        pool_data.append(0)
    while len(pool_data) % 4 != 0:
        pool_data.append(0)

    strings_start = 28 + len(offsets) * 4
    pool_chunk_size = strings_start + len(pool_data)
    pool_chunk = struct.pack(
        "<HHIIIIII",
        0x0001, 28, pool_chunk_size,
        len(strings), 0, 1 << 8, strings_start, 0,
    ) + b"".join(struct.pack("<I", o) for o in offsets) + bytes(pool_data)

    ns_start = struct.pack("<HHIIiiII", 0x0100, 16, 24, 1, -1, 0, 0, 0)
    # Fix exact namespace payload: header(8) + line(4) + comment(4) + prefix(4) + uri(4)
    ns_start = struct.pack("<HHIIiii", 0x0100, 16, 24, 1, -1, 1, 0)

    attr_bytes = struct.pack("<iiiHBBI", -1, 3, 4, 8, 0, 0x03, 4)
    elem_start = (
        struct.pack("<HHIIiiiHHHHHH", 0x0102, 16, 36 + 20, 2, -1, -1, 2, 20, 20, 1, 0, 0, 0)
        + attr_bytes
    )
    elem_end = struct.pack("<HHIIiii", 0x0103, 16, 24, 3, -1, -1, 2)

    body = pool_chunk + ns_start + elem_start + elem_end
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def _build_synthetic_elf64() -> bytes:
    dynstr = b"\x00liblog.so\x00Java_com_demo_App_init\x00__android_log_print\x00"
    dynsym = b"".join([
        struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0),
        struct.pack("<IBBHQQ", 11, (1 << 4) | 2, 0, 1, 0x1000, 32),
        struct.pack("<IBBHQQ", 34, (1 << 4) | 2, 0, 0, 0, 0),
    ])
    dynamic = b"".join([
        struct.pack("<qQ", 1, 1),   # DT_NEEDED -> liblog.so
        struct.pack("<qQ", 0, 0),   # DT_NULL
    ])

    off_dynstr = 64 + 4 * 64
    off_dynsym = off_dynstr + len(dynstr)
    off_dynamic = off_dynsym + len(dynsym)

    ehdr = (
        b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
        + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, 64, 0, 64, 0, 0, 64, 4, 0)
    )
    shdrs = b"".join([
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, off_dynstr, len(dynstr), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, off_dynsym, len(dynsym), 1, 1, 8, 24),
        struct.pack("<IIQQQQIIQQ", 0, 6, 0, 0, off_dynamic, len(dynamic), 1, 0, 8, 16),
    ])
    return ehdr + shdrs + dynstr + dynsym + dynamic


class TestParsers(unittest.TestCase):
    def test_axml_decoder(self) -> None:
        raw = _build_synthetic_axml()
        self.assertTrue(is_binary_axml(raw))
        xml_text = decode_axml_bytes(raw)
        root = ET.fromstring(xml_text)
        self.assertEqual(root.tag, "manifest")
        self.assertEqual(root.attrib.get("package"), "com.test.app")

    def test_elf64_parser_and_jni_demangle(self) -> None:
        self.assertEqual(demangle_jni_name("Java_com_example_app_Main_run"), "com.example.app.Main.run()")
        self.assertEqual(demangle_jni_name("Java_com_a_b_fn_1v2"), "com.a.b.fn_v2()")
        with tempfile.TemporaryDirectory() as td:
            so_path = Path(td) / "libtest.so"
            so_path.write_bytes(_build_synthetic_elf64())
            info = parse_elf(so_path)
            self.assertTrue(info["valid_elf"])
            self.assertEqual(info["bits"], 64)
            self.assertEqual(info["machine"], "AArch64 (arm64-v8a)")
            self.assertIn("liblog.so", info["needed_libs"])
            self.assertEqual(len(info["jni_exports"]), 1)
            self.assertEqual(info["jni_exports"][0]["demangled"], "com.demo.App.init()")
            self.assertIn("__android_log_print", info["imported_functions"])

    def test_bundle_extraction_skip_lang(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xapk = root / "sample.xapk"
            with zipfile.ZipFile(xapk, "w") as zf:
                zf.writestr("manifest.json", json.dumps({"package_name": "com.demo"}))
                zf.writestr("base.apk", b"PK\x03\x04base")
                zf.writestr("split_config.arm64_v8a.apk", b"PK\x03\x04arm64")
                zf.writestr("split_config.ar.apk", b"PK\x03\x04ar")

            self.assertEqual(detect_archive_kind(xapk), "BUNDLE_XAPK")
            kind, units, meta = extract_apk_units(xapk, root / "out", skip_lang_splits=True)
            self.assertEqual(kind, "BUNDLE_XAPK")
            self.assertEqual(meta["package_name"], "com.demo")
            names = [u.apk_path.name for u in units]
            self.assertEqual(names[0], "base.apk")
            self.assertIn("split_config.arm64_v8a.apk", names)
            self.assertNotIn("split_config.ar.apk", names)


if __name__ == "__main__":
    unittest.main()
