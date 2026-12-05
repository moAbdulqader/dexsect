import random
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from dexsect.parsers.axml import decode_axml_bytes, is_binary_axml
from dexsect.parsers.bundle import extract_apk_units, peek_package_identity
from dexsect.parsers.elf import parse_elf
from dexsect.phases.fingerprint import inspect_hermes_bytes, inspect_unity_meta_bytes
from test_parsers import _build_synthetic_axml


class TestParserResilienceAndFuzzing(unittest.TestCase):
    def test_axml_resourcemap_empty_attr_name_and_complex_types(self) -> None:
        strings = ["manifest", "", "16dp"]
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

        rmap_chunk = struct.pack("<HHIIII", 0x0180, 8, 20, 0, 0x0101020C, 0)
        attr = struct.pack("<iiiHBBI", -1, 1, -1, 8, 0, 0x10, 24)
        elem_s = struct.pack("<HHIIiiiHHHHHH", 0x0102, 16, 36 + 20, 1, -1, -1, 0, 20, 20, 1, 0, 0, 0) + attr
        elem_e = struct.pack("<HHIIiii", 0x0103, 16, 24, 2, -1, -1, 0)
        body = p_chunk + rmap_chunk + elem_s + elem_e
        raw = struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body

        xml_out = decode_axml_bytes(raw)
        self.assertIn('android:minSdkVersion="24"', xml_out)

    def test_axml_fuzz_150_mutated_buffers_never_crash_unhandled(self) -> None:
        rng = random.Random(42)
        base = _build_synthetic_axml()
        for i in range(150):
            if i < 30:
                buf = base[: rng.randint(0, len(base))]
            elif i < 90:
                mut = bytearray(base)
                for _ in range(rng.randint(1, 6)):
                    mut[rng.randrange(len(mut))] = rng.randrange(256)
                buf = bytes(mut)
            else:
                buf = bytes(rng.randrange(256) for _ in range(rng.randint(0, 128)))
            try:
                _ = is_binary_axml(buf)
                decode_axml_bytes(buf)
            except ValueError:
                pass

    def test_elf_fuzz_120_mutated_buffers_never_crash(self) -> None:
        rng = random.Random(99)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "fuzz.so"
            for i in range(120):
                hdr = b"\x7fELF" + bytes(rng.randrange(256) for _ in range(rng.randint(0, 256)))
                if i % 3 == 0:
                    hdr = bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))
                p.write_bytes(hdr)
                res = parse_elf(p)
                self.assertIn("valid_elf", res)

    def test_bundle_zip_slip_and_corrupt_zip_handling(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            evil_xapk = root / "evil.xapk"
            with zipfile.ZipFile(evil_xapk, "w") as zf:
                zf.writestr("../../outside_evil.apk", b"PK\x03\x04bad")
                zf.writestr("base.apk", b"PK\x03\x04ok")
            _, units, _ = extract_apk_units(evil_xapk, root / "ext")
            self.assertEqual(len(units), 1)
            self.assertFalse((root / "outside_evil.apk").exists())

            trunc = root / "trunc.apks"
            trunc.write_bytes(b"PK\x03\x04truncated_payload_no_eocd")
            with self.assertRaises(ValueError) as ctx:
                extract_apk_units(trunc, root / "ext2")
            self.assertIn("truncated", str(ctx.exception).lower())

            pkg, ver = peek_package_identity(trunc)
            self.assertEqual(pkg, "trunc")
            self.assertEqual(ver, "")

    def test_header_magic_fuzzing(self) -> None:
        for buf in (b"", b"\x00", b"\xc6\x1f\xbc\x03", b"abc"):
            self.assertIn("format", inspect_hermes_bytes(buf))
            self.assertIn("encrypted", inspect_unity_meta_bytes(buf))


if __name__ == "__main__":
    unittest.main()
