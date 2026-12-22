import argparse
import json
import os
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from dexsect import __version__
from dexsect.cli import _resolve_default_pipeline_actions, main as cli_main
from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.runner import CommandRunner
from dexsect.core.ui import TerminalDashboard
from dexsect.core.utils import extract_dex_strings, sanitize_csv_cell
from dexsect.inspectors.text_scanner import record_domain_scope, scan_text_lines
from dexsect.parsers.axml import decode_axml_file
from dexsect.parsers.bundle import extract_apk_units, peek_package_identity
from dexsect.parsers.elf import parse_elf
from dexsect.phases.frameworks import _extract_sourcemaps
from dexsect.plugins.inspect import InspectPlugin
from dexsect.reporting.analysis_report import _build_executive_data
from dexsect.storage.findings_db import FindingItem, FindingsDB


class TestP0P1Regressions(unittest.TestCase):
    def test_sarif_out_file_and_srv_rec_pro_warning_cwe_fingerprints(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            ws = WorkspaceState(root=root, target_input="s.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.save()

            db = FindingsDB(root / "10_Analysis" / "findings.db")
            self.assertTrue(db.has_findings_fts)
            db.insert_findings([
                FindingItem("SRV-002", "Components", "Services", "0001", "manifest", "Exported Service", "com.a.OpenSvc (perm=None)"),
                FindingItem("SRV-002", "Components", "Services", "0001", "manifest", "Exported Service", "com.a.GuardSvc (perm=com.a.PERM)"),
                FindingItem("REC-002", "Components", "Receivers", "0001", "manifest", "Exported Receiver", "com.a.OpenRec (perm=None)"),
                FindingItem("PRO-003", "Components", "Providers", "0001", "manifest", "Exported Provider", "com.a.OpenPro | authorities=com.a.p | perm=None"),
                FindingItem("SEC-001", "Security Indicators", "Manifest", "0001", "manifest", "Flags", "debuggable=false, allowBackup=true, cleartext=false, testOnly=false"),
            ], rebuild_fts=True)
            db.close()

            sarif_file = Path(td) / "custom_out.sarif"
            rc = cli_main(["report", str(root), "--format", "sarif", "-o", str(sarif_file), "-q"])
            self.assertEqual(rc, 0)
            self.assertTrue(sarif_file.is_file())
            doc = json.loads(sarif_file.read_text(encoding="utf-8"))
            results = doc["runs"][0]["results"]
            by_msg = {r["message"]["text"]: r for r in results}
            self.assertTrue(any("OpenSvc" in k and v["level"] == "warning" for k, v in by_msg.items()))
            self.assertFalse(any("GuardSvc" in k for k in by_msg))
            self.assertTrue(any("OpenRec" in k and v["level"] == "warning" for k, v in by_msg.items()))
            self.assertTrue(any("OpenPro" in k and v["level"] == "warning" for k, v in by_msg.items()))
            self.assertTrue(any("allowBackup=true" in k and v["level"] == "note" for k, v in by_msg.items()))
            for r in results:
                self.assertIn("primaryLocationLineHash", r.get("partialFingerprints", {}))
            rules = {ru["id"]: ru for ru in doc["runs"][0]["tool"]["driver"]["rules"]}
            self.assertIn("CWE-926", rules["SRV-002"]["properties"]["tags"])

    def test_findings_fts_hybrid_prefix_infix_and_punctuation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = FindingsDB(Path(td) / "f.db")
            db.insert_findings([
                FindingItem("ACT-001", "Components", "Activities", "0001", "manifest", "Act", "com.demo.MainActivity"),
                FindingItem("URL-001", "Network & URLs", "URLs", "0001", "java", "HTTPS", "https://api-users.example.com/v1"),
            ], rebuild_fts=True)
            self.assertEqual(len(db.query_findings(text_query="MainAct")), 1)
            self.assertEqual(len(db.query_findings(text_query="Activity")), 1)
            self.assertEqual(len(db.query_findings(text_query="api-users")), 1)
            db.close()

    def test_deterministic_hash_identical_across_different_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hashes, out_hashes = [], []
            for name in ("01_ws_alpha", "02_ws_beta"):
                root = Path(td) / name
                dec = root / "01_Main_APK" / "decoded"
                dec.mkdir(parents=True)
                (dec / "AndroidManifest.xml").write_text(
                    '<?xml version="1.0"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.det">'
                    '<application><activity android:name=".Main" android:exported="true"/></application></manifest>',
                    encoding="utf-8",
                )
                ws = WorkspaceState(root=root, target_input="det.apk", input_kind="SINGLE_APK")
                ws.init_dirs()
                ws.upsert_unit(ArtifactUnit(
                    unit_id="0001", role="MAIN", name="det", depth=0, sha256="abc123",
                    source_path="det.apk", decode_dir=str(dec), manifest_xml=str(dec / "AndroidManifest.xml"),
                ))
                ws.save()
                ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
                res = InspectPlugin().execute(ctx, profile="standard", deterministic=True)
                hashes.append(res["analysis_hash"])
                out_hashes.append(res["output_hash"])
            self.assertEqual(out_hashes[0], out_hashes[1])
            self.assertEqual(hashes[0], hashes[1])

    def test_duplicate_rule_error_logged_once(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            ws = WorkspaceState(root=root, target_input="r.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.save()
            bad_rule = Path(td) / "bad.json"
            bad_rule.write_text("{broken json", encoding="utf-8")
            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            InspectPlugin().execute(ctx, profile="standard", rule_paths=[bad_rule])
            self.assertEqual(len([e for e in ws.data["errors"] if e["target"] == "custom_rules"]), 1)

    def test_runner_xmx_override_and_reader_exception_safety(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_p = Path(td) / "run.log"
            old_opts = os.environ.get("JAVA_OPTS")
            os.environ["JAVA_OPTS"] = "-Xmx512m -Dfile.encoding=UTF-8"
            try:
                runner = CommandRunner(java_xmx="2g", timeout_sec=10)

                def _boom(_ln: str) -> None:
                    raise RuntimeError("ui boom")

                rc = runner.run_streamed(
                    [sys.executable, "-c", "import os; print(os.environ.get('JAVA_OPTS',''))"],
                    log_p, on_line=_boom, inject_java_xmx=True,
                )
            finally:
                if old_opts is None:
                    os.environ.pop("JAVA_OPTS", None)
                else:
                    os.environ["JAVA_OPTS"] = old_opts
            self.assertEqual(rc, 0)
            txt = log_p.read_text(encoding="utf-8")
            self.assertIn("-Xmx2g", txt)
            self.assertNotIn("-Xmx512m", txt)

    def test_domain_scope_localhost_port_and_csv_unicode_ws(self) -> None:
        seen_d = {}
        record_domain_scope(seen_d, "0001", "api.myapp.com", "app")
        record_domain_scope(seen_d, "0001", "api.myapp.com", "boilerplate")
        self.assertEqual(seen_d["0001"]["api.myapp.com"], "app")

        f_list = []
        scan_text_lines("0001", "java", "Bridge.java", ['"http://127.0.0.1:8080/cmd"', '"127.0.0.1"'], "standard", "app", f_list, [], {}, set())
        net2 = [f.value for f in f_list if f.catalog_id == "NET-002"]
        self.assertIn("127.0.0.1:8080", net2)
        self.assertNotIn("127.0.0.1", net2)

        self.assertTrue(str(sanitize_csv_cell("\u00a0=CMD('x')")).startswith("'"))
        self.assertTrue(str(sanitize_csv_cell("\n=SUM(A1)")).startswith("'"))

    def test_dex_bad_offset_elf_canary_bundle_list_axml_cap_and_sourcemap_bs(self) -> None:
        hdr = bytearray(112)
        hdr[0:8] = b"dex\n035\x00"
        struct.pack_into("<I", hdr, 56, 1)
        struct.pack_into("<I", hdr, 60, 112)
        self.assertIsInstance(extract_dex_strings(bytes(hdr) + struct.pack("<I", 4) + b"AAAA_LONG_TAIL"), list)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dynstr = b"\x00__stack_chk_guard\x00"
            dynsym = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 1, (1 << 4) | 1, 0, 0, 0, 0)
            off_dynstr = 64 + 4 * 64
            off_dynsym = off_dynstr + len(dynstr)
            off_dyn = off_dynsym + len(dynsym)
            ehdr = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, 64, 0, 64, 0, 0, 64, 4, 0)
            shdrs = b"".join([
                struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, off_dynstr, len(dynstr), 0, 0, 1, 0),
                struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, off_dynsym, len(dynsym), 1, 1, 8, 24),
                struct.pack("<IIQQQQIIQQ", 0, 6, 0, 0, off_dyn, 32, 1, 0, 8, 1),
            ])
            elf_p = root / "libguard.so"
            elf_p.write_bytes(ehdr + shdrs + dynstr + dynsym + b"\x00" * 32)
            self.assertTrue(parse_elf(elf_p)["stack_canary"])

            xapk = root / "list_meta.xapk"
            with zipfile.ZipFile(xapk, "w") as zf:
                zf.writestr("manifest.json", "[]")
                zf.writestr("base.apk", b"PK\x03\x04ok")
            self.assertEqual(peek_package_identity(xapk)[0], "list_meta")
            _, units, meta = extract_apk_units(xapk, root / "ext")
            self.assertIsNone(meta)
            self.assertEqual(len(units), 1)

            big_xml = root / "huge.xml"
            big_xml.write_bytes(b" " * 100)
            with self.assertRaises(ValueError):
                decode_axml_file(big_xml, max_bytes=32)

            sm_dir = root / "sm"
            sm_dir.mkdir()
            (sm_dir / "a.js.map").write_text(
                json.dumps({"version": 3, "sources": ["..\\..\\evil.js"], "sourcesContent": ["x=1;"]}),
                encoding="utf-8",
            )
            self.assertEqual(_extract_sourcemaps([sm_dir], root / "fw"), 1)
            self.assertFalse((root / "evil.js").exists())
            self.assertTrue((root / "fw" / "sourcemaps_src" / "evil.js").is_file())

    def test_one_command_default_and_exec_summary_accuracy(self) -> None:
        base = dict(command="unpack", only="", unpack_only=False, no_inspect=False, inspect=False, report=False, no_report=False, no_rules=False, rules="")
        self.assertEqual(_resolve_default_pipeline_actions(argparse.Namespace(**base)), (True, True, True))
        self.assertEqual(_resolve_default_pipeline_actions(argparse.Namespace(**{**base, "unpack_only": True})), (False, False, False))
        self.assertEqual(_resolve_default_pipeline_actions(argparse.Namespace(**{**base, "no_report": True})), (True, False, True))
        self.assertEqual(_resolve_default_pipeline_actions(argparse.Namespace(**{**base, "no_rules": True})), (True, True, False))
        self.assertEqual(_resolve_default_pipeline_actions(argparse.Namespace(**{**base, "only": "decode,map"})), (False, False, False))
        self.assertEqual(_resolve_default_pipeline_actions(argparse.Namespace(**{**base, "command": "decode"})), (False, False, False))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = WorkspaceState(root=root, target_input="cnt.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.save()
            db = FindingsDB(root / "10_Analysis" / "findings.db")
            rows = [
                FindingItem("ACT-005", "Components", "Activities", "0001", "manifest", "Unprot", "com.demo.A"),
                FindingItem("SEC-008", "Security Indicators", "Components", "0001", "manifest", "Unprot", "Activity: com.demo.A"),
            ] + [
                FindingItem("NET-001", "Network & URLs", "Hosts", "0001", "correlated", "Domain", f"sub{i}.example.org", scope="app")
                for i in range(620)
            ]
            db.insert_findings(rows, rebuild_fts=True)
            ex = _build_executive_data(ws, db, include_noise=False)
            self.assertEqual(ex["counts"]["unprotected_exported"], 1)
            self.assertEqual(ex["counts"]["clean_domains"], 620)
            db.close()


if __name__ == "__main__":
    unittest.main()
