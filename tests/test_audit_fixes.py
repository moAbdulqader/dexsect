import io
import json
import sqlite3
import struct
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from dexsect import __version__
from dexsect.cli import main as cli_main
from dexsect.core.config import RunConfig, parse_apktool_version
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.i18n import available_locales, load_locale
from dexsect.core.pipeline import detect_default_phases
from dexsect.core.runner import CommandRunner
from dexsect.core.ui import TerminalDashboard
from dexsect.core.utils import extract_dex_strings, pure_js_beautify, safe_read_zip_bytes
from dexsect.inspectors.assets_db_inspector import AssetsDbInspector
from dexsect.inspectors.code_inspector import NATIVE_METHOD_RE, TYPE_DECL_RE, CodeInspector
from dexsect.inspectors.manifest_inspector import ManifestInspector
from dexsect.inspectors.native_fw_inspector import NativeFwInspector
from dexsect.inspectors.signing_inspector import _parse_cert_pure_python
from dexsect.inspectors.text_scanner import scan_text_lines
from dexsect.parsers.axml import decode_axml_bytes
from dexsect.parsers.bundle import extract_apk_units
from dexsect.parsers.elf import parse_elf
from dexsect.phases.base import bootstrap_external_target
from dexsect.phases.decode import build_apktool_decode_cmd
from dexsect.phases.frameworks import FrameworksPhase, _extract_sourcemaps
from dexsect.plugins.inspect import InspectPlugin
from dexsect.plugins.report import ReportPlugin
from dexsect.reporting.sarif_report import generate_sarif_report
from dexsect.storage.findings_db import FindingItem, FindingsDB, format_findings_output


class TestAuditFixesSuite(unittest.TestCase):
    def test_apktool_version_gating_and_cmd_flags(self) -> None:
        self.assertEqual(parse_apktool_version("2.7.0-dirty"), (2, 7, 0))
        self.assertEqual(parse_apktool_version("3.0.3"), (3, 0, 3))

        cmd27 = build_apktool_decode_cmd("apktool", Path("a.apk"), Path("out"), 4, (2, 7, 0))
        self.assertNotIn("--all-src", cmd27)
        self.assertNotIn("--jobs", cmd27)

        cmd29 = build_apktool_decode_cmd("apktool", Path("a.apk"), Path("out"), 4, (2, 9, 3))
        self.assertNotIn("--all-src", cmd29)
        self.assertNotIn("--jobs", cmd29)

        cmd210 = build_apktool_decode_cmd("apktool", Path("a.apk"), Path("out"), 4, (2, 10, 0))
        self.assertNotIn("--all-src", cmd210)
        self.assertIn("--jobs", cmd210)

        cmd30 = build_apktool_decode_cmd("apktool", Path("a.apk"), Path("out"), 4, (3, 0, 3))
        self.assertIn("--all-src", cmd30)
        self.assertIn("--jobs", cmd30)

    def test_xss_escaping_csv_injection_and_no_limit5000_starvation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = WorkspaceState(root=root, target_input="big.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.upsert_unit(ArtifactUnit(unit_id="0001", role="MAIN", name="big", depth=0, sha256="111", source_path="big.apk"))
            ws.save()

            db = FindingsDB(root / "10_Analysis" / "findings.db")
            bulk_cod = [
                FindingItem("COD-001", "Code Intelligence", "Java/Kotlin", "0001", "java", "class", f"com.thirdparty.C{i}", scope="third_party")
                for i in range(5200)
            ]
            bulk_net = [
                FindingItem("NET-001", "Network & URLs", "Hosts", "0001", "correlated", "Domain", f"ad{i}.tracker.invalid", scope="third_party")
                for i in range(5200)
            ]
            extras = [
                FindingItem("REF-001", "Code Intelligence", "Sensitive APIs", "0001", "java", "Reflection", "Class.forName(\"com.demo.Secret\")", scope="app"),
                FindingItem("URL-001", "Network & URLs", "URLs", "0001", "java", "HTTPS", "https://critical-app-endpoint.example.com/api", scope="app"),
                FindingItem("CUSTOM-'alert(1)", "Custom Rules", "XSS", "0001", "java", "Xss", "=CMD('calc')", scope="app"),
            ]
            db.insert_findings(bulk_cod + bulk_net + extras, rebuild_fts=True)
            csv_txt = format_findings_output(db.query_findings(catalog_ids=["CUSTOM-*"]), "csv")
            self.assertIn(",'=CMD('calc'),", csv_txt)
            db.close()

            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            rpt = ReportPlugin().execute(ctx, formats=["html", "json"], lang="en")
            html_txt = Path(rpt["files"]["html"]).read_text(encoding="utf-8")
            self.assertIn(".replace(/'/g,\"&#39;\")", html_txt)
            self.assertNotIn("onclick=\"toggleCid(", html_txt)
            self.assertIn("https://critical-app-endpoint.example.com/api", html_txt)
            self.assertIn("Class.forName", html_txt)

    def test_zip_bomb_and_java_xmx_validation(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("big.txt", b"A" * 2048)
        buf.seek(0)
        with zipfile.ZipFile(buf, "r") as zf:
            with self.assertRaises(ValueError):
                safe_read_zip_bytes(zf, "big.txt", max_bytes=1024)

        with self.assertRaises(ValueError):
            RunConfig(target_path=Path("a.apk"), output_dir=Path("out"), java_xmx="1g -XX:OnOutOfMemoryError=calc")
        with self.assertRaises(ValueError):
            CommandRunner(java_xmx="1024m;id")
        cfg_ok = RunConfig(target_path=Path("a.apk"), output_dir=Path("out"), java_xmx="1536m")
        self.assertEqual(cfg_ok.java_xmx, "1536m")

    def test_manifest_path_traversal_app_perm_and_provider_api16(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dec = root / "01_Main_APK" / "decoded"
            (dec / "res" / "xml").mkdir(parents=True)
            (root / "secret.xml").write_text(
                '<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>',
                encoding="utf-8",
            )
            (dec / "AndroidManifest.xml").write_text(
                '<?xml version="1.0"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo">'
                '<uses-sdk android:minSdkVersion="15" android:targetSdkVersion="16"/>'
                '<application android:permission="com.demo.APP_GUARD" android:networkSecurityConfig="@xml/../../../secret">'
                '<activity android:name=".GuardedByApp" android:exported="true"/>'
                '<activity android:name=".DisabledAct" android:exported="true" android:enabled="false"/>'
                '<provider android:name=".LegacyProvider" android:authorities="com.demo.lp"/>'
                '</application></manifest>',
                encoding="utf-8",
            )
            ws = WorkspaceState(root=root, target_input="m.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            u = ArtifactUnit(
                unit_id="0001", role="MAIN", name="m", depth=0, sha256="111",
                source_path="m.apk", decode_dir=str(dec), manifest_xml=str(dec / "AndroidManifest.xml"),
            )
            ws.upsert_unit(u)
            ws.save()

            db = FindingsDB(root / "10_Analysis" / "findings.db")
            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            ManifestInspector().run(ctx, db, [u], "standard")

            self.assertEqual(len(db.query_findings(catalog_ids=["SEC-002"])), 0)
            act5 = [r["value"] for r in db.query_findings(catalog_ids=["ACT-005"])]
            self.assertNotIn("com.demo.GuardedByApp", act5)
            sec8 = [r["value"] for r in db.query_findings(catalog_ids=["SEC-008"])]
            self.assertFalse(any("DisabledAct" in v for v in sec8))
            pro3 = [r["value"] for r in db.query_findings(catalog_ids=["PRO-003"])]
            self.assertTrue(any("LegacyProvider" in v for v in pro3))
            db.close()

    def test_symlink_guards_and_sourcemaps_collision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "secret_host.txt"
            outside.write_text("TOP_SECRET_HOST", encoding="utf-8")

            ws_dir = root / "ws"
            ws_dir.mkdir()
            (ws_dir / "workspace.json").write_text("{}", encoding="utf-8")
            link_p = ws_dir / "leak.txt"
            try:
                link_p.symlink_to(outside)
                has_symlink = True
            except (OSError, NotImplementedError):
                has_symlink = False

            if has_symlink:
                out_zip = root / "packed.zip"
                self.assertEqual(cli_main(["pack", str(ws_dir), "-o", str(out_zip)]), 0)
                with zipfile.ZipFile(out_zip, "r") as zf:
                    self.assertFalse(any("leak.txt" in n for n in zf.namelist()))

            sdir = root / "web"
            sdir.mkdir()
            for idx_m, txt in ((1, "first"), (2, "second")):
                (sdir / f"b{idx_m}.js.map").write_text(
                    json.dumps({"version": 3, "sources": ["src/index.ts"], "sourcesContent": [txt]}),
                    encoding="utf-8",
                )
            cnt = _extract_sourcemaps([sdir], root / "fw")
            self.assertEqual(cnt, 2)
            self.assertEqual((root / "fw" / "sourcemaps_src" / "src" / "index.ts").read_text(encoding="utf-8"), "first")

    def test_redos_kotlin_embedded_dex_and_split_jni_match(self) -> None:
        t0 = time.monotonic()
        evil_type_line = "public " + (" " * 100) + "notaclass X"
        self.assertIsNone(TYPE_DECL_RE.search(evil_type_line))
        evil_native_line = "native " + ("a " * 200) + "end_without_paren"
        self.assertIsNone(NATIVE_METHOD_RE.search(evil_native_line))
        self.assertLess(time.monotonic() - t0, 0.25)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            j_emb = root / "04_Java_Src" / "01_Main_APK" / "embedded_dex" / "assets_sub" / "sources" / "com" / "demo"
            j_main = root / "04_Java_Src" / "01_Main_APK" / "sources" / "com" / "demo"
            j_emb.mkdir(parents=True)
            j_main.mkdir(parents=True)
            (j_main / "KotlinApi.kt").write_text(
                "package com.demo\n"
                "enum class Mode { FAST }\n"
                "object Outer {\n"
                "  class Inner {\n"
                "    external fun ping(): Int\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            (j_emb / "HiddenDex.java").write_text(
                'package com.demo;\nclass HiddenDex { String u = "https://embedded-dex.example.org/gate"; }\n',
                encoding="utf-8",
            )

            # Synthetic split ARM64 .so exporting Java_com_demo_Outer_00024Inner_ping
            dynstr = b"\x00Java_com_demo_Outer_00024Inner_ping\x00"
            dynsym = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 1, (1 << 4) | 2, 0, 1, 0x1000, 16)
            off_dynstr = 64 + 3 * 64
            off_dynsym = off_dynstr + len(dynstr)
            ehdr = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, 64, 0, 64, 0, 0, 64, 3, 0)
            shdrs = b"".join([
                struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, off_dynstr, len(dynstr), 0, 0, 1, 0),
                struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, off_dynsym, len(dynsym), 1, 1, 8, 24),
            ])
            dec2 = root / "02_Split_APKs" / "split_arm64" / "decoded"
            (dec2 / "lib" / "arm64-v8a").mkdir(parents=True)
            so_p = dec2 / "lib" / "arm64-v8a" / "libdemo.so"
            so_p.write_bytes(ehdr + shdrs + dynstr + dynsym)

            ws = WorkspaceState(root=root, target_input="demo.xapk", input_kind="BUNDLE_XAPK")
            ws.init_dirs()
            u1 = ArtifactUnit(unit_id="0001", role="MAIN", name="base", depth=0, sha256="111", source_path="base.apk", java_dir=str(root / "04_Java_Src" / "01_Main_APK"))
            u2 = ArtifactUnit(unit_id="0002", role="SPLIT", name="split_arm64", depth=0, sha256="222", source_path="split.apk", decode_dir=str(dec2), custom_so_paths=[str(so_p)])
            ws.upsert_unit(u1)
            ws.upsert_unit(u2)
            ws.save()

            db = FindingsDB(root / "10_Analysis" / "findings.db")
            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            CodeInspector().run(ctx, db, [u1, u2], "standard")
            NativeFwInspector().run(ctx, db, [u1, u2], "standard")

            urls = [r["value"] for r in db.query_findings(catalog_ids=["URL-001"])]
            self.assertIn("https://embedded-dex.example.org/gate", urls)
            jni_rows = db.query_findings(catalog_ids=["NAT-005"], unit_ids=["0002"])
            self.assertTrue(any(r["extra"].get("java_match") is True for r in jni_rows))
            db.close()

    def test_framework_dir_and_apk_dir_routing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            www = root / "www"
            www.mkdir()
            (www / "app.js").write_text("var r = /https?:\\/\\//; function f(){return 1;}", encoding="utf-8")
            self.assertEqual(detect_default_phases(www, WorkspaceState(root=root / "ws")), ["frameworks", "map"])

            ws_fw = WorkspaceState(root=root / "ws_fw")
            ws_fw.init_dirs()
            bootstrap_external_target(ws_fw, www)
            self.assertEqual(len(ws_fw.get_units()), 1)
            ctx = PipelineContext(RunConfig(target_path=www, output_dir=ws_fw.root, quiet=True), ws_fw, TerminalDashboard(__version__, quiet=True))
            res = FrameworksPhase().run(ctx, CommandRunner(), "1/1")
            self.assertEqual(res.succeeded, 1)

            apk_dir = root / "apks_folder"
            apk_dir.mkdir()
            with zipfile.ZipFile(apk_dir / "base.apk", "w") as zf:
                zf.writestr("AndroidManifest.xml", b"<manifest package='com.d'/>")
                zf.writestr("classes.dex", b"dex\n035\x00")
            with zipfile.ZipFile(apk_dir / "config.arm64_v8a.apk", "w") as zf:
                zf.writestr("lib/arm64-v8a/liba.so", b"\x7fELF")
            kind, units, _ = extract_apk_units(apk_dir, root / "ext")
            self.assertEqual(kind, "DIR_APKS")
            self.assertEqual(len(units), 2)
            self.assertEqual(units[0].role, "MAIN")

            js_pretty = pure_js_beautify("var re=/https?:\\/\\//;function a(){return 1;}")
            self.assertIn("return 1;\n", js_pretty)

    def test_axml_bounds_pkcs7_hash_sqlite_virtual_and_sarif_clean(self) -> None:
        trunc_axml = struct.pack("<HHI", 0x0003, 8, 20) + struct.pack("<HHI", 0x0102, 16, 12) + b"\x00\x00\x00\x00"
        self.assertIsInstance(decode_axml_bytes(trunc_axml), str)

        # Pure-Python PKCS#7 X.509 trailing bytes must not corrupt SHA-256
        rdn_cn = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A"
        val_ut = b"\x30\x1e\x17\x0d260101000000Z\x17\x0d360101000000Z"
        tbs_body = b"\xa0\x03\x02\x01\x02" + b"\x02\x01\x01" + b"\x30\x02\x05\x00" + rdn_cn + val_ut + rdn_cn
        tbs = b"\x30" + bytes([len(tbs_body)]) + tbs_body
        cert_der = b"\x30" + bytes([len(tbs)]) + tbs
        pkcs7_prefix = b"\x30\x82\x01\x00\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02\xa0\x82\x00\x80"
        pkcs7_wrapped = pkcs7_prefix + cert_der + b"\x99\x88\x77\x66SIGNER_INFO_TAIL"
        parsed = _parse_cert_pure_python(pkcs7_wrapped)
        self.assertIsNotNone(parsed)
        import hashlib
        expected_sha = ":".join(f"{b:02X}" for b in hashlib.sha256(cert_der).digest())
        self.assertEqual(parsed["sha256"], expected_sha)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_f = root / "vtab.db"
            c = sqlite3.connect(str(db_f))
            c.execute("CREATE TABLE real_tbl (id INTEGER PRIMARY KEY);")
            try:
                c.execute("CREATE VIRTUAL TABLE fts_tbl USING fts5(body);")
            except sqlite3.OperationalError:
                pass
            c.commit()
            c.close()

            ws = WorkspaceState(root=root, target_input="clean.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.save()
            fdb = FindingsDB(root / "10_Analysis" / "findings.db")
            ins_out = AssetsDbInspector()._inspect_sqlite("0001", db_f, "standard", [])
            self.assertEqual([t["name"] for t in ins_out["tables"]], ["real_tbl"])

            fdb.insert_findings([
                FindingItem("SIG-006", "Signing & Integrity", "Certificates", "0001", "apk_zip", "Debug/TestKey Match", "false"),
                FindingItem("SEC-001", "Security Indicators", "Manifest", "0001", "manifest", "Flags", "debuggable=false, allowBackup=false, cleartext=false, testOnly=false"),
                FindingItem("NAT-003", "Native Libraries", "Hardening", "0001", "native", "Hardening", "NX=True, RELRO=True (full), PIE=True, Canary=True, stripped=True"),
            ])
            sarif_p = generate_sarif_report(ws, fdb, ws.report_dir / "clean.sarif")
            fdb.close()
            sarif_doc = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(len(sarif_doc["runs"][0]["results"]), 0)

    def test_only_skip_filter_scope_and_resources_locales(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dec = root / "01_Main_APK" / "decoded"
            (dec / "res" / "values-ar").mkdir(parents=True)
            (dec / "res" / "values-night").mkdir(parents=True)
            (dec / "res" / "values-v31").mkdir(parents=True)
            (dec / "res" / "values").mkdir(parents=True)
            (dec / "assets").mkdir(parents=True)

            (dec / "AndroidManifest.xml").write_text(
                '<?xml version="1.0"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo">'
                '<application><activity android:name=".MainActivity" android:exported="true"/></application></manifest>',
                encoding="utf-8",
            )
            (dec / "res" / "values" / "strings.xml").write_text(
                '<resources><string name="project_id">my-fb-proj</string><string name="fmt"><b>Hello</b></string></resources>',
                encoding="utf-8",
            )
            big_props = ("# comment\n" * 4500) + "api_endpoint=https://cfg.example.com/\n" + ("app_title=مرحبا\n")
            (dec / "assets" / "app.properties").write_text(big_props, encoding="utf-8")

            ws = WorkspaceState(root=root, target_input="d.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            u = ArtifactUnit(unit_id="0001", role="MAIN", name="d", depth=0, sha256="111", source_path="d.apk", decode_dir=str(dec), manifest_xml=str(dec / "AndroidManifest.xml"))
            ws.upsert_unit(u)
            ws.save()

            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            InspectPlugin().execute(ctx, profile="standard", skip_filters={"act-005"})
            db = FindingsDB(root / "10_Analysis" / "findings.db")
            self.assertEqual(len(db.query_findings(catalog_ids=["ACT-005"])), 0)
            self.assertGreater(len(db.query_findings(catalog_ids=["APP-001"])), 0)

            res3 = db.query_findings(catalog_ids=["RES-003"])
            self.assertEqual(res3[0]["value"], "ar")
            self.assertTrue(any(r["title"] == "project_id" for r in db.query_findings(catalog_ids=["CFG-001"])))
            self.assertTrue(any("api_endpoint" in r["value"] for r in db.query_findings(catalog_ids=["CFG-003"])))
            self.assertTrue(any(r["value"] == "Hello" for r in db.query_findings(catalog_ids=["RES-002"])))
            db.close()

            # seen_values keeps app finding even if third_party saw same URL first
            f_list = []
            seen_v = set()
            seen_d = {}
            scan_text_lines("0001", "java", "Ad.java", ['"https://shared.example.com/v1"'], "standard", "third_party", f_list, [], seen_d, seen_v)
            scan_text_lines("0001", "java", "App.java", ['"https://shared.example.com/v1"'], "standard", "app", f_list, [], seen_d, seen_v)
            self.assertEqual({f.scope for f in f_list}, {"third_party", "app"})

    def test_dex_uleb128_elf_full_relro_canary_db_readonly_and_locales(self) -> None:
        # 34-byte URL (0x22 == '"') should NOT retain '"' prefix via extract_dex_strings
        url_bytes = b"https://clean-uleb128.example.com/"
        assert len(url_bytes) == 0x22
        str_item = bytes([len(url_bytes)]) + url_bytes + b"\x00"
        hdr = bytearray(112)
        hdr[0:8] = b"dex\n035\x00"
        struct.pack_into("<I", hdr, 56, 1)
        struct.pack_into("<I", hdr, 60, 112)
        dex_buf = bytes(hdr) + struct.pack("<I", 116) + str_item
        self.assertEqual(extract_dex_strings(dex_buf), ["https://clean-uleb128.example.com/"])

        with tempfile.TemporaryDirectory() as td:
            missing_db = Path(td) / "missing.db"
            with self.assertRaises(FileNotFoundError):
                FindingsDB(missing_db, read_only=True)

            # ELF Full RELRO + Stack Canary
            dynstr = b"\x00__stack_chk_fail\x00"
            dynsym = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 1, (1 << 4) | 2, 0, 0, 0, 0)
            dynamic = struct.pack("<qQ", 24, 0) + struct.pack("<qQ", 0, 0)  # DT_BIND_NOW
            off_dynstr = 64 + 2 * 56 + 4 * 64
            off_dynsym = off_dynstr + len(dynstr)
            off_dyn = off_dynsym + len(dynsym)
            ehdr = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 64 + 2 * 56, 0, 64, 56, 2, 64, 4, 0)
            phdrs = (
                struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, off_dyn + len(dynamic), off_dyn + len(dynamic), 0x1000)
                + struct.pack("<IIQQQQQQ", 0x6474E552, 4, 0, 0, 0, 0, 0, 1)  # PT_GNU_RELRO
            )
            shdrs = b"".join([
                struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, off_dynstr, len(dynstr), 0, 0, 1, 0),
                struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, off_dynsym, len(dynsym), 1, 1, 8, 24),
                struct.pack("<IIQQQQIIQQ", 0, 6, 0, 0, off_dyn, len(dynamic), 1, 0, 8, 16),
            ])
            elf_p = Path(td) / "libhard.so"
            elf_p.write_bytes(ehdr + phdrs + shdrs + dynstr + dynsym + dynamic)
            einfo = parse_elf(elf_p)
            self.assertEqual(einfo["relro_level"], "full")
            self.assertTrue(einfo["stack_canary"])

        en = load_locale("en")
        for code in available_locales():
            loc = load_locale(code)
            self.assertTrue(set(en["domains"].keys()).issubset(set(loc["domains"].keys())), f"Missing domains in {code}")
            self.assertTrue(set(en["diff"].keys()).issubset(set(loc["diff"].keys())), f"Missing diff keys in {code}")


if __name__ == "__main__":
    unittest.main()
