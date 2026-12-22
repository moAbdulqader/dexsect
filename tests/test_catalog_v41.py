import json
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from dexsect import __version__
from dexsect.cli import main as cli_main
from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.ui import TerminalDashboard
from dexsect.plugins.inspect import InspectPlugin
from dexsect.plugins.report import ReportPlugin
from dexsect.storage.findings_db import FindingsDB


class TestV41FeaturesAndCoverage(unittest.TestCase):
    def _create_rich_workspace(self, root: Path) -> Path:
        dec = root / "01_Main_APK" / "decoded"
        jdir = root / "04_Java_Src" / "01_Main_APK" / "sources" / "com" / "rich"
        fw = root / "05_Frameworks" / "0001_rich"
        nat = root / "06_Native_Libs" / "0001_rich"
        (dec / "res" / "values").mkdir(parents=True)
        (dec / "res" / "xml").mkdir(parents=True)
        (dec / "assets" / "flutter_assets").mkdir(parents=True)
        (dec / "smali" / "com" / "rich").mkdir(parents=True)
        jdir.mkdir(parents=True)
        fw.mkdir(parents=True)
        nat.mkdir(parents=True)

        (dec / "AndroidManifest.xml").write_text(
            '<?xml version="1.0"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            'package="com.rich" android:versionName="4.1" android:versionCode="41">'
            '<uses-sdk android:minSdkVersion="23" android:targetSdkVersion="34"/>'
            '<uses-permission android:name="android.permission.INTERNET"/>'
            '<permission android:name="com.rich.PERM" android:protectionLevel="signature"/>'
            '<queries><package android:name="com.partner.app"/></queries>'
            '<application android:name="com.rich.App" android:debuggable="true" android:allowBackup="true" '
            'android:usesCleartextTraffic="true" android:networkSecurityConfig="@xml/nsc">'
            '<activity android:name="com.rich.MainActivity" android:exported="true">'
            '<intent-filter android:autoVerify="true">'
            '<action android:name="android.intent.action.VIEW"/>'
            '<category android:name="android.intent.category.DEFAULT"/>'
            '<category android:name="android.intent.category.BROWSABLE"/>'
            '<data android:scheme="https" android:host="app.rich.io"/>'
            '</intent-filter></activity>'
            '<provider android:name="androidx.core.content.FileProvider" android:authorities="com.rich.fp" android:exported="false">'
            '<meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/fp_paths"/>'
            '</provider>'
            '</application></manifest>',
            encoding="utf-8",
        )
        (dec / "res" / "xml" / "nsc.xml").write_text(
            '<network-security-config><domain-config cleartextTrafficPermitted="true"><domain>dev.rich.io</domain></domain-config></network-security-config>',
            encoding="utf-8",
        )
        (dec / "res" / "xml" / "fp_paths.xml").write_text(
            '<paths><external-path name="ext" path="."/></paths>',
            encoding="utf-8",
        )
        (dec / "res" / "values" / "strings.xml").write_text(
            '<resources><string name="app_name">RichApp</string><string name="firebase_database_url">https://rich.firebaseio.com</string></resources>',
            encoding="utf-8",
        )
        (jdir / "MainActivity.java").write_text(
            'package com.rich;\n'
            '/* JADX WARN: Method decompilation partial */\n'
            'class MainActivity {\n'
            '  String Authorization = "Bearer abcdef1234567890";\n'
            '  String url = "https://api.rich.io/v1";\n'
            '  void enc() { Cipher.getInstance("AES/ECB/PKCS5Padding"); }\n'
            '}\n',
            encoding="utf-8",
        )
        (dec / "smali" / "com" / "rich" / "HiddenStub.smali").write_text(
            '.class public Lcom/rich/HiddenStub;\n'
            'invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;\n'
            'const-string v1, "https://hidden-smali.rich.io/gate"\n',
            encoding="utf-8",
        )
        db_f = dec / "assets" / "local.db"
        c = sqlite3.connect(str(db_f))
        c.execute("CREATE TABLE tokens (id INTEGER PRIMARY KEY, val TEXT);")
        c.execute("INSERT INTO tokens VALUES (1, 'tok1');")
        c.commit()
        c.close()

        ws = WorkspaceState(root=root, target_input="rich.apk", input_kind="SINGLE_APK")
        ws.init_dirs()
        ws.upsert_unit(ArtifactUnit(
            unit_id="0001", role="MAIN", name="rich", depth=0, sha256="deadbeef0001",
            source_path="rich.apk", decode_dir=str(dec),
            manifest_xml=str(dec / "AndroidManifest.xml"),
            java_dir=str(root / "04_Java_Src" / "01_Main_APK"),
            frameworks_dir=str(fw), native_dir=str(nat),
        ))
        ws.save()
        return root

    def test_cod_gap_002_smali_fallback_builtin_rules_determinism_and_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws_dir = self._create_rich_workspace(Path(td) / "ws")
            st = WorkspaceState(root=ws_dir)
            st.load()
            cfg = RunConfig(target_path=ws_dir, output_dir=ws_dir, quiet=True)
            ctx = PipelineContext(cfg, st, TerminalDashboard(__version__, quiet=True))

            from dexsect.inspectors.custom_rules_inspector import resolve_rule_tokens
            builtin_rules = resolve_rule_tokens(["builtin"])
            self.assertEqual(len(builtin_rules), 3)

            s1 = InspectPlugin().execute(ctx, profile="standard", rule_paths=builtin_rules, deterministic=True)
            s2 = InspectPlugin().execute(ctx, profile="standard", rule_paths=builtin_rules, deterministic=True)
            self.assertEqual(s1["analysis_hash"], s2["analysis_hash"])

            db = FindingsDB(ws_dir / "10_Analysis" / "findings.db")
            high_rows = db.query_findings(confidences=["high"])
            med_rows = db.query_findings(confidences=["medium"])
            self.assertGreater(len(high_rows), 0)
            self.assertGreater(len(med_rows), 0)

            gap2 = db.query_findings(catalog_ids=["COD-GAP-002"])
            self.assertGreaterEqual(len(gap2), 2)
            smali_urls = [r["value"] for r in db.query_findings(catalog_ids=["URL-001"], layers=["smali"])]
            self.assertIn("https://hidden-smali.rich.io/gate", smali_urls)

            custom_ids = {r["catalog_id"] for r in db.query_findings(catalog_ids=["CUSTOM-*"])}
            self.assertIn("CUSTOM-CRYPTO-001", custom_ids)
            self.assertIn("CUSTOM-SEC-001", custom_ids)
            db.close()

            rpt = ReportPlugin().execute(ctx, formats=["sarif"])
            sarif_p = Path(rpt["files"]["sarif"])
            self.assertTrue(sarif_p.is_file())
            sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreater(len(sarif["runs"][0]["results"]), 0)
            self.assertGreater(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 0)

    def test_explain_and_pack_minimal_zip_and_targz(self) -> None:
        self.assertEqual(cli_main(["explain", "ACT-005"]), 0)
        self.assertEqual(cli_main(["explain", "COD-GAP-002"]), 0)
        self.assertEqual(cli_main(["explain", "NONEXISTENT-999"]), 1)

        with tempfile.TemporaryDirectory() as td:
            ws_dir = self._create_rich_workspace(Path(td) / "ws_pack")
            zip_out = Path(td) / "min.zip"
            tgz_out = Path(td) / "full.tar.gz"
            self.assertEqual(cli_main(["pack", str(ws_dir), "--minimal", "-o", str(zip_out)]), 0)
            self.assertTrue(zip_out.is_file())
            with zipfile.ZipFile(zip_out, "r") as zf:
                names = zf.namelist()
                self.assertTrue(any("workspace.json" in n for n in names))
                self.assertFalse(any("MainActivity.java" in n for n in names))
            self.assertEqual(cli_main(["pack", str(ws_dir), "--format", "tar.gz", "-o", str(tgz_out)]), 0)
            self.assertTrue(tgz_out.is_file())


if __name__ == "__main__":
    unittest.main()
