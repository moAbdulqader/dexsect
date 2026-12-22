import tempfile
import unittest
from pathlib import Path

from dexsect import __version__
from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.ui import TerminalDashboard
from dexsect.inspectors.text_scanner import extract_host
from dexsect.plugins.inspect import InspectPlugin
from dexsect.plugins.report import ReportPlugin
from dexsect.storage.findings_db import FindingsDB


class TestQARegressionFixes(unittest.TestCase):
    def test_search_strings_unique_and_control_char_sanitization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = FindingsDB(Path(td) / "findings.db")
            db.insert_strings([
                ("0001", "java", "A.java", 1, "api-users-v1\x00\x07"),
                ("0001", "java", "B.java", 2, "api-users-v1"),
            ])
            db.rebuild_fts()
            rows = db.search_strings(text_query="api-users", unique_only=True)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["value"], "api-users-v1")
            db.close()

    def test_template_domain_rejection_and_scope_isolation(self) -> None:
        self.assertEqual(extract_host("https://%s-%s.devc.cloud.ogury.io/v1"), "")
        self.assertEqual(extract_host("https://api.example.com/v1"), "api.example.com")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dec = root / "01_Main_APK" / "decoded"
            j_app = root / "04_Java_Src" / "01_Main_APK" / "sources" / "com" / "myapp"
            j_ads = root / "04_Java_Src" / "01_Main_APK" / "sources" / "com" / "applovin" / "sdk"
            (dec / "assets").mkdir(parents=True)
            j_app.mkdir(parents=True)
            j_ads.mkdir(parents=True)

            (dec / "AndroidManifest.xml").write_text(
                '<?xml version="1.0"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.myapp">'
                '<application>'
                '<activity android:name="com.myapp.MainActivity" android:exported="true"/>'
                '<activity android:name="com.amazon.device.ads.DTBInterstitialActivity" android:exported="true"/>'
                '</application></manifest>',
                encoding="utf-8",
            )
            # Game UI translation .properties with replacement/garbled chars should NOT land in CFG-003
            (dec / "assets" / "A_ARABIC.properties").write_bytes(b"A_GAME=\xff\xfe\x01garbled\nAJOUTER=test\n")
            (j_app / "Api.java").write_text(
                'package com.myapp;\nimport javax.net.ssl.HostnameVerifier;\n'
                'class Api { String u = "https://backend.myapp.io/api"; String f = "file:////android_asset/a.html"; }',
                encoding="utf-8",
            )
            (j_ads / "AdNet.java").write_text(
                'package com.applovin.sdk;\nclass AdNet { String u = "https://a.applovin.com/ad"; }',
                encoding="utf-8",
            )

            ws = WorkspaceState(root=root, target_input="qa.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.upsert_unit(ArtifactUnit(
                unit_id="0001", role="MAIN", name="qa", depth=0, sha256="999",
                source_path="qa.apk", decode_dir=str(dec),
                manifest_xml=str(dec / "AndroidManifest.xml"),
                java_dir=str(root / "04_Java_Src" / "01_Main_APK"),
            ))
            ws.save()

            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            InspectPlugin().execute(ctx, profile="standard")

            db = FindingsDB(root / "10_Analysis" / "findings.db")
            app_acts = [r["value"] for r in db.query_findings(catalog_ids=["ACT-005"], scopes=["app"])]
            self.assertIn("com.myapp.MainActivity", app_acts)
            self.assertNotIn("com.amazon.device.ads.DTBInterstitialActivity", app_acts)

            app_doms = [r["value"] for r in db.query_findings(catalog_ids=["NET-001"], scopes=["app"])]
            self.assertIn("backend.myapp.io", app_doms)
            self.assertNotIn("a.applovin.com", app_doms)

            # import HostnameVerifier must not trigger SEC-003
            sec_hits = db.query_findings(catalog_ids=["SEC-003"])
            self.assertEqual(len(sec_hits), 0)

            # Garbled translation .properties must not pollute CFG-003
            cfg_hits = db.query_findings(catalog_ids=["CFG-003"])
            self.assertEqual(len(cfg_hits), 0)
            db.close()

            # Check Arabic Markdown localization completeness
            rpt = ReportPlugin().execute(ctx, formats=["md"], lang="ar")
            md_txt = Path(rpt["files"]["md"]).read_text(encoding="utf-8")
            self.assertIn("تقرير التحليل الساكن الشامل", md_txt)
            self.assertNotIn("unique items", md_txt)
            self.assertNotIn("## Top Clean Domains", md_txt)


if __name__ == "__main__":
    unittest.main()
