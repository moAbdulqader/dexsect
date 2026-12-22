import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from dexsect import __version__
from dexsect.cli import _build_numbered_run_dir, _resolve_target_shortcut, main as cli_main
from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.i18n import available_locales, load_locale
from dexsect.core.ui import TerminalDashboard
from dexsect.plugins.inspect import InspectPlugin
from dexsect.plugins.report import ReportPlugin
from dexsect.storage.findings_db import FindingItem, FindingsDB, format_findings_output
from test_parsers import _build_synthetic_axml


class TestInspectAndReport(unittest.TestCase):
    def test_findings_db_query_unique_summary_and_empty_values(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = FindingsDB(Path(td) / "findings.db")
            db.insert_findings([
                FindingItem("ACT-005", "Components", "Activities", "0001", "manifest", "Exported", "com.demo.Main", "AndroidManifest.xml", 12),
                FindingItem("URL-001", "Network & URLs", "URLs", "0001", "java", "HTTPS", "https://api.example.com/v1", "Net.java", 44),
                FindingItem("URL-001", "Network & URLs", "URLs", "0001", "dex", "HTTPS", "https://api.example.com/v1", "classes.dex", 0),
            ], rebuild_fts=True)

            self.assertEqual(len(db.query_findings(catalog_ids=["URL-001"])), 2)
            self.assertEqual(len(db.query_findings(catalog_ids=["URL-001"], unique_only=True)), 1)
            self.assertEqual(len(db.query_findings(text_query="example")), 2)
            self.assertEqual(format_findings_output([], "values"), "")
            self.assertEqual(format_findings_output([], "jsonl"), "")
            self.assertEqual(len(db.summary_by_catalog()), 2)
            db.close()

    def test_numbered_workspace_and_shortcuts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            runs = Path(td) / "dexsect_runs"
            runs.mkdir()
            (runs / "01_com.old.app_1.0-20261129").mkdir()
            (runs / "01_com.old.app_1.0-20261129" / "workspace.json").write_text("{}", encoding="utf-8")

            apk = Path(td) / "sample.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", _build_synthetic_axml())

            new_dir = _build_numbered_run_dir(apk, runs)
            self.assertTrue(new_dir.name.startswith("02_com.test.app-"))
            self.assertEqual(_resolve_target_shortcut("01", runs).name, "01_com.old.app_1.0-20261129")
            self.assertEqual(_resolve_target_shortcut("latest", runs).name, "01_com.old.app_1.0-20261129")

    def test_all_locales_and_multilang_mobile_reports(self) -> None:
        locs = available_locales()
        for code in ("en", "ar", "zh", "es", "fr", "ru", "pt", "de", "ja", "tr"):
            self.assertIn(code, locs)
            loaded = load_locale(code)
            self.assertEqual(loaded["lang"], code)
        self.assertEqual(load_locale("ar")["dir"], "rtl")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dec = root / "01_Main_APK" / "decoded"
            (dec / "assets").mkdir(parents=True)
            (dec / "res" / "values").mkdir(parents=True)
            (dec / "AndroidManifest.xml").write_text(
                '<?xml version="1.0"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.test">'
                '<uses-permission android:name="android.permission.INTERNET"/>'
                '<application android:label="Demo"><activity android:name=".Main" android:exported="true"/></application></manifest>',
                encoding="utf-8",
            )
            (dec / "res" / "values" / "strings.xml").write_text(
                '<resources><string name="firebase_database_url">https://demo-db.firebaseio.com</string></resources>',
                encoding="utf-8",
            )
            padding = "var a=1;" * 2300
            (dec / "assets" / "sdk.min.js").write_text(
                padding + 'const u="https://deep-minified.example.org/v2/init";',
                encoding="utf-8",
            )
            db_file = dec / "assets" / "cache.db"
            c = sqlite3.connect(str(db_file))
            c.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);")
            c.execute("INSERT INTO items VALUES (1, 'alpha');")
            c.commit()
            c.close()

            ws = WorkspaceState(root=root, target_input="demo.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.upsert_unit(ArtifactUnit(
                unit_id="0001", role="MAIN", name="demo", depth=0, sha256="deadbeef",
                source_path="demo.apk", decode_dir=str(dec),
                manifest_xml=str(dec / "AndroidManifest.xml"),
            ))
            ws.save()

            cfg = RunConfig(target_path=root, output_dir=root, quiet=True)
            ctx = PipelineContext(cfg=cfg, state=ws, ui=TerminalDashboard(__version__, quiet=True))
            InspectPlugin().execute(ctx, profile="standard")

            rpt_ar = ReportPlugin().execute(ctx, formats=["html", "md", "json"], lang="ar")
            html_ar = Path(rpt_ar["files"]["html"]).read_text(encoding="utf-8")
            self.assertIn('lang="ar" dir="rtl"', html_ar)
            self.assertIn("https://deep-minified.example.org/v2/init", html_ar)
            self.assertIn("تقرير التحليل الساكن الشامل", html_ar)

    def test_cli_help_topics(self) -> None:
        self.assertEqual(cli_main(["help", "query"]), 0)
        self.assertEqual(cli_main(["help", "phases"]), 0)
        self.assertEqual(cli_main(["help", "standalone"]), 0)
        self.assertEqual(cli_main(["help", "examples"]), 0)


if __name__ == "__main__":
    unittest.main()
