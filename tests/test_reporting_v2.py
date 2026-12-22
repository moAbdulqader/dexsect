import tempfile
import unittest
from pathlib import Path

from dexsect import __version__
from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.ui import TerminalDashboard
from dexsect.plugins.diff import DiffPlugin, format_diff_output
from dexsect.plugins.report import ReportPlugin
from dexsect.storage.findings_db import FindingItem, FindingsDB


class TestReportingV2(unittest.TestCase):
    def test_noise_filter_and_v2_html_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = WorkspaceState(root=root, target_input="demo.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.upsert_unit(ArtifactUnit(unit_id="0001", role="MAIN", name="demo", depth=0, sha256="aaa", source_path="demo.apk"))
            ws.save()

            db = FindingsDB(root / "10_Analysis" / "findings.db")
            db.insert_findings([
                FindingItem("APP-001", "Application Identity", "Core", "0001", "manifest", "Package", "com.demo.app"),
                FindingItem("URL-001", "Network & URLs", "URLs", "0001", "resources", "HTTP", "http://schemas.android.com/apk/res/android"),
                FindingItem("NET-001", "Network & URLs", "Hosts", "0001", "correlated", "Domain", "schemas.android.com"),
                FindingItem("URL-001", "Network & URLs", "URLs", "0001", "java", "HTTPS", "https://api.real-app.example.com/v1", scope="app"),
                FindingItem("NET-001", "Network & URLs", "Hosts", "0001", "correlated", "Domain", "api.real-app.example.com", scope="app"),
            ], rebuild_fts=True)
            db.close()

            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            res = ReportPlugin().execute(ctx, formats=["html", "json"], lang="en", include_noise=False)
            html_txt = Path(res["files"]["html"]).read_text(encoding="utf-8")
            self.assertIn("execView", html_txt)
            self.assertIn("explorerView", html_txt)
            self.assertIn("https://api.real-app.example.com/v1", html_txt)
            self.assertNotIn("http://schemas.android.com/apk/res/android", html_txt)

    def test_diff_html_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            for name, url in (("ws1", "https://v1.example.com"), ("ws2", "https://v2.example.com")):
                r = base / name
                ws = WorkspaceState(root=r, target_input=f"{name}.apk", input_kind="SINGLE_APK")
                ws.init_dirs()
                ws.save()
                db = FindingsDB(r / "10_Analysis" / "findings.db")
                db.insert_findings([FindingItem("URL-001", "Network & URLs", "URLs", "0001", "java", "HTTPS", url)], rebuild_fts=True)
                db.close()

            d = DiffPlugin().compare(base / "ws1", base / "ws2")
            h = format_diff_output(d, "html")
            self.assertIn("DexSect Differential Report", h)
            self.assertIn("https://v2.example.com", h)


if __name__ == "__main__":
    unittest.main()
