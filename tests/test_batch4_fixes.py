import json
import tempfile
import unittest
from pathlib import Path

from dexsect import __version__
from dexsect.cli import _resolve_output_dir, main as cli_main
from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.i18n import available_locales, load_locale
from dexsect.core.ui import TerminalDashboard
from dexsect.plugins.diff import DiffPlugin
from dexsect.plugins.report import ReportPlugin
from dexsect.plugins.trace import TracePlugin
from dexsect.reporting.sarif_report import generate_sarif_report
from dexsect.reporting.unpack_map import generate_unpack_maps
from dexsect.storage.findings_db import FindingItem, FindingsDB


class TestBatch4CliReportingAndLocales(unittest.TestCase):
    def test_cli_invalid_regex_and_resume_slug_no_collision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runs = root / "dexsect_runs"
            ws_other = runs / "01_com.app.pro_1.0-20261207"
            ws_other.mkdir(parents=True)
            (ws_other / "workspace.json").write_text("{}", encoding="utf-8")

            ws_self = runs / "02_com.app_1.0-20261207"
            ws_self.mkdir(parents=True)
            (ws_self / "workspace.json").write_text("{}", encoding="utf-8")
            db = FindingsDB(ws_self / "10_Analysis" / "findings.db")
            db.insert_findings([
                FindingItem("APP-001", "Application Identity", "Core", "0001", "manifest", "Pkg", "com.app"),
            ], rebuild_fts=True)
            db.close()

            self.assertEqual(cli_main(["query", str(ws_self), "--regex", "[unclosed"]), 1)
            self.assertEqual(cli_main(["search", str(ws_self), "[unclosed", "--regex"]), 1)

            # Should NOT match 01_com.app.pro_* when target stem is com.app
            resolved = _resolve_output_dir(root / "com.app.apk", None, runs, resume=True)
            self.assertEqual(resolved.name, "02_com.app_1.0-20261207")

    def test_trace_lib_stem_not_mangled_for_libzlib(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = WorkspaceState(root=Path(td), target_input="z.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.save()
            db = FindingsDB(ws.root / "10_Analysis" / "findings.db")
            db.insert_findings([
                FindingItem("REF-002", "Code Intelligence", "Sensitive APIs", "0001", "java", "Native Load", '"zlib" | System.loadLibrary("zlib")', class_name="com.z.Loader"),
                FindingItem("NAT-001", "Native Libraries", "ELF", "0001", "native", "libzlib.so", "lib/arm64-v8a/libzlib.so", file_path="/tmp/libzlib.so"),
            ], rebuild_fts=True)
            db.close()

            tr = TracePlugin().trace_target(ws.root, "System.loadLibrary")
            self.assertIn("libzlib.so", tr["correlated_libs"])
            nat_vals = [x["value"] for x in tr["layers"]["native_and_jni"]]
            self.assertIn("lib/arm64-v8a/libzlib.so", nat_vals)

    def test_sarif_priority_prevents_sec_drop_and_uses_posix_uris(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = WorkspaceState(root=Path(td), target_input="big.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.save()
            db = FindingsDB(ws.root / "10_Analysis" / "findings.db")
            bulk_refs = [
                FindingItem("REF-001", "Code Intelligence", "Sensitive APIs", "0001", "java", "Reflection", f"Class.forName(c{i})", file_path=rf"{td}\src\C{i}.java", line_no=i + 1)
                for i in range(2600)
            ]
            bulk_refs.append(FindingItem("SEC-001", "Security Indicators", "Manifest", "0001", "manifest", "Flags", "debuggable=true"))
            bulk_refs.append(FindingItem("SIG-006", "Signing & Integrity", "Certificates", "0001", "apk_zip", "Debug/TestKey", "true"))
            db.insert_findings(bulk_refs, rebuild_fts=True)

            sarif_p = generate_sarif_report(ws, db, ws.report_dir / "ANALYSIS_REPORT.sarif")
            db.close()
            doc = json.loads(sarif_p.read_text(encoding="utf-8"))
            rids = {r["ruleId"] for r in doc["runs"][0]["results"]}
            self.assertIn("SEC-001", rids)
            self.assertIn("SIG-006", rids)
            for res in doc["runs"][0]["results"]:
                uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                self.assertNotIn("\\", uri)

    def test_html_table_column_alignment_unpack_map_escaping_and_all_locales(self) -> None:
        en = load_locale("en")
        for code in available_locales():
            loc = load_locale(code)
            self.assertTrue(set(en["ui"].keys()).issubset(set(loc["ui"].keys())), f"Missing UI keys in {code}")
            self.assertTrue(set(en["md"].keys()).issubset(set(loc["md"].keys())), f"Missing MD keys in {code}")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = WorkspaceState(root=root, target_input="m.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.upsert_unit(ArtifactUnit(unit_id="0001", role="MAIN", name="m", depth=0, sha256="abc", source_path="m.apk"))
            ws.record_error("decompile", "m", "line1 | pipe\nline2", exit_code=1)
            ws.save()
            maps = generate_unpack_maps(ws)
            md_map = maps["md"].read_text(encoding="utf-8")
            self.assertIn("line1 \\| pipe line2", md_map)

            db = FindingsDB(root / "10_Analysis" / "findings.db")
            db.insert_findings([
                FindingItem("APP-001", "Application Identity", "Core", "0001", "manifest", "Pkg", "com.m"),
                FindingItem("CUSTOM-001", "Custom Rules", "Pack", "0001", "java", "Hit", "SecretToken"),
            ], rebuild_fts=True)
            db.close()

            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            rpt = ReportPlugin().execute(ctx, formats=["html"], lang="fr")
            html_txt = Path(rpt["files"]["html"]).read_text(encoding="utf-8")
            self.assertIn("fallbackCopy", html_txt)
            self.assertIn("if (COLS[3].on) ths +=", html_txt)
            self.assertIn("Rapport d'Analyse Statique DexSect", html_txt)

            # Verify DiffPlugin also tracks CUSTOM-* changes
            r2 = Path(td) / "ws2"
            ws2 = WorkspaceState(root=r2, target_input="m2.apk", input_kind="SINGLE_APK")
            ws2.init_dirs()
            ws2.save()
            db2 = FindingsDB(r2 / "10_Analysis" / "findings.db")
            db2.insert_findings([FindingItem("CUSTOM-001", "Custom Rules", "Pack", "0001", "java", "Hit", "NewToken")], rebuild_fts=True)
            db2.close()
            d = DiffPlugin().compare(root, r2)
            added_sec = [x["catalog_id"] for x in d["sections"]["security"]["added"]]
            self.assertIn("CUSTOM-001", added_sec)


if __name__ == "__main__":
    unittest.main()
