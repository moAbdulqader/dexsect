import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
import zipfile
from importlib.resources import files
from pathlib import Path
from unittest import mock

from dexsect import __version__
from dexsect.cli import main as cli_main
from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.ui import TerminalDashboard
from dexsect.inspectors.assets_db_inspector import AssetsDbInspector
from dexsect.parsers.cert import parse_cert_pure_python
from dexsect.storage.findings_db import FindingItem, FindingsDB


class TestV43Horizon0(unittest.TestCase):
    def test_version_and_packaged_templates(self) -> None:
        self.assertEqual(__version__, "4.3.0")
        tpl_root = files("dexsect.reporting").joinpath("templates")
        self.assertIn("<!DOCTYPE html>", tpl_root.joinpath("analysis_report.html").read_text(encoding="utf-8"))
        self.assertIn("<!DOCTYPE html>", tpl_root.joinpath("diff_report.html").read_text(encoding="utf-8"))

    def test_findings_db_schema_v2_migration_and_coverage_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_p = Path(td) / "legacy.db"
            conn = sqlite3.connect(str(db_p))
            conn.execute(
                "CREATE TABLE findings (id INTEGER PRIMARY KEY AUTOINCREMENT, catalog_id TEXT NOT NULL, "
                "domain TEXT NOT NULL, subdomain TEXT, unit_id TEXT NOT NULL, layer TEXT, title TEXT, "
                "value TEXT NOT NULL, file_path TEXT, line_no INTEGER DEFAULT 0, class_name TEXT, "
                "method_name TEXT, extra_json TEXT DEFAULT '{}')"
            )
            conn.execute(
                "INSERT INTO findings (catalog_id, domain, unit_id, value) VALUES ('APP-001', 'Application Identity', '0001', 'com.old')"
            )
            conn.commit()
            conn.close()

            db = FindingsDB(db_p)
            self.assertEqual(db.schema_version, 2)
            self.assertTrue(db.has_coverage_table)
            self.assertEqual(db.query_findings(catalog_ids=["APP-001"])[0]["value"], "com.old")
            db.record_coverage_events([{
                "unit_id": "0001", "phase_or_inspector": "code",
                "reason_code": "THIRD_PARTY_RULE_CAP", "cap_limit": 350,
                "actual_count": 410, "dropped_count": 60, "mode": "standard", "details": "INT-005",
            }])
            cov = db.coverage_summary()
            self.assertEqual(cov["total_events"], 1)
            self.assertEqual(cov["total_dropped"], 60)
            db.close()

            ro = FindingsDB(db_p, read_only=True)
            self.assertEqual(ro.schema_version, 2)
            self.assertEqual(len(ro.get_coverage_events()), 1)
            ro.close()

    def test_asset_hash_size_skip_logged_in_coverage_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            assets = root / "dec" / "assets"
            assets.mkdir(parents=True)
            big = assets / "model.bin"
            with big.open("wb") as fh:
                fh.seek(26 * 1024 * 1024)
                fh.write(b"\x00")
            ws = WorkspaceState(root=root, target_input="big.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            u = ArtifactUnit(unit_id="0001", role="MAIN", name="big", depth=0, sha256="aaa", source_path="big.apk", decode_dir=str(root / "dec"))
            ws.upsert_unit(u)
            ws.save()
            db = FindingsDB(root / "10_Analysis" / "findings.db")
            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            AssetsDbInspector().run(ctx, db, [u], "standard")
            self.assertTrue(any(e["reason_code"] == "ASSET_HASH_SIZE_SKIP" for e in db.get_coverage_events()))
            db.close()

    def test_cert_parser_public_api(self) -> None:
        rdn = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01T"
        val_ut = b"\x30\x1e\x17\x0d260101000000Z\x17\x0d360101000000Z"
        tbs_b = b"\xa0\x03\x02\x01\x02\x02\x01\x01\x30\x02\x05\x00" + rdn + val_ut + rdn
        tbs = b"\x30" + bytes([len(tbs_b)]) + tbs_b
        der = b"\x30" + bytes([len(tbs)]) + tbs
        parsed = parse_cert_pure_python(der)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["verification_status"], "presence_only")
        self.assertEqual(parsed["sha256"], ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest()))

    def test_lazy_discover_tools_pack_checksums_rm_and_gc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runs = root / "dexsect_runs"
            ws_dir = runs / "01_com.demo_1.0-20261221"
            ws = WorkspaceState(root=ws_dir, target_input="demo.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.save()
            (ws_dir / "01_Main_APK" / "decoded.partial_old").mkdir(parents=True)
            db = FindingsDB(ws_dir / "10_Analysis" / "findings.db")
            db.insert_findings([FindingItem("APP-001", "Application Identity", "Core", "0001", "manifest", "Pkg", "com.demo")], rebuild_fts=True)
            db.close()

            with mock.patch("dexsect.cli.discover_tools") as mock_dt:
                self.assertEqual(cli_main(["map", str(ws_dir), "-q"]), 0)
                self.assertEqual(cli_main(["report", str(ws_dir), "--format", "json", "-q"]), 0)
                self.assertEqual(cli_main(["inspect", str(ws_dir), "-q"]), 0)
                mock_dt.assert_not_called()

            # Verify InspectPlugin emits schema_version and coverage in summary JSON
            summary = json.loads((ws_dir / "10_Analysis" / "inspection_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["schema_version"], 2)
            self.assertIn("coverage", summary)

            # Pack checksums.sha256
            out_zip = root / "case.zip"
            self.assertEqual(cli_main(["pack", str(ws_dir), "--minimal", "-o", str(out_zip)]), 0)
            with zipfile.ZipFile(out_zip, "r") as zf:
                names = zf.namelist()
                cs_name = next(n for n in names if n.endswith("/checksums.sha256"))
                cs_txt = zf.read(cs_name).decode("utf-8").strip().splitlines()
                self.assertGreater(len(cs_txt), 0)
                digest, rel_arc = cs_txt[0].split("  ", 1)
                self.assertEqual(hashlib.sha256(zf.read(rel_arc)).hexdigest(), digest)

            # Test gc --partials and rm in isolated temp folder
            old_cwd = os.getcwd()
            iso_idx = root / "runs_index.json"
            from dexsect.core.platform_utils import RunsRegistry as _Reg
            with mock.patch("dexsect.cli.RunsRegistry", side_effect=lambda: _Reg(index_file=iso_idx)):
                os.chdir(root)
                try:
                    self.assertTrue((ws_dir / "01_Main_APK" / "decoded.partial_old").is_dir())
                    self.assertEqual(cli_main(["gc", "--partials"]), 0)
                    self.assertFalse((ws_dir / "01_Main_APK" / "decoded.partial_old").exists())
                    self.assertEqual(cli_main(["rm", str(ws_dir)]), 0)
                    self.assertFalse(ws_dir.exists())
                finally:
                    os.chdir(old_cwd)


if __name__ == "__main__":
    unittest.main()
