import json
import sqlite3
import sys
import tarfile
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from dexsect import __version__
from dexsect.cli import main as cli_main
from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.platform_utils import RunsRegistry
from dexsect.core.ui import TerminalDashboard
from dexsect.inspectors.code_inspector import CodeInspector
from dexsect.inspectors.signing_inspector import SigningInspector
from dexsect.plugins.inspect import InspectPlugin
from dexsect.plugins.report import ReportPlugin
from dexsect.storage.findings_db import FindingItem, FindingsDB


class TestPreReleaseReviewFixes(unittest.TestCase):
    def test_point2_runs_registry_msvcrt_windows_fallback(self) -> None:
        calls = []
        fake_msvcrt = types.SimpleNamespace(
            LK_LOCK=1,
            LK_UNLCK=0,
            locking=lambda _fd, mode, _nb: calls.append(mode),
        )
        with tempfile.TemporaryDirectory() as td:
            reg = RunsRegistry(index_file=Path(td) / "runs_index.json")
            with mock.patch.dict(sys.modules, {"fcntl": None, "msvcrt": fake_msvcrt}):
                with reg._file_lock():
                    pass
        self.assertEqual(calls, [1, 0])

    def test_point3_code_inspector_logs_long_line_skip_and_prefilter_still_scans(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            jdir = root / "04_Java_Src" / "01_Main_APK" / "sources" / "com" / "demo"
            jdir.mkdir(parents=True)
            long_decl = "public class Huge " + ("/*pad*/ " * 300) + '{ void f() { Cipher.getInstance("AES/GCM/NoPadding"); } }\n'
            self.assertGreater(len(long_decl), 2048)
            (jdir / "Huge.java").write_text("package com.demo;\n" + long_decl, encoding="utf-8")

            ws = WorkspaceState(root=root, target_input="long.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            u = ArtifactUnit(
                unit_id="0001", role="MAIN", name="long", depth=0, sha256="111",
                source_path="long.apk", java_dir=str(root / "04_Java_Src" / "01_Main_APK"),
            )
            ws.upsert_unit(u)
            ws.save()
            db = FindingsDB(root / "10_Analysis" / "findings.db")
            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            CodeInspector().run(ctx, db, [u], "standard")

            reasons = [e["reason_code"] for e in db.get_coverage_events()]
            self.assertIn("CODE_LINE_TOO_LONG_SKIP", reasons)
            # CODE_PREFILTER_RE still runs across the full >2048 line
            self.assertGreaterEqual(len(db.query_findings(catalog_ids=["SEC-005"])), 1)
            db.close()

    def test_point4_presence_only_visible_in_html_md_and_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = WorkspaceState(root=root, target_input="sig.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.upsert_unit(ArtifactUnit(unit_id="0001", role="MAIN", name="sig", depth=0, sha256="aaa", source_path="sig.apk"))
            ws.save()
            db = FindingsDB(root / "10_Analysis" / "findings.db")
            db.insert_findings([
                FindingItem("SIG-006", "Signing & Integrity", "Certificates", "0001", "apk_zip", "Debug/TestKey Match", "true"),
                FindingItem("SIG-007", "Signing & Integrity", "Integrity", "0001", "apk_zip", "Signature Schemes", "v1_jar=True, v2_v3_schemes=['v2'], verification=presence_only"),
            ], rebuild_fts=True)
            db.close()

            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            rpt = ReportPlugin().execute(ctx, formats=["all"], lang="en")
            self.assertIn("presence_only", Path(rpt["files"]["html"]).read_text(encoding="utf-8"))
            self.assertIn("presence_only", Path(rpt["files"]["md"]).read_text(encoding="utf-8"))
            sarif_doc = json.loads(Path(rpt["files"]["sarif"]).read_text(encoding="utf-8"))
            self.assertIn("presence_only", sarif_doc["runs"][0]["results"][0]["message"]["text"])
            self.assertTrue(hasattr(SigningInspector, "name"))

    def test_point5_verify_pack_detects_tampering_zip_and_targz(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws_dir = root / "01_com.pack_1.0-20261222"
            ws = WorkspaceState(root=ws_dir, target_input="p.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.save()

            clean_zip = root / "clean.zip"
            tampered_zip = root / "tampered.zip"
            extra_zip = root / "extra.zip"
            clean_tgz = root / "clean.tar.gz"
            tampered_tgz = root / "tampered.tar.gz"

            self.assertEqual(cli_main(["pack", str(ws_dir), "--minimal", "-o", str(clean_zip)]), 0)
            self.assertEqual(cli_main(["verify-pack", str(clean_zip)]), 0)

            with zipfile.ZipFile(clean_zip, "r") as src, zipfile.ZipFile(tampered_zip, "w") as dst:
                for zi in src.infolist():
                    data = src.read(zi)
                    if zi.filename.endswith("/workspace.json"):
                        data = data[:-1] + (b" " if data[-1:] != b" " else b"\n")
                    dst.writestr(zi, data)
            self.assertEqual(cli_main(["verify-pack", str(tampered_zip)]), 1)

            with zipfile.ZipFile(clean_zip, "r") as src, zipfile.ZipFile(extra_zip, "w") as dst:
                for zi in src.infolist():
                    dst.writestr(zi, src.read(zi))
                dst.writestr(f"{ws_dir.name}/injected.txt", b"evil")
            self.assertEqual(cli_main(["verify-pack", str(extra_zip)]), 1)

            self.assertEqual(cli_main(["pack", str(ws_dir), "--minimal", "--format", "tar.gz", "-o", str(clean_tgz)]), 0)
            self.assertEqual(cli_main(["verify-pack", str(clean_tgz)]), 0)

            with tarfile.open(clean_tgz, "r:gz") as src, tarfile.open(tampered_tgz, "w:gz") as dst:
                import io
                for ti in src.getmembers():
                    fh = src.extractfile(ti)
                    data = fh.read() if fh else b""
                    if ti.name.endswith("/workspace.json"):
                        data = data + b" "
                        ti.size = len(data)
                    dst.addfile(ti, io.BytesIO(data) if fh else None)
            self.assertEqual(cli_main(["verify-pack", str(tampered_tgz)]), 1)

    def test_point6_filtered_inspect_records_partial_scope_and_filters_cov(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dec = root / "01_Main_APK" / "decoded"
            dec.mkdir(parents=True)
            (dec / "AndroidManifest.xml").write_text(
                '<?xml version="1.0"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.flt">'
                '<application><activity android:name=".Main" android:exported="true"/></application></manifest>',
                encoding="utf-8",
            )
            ws = WorkspaceState(root=root, target_input="f.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.upsert_unit(ArtifactUnit(
                unit_id="0001", role="MAIN", name="f", depth=0, sha256="fff",
                source_path="f.apk", decode_dir=str(dec), manifest_xml=str(dec / "AndroidManifest.xml"),
            ))
            ws.save()

            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            InspectPlugin().execute(ctx, profile="standard", only_filters={"act-005"})
            db = FindingsDB(root / "10_Analysis" / "findings.db")
            evs = db.get_coverage_events()
            self.assertTrue(any(e["reason_code"] == "PARTIAL_SCOPE_FILTER" for e in evs))
            # Verify proxy drops excluded THIRD_PARTY_RULE_CAP events
            from dexsect.plugins.inspect import _FilteredDBProxy
            db.clear_coverage_events()
            proxy = _FilteredDBProxy(db, "code", {"act-005"}, set())
            proxy.record_coverage_events([
                {"unit_id": "0001", "phase_or_inspector": "code", "reason_code": "THIRD_PARTY_RULE_CAP", "details": "INT-005", "mode": "standard"},
            ])
            self.assertEqual(len(db.get_coverage_events()), 0)
            db.close()

    def test_point7_v1_to_v2_populated_migration_rebuilds_fts_and_separates_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_p = Path(td) / "populated_v1.db"
            conn = sqlite3.connect(str(db_p))
            conn.execute(
                "CREATE TABLE findings (id INTEGER PRIMARY KEY AUTOINCREMENT, catalog_id TEXT NOT NULL, "
                "domain TEXT NOT NULL, subdomain TEXT, unit_id TEXT NOT NULL, layer TEXT, title TEXT, "
                "value TEXT NOT NULL, file_path TEXT, line_no INTEGER DEFAULT 0, class_name TEXT, "
                "method_name TEXT, extra_json TEXT DEFAULT '{}')"
            )
            conn.execute(
                "CREATE TABLE strings_index (id INTEGER PRIMARY KEY AUTOINCREMENT, unit_id TEXT NOT NULL, "
                "layer TEXT NOT NULL, file_path TEXT NOT NULL, line_no INTEGER DEFAULT 0, value TEXT NOT NULL)"
            )
            conn.executemany(
                "INSERT INTO findings (catalog_id, domain, unit_id, value) VALUES (?, ?, ?, ?)",
                [
                    ("APP-001", "Application Identity", "0001", "com.migrated.app"),
                    ("ACT-001", "Components", "0001", "com.migrated.MainActivity"),
                    ("URL-001", "Network & URLs", "0001", "https://migrated.example.org/api"),
                ],
            )
            conn.execute(
                "INSERT INTO strings_index (unit_id, layer, file_path, line_no, value) "
                "VALUES ('0001', 'java', 'A.java', 1, 'migrated_secret_token')"
            )
            conn.commit()
            conn.close()

            db = FindingsDB(db_p)
            self.assertEqual(db.schema_version, 2)
            self.assertTrue(db.has_findings_fts)
            self.assertTrue(db.has_strings_fts)
            self.assertEqual(len(db.query_findings()), 3)
            # Immediate FTS5 query works without running a separate rebuild_fts()
            self.assertEqual(len(db.query_findings(text_query="MainAct", use_fts=True)), 1)
            self.assertEqual(len(db.search_strings(text_query="migrated", use_fts=True)), 1)
            db.close()

            # Read-only DB with ONLY strings_fts (no findings_fts) separates flags properly
            only_str_p = Path(td) / "only_str_fts.db"
            c2 = sqlite3.connect(str(only_str_p))
            c2.execute("CREATE TABLE strings_index (id INTEGER PRIMARY KEY, unit_id TEXT, layer TEXT, file_path TEXT, line_no INT, value TEXT)")
            c2.execute("CREATE VIRTUAL TABLE strings_fts USING fts5(unit_id, layer, file_path, value, content='strings_index', content_rowid='id')")
            c2.commit()
            c2.close()
            ro2 = FindingsDB(only_str_p, read_only=True)
            self.assertFalse(ro2.has_findings_fts)
            self.assertTrue(ro2.has_strings_fts)
            self.assertTrue(ro2.has_fts5)
            ro2.close()

    def test_point8_mixed_symbols_no_false_negatives_and_explicit_fts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_p = Path(td) / "mixed.db"
            db = FindingsDB(db_p)
            db.insert_findings([
                FindingItem("ACT-001", "Components", "Activities", "0001", "manifest", "Act", "com.demo.ActionBar"),
                FindingItem("ACT-001", "Components", "Activities", "0001", "manifest", "Act", "com.demo.MainActivity"),
                FindingItem("SEC-005", "Security Indicators", "Crypto", "0001", "java", "Crypto", "KeyStore.getInstance"),
                FindingItem("CFG-004", "Configuration & IDs", "Candidates", "0001", "java", "Secret", "secretKey"),
                FindingItem("CFG-003", "Configuration & IDs", "Configs", "0001", "assets", "Cfg", "api_key=123"),
                FindingItem("COD-001", "Code Intelligence", "Java/Kotlin", "0001", "java", "class", "com.example.Outer$Inner"),
                FindingItem("NAT-001", "Native Libraries", "ELF", "0001", "native", "so", "libfoo_jni.so"),
                FindingItem("URL-001", "Network & URLs", "URLs", "0001", "java", "HTTPS", "https://api.example.com:8443/v1?x=1"),
                FindingItem("CUSTOM-CRYPTO-001", "Custom Rules", "Crypto", "0001", "java", "Weak", "AES/ECB/PKCS5Padding"),
            ], rebuild_fts=True)

            # Previously "Act" missed MainActivity because FTS5 matched ActionBar first!
            act_vals = [r["value"] for r in db.query_findings(text_query="Act")]
            self.assertEqual(set(act_vals), {"com.demo.ActionBar", "com.demo.MainActivity"})

            key_vals = [r["value"] for r in db.query_findings(text_query="key")]
            self.assertEqual(set(key_vals), {"KeyStore.getInstance", "secretKey", "api_key=123"})

            for pat in ("Outer$Inner", "libfoo_jni.so", "api.example.com:8443", "AES/ECB"):
                self.assertEqual(len(db.query_findings(text_query=pat)), 1, f"Missing match for {pat}")

            # Explicit FTS5 prefix mode still works cleanly
            fts_act = [r["value"] for r in db.query_findings(text_query="MainAct", use_fts=True)]
            self.assertEqual(fts_act, ["com.demo.MainActivity"])
            db.close()

            ws = WorkspaceState(root=Path(td), target_input="m.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.save()
            self.assertEqual(cli_main(["query", str(db_p), "--match", "MainAct", "--fts"]), 0)
            self.assertEqual(cli_main(["search", str(db_p), "ActionBar", "--fts"]), 0)


if __name__ == "__main__":
    unittest.main()
