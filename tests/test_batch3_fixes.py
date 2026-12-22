import json
import tempfile
import unittest
from pathlib import Path

from dexsect import __version__
from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.ui import TerminalDashboard
from dexsect.inspectors.code_inspector import CodeInspector
from dexsect.inspectors.scanner_inspector import ScannerInspector
from dexsect.inspectors.text_scanner import classify_code_scope
from dexsect.plugins.inspect import InspectPlugin
from dexsect.storage.findings_db import FindingItem, FindingsDB


class TestBatch3InspectorsAndStorage(unittest.TestCase):
    def test_findings_db_unit_clear_readonly_and_fts_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_p = Path(td) / "findings.db"
            db = FindingsDB(db_p)
            db.insert_findings([
                FindingItem("ACT-001", "Components", "Activities", "0001", "manifest", "Act", "com.a.MainActivity"),
                FindingItem("ACT-001", "Components", "Activities", "0002", "manifest", "Act", "com.a.SplitActivity"),
                FindingItem("APP-020", "Application Identity", "Build", "0001", "apk_zip", "BuildMeta", "1.0"),
                FindingItem("APP-020", "Application Identity", "Application", "0001", "manifest", "MetaData", "val"),
            ], rebuild_fts=True)

            # Prefix search in FTS5
            self.assertEqual(len(db.query_findings(text_query="MainAct")), 1)

            # Unit + layer scoped clear keeps unit 0002 and manifest layer untouched
            db.clear_inspectors_catalog_ids(["APP-020"], unit_id="0001", layers=["apk_zip"])
            self.assertEqual(len(db.query_findings(catalog_ids=["APP-020"])), 1)
            db.clear_inspectors_catalog_ids(["ACT-001"], unit_id="0001", layers=["manifest"])
            u2 = db.query_findings(catalog_ids=["ACT-001"], unit_ids=["0002"])
            self.assertEqual(len(u2), 1)
            self.assertEqual(db.counts_by_scope().get("app"), 2)
            db.close()

            ro_db = FindingsDB(db_p, read_only=True)
            self.assertEqual(len(ro_db.query_findings(catalog_ids=["ACT-001"])), 1)
            ro_db.close()

    def test_wildcard_inspector_selection_and_scope_shorthand(self) -> None:
        self.assertTrue(ScannerInspector().is_selected({"url-*"}, set()))
        self.assertFalse(ScannerInspector().is_selected({"act-*"}, set()))
        self.assertTrue(CodeInspector().is_selected({"cod-gap-*"}, set()))
        self.assertEqual(classify_code_scope(".MainActivity", "com.demo"), "app")
        self.assertEqual(classify_code_scope("de.robv.android.xposed.XposedBridge", "com.demo"), "third_party")

    def test_manifest_resources_code_smali_and_rules_content_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            dec = root / "01_Main_APK" / "decoded"
            jdir = root / "04_Java_Src" / "01_Main_APK" / "sources" / "com" / "demo"
            (dec / "res" / "values").mkdir(parents=True)
            (dec / "res" / "xml").mkdir(parents=True)
            (dec / "smali" / "com" / "demo").mkdir(parents=True)
            jdir.mkdir(parents=True)

            (dec / "AndroidManifest.xml").write_text(
                '<?xml version="1.0"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo">'
                '<application>'
                '<activity android:name=".MainActivity" android:exported="true"/>'
                '<receiver android:name=".MyReceiver" android:permission="com.demo.PERM"/>'
                '<provider android:name=".MyFP" android:authorities="com.demo.fp" android:exported="false">'
                '<meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/fp"/>'
                '</provider>'
                '</application></manifest>',
                encoding="utf-8",
            )
            (dec / "res" / "xml" / "fp.xml").write_text(
                '<paths><external-path name="ext" path="."/></paths>', encoding="utf-8"
            )
            (dec / "res" / "xml" / "cfg.xml").write_text(
                '<cfg perm="android.permission.CAMERA"/>', encoding="utf-8"
            )
            (dec / "res" / "values" / "arrays.xml").write_text(
                '<resources><string-array name="servers"><item>alpha</item><item>beta</item></string-array></resources>',
                encoding="utf-8",
            )
            imports_90 = "\n".join(f"import java.util.List; // {i}" for i in range(90))
            (jdir / "MainActivity.java").write_text(
                f"package com.demo;\n{imports_90}\n"
                "/* JADX WARN: Code restructure failed */\n"
                "public class MainActivity { int x = 27042; }\n",
                encoding="utf-8",
            )
            (dec / "smali" / "com" / "demo" / "MainActivity.smali").write_text(
                '.class public Lcom/demo/MainActivity;\n'
                'const-string v0, "AES/ECB/NoPadding"\n'
                'invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;\n',
                encoding="utf-8",
            )
            (dec / "smali" / "com" / "demo" / "Hidden$Inner.smali").write_text(
                '.class public Lcom/demo/Hidden$Inner;\n'
                'const-string v1, "frida-gadget"\n',
                encoding="utf-8",
            )

            ws = WorkspaceState(root=root, target_input="demo.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.upsert_unit(ArtifactUnit(
                unit_id="0001", role="MAIN", name="demo", depth=0, sha256="hash1",
                source_path="demo.apk", decode_dir=str(dec),
                manifest_xml=str(dec / "AndroidManifest.xml"),
                java_dir=str(root / "04_Java_Src" / "01_Main_APK"),
            ))
            ws.save()

            rule_file = Path(td) / "custom_pack.json"
            rule_file.write_text(json.dumps({
                "pack_name": "P",
                "rules": [{"id": "CUSTOM-T1", "title": "Frida", "layers": ["smali"], "regex": "frida-gadget"}],
            }), encoding="utf-8")

            from dexsect.inspectors.custom_rules_inspector import resolve_rule_tokens
            rules_list = resolve_rule_tokens(["builtin", str(rule_file)])

            ctx = PipelineContext(RunConfig(target_path=root, output_dir=root, quiet=True), ws, TerminalDashboard(__version__, quiet=True))
            res1 = InspectPlugin().execute(ctx, profile="standard", rule_paths=rules_list, deterministic=True)

            # Mutating rule content changes analysis_hash even when rule count is unchanged
            rule_file.write_text(json.dumps({
                "pack_name": "P",
                "rules": [{"id": "CUSTOM-T1", "title": "Frida", "layers": ["smali"], "regex": "frida-agent"}],
            }), encoding="utf-8")
            res2 = InspectPlugin().execute(ctx, profile="standard", rule_paths=rules_list, deterministic=True)
            self.assertNotEqual(res1["analysis_hash"], res2["analysis_hash"])

            db = FindingsDB(root / "10_Analysis" / "findings.db")
            acts = db.query_findings(catalog_ids=["ACT-005"], scopes=["app"])
            self.assertTrue(any(r["value"] == "com.demo.MainActivity" for r in acts))
            self.assertTrue(len(db.query_findings(catalog_ids=["REC-005"])) >= 1)
            self.assertTrue(len(db.query_findings(catalog_ids=["SEC-007"])) >= 1)
            self.assertTrue(len(db.query_findings(catalog_ids=["PER-012"])) >= 1)
            self.assertTrue(any("servers" in r["title"] for r in db.query_findings(catalog_ids=["RES-002"])))
            self.assertTrue(len(db.query_findings(catalog_ids=["COD-001"])) >= 1)
            self.assertTrue(any("Hidden$Inner" in r["value"] for r in db.query_findings(catalog_ids=["COD-GAP-001"])))
            self.assertTrue(any(r["layer"] == "smali" and "Cipher" in r["value"] for r in db.query_findings(catalog_ids=["COD-GAP-002"])))
            self.assertTrue(any(r["layer"] == "smali" for r in db.query_findings(catalog_ids=["CUSTOM-CRYPTO-004"])))
            # Bare 27042 no longer creates false positive CUSTOM-ANTI-001
            anti = [r for r in db.query_findings(catalog_ids=["CUSTOM-ANTI-001"]) if "27042" in r["value"]]
            self.assertEqual(len(anti), 0)
            db.close()


if __name__ == "__main__":
    unittest.main()
