import json
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.ui import TerminalDashboard
from dexsect.core.utils import extract_strings_chunked
from dexsect.inspectors.text_scanner import classify_code_scope
from dexsect.parsers.axml import decode_axml_bytes
from dexsect.phases.frameworks import _extract_sourcemaps
from dexsect.plugins.inspect import InspectPlugin, get_registered_inspectors
from dexsect.storage.findings_db import FindingsDB


class TestPhase2Upgrades(unittest.TestCase):
    def test_catalog_integrity_all_inspector_ids_exist_in_official_catalog(self) -> None:
        cat_file = Path(__file__).resolve().parent.parent / "src" / "dexsect" / "catalog" / "EXTRACTION_CATALOG.json"
        cat_data = json.loads(cat_file.read_text(encoding="utf-8"))
        official_ids = {item["id"] for item in cat_data["items"]}
        prefixes = {cid.split("-")[0] for cid in official_ids if "-" in cid}

        for ins in get_registered_inspectors():
            for cid in ins.catalog_ids:
                if cid.startswith("CUSTOM-"):
                    continue
                if cid.endswith("-*"):
                    self.assertIn(cid[:-2], prefixes, f"Unknown prefix {cid} in {ins.name}")
                else:
                    self.assertIn(cid, official_ids, f"Unknown Catalog ID {cid} in {ins.name}")

    def test_scope_classification_and_no_app_starvation(self) -> None:
        self.assertEqual(classify_code_scope("com.myapp.core.MainActivity", "com.myapp.core"), "app")
        self.assertEqual(classify_code_scope("com.applovin.sdk.AppLovinSdk", "com.myapp.core"), "third_party")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dec = root / "01_Main_APK" / "decoded"
            java_src = root / "04_Java_Src" / "01_Main_APK" / "sources"
            (dec).mkdir(parents=True)
            (java_src / "com" / "applovin").mkdir(parents=True)
            (java_src / "com" / "myapp").mkdir(parents=True)

            (dec / "AndroidManifest.xml").write_text('<manifest package="com.myapp"/>', encoding="utf-8")
            # 400 third-party Intent hits exceeding the 350 third_party cap
            sdk_lines = "\n".join(f'Intent i{k} = new Intent("com.ads.ACT_{k}");' for k in range(400))
            (java_src / "com" / "applovin" / "AdSdk.java").write_text(f"package com.applovin;\nclass AdSdk {{ void f() {{ {sdk_lines} }} }}", encoding="utf-8")
            # Primary app code comes alphabetically AFTER applovin/myapp? Let's test app code preservation!
            (java_src / "com" / "myapp" / "Core.java").write_text(
                'package com.myapp;\nclass Core { void go() { new Intent("com.myapp.SECRET_ACTION"); Cipher.getInstance(\n"AES/GCM/NoPadding"\n); } }',
                encoding="utf-8",
            )

            ws = WorkspaceState(root=root, target_input="demo.apk", input_kind="SINGLE_APK")
            ws.init_dirs()
            ws.upsert_unit(ArtifactUnit(
                unit_id="0001", role="MAIN", name="demo", depth=0, sha256="111",
                source_path="demo.apk", decode_dir=str(dec),
                manifest_xml=str(dec / "AndroidManifest.xml"), java_dir=str(root / "04_Java_Src" / "01_Main_APK"),
            ))
            ws.save()

            ctx = PipelineContext(cfg=RunConfig(target_path=root, output_dir=root, quiet=True), state=ws, ui=TerminalDashboard("3.1.0", quiet=True))
            InspectPlugin().execute(ctx, profile="standard")

            db = FindingsDB(root / "10_Analysis" / "findings.db")
            app_intents = db.query_findings(catalog_ids=["INT-005"], scopes=["app"])
            self.assertTrue(any("SECRET_ACTION" in r["value"] for r in app_intents))
            # Multi-line Cipher.getInstance("AES/GCM/NoPadding") captured!
            crypto_hits = db.query_findings(catalog_ids=["SEC-005"], scopes=["app"])
            self.assertTrue(any("AES/GCM/NoPadding" in r["value"] for r in crypto_hits))
            db.close()

    def test_utf16le_strings_and_sourcemaps_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_f = root / "wide.dll"
            bin_f.write_bytes(b"\x00\x00" + "https://wide-utf16.example.org/v1".encode("utf-16-le") + b"\x00\x00")
            strs = extract_strings_chunked(bin_f)
            self.assertIn("https://wide-utf16.example.org/v1", strs)

            web_dir = root / "www"
            web_dir.mkdir()
            (web_dir / "app.js.map").write_text(json.dumps({
                "version": 3,
                "sources": ["webpack:///src/App.tsx", "../../escape_attempt.js"],
                "sourcesContent": ["export const API = 'https://sourcemap.example.com';", "console.log(1);"],
            }), encoding="utf-8")
            out_dir = root / "fw_out"
            cnt = _extract_sourcemaps([web_dir], out_dir)
            self.assertEqual(cnt, 2)
            self.assertTrue((out_dir / "sourcemaps_src" / "src" / "App.tsx").is_file())
            self.assertFalse((root / "escape_attempt.js").exists())


if __name__ == "__main__":
    unittest.main()
