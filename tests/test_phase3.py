import json
import tempfile
import unittest
from pathlib import Path

from dexsect import __version__
from dexsect.core.config import RunConfig
from dexsect.core.context import ArtifactUnit, PipelineContext, WorkspaceState
from dexsect.core.ui import TerminalDashboard
from dexsect.plugins.diff import DiffPlugin, format_diff_output
from dexsect.plugins.inspect import InspectPlugin
from dexsect.plugins.trace import TracePlugin, format_trace_output
from dexsect.storage.findings_db import FindingsDB


class TestPhase3Features(unittest.TestCase):
    def _make_ws(self, root: Path, ver: str, perm_extra: str, java_code: str, act_extra: str = "") -> Path:
        dec = root / "01_Main_APK" / "decoded"
        jdir = root / "04_Java_Src" / "01_Main_APK" / "sources" / "com" / "demo"
        dec.mkdir(parents=True, exist_ok=True)
        jdir.mkdir(parents=True, exist_ok=True)
        (dec / "AndroidManifest.xml").write_text(
            f'<?xml version="1.0"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            f'package="com.demo" android:versionName="{ver}">'
            f'<uses-permission android:name="android.permission.INTERNET"/>{perm_extra}'
            f'<application><activity android:name="com.demo.MainActivity" android:exported="true"/>{act_extra}</application></manifest>',
            encoding="utf-8",
        )
        (jdir / "MainActivity.java").write_text(java_code, encoding="utf-8")

        ws = WorkspaceState(root=root, target_input=f"demo_{ver}.apk", input_kind="SINGLE_APK")
        ws.init_dirs()
        ws.upsert_unit(ArtifactUnit(
            unit_id="0001", role="MAIN", name="demo", depth=0, sha256=ver,
            source_path="demo.apk", decode_dir=str(dec),
            manifest_xml=str(dec / "AndroidManifest.xml"), java_dir=str(root / "04_Java_Src" / "01_Main_APK"),
        ))
        ws.save()
        return root

    def test_diff_trace_and_custom_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            rules_file = base / "my_rules.json"
            rules_file.write_text(json.dumps({
                "pack_name": "Auth Audit",
                "rules": [{
                    "id": "CUSTOM-001",
                    "title": "Bearer Auth Header",
                    "layers": ["java"],
                    "regex": r"Bearer\s+[A-Za-z0-9._-]+",
                }],
            }), encoding="utf-8")

            ws1 = self._make_ws(
                base / "v1", "1.0", "",
                'package com.demo;\nclass MainActivity { String u = "https://v1.example.com"; }',
            )
            ws2 = self._make_ws(
                base / "v2", "2.0",
                '<uses-permission android:name="android.permission.CAMERA"/>',
                'package com.demo;\nclass MainActivity {\n'
                '  static { System.loadLibrary("core"); }\n'
                '  String auth = "Bearer tok_12345";\n'
                '  String u = "https://v2.example.com";\n'
                '  native void syncData();\n}',
                act_extra='<activity android:name="com.demo.SecretActivity" android:exported="true"/>',
            )

            for ws_p in (ws1, ws2):
                st = WorkspaceState(root=ws_p)
                st.load()
                ctx = PipelineContext(RunConfig(target_path=ws_p, output_dir=ws_p, quiet=True), st, TerminalDashboard(__version__, quiet=True))
                InspectPlugin().execute(ctx, profile="standard", rule_paths=[rules_file])

            # 1. Verify Custom Rule hit in v2
            db2 = FindingsDB(ws2 / "10_Analysis" / "findings.db")
            custom_hits = db2.query_findings(catalog_ids=["CUSTOM-001"])
            self.assertEqual(len(custom_hits), 1)
            self.assertIn("Bearer tok_12345", custom_hits[0]["value"])
            db2.close()

            # 2. Verify DiffPlugin detects added CAMERA, SecretActivity, v2.0, v2.example.com
            diff_res = DiffPlugin().compare(ws1, ws2)
            self.assertGreater(diff_res["summary"]["total_added"], 0)
            added_perms = [x["value"] for x in diff_res["sections"]["permissions"]["added"]]
            self.assertIn("android.permission.CAMERA", added_perms)
            added_acts = [x["value"] for x in diff_res["sections"]["components"]["added"]]
            self.assertIn("com.demo.SecretActivity", added_acts)
            self.assertIn("CAMERA", format_diff_output(diff_res, "table"))

            # 3. Verify TracePlugin correlates MainActivity across Manifest, Java, native, and URLs
            tr_res = TracePlugin().trace_target(ws2, "MainActivity")
            self.assertGreater(tr_res["direct_hits"], 0)
            self.assertIn("libcore.so", tr_res["correlated_libs"])
            self.assertIn("https://v2.example.com", [x["value"] for x in tr_res["layers"]["network_and_configs"]])
            self.assertIn("NAT", format_trace_output(tr_res, "tree").upper())


if __name__ == "__main__":
    unittest.main()
