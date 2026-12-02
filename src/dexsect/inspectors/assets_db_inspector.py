import json
import os
import sqlite3
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List

from ..core.context import ArtifactUnit, PipelineContext
from ..core.utils import compute_sha256
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult


MAGIC_SIGS = [
    (b"SQLite format 3\x00", "SQLite 3"),
    (b"PK\x03\x04", "ZIP/APK/JAR"),
    (b"dex\n", "Android DEX"),
    (b"\x7fELF", "ELF Binary"),
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"\xff\xd8\xff", "JPEG Image"),
    (b"RIFF", "RIFF/WEBP/WAV"),
    (b"%PDF-", "PDF Document"),
    (b"\x1f\x8b", "GZIP Archive"),
    (b"-----BEGIN ", "PEM Certificate/Key"),
]


def _detect_magic(path: Path) -> str:
    try:
        with path.open("rb") as f:
            hdr = f.read(32)
        for sig, label in MAGIC_SIGS:
            if hdr.startswith(sig):
                return label
        return "Unknown/Data"
    except OSError:
        return "Unreadable"


class AssetsDbInspector(BaseInspector):
    name = "assets_db"
    description = "Inventory assets/binaries/hashes and inspect embedded SQLite databases"
    domains = ["Assets & Files", "Databases"]
    catalog_ids = ["AST-001", "AST-002", "AST-003", "AST-004", "AST-005", "DB-001", "DB-002", "DB-003"]

    def _inspect_sqlite(
        self, uid: str, db_file: Path, profile: str, findings: List[FindingItem]
    ) -> Dict[str, Any]:
        info: Dict[str, Any] = {"file": str(db_file), "tables": []}
        try:
            conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
            cur = conn.cursor()
            objects = cur.execute(
                "SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
            ).fetchall()
        except Exception as exc:
            return {"file": str(db_file), "error": str(exc)}

        try:
            for obj_type, obj_name, obj_sql in objects:
                if obj_type == "table":
                    cols = [
                        {"name": r[1], "type": r[2], "pk": bool(r[5])}
                        for r in cur.execute(f'PRAGMA table_info("{obj_name.replace(chr(34), chr(34)*2)}")').fetchall()
                    ]
                    fks = [
                        {"table": r[2], "from": r[3], "to": r[4]}
                        for r in cur.execute(f'PRAGMA foreign_key_list("{obj_name.replace(chr(34), chr(34)*2)}")').fetchall()
                    ]
                    try:
                        row_cnt = cur.execute(f'SELECT COUNT(*) FROM "{obj_name.replace(chr(34), chr(34)*2)}"').fetchone()[0]
                    except Exception:
                        row_cnt = -1

                    t_meta = {"name": obj_name, "rows": row_cnt, "columns": cols, "foreign_keys": fks}
                    info["tables"].append(t_meta)

                    findings.append(FindingItem(
                        catalog_id="DB-002", domain="Databases", subdomain="SQLite",
                        unit_id=uid, layer="assets", title=f"Table: {obj_name}",
                        value=f"rows={row_cnt}, cols={[c['name'] for c in cols]}",
                        file_path=str(db_file), extra={"schema": obj_sql or "", **t_meta},
                    ))

                    if profile == "deep" and row_cnt > 0:
                        try:
                            sample = cur.execute(f'SELECT * FROM "{obj_name.replace(chr(34), chr(34)*2)}" LIMIT 10').fetchall()
                            findings.append(FindingItem(
                                catalog_id="DB-003", domain="Databases", subdomain="SQLite",
                                unit_id=uid, layer="assets", title=f"Sample Rows: {obj_name}",
                                value=json.dumps(sample, default=str, ensure_ascii=False)[:2000],
                                file_path=str(db_file),
                            ))
                        except Exception:
                            pass
                elif obj_type in ("index", "view", "trigger"):
                    findings.append(FindingItem(
                        catalog_id="DB-002", domain="Databases", subdomain="SQLite",
                        unit_id=uid, layer="assets", title=f"{obj_type.title()}: {obj_name}",
                        value=obj_sql or obj_name, file_path=str(db_file),
                    ))
        finally:
            conn.close()
        return info

    def run(
        self,
        ctx: PipelineContext,
        db: FindingsDB,
        units: List[ArtifactUnit],
        profile: str,
    ) -> InspectorResult:
        t0 = time.time()
        findings: List[FindingItem] = []
        summary: Dict[str, Any] = {}

        # AST-001: Summary from Stage 1 files.tsv if present
        files_tsv = ctx.state.inv_dir / "files.tsv"
        if files_tsv.is_file():
            ext_counts: Counter = Counter()
            ext_bytes: Counter = Counter()
            total_files = 0
            try:
                with files_tsv.open("r", encoding="utf-8", errors="replace") as f:
                    for idx, line in enumerate(f):
                        if idx == 0:
                            continue
                        parts = line.rstrip("\n").split("\t")
                        if len(parts) >= 4:
                            total_files += 1
                            sz = int(parts[2]) if parts[2].isdigit() else 0
                            ext = parts[3]
                            ext_counts[ext] += 1
                            ext_bytes[ext] += sz
                findings.append(FindingItem(
                    catalog_id="AST-001", domain="Assets & Files", subdomain="Inventory",
                    unit_id="0000", layer="workspace", title="Workspace File Summary",
                    value=f"total_files={total_files}, top_exts={dict(ext_counts.most_common(12))}",
                    file_path=str(files_tsv), extra={"top_extensions": dict(ext_counts.most_common(25))},
                ))
            except OSError:
                pass

        for unit in units:
            dec = Path(unit.decode_dir) if unit.decode_dir else None
            if not dec or not dec.is_dir():
                continue

            hash_map: Dict[str, List[str]] = defaultdict(list)
            cats: Dict[str, List[str]] = defaultdict(list)
            sqlite_dbs: List[Dict[str, Any]] = []

            for sub_name in ("assets", "res/raw", "unknown"):
                root_dir = dec / sub_name
                if not root_dir.is_dir():
                    continue
                for fpath in sorted(root_dir.rglob("*")):
                    if not fpath.is_file():
                        continue
                    rel = fpath.relative_to(dec).as_posix()
                    ext = fpath.suffix.lower()
                    sz = fpath.stat().st_size
                    magic = _detect_magic(fpath)

                    if ext in (".json", ".xml", ".html", ".htm", ".js", ".css"):
                        cats["web_and_config"].append(rel)
                    elif ext in (".pem", ".crt", ".cer", ".der", ".bks", ".p12", ".pfx", ".jks") or magic == "PEM Certificate/Key":
                        cats["certificates_keystores"].append(rel)
                    elif ext in (".tflite", ".onnx", ".pt", ".pb"):
                        findings.append(FindingItem(
                            catalog_id="AST-005", domain="Assets & Files", subdomain="Special",
                            unit_id=unit.unit_id, layer="assets", title="ML Model",
                            value=rel, file_path=str(fpath), extra={"size": sz, "magic": magic},
                        ))
                    elif ext in (".dex", ".jar", ".apk", ".zip") or magic in ("Android DEX", "ZIP/APK/JAR"):
                        findings.append(FindingItem(
                            catalog_id="AST-005", domain="Assets & Files", subdomain="Special",
                            unit_id=unit.unit_id, layer="assets", title=f"Embedded {magic}",
                            value=rel, file_path=str(fpath), extra={"size": sz, "magic": magic},
                        ))

                    if magic == "SQLite 3" or ext in (".db", ".sqlite", ".sqlite3", ".realm"):
                        fhash = compute_sha256(fpath)
                        findings.append(FindingItem(
                            catalog_id="DB-001", domain="Databases", subdomain="Discovery",
                            unit_id=unit.unit_id, layer="assets", title=f"{magic} DB",
                            value=f"{rel} (size={sz}, sha256={fhash[:12]})",
                            file_path=str(fpath), extra={"sha256": fhash, "size": sz, "magic": magic},
                        ))
                        if magic == "SQLite 3" and profile in ("standard", "deep"):
                            sqlite_dbs.append(self._inspect_sqlite(unit.unit_id, fpath, profile, findings))

                    if profile in ("standard", "deep") and sz <= 25 * 1024 * 1024:
                        fhash = compute_sha256(fpath)
                        hash_map[fhash].append(rel)
                        if profile == "deep" or magic != "Unknown/Data":
                            findings.append(FindingItem(
                                catalog_id="AST-002", domain="Assets & Files", subdomain="Signatures",
                                unit_id=unit.unit_id, layer="assets", title=magic,
                                value=f"{rel} | sha256={fhash[:16]} | size={sz}",
                                file_path=str(fpath), extra={"sha256": fhash, "size": sz, "magic": magic},
                            ))

            for cat_k, items in cats.items():
                findings.append(FindingItem(
                    catalog_id="AST-004", domain="Assets & Files", subdomain="Categories",
                    unit_id=unit.unit_id, layer="assets", title=cat_k,
                    value=f"{len(items)} files: {', '.join(items[:15])}",
                    extra={"count": len(items), "sample": items[:50]},
                ))

            for fhash, rels in hash_map.items():
                if len(rels) > 1:
                    findings.append(FindingItem(
                        catalog_id="AST-003", domain="Assets & Files", subdomain="Deduplication",
                        unit_id=unit.unit_id, layer="assets", title=f"Duplicate Asset ({len(rels)}x)",
                        value=f"{fhash[:16]} -> {', '.join(rels[:6])}",
                        extra={"sha256": fhash, "paths": rels},
                    ))

            summary[unit.unit_id] = {
                "sqlite_dbs": len(sqlite_dbs),
                "categories": {k: len(v) for k, v in cats.items()},
                "duplicate_groups": sum(1 for v in hash_map.values() if len(v) > 1),
            }

        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary=summary,
        )
