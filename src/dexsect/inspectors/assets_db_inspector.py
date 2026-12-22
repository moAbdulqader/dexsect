import json
import re
import sqlite3
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List

from ..core.context import ArtifactUnit, PipelineContext
from ..core.utils import compute_sha256
from ..storage.findings_db import FindingItem, FindingsDB
from .base import BaseInspector, InspectorResult


_VIRTUAL_TABLE_RE = re.compile(r"^\s*CREATE\s+VIRTUAL\s+TABLE\b", re.IGNORECASE)
_VIRTUAL_MODULE_RE = re.compile(r"\bUSING\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:\(|$)", re.IGNORECASE)
_VIRTUAL_SHADOW_SUFFIXES = {
    "fts5": ("_data", "_idx", "_content", "_docsize", "_config"),
    "fts4": ("_content", "_segments", "_segdir", "_docsize", "_stat"),
    "fts3": ("_content", "_segments", "_segdir", "_docsize", "_stat"),
    "rtree": ("_rowid", "_node", "_parent"),
    "rtree_i32": ("_rowid", "_node", "_parent"),
    "geopoly": ("_rowid", "_node", "_parent"),
    "spellfix1": ("_vocab",),
}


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
        if path.is_symlink():
            return "Unreadable"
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
    owned_layers = ["workspace", "assets"]

    def _inspect_sqlite(
        self, uid: str, db_file: Path, profile: str, findings: List[FindingItem]
    ) -> Dict[str, Any]:
        info: Dict[str, Any] = {"file": str(db_file), "tables": []}
        if db_file.is_symlink():
            return {"file": str(db_file), "error": "symlink skipped"}

        uri_base = db_file.resolve().as_uri()
        conn = None
        objects = []
        deadline = time.monotonic() + 3.0

        def _guard() -> int:
            return 1 if time.monotonic() > deadline else 0

        for qs in ("?mode=ro", "?mode=ro&immutable=1"):
            try:
                conn = sqlite3.connect(f"{uri_base}{qs}", uri=True, timeout=2.0)
                conn.set_progress_handler(_guard, 10000)
                cur = conn.cursor()
                raw_objects = cur.execute(
                    "SELECT type, name, sql FROM sqlite_master "
                    "WHERE name NOT LIKE 'sqlite_%' "
                    "ORDER BY type, name"
                ).fetchall()
                excluded_tables = set()
                for obj_type, obj_name, obj_sql in raw_objects:
                    if obj_type == "table" and obj_sql and _VIRTUAL_TABLE_RE.match(obj_sql):
                        vname = obj_name.lower()
                        excluded_tables.add(vname)
                        mod_m = _VIRTUAL_MODULE_RE.search(obj_sql)
                        if mod_m:
                            for sfx in _VIRTUAL_SHADOW_SUFFIXES.get(mod_m.group(1).lower(), ()):
                                excluded_tables.add(f"{vname}{sfx}")
                objects = [
                    row for row in raw_objects
                    if not (row[0] == "table" and row[1].lower() in excluded_tables)
                ]
                break
            except Exception as exc:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    conn = None
                if qs == "?mode=ro&immutable=1":
                    return {"file": str(db_file), "error": str(exc)}

        if conn is None:
            return {"file": str(db_file), "error": "unable to open sqlite database"}

        try:
            cur = conn.cursor()
            for obj_type, obj_name, obj_sql in objects:
                if obj_type == "table":
                    quoted = obj_name.replace('"', '""')
                    cols = [
                        {"name": r[1], "type": r[2], "pk": bool(r[5])}
                        for r in cur.execute(f'PRAGMA table_info("{quoted}")').fetchall()
                    ]
                    fks = [
                        {"table": r[2], "from": r[3], "to": r[4]}
                        for r in cur.execute(f'PRAGMA foreign_key_list("{quoted}")').fetchall()
                    ]
                    try:
                        row_cnt = cur.execute(f'SELECT COUNT(*) FROM "{quoted}"').fetchone()[0]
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
                            sample = cur.execute(f'SELECT * FROM "{quoted}" LIMIT 10').fetchall()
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
        except Exception as exc:
            info["error"] = str(exc)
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
        cov_events: List[Dict[str, Any]] = []
        summary: Dict[str, Any] = {}

        files_tsv = ctx.state.inv_dir / "files.tsv"
        if not files_tsv.is_symlink() and files_tsv.is_file():
            ext_counts: Counter = Counter()
            total_files = 0
            try:
                with files_tsv.open("r", encoding="utf-8", errors="replace") as f:
                    for idx, line in enumerate(f):
                        if idx == 0:
                            continue
                        parts = line.rstrip("\n").split("\t")
                        if len(parts) >= 4:
                            total_files += 1
                            ext_counts[parts[3]] += 1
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
                if root_dir.is_symlink() or not root_dir.is_dir():
                    continue
                for fpath in sorted(root_dir.rglob("*")):
                    if fpath.is_symlink() or not fpath.is_file():
                        continue
                    try:
                        sz = fpath.stat().st_size
                    except OSError:
                        continue
                    rel = fpath.relative_to(dec).as_posix()
                    ext = fpath.suffix.lower()
                    magic = _detect_magic(fpath)
                    cached_hash = ""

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
                        cached_hash = compute_sha256(fpath)
                        findings.append(FindingItem(
                            catalog_id="DB-001", domain="Databases", subdomain="Discovery",
                            unit_id=unit.unit_id, layer="assets", title=f"{magic} DB",
                            value=f"{rel} (size={sz}, sha256={cached_hash[:12]})",
                            file_path=str(fpath), extra={"sha256": cached_hash, "size": sz, "magic": magic},
                        ))
                        if magic == "SQLite 3" and profile in ("standard", "deep"):
                            sqlite_dbs.append(self._inspect_sqlite(unit.unit_id, fpath, profile, findings))

                    if profile in ("standard", "deep") and sz > 25 * 1024 * 1024:
                        cov_events.append({
                            "unit_id": unit.unit_id, "phase_or_inspector": self.name,
                            "reason_code": "ASSET_HASH_SIZE_SKIP", "cap_limit": 25 * 1024 * 1024,
                            "actual_count": sz, "dropped_count": 1, "mode": profile, "details": rel,
                        })
                    elif profile in ("standard", "deep") and sz <= 25 * 1024 * 1024:
                        fhash = cached_hash or compute_sha256(fpath)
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

        if cov_events and hasattr(db, "record_coverage_events"):
            db.record_coverage_events(cov_events)
        inserted = db.insert_findings(findings)
        return InspectorResult(
            name=self.name,
            status="COMPLETED",
            duration_sec=round(time.time() - t0, 3),
            findings_count=inserted,
            summary=summary,
        )
