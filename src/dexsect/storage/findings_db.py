import csv
import hashlib
import io
import json
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from ..core.utils import sanitize_csv_cell


CTRL_BYTES_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]")
FTS_CLEAN_TOKEN_RE = re.compile(r"^[A-Za-z0-9]{3,}$")


def _clean_db_text(val: Any) -> str:
    if val is None:
        return ""
    return CTRL_BYTES_RE.sub("", str(val))


def _escape_like(q: str) -> str:
    return q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


_CATALOG_REL_CACHE: Optional[Dict[str, str]] = None


def _get_catalog_reliability(cid: str) -> str:
    global _CATALOG_REL_CACHE
    if _CATALOG_REL_CACHE is None:
        _CATALOG_REL_CACHE = {}
        cat_p = Path(__file__).resolve().parent.parent / "catalog" / "EXTRACTION_CATALOG.json"
        if cat_p.is_file():
            try:
                data = json.loads(cat_p.read_text(encoding="utf-8"))
                _CATALOG_REL_CACHE = {
                    it["id"]: it.get("reliability", "high")
                    for it in data.get("items", [])
                }
            except Exception:
                _CATALOG_REL_CACHE = {}
    if cid.startswith("CUSTOM-"):
        return "medium"
    return _CATALOG_REL_CACHE.get(cid, "high")


@dataclass
class FindingItem:
    catalog_id: str
    domain: str
    subdomain: str
    unit_id: str
    layer: str
    title: str
    value: str
    file_path: str = ""
    line_no: int = 0
    class_name: str = ""
    method_name: str = ""
    scope: str = "app"
    confidence: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)


class FindingsDB:
    SCHEMA_VERSION = 2

    def __init__(self, db_path: Path, read_only: bool = False) -> None:
        self.db_path = db_path
        self.read_only = read_only
        self.schema_version = 0
        self.has_fts5 = False
        self.has_findings_fts = False
        self.has_strings_fts = False
        self.has_coverage_table = False
        if read_only:
            if not db_path.is_file():
                raise FileNotFoundError(f"Findings database not found: {db_path}")
            uri_base = db_path.resolve().as_uri()
            try:
                self.conn = sqlite3.connect(f"{uri_base}?mode=ro", uri=True)
                self.conn.row_factory = sqlite3.Row
                self._probe_fts_readonly()
            except sqlite3.OperationalError:
                self.conn = sqlite3.connect(f"{uri_base}?mode=ro&immutable=1", uri=True)
                self.conn.row_factory = sqlite3.Row
                self._probe_fts_readonly()
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(str(self.db_path))
            self.conn.row_factory = sqlite3.Row
            self._init_schema()

    def _probe_fts_readonly(self) -> None:
        try:
            uv = self.conn.execute("PRAGMA user_version;").fetchone()
            self.schema_version = int(uv[0]) if uv else 0
            names = {
                r[0] for r in self.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "AND name IN ('findings_fts', 'strings_fts', 'coverage_events')"
                ).fetchall()
            }
            self.has_findings_fts = "findings_fts" in names
            self.has_strings_fts = "strings_fts" in names
            self.has_coverage_table = "coverage_events" in names
            self.has_fts5 = self.has_findings_fts or self.has_strings_fts
        except sqlite3.Error:
            self.has_findings_fts = False
            self.has_strings_fts = False
            self.has_coverage_table = False
            self.has_fts5 = False

    def _init_schema(self) -> None:
        cur = self.conn.cursor()
        try:
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
        except sqlite3.OperationalError:
            pass
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                catalog_id TEXT NOT NULL,
                domain TEXT NOT NULL,
                subdomain TEXT,
                unit_id TEXT NOT NULL,
                layer TEXT,
                title TEXT,
                value TEXT NOT NULL,
                file_path TEXT,
                line_no INTEGER DEFAULT 0,
                class_name TEXT,
                method_name TEXT,
                scope TEXT DEFAULT 'app',
                confidence TEXT DEFAULT 'high',
                extra_json TEXT DEFAULT '{}'
            );
            """
        )
        cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_cid ON findings(catalog_id);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_dom ON findings(domain);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_unit ON findings(unit_id);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_layer ON findings(layer);")

        cols_info = {r[1] for r in cur.execute("PRAGMA table_info(findings);").fetchall()}
        if "scope" not in cols_info:
            cur.execute("ALTER TABLE findings ADD COLUMN scope TEXT DEFAULT 'app';")
        if "confidence" not in cols_info:
            cur.execute("ALTER TABLE findings ADD COLUMN confidence TEXT DEFAULT 'high';")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_scope ON findings(scope);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_conf ON findings(confidence);")

        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS strings_index (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                unit_id TEXT NOT NULL,
                layer TEXT NOT NULL,
                file_path TEXT NOT NULL,
                line_no INTEGER DEFAULT 0,
                value TEXT NOT NULL
            );
            """
        )
        cur.execute("CREATE INDEX IF NOT EXISTS idx_strings_unit ON strings_index(unit_id);")
        try:
            cur.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS findings_fts USING fts5(
                    catalog_id, domain, title, value, file_path, class_name, extra_json,
                    content='findings', content_rowid='id'
                );
                """
            )
            self.has_findings_fts = True
        except sqlite3.OperationalError:
            self.has_findings_fts = False

        try:
            cur.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS strings_fts USING fts5(
                    unit_id, layer, file_path, value,
                    content='strings_index', content_rowid='id'
                );
                """
            )
            self.has_strings_fts = True
        except sqlite3.OperationalError:
            self.has_strings_fts = False

        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS coverage_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                unit_id TEXT NOT NULL,
                phase_or_inspector TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                cap_limit INTEGER DEFAULT 0,
                actual_count INTEGER DEFAULT 0,
                dropped_count INTEGER DEFAULT 0,
                mode TEXT DEFAULT '',
                details TEXT DEFAULT ''
            );
            """
        )
        cur.execute("CREATE INDEX IF NOT EXISTS idx_cov_unit ON coverage_events(unit_id);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_cov_reason ON coverage_events(reason_code);")
        self.has_coverage_table = True

        uv_row = cur.execute("PRAGMA user_version;").fetchone()
        prev_uv = int(uv_row[0]) if uv_row else 0
        if prev_uv < self.SCHEMA_VERSION:
            cur.execute(f"PRAGMA user_version = {int(self.SCHEMA_VERSION)};")
            if self.has_findings_fts:
                cur.execute("INSERT INTO findings_fts(findings_fts) VALUES('rebuild');")
            if self.has_strings_fts:
                cur.execute("INSERT INTO strings_fts(strings_fts) VALUES('rebuild');")
        self.schema_version = max(prev_uv, self.SCHEMA_VERSION)

        self.has_fts5 = self.has_findings_fts or self.has_strings_fts
        self.conn.commit()

    def rebuild_fts(self) -> None:
        if not self.read_only:
            cur = self.conn.cursor()
            if self.has_findings_fts:
                cur.execute("INSERT INTO findings_fts(findings_fts) VALUES('rebuild');")
            if self.has_strings_fts:
                cur.execute("INSERT INTO strings_fts(strings_fts) VALUES('rebuild');")
            if self.has_findings_fts or self.has_strings_fts:
                self.conn.commit()

    def clear_all(self) -> None:
        cur = self.conn.cursor()
        cur.execute("DELETE FROM findings;")
        cur.execute("DELETE FROM strings_index;")
        if self.has_coverage_table:
            cur.execute("DELETE FROM coverage_events;")
        self.conn.commit()

    def clear_coverage_events(self, inspector_name: Optional[str] = None, unit_id: Optional[str] = None) -> None:
        if self.read_only or not self.has_coverage_table:
            return
        clauses: List[str] = []
        params: List[Any] = []
        if inspector_name:
            clauses.append("phase_or_inspector = ?")
            params.append(inspector_name)
        if unit_id:
            clauses.append("unit_id = ?")
            params.append(unit_id)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        self.conn.execute(f"DELETE FROM coverage_events {where_sql};", params)
        self.conn.commit()

    def record_coverage_events(self, events: Iterable[Dict[str, Any]]) -> int:
        if self.read_only or not self.has_coverage_table:
            return 0
        batch = [
            (
                str(e.get("unit_id", "0000")),
                str(e.get("phase_or_inspector", "")),
                str(e.get("reason_code", "CAP_REACHED")),
                int(e.get("cap_limit", 0) or 0),
                int(e.get("actual_count", 0) or 0),
                int(e.get("dropped_count", 0) or 0),
                str(e.get("mode", "")),
                _clean_db_text(e.get("details", "")),
            )
            for e in events
        ]
        if not batch:
            return 0
        self.conn.executemany(
            """
            INSERT INTO coverage_events (
                unit_id, phase_or_inspector, reason_code, cap_limit,
                actual_count, dropped_count, mode, details
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            batch,
        )
        self.conn.commit()
        return len(batch)

    def get_coverage_events(self, unit_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if not self.has_coverage_table:
            return []
        if unit_id:
            rows = self.conn.execute(
                "SELECT unit_id, phase_or_inspector, reason_code, cap_limit, actual_count, dropped_count, mode, details "
                "FROM coverage_events WHERE unit_id = ? ORDER BY unit_id, phase_or_inspector, reason_code, id",
                (unit_id,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT unit_id, phase_or_inspector, reason_code, cap_limit, actual_count, dropped_count, mode, details "
                "FROM coverage_events ORDER BY unit_id, phase_or_inspector, reason_code, id"
            ).fetchall()
        return [dict(r) for r in rows]

    def coverage_summary(self) -> Dict[str, Any]:
        events = self.get_coverage_events()
        by_reason: Dict[str, int] = {}
        total_dropped = 0
        for ev in events:
            rc = ev["reason_code"]
            by_reason[rc] = by_reason.get(rc, 0) + 1
            total_dropped += int(ev.get("dropped_count", 0) or 0)
        return {
            "total_events": len(events),
            "total_dropped": total_dropped,
            "by_reason": by_reason,
            "events": events[:100],
        }

    def clear_strings_index(self, unit_id: Optional[str] = None) -> None:
        cur = self.conn.cursor()
        if unit_id:
            cur.execute("DELETE FROM strings_index WHERE unit_id = ?;", (unit_id,))
        else:
            cur.execute("DELETE FROM strings_index;")
        self.conn.commit()

    def clear_inspectors_catalog_ids(
        self,
        catalog_ids: Sequence[str],
        unit_id: Optional[str] = None,
        layers: Optional[Sequence[str]] = None,
    ) -> None:
        if not catalog_ids:
            return
        cid_clauses = []
        params: List[str] = []
        for cid in catalog_ids:
            if cid.endswith("*"):
                cid_clauses.append("catalog_id LIKE ?")
                params.append(cid[:-1] + "%")
            else:
                cid_clauses.append("catalog_id = ?")
                params.append(cid)

        parts = ["(" + " OR ".join(cid_clauses) + ")"]
        if unit_id:
            parts.append("unit_id = ?")
            params.append(unit_id)
        if layers:
            ph = ",".join("?" for _ in layers)
            parts.append(f"LOWER(COALESCE(layer, '')) IN ({ph})")
            params.extend([ly.lower() for ly in layers])

        cur = self.conn.cursor()
        cur.execute(f"DELETE FROM findings WHERE {' AND '.join(parts)};", params)
        self.conn.commit()

    def insert_findings(self, items: Iterable[FindingItem], rebuild_fts: bool = False) -> int:
        rows = [
            (
                it.catalog_id,
                it.domain,
                it.subdomain,
                it.unit_id,
                it.layer,
                _clean_db_text(it.title),
                _clean_db_text(it.value),
                it.file_path,
                it.line_no,
                it.class_name,
                it.method_name,
                it.scope or "app",
                (it.confidence or ("low" if it.scope == "boilerplate" else _get_catalog_reliability(it.catalog_id))),
                json.dumps(it.extra, ensure_ascii=False) if it.extra else "{}",
            )
            for it in items
        ]
        if not rows:
            return 0
        cur = self.conn.cursor()
        cur.executemany(
            """
            INSERT INTO findings (
                catalog_id, domain, subdomain, unit_id, layer, title, value,
                file_path, line_no, class_name, method_name, scope, confidence, extra_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            rows,
        )
        self.conn.commit()
        if rebuild_fts:
            self.rebuild_fts()
        return len(rows)

    def insert_strings(self, rows: Iterable[tuple]) -> int:
        batch = [(u, ly, fp, ln, _clean_db_text(v)) for (u, ly, fp, ln, v) in rows]
        if not batch:
            return 0
        cur = self.conn.cursor()
        cur.executemany(
            "INSERT INTO strings_index (unit_id, layer, file_path, line_no, value) VALUES (?, ?, ?, ?, ?);",
            batch,
        )
        self.conn.commit()
        return len(batch)

    @staticmethod
    def _ws_prefixes(ws_root: Optional[Path]) -> List[str]:
        if ws_root is None:
            return []
        seen: List[str] = []
        for candidate in (ws_root, ws_root.resolve()):
            raw = str(candidate).rstrip("/\\")
            posix = raw.replace("\\", "/")
            for item in (raw, posix):
                if item and item not in seen:
                    seen.append(item)
        seen.sort(key=len, reverse=True)
        return seen

    @staticmethod
    def _is_win_style(p: str) -> bool:
        return (len(p) >= 2 and p[1] == ":" and p[0].isalpha()) or p.startswith("\\\\") or p.startswith("//")

    @classmethod
    def _normalize_hash_path(cls, raw_path: str, ws_root: Optional[Path]) -> str:
        if not raw_path:
            return ""
        if ws_root is None:
            return raw_path.replace("\\", "/")
        uniq_prefixes = list(dict.fromkeys(p.replace("\\", "/") for p in cls._ws_prefixes(ws_root)))
        candidates = [raw_path.replace("\\", "/")]
        try:
            p_obj = Path(raw_path)
            if p_obj.is_absolute():
                resolved = str(p_obj.resolve()).replace("\\", "/")
                if resolved not in candidates:
                    candidates.append(resolved)
        except (OSError, ValueError, RuntimeError):
            pass

        for cand in candidates:
            cand_win = cls._is_win_style(cand)
            cand_low = cand.lower() if cand_win else ""
            for pref in uniq_prefixes:
                if cand == pref:
                    return "."
                if cand.startswith(pref + "/"):
                    return cand[len(pref) + 1:]
                if cand_win and cls._is_win_style(pref):
                    pref_low = pref.lower()
                    if cand_low == pref_low:
                        return "."
                    if cand_low.startswith(pref_low + "/"):
                        return cand[len(pref) + 1:]
        return candidates[0]

    @classmethod
    def _canonicalize_extra(cls, obj: Any, ws_root: Optional[Path], prefixes: List[str]) -> Any:
        if isinstance(obj, dict):
            return {k: cls._canonicalize_extra(v, ws_root, prefixes) for k, v in obj.items()}
        if isinstance(obj, list):
            return [cls._canonicalize_extra(v, ws_root, prefixes) for v in obj]
        if isinstance(obj, str) and ws_root is not None:
            norm_path = cls._normalize_hash_path(obj, ws_root)
            if norm_path != obj.replace("\\", "/"):
                return norm_path
            out = obj
            for pref in prefixes:
                for variant in (pref, pref.replace("\\", "/")):
                    if not variant:
                        continue
                    if cls._is_win_style(variant):
                        v_low = variant.lower()
                        idx = out.lower().find(v_low)
                        while idx != -1:
                            out = out[:idx] + "." + out[idx + len(variant):]
                            idx = out.lower().find(v_low, idx + 1)
                    elif variant in out:
                        out = out.replace(variant, ".")
            return out
        return obj

    def compute_findings_hash(self, ws_root: Optional[Path] = None) -> str:
        ws_prefixes = self._ws_prefixes(ws_root)
        records: List[str] = []
        cur = self.conn.execute(
            "SELECT catalog_id, unit_id, COALESCE(layer, ''), COALESCE(scope, 'app'), "
            "COALESCE(confidence, 'high'), COALESCE(title, ''), value, "
            "COALESCE(file_path, ''), line_no, COALESCE(class_name, ''), "
            "COALESCE(method_name, ''), COALESCE(extra_json, '{}') "
            "FROM findings"
        )
        for r in cur:
            rel_fp = self._normalize_hash_path(str(r[7]), ws_root)
            extra_raw = str(r[11])
            try:
                parsed = json.loads(extra_raw)
                extra_canon = json.dumps(
                    self._canonicalize_extra(parsed, ws_root, ws_prefixes),
                    sort_keys=True,
                    ensure_ascii=False,
                )
            except Exception:
                extra_canon = extra_raw
                for pref in ws_prefixes:
                    for variant in (pref, pref.replace("\\", "/")):
                        if variant and variant in extra_canon:
                            extra_canon = extra_canon.replace(variant, ".")
            records.append("|".join([
                str(r[0]), str(r[1]), str(r[2]), str(r[3]), str(r[4]),
                str(r[5]), str(r[6]), rel_fp, str(r[8]), str(r[9]), str(r[10]), extra_canon,
            ]))
        records.sort()
        h = hashlib.sha256()
        for rec in records:
            h.update(rec.encode("utf-8", errors="replace"))
            h.update(b"\n")
        return h.hexdigest()

    def count_distinct_values(self, catalog_id: str, include_noise: bool = False) -> int:
        clauses = ["catalog_id = ?"]
        params: List[Any] = [catalog_id]
        if not include_noise:
            clauses.append("LOWER(COALESCE(scope, 'app')) != 'boilerplate'")
        row = self.conn.execute(
            f"SELECT COUNT(DISTINCT value) AS cnt FROM findings WHERE {' AND '.join(clauses)}",
            params,
        ).fetchone()
        return int(row["cnt"]) if row else 0

    def query_report_findings(
        self,
        catalog_pattern: str,
        include_noise: bool = False,
        limit: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Query deduplicated, scope-prioritized findings for reports without prefix starvation."""
        clauses: List[str] = []
        params: List[Any] = []
        if catalog_pattern.endswith("*"):
            clauses.append("f.catalog_id LIKE ?")
            params.append(catalog_pattern[:-1] + "%")
        else:
            clauses.append("f.catalog_id = ?")
            params.append(catalog_pattern)

        if not include_noise:
            clauses.append("LOWER(COALESCE(f.scope, 'app')) != 'boilerplate'")
            clauses.append("NOT (f.catalog_id IN ('ACT-006', 'SRV-003', 'REC-003') AND f.title = 'Enabled=true')")

        where_sql = "WHERE " + " AND ".join(clauses)
        sql = f"""
            SELECT MIN(f.id) AS id, f.catalog_id, f.domain, f.subdomain, f.unit_id, f.layer,
                   f.title, f.value, f.file_path, f.line_no, f.class_name, f.method_name,
                   COALESCE(f.scope, 'app') AS scope,
                   COALESCE(f.confidence, 'high') AS confidence,
                   f.extra_json,
                   COUNT(*) AS hits
            FROM findings f
            {where_sql}
            GROUP BY f.catalog_id, f.unit_id, COALESCE(f.scope, 'app'), f.value
            ORDER BY
                CASE LOWER(COALESCE(f.scope, 'app'))
                    WHEN 'app' THEN 0
                    WHEN 'third_party' THEN 1
                    ELSE 2
                END,
                f.catalog_id, f.unit_id, id
        """
        if limit is not None and limit > 0:
            sql += f" LIMIT {int(limit)}"

        rows = [dict(r) for r in self.conn.execute(sql, params).fetchall()]
        for r in rows:
            try:
                r["extra"] = json.loads(r.pop("extra_json") or "{}")
            except Exception:
                r["extra"] = {}
        return rows

    def query_findings(
        self,
        catalog_ids: Optional[Sequence[str]] = None,
        domains: Optional[Sequence[str]] = None,
        unit_ids: Optional[Sequence[str]] = None,
        layers: Optional[Sequence[str]] = None,
        scopes: Optional[Sequence[str]] = None,
        confidences: Optional[Sequence[str]] = None,
        text_query: Optional[str] = None,
        regex_pattern: Optional[str] = None,
        limit: Optional[int] = None,
        unique_only: bool = False,
        use_fts: bool = False,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []

        if catalog_ids:
            exact = [c for c in catalog_ids if not c.endswith("*")]
            prefixes = [c[:-1] for c in catalog_ids if c.endswith("*")]
            sub_clauses = []
            if exact:
                ph = ",".join("?" for _ in exact)
                sub_clauses.append(f"f.catalog_id IN ({ph})")
                params.extend(exact)
            for pref in prefixes:
                sub_clauses.append("f.catalog_id LIKE ?")
                params.append(f"{pref}%")
            if sub_clauses:
                clauses.append("(" + " OR ".join(sub_clauses) + ")")

        if domains:
            clauses.append("(" + " OR ".join(r"LOWER(f.domain) LIKE ? ESCAPE '\'" for _ in domains) + ")")
            params.extend(f"%{_escape_like(d.lower())}%" for d in domains)

        if unit_ids:
            ph = ",".join("?" for _ in unit_ids)
            clauses.append(f"f.unit_id IN ({ph})")
            params.extend(unit_ids)

        if layers:
            ph = ",".join("?" for _ in layers)
            clauses.append(f"LOWER(f.layer) IN ({ph})")
            params.extend([ly.lower() for ly in layers])

        if scopes:
            ph = ",".join("?" for _ in scopes)
            clauses.append(f"LOWER(COALESCE(f.scope, 'app')) IN ({ph})")
            params.extend([sc.lower() for sc in scopes])

        if confidences:
            ph = ",".join("?" for _ in confidences)
            clauses.append(f"LOWER(COALESCE(f.confidence, 'high')) IN ({ph})")
            params.extend([cf.lower() for cf in confidences])

        base_clauses = list(clauses)
        base_params = list(params)
        rx = re.compile(regex_pattern, re.IGNORECASE) if regex_pattern else None

        def _exec_query(q_clauses: List[str], q_params: List[Any]) -> List[Dict[str, Any]]:
            where_sql = ("WHERE " + " AND ".join(q_clauses)) if q_clauses else ""
            sql = f"""
                SELECT f.id, f.catalog_id, f.domain, f.subdomain, f.unit_id, f.layer,
                       f.title, f.value, f.file_path, f.line_no, f.class_name, f.method_name,
                       COALESCE(f.scope, 'app') AS scope, COALESCE(f.confidence, 'high') AS confidence, f.extra_json
                FROM findings f
                {where_sql}
                ORDER BY f.catalog_id, f.unit_id, f.id
            """
            if limit and not regex_pattern and not unique_only:
                sql += f" LIMIT {int(limit)}"
            seen_u = set()
            collected: List[Dict[str, Any]] = []
            for row_raw in self.conn.execute(sql, q_params):
                r = dict(row_raw)
                if rx is not None:
                    if not (rx.search(r["value"]) or rx.search(r["title"] or "") or rx.search(r["file_path"] or "")):
                        continue
                if unique_only:
                    k = (r["catalog_id"], r["value"])
                    if k in seen_u:
                        continue
                    seen_u.add(k)
                try:
                    r["extra"] = json.loads(r.pop("extra_json") or "{}")
                except Exception:
                    r["extra"] = {}
                collected.append(r)
                if limit and len(collected) >= limit:
                    break
            return collected

        if text_query:
            if use_fts and self.has_findings_fts and FTS_CLEAN_TOKEN_RE.match(text_query):
                try:
                    return _exec_query(
                        base_clauses + ["f.id IN (SELECT rowid FROM findings_fts WHERE findings_fts MATCH ?)"],
                        base_params + [f'"{text_query}"*'],
                    )
                except sqlite3.OperationalError:
                    pass
            like_q = f"%{_escape_like(text_query)}%"
            return _exec_query(
                base_clauses + [
                    r"(f.value LIKE ? ESCAPE '\' OR f.title LIKE ? ESCAPE '\' OR f.file_path LIKE ? ESCAPE '\' OR f.class_name LIKE ? ESCAPE '\' OR f.extra_json LIKE ? ESCAPE '\')"
                ],
                base_params + [like_q, like_q, like_q, like_q, like_q],
            )
        return _exec_query(base_clauses, base_params)

    def search_strings(
        self,
        text_query: Optional[str] = None,
        regex_pattern: Optional[str] = None,
        unit_ids: Optional[Sequence[str]] = None,
        layers: Optional[Sequence[str]] = None,
        limit: Optional[int] = 200,
        unique_only: bool = False,
        use_fts: bool = False,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if unit_ids:
            clauses.append(f"unit_id IN ({','.join('?' for _ in unit_ids)})")
            params.extend(unit_ids)
        if layers:
            clauses.append(f"LOWER(layer) IN ({','.join('?' for _ in layers)})")
            params.extend([x.lower() for x in layers])

        rx = re.compile(regex_pattern, re.IGNORECASE) if regex_pattern else None

        def _exec_str(q_clauses: List[str], q_params: List[Any]) -> List[Dict[str, Any]]:
            where_sql = ("WHERE " + " AND ".join(q_clauses)) if q_clauses else ""
            sql = f"SELECT unit_id, layer, file_path, line_no, value FROM strings_index {where_sql}"
            if limit and not regex_pattern and not unique_only:
                sql += f" LIMIT {int(limit)}"
            seen_s = set()
            collected: List[Dict[str, Any]] = []
            for row_raw in self.conn.execute(sql, q_params):
                r = dict(row_raw)
                if rx is not None and not rx.search(r["value"]):
                    continue
                if unique_only:
                    if r["value"] in seen_s:
                        continue
                    seen_s.add(r["value"])
                collected.append(r)
                if limit and len(collected) >= limit:
                    break
            return collected

        if text_query:
            if use_fts and self.has_strings_fts and FTS_CLEAN_TOKEN_RE.match(text_query):
                try:
                    return _exec_str(
                        clauses + ["id IN (SELECT rowid FROM strings_fts WHERE strings_fts MATCH ?)"],
                        params + [f'"{text_query}"*'],
                    )
                except sqlite3.OperationalError:
                    pass
            return _exec_str(
                clauses + [r"value LIKE ? ESCAPE '\'"],
                params + [f"%{_escape_like(text_query)}%"],
            )
        return _exec_str(clauses, params)

    def _strings_count(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) AS cnt FROM strings_index").fetchone()
        return int(row["cnt"]) if row else 0

    def counts_by_scope(self) -> Dict[str, int]:
        rows = self.conn.execute(
            "SELECT COALESCE(scope, 'app') AS sc, COUNT(*) AS cnt FROM findings GROUP BY COALESCE(scope, 'app')"
        ).fetchall()
        return {r["sc"]: int(r["cnt"]) for r in rows}

    def summary_by_catalog(self) -> List[Dict[str, Any]]:
        rows = [
            dict(r) for r in self.conn.execute(
                "SELECT catalog_id, domain, COUNT(*) AS cnt FROM findings GROUP BY catalog_id, domain ORDER BY catalog_id"
            ).fetchall()
        ]
        scnt = self._strings_count()
        if scnt > 0 and not any(r["catalog_id"] == "STR-001" for r in rows):
            rows.append({"catalog_id": "STR-001", "domain": "Strings & Constants", "cnt": scnt})
            rows.sort(key=lambda x: x["catalog_id"])
        return rows

    def counts_by_catalog(self) -> Dict[str, int]:
        rows = self.conn.execute(
            "SELECT catalog_id, COUNT(*) AS cnt FROM findings GROUP BY catalog_id ORDER BY catalog_id"
        ).fetchall()
        res = {r["catalog_id"]: r["cnt"] for r in rows}
        scnt = self._strings_count()
        if scnt > 0:
            res.setdefault("STR-001", scnt)
        return res

    def counts_by_domain(self) -> Dict[str, int]:
        rows = self.conn.execute(
            "SELECT domain, COUNT(*) AS cnt FROM findings GROUP BY domain ORDER BY domain"
        ).fetchall()
        res = {r["domain"]: r["cnt"] for r in rows}
        scnt = self._strings_count()
        if scnt > 0:
            res["Strings & Constants"] = res.get("Strings & Constants", 0) + scnt
        return res

    def close(self) -> None:
        self.conn.close()


def format_findings_output(rows: List[Dict[str, Any]], fmt: str) -> str:
    fmt = fmt.lower()
    if fmt == "json":
        return json.dumps(rows, indent=2, ensure_ascii=False)
    if fmt == "jsonl":
        return "\n".join(json.dumps(r, ensure_ascii=False) for r in rows)
    if fmt == "values":
        seen = []
        seen_set = set()
        for r in rows:
            v = r["value"]
            if v not in seen_set:
                seen_set.add(v)
                seen.append(v)
        return "\n".join(seen)
    if fmt in ("csv", "tsv"):
        delim = "\t" if fmt == "tsv" else ","
        buf = io.StringIO()
        cols = ["catalog_id", "domain", "unit_id", "layer", "scope", "confidence", "title", "value", "file_path", "line_no", "class_name", "method_name"]
        writer = csv.DictWriter(buf, fieldnames=cols, delimiter=delim, extrasaction="ignore")
        writer.writeheader()
        safe_rows = [
            {k: sanitize_csv_cell(r.get(k)) for k in cols}
            for r in rows
        ]
        writer.writerows(safe_rows)
        return buf.getvalue().rstrip("\r\n")
    if fmt == "md":
        lines = [
            "| ID | Unit | Layer | Title | Value | File | Line |",
            "| :--- | :---: | :--- | :--- | :--- | :--- | :---: |",
        ]
        for r in rows:
            val = str(r["value"]).replace("|", "\\|").replace("\n", " ")[:120]
            ttl = str(r.get("title") or "-").replace("|", "\\|").replace("\n", " ")
            fp = str(r.get("file_path") or "").replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{r['catalog_id']}` | `{r['unit_id']}` | `{r.get('layer') or '-'}` | "
                f"{ttl} | `{val}` | `{fp}` | {r.get('line_no') or 0} |"
            )
        return "\n".join(lines)

    if not rows:
        return "No matching findings."
    lines = [
        f"{'ID':<10} {'Unit':<6} {'Layer':<10} {'Title':<24} {'Value':<42} {'Location'}",
        "-" * 112,
    ]
    for r in rows:
        tid = (r.get("title") or "-")[:23]
        val = str(r["value"]).replace("\n", " ")[:41]
        loc = f"{Path(r['file_path']).name}:{r['line_no']}" if r.get("file_path") else "-"
        lines.append(
            f"{r['catalog_id']:<10} {r['unit_id']:<6} {(r.get('layer') or '-'):<10} {tid:<24} {val:<42} {loc}"
        )
    return "\n".join(lines)
