import csv
import io
import json
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence


CTRL_BYTES_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]")
FTS_CLEAN_TOKEN_RE = re.compile(r"^[A-Za-z0-9]{3,}$")


def _clean_db_text(val: Any) -> str:
    if val is None:
        return ""
    return CTRL_BYTES_RE.sub("", str(val))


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
    def __init__(self, db_path: Path, read_only: bool = False) -> None:
        self.db_path = db_path
        self.read_only = read_only
        self.has_fts5 = False
        if read_only and db_path.is_file():
            self.conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)
            self.conn.row_factory = sqlite3.Row
            self._probe_fts_readonly()
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(str(self.db_path))
            self.conn.row_factory = sqlite3.Row
            self._init_schema()

    def _probe_fts_readonly(self) -> None:
        try:
            row = self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='findings_fts'"
            ).fetchone()
            self.has_fts5 = bool(row)
        except sqlite3.Error:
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
                    catalog_id, domain, title, value, file_path, class_name, method_name, extra_json,
                    content='findings', content_rowid='id'
                );
                """
            )
            cur.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS strings_fts USING fts5(
                    unit_id, layer, file_path, value,
                    content='strings_index', content_rowid='id'
                );
                """
            )
            self.has_fts5 = True
        except sqlite3.OperationalError:
            self.has_fts5 = False
        self.conn.commit()

    def rebuild_fts(self) -> None:
        if self.has_fts5 and not self.read_only:
            cur = self.conn.cursor()
            cur.execute("INSERT INTO findings_fts(findings_fts) VALUES('rebuild');")
            cur.execute("INSERT INTO strings_fts(strings_fts) VALUES('rebuild');")
            self.conn.commit()

    def clear_all(self) -> None:
        cur = self.conn.cursor()
        cur.execute("DELETE FROM findings;")
        cur.execute("DELETE FROM strings_index;")
        self.conn.commit()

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
            clauses.append("(" + " OR ".join("LOWER(f.domain) LIKE ?" for _ in domains) + ")")
            params.extend(f"%{d.lower()}%" for d in domains)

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

        if text_query:
            like_q = f"%{text_query}%"
            clauses.append(
                "(f.value LIKE ? OR f.title LIKE ? OR f.file_path LIKE ? OR f.class_name LIKE ? OR f.extra_json LIKE ?)"
            )
            params.extend([like_q, like_q, like_q, like_q, like_q])

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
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

        rows = [dict(r) for r in self.conn.execute(sql, params).fetchall()]
        for r in rows:
            try:
                r["extra"] = json.loads(r.pop("extra_json") or "{}")
            except Exception:
                r["extra"] = {}

        if regex_pattern:
            rx = re.compile(regex_pattern, re.IGNORECASE)
            rows = [
                r for r in rows
                if rx.search(r["value"]) or rx.search(r["title"] or "") or rx.search(r["file_path"] or "")
            ]
        if unique_only:
            seen_u = set()
            deduped = []
            for r in rows:
                k = (r["catalog_id"], r["value"])
                if k not in seen_u:
                    seen_u.add(k)
                    deduped.append(r)
            rows = deduped
        if limit:
            rows = rows[:limit]
        return rows

    def search_strings(
        self,
        text_query: Optional[str] = None,
        regex_pattern: Optional[str] = None,
        unit_ids: Optional[Sequence[str]] = None,
        layers: Optional[Sequence[str]] = None,
        limit: Optional[int] = 200,
        unique_only: bool = False,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if text_query:
            if self.has_fts5 and FTS_CLEAN_TOKEN_RE.match(text_query):
                clauses.append("id IN (SELECT rowid FROM strings_fts WHERE strings_fts MATCH ?)")
                params.append(f'"{text_query}"*')
            else:
                clauses.append("value LIKE ?")
                params.append(f"%{text_query}%")
        if unit_ids:
            clauses.append(f"unit_id IN ({','.join('?' for _ in unit_ids)})")
            params.extend(unit_ids)
        if layers:
            clauses.append(f"LOWER(layer) IN ({','.join('?' for _ in layers)})")
            params.extend([x.lower() for x in layers])

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT unit_id, layer, file_path, line_no, value FROM strings_index {where_sql}"
        if limit and not regex_pattern and not unique_only:
            sql += f" LIMIT {int(limit)}"
        rows = [dict(r) for r in self.conn.execute(sql, params).fetchall()]
        if regex_pattern:
            rx = re.compile(regex_pattern, re.IGNORECASE)
            rows = [r for r in rows if rx.search(r["value"])]
        if unique_only:
            seen_s = set()
            dedup_s = []
            for r in rows:
                if r["value"] not in seen_s:
                    seen_s.add(r["value"])
                    dedup_s.append(r)
            rows = dedup_s
        if limit:
            rows = rows[:limit]
        return rows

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
        writer.writerows(rows)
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
