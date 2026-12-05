"""Small SQLite database in <project>/.codescan/cache.db: file fingerprints, findings, risk signals."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from .config import CODESCAN_DIR
from .files import FileInfo
from .models import Finding

SCHEMA_VERSION = "3"

_GITIGNORE = """\
# Created by code-scanner. Commit baseline.yml and config.yml; ignore the rest.
cache.db
cache.db-*
tmp/
"""


def ensure_codescan_dir(root: Path) -> Path:
    d = root / CODESCAN_DIR
    d.mkdir(exist_ok=True)
    gi = d / ".gitignore"
    if not gi.exists():
        gi.write_text(_GITIGNORE, encoding="utf-8")
    return d


class Store:
    def __init__(self, root: Path):
        self.root = root
        self.dir = ensure_codescan_dir(root)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.dir / "cache.db", check_same_thread=False, timeout=30)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._init()

    def _init(self) -> None:
        with self._lock, self._db:
            self._db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
            row = self._db.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
            if not row or row[0] != SCHEMA_VERSION:
                for t in ("files", "engine_files", "engine_project", "findings", "surface"):
                    self._db.execute(f"DROP TABLE IF EXISTS {t}")
                self._db.execute("DELETE FROM meta")
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, size INTEGER, mtime REAL,
                    hash TEXT, binary INTEGER, minified INTEGER);
                CREATE TABLE IF NOT EXISTS engine_files (engine TEXT, path TEXT, hash TEXT,
                    PRIMARY KEY (engine, path));
                CREATE TABLE IF NOT EXISTS engine_project (engine TEXT PRIMARY KEY, key TEXT);
                CREATE TABLE IF NOT EXISTS findings (engine TEXT, path TEXT, data TEXT);
                CREATE INDEX IF NOT EXISTS findings_engine_path ON findings (engine, path);
                CREATE TABLE IF NOT EXISTS surface (path TEXT PRIMARY KEY, hash TEXT, data TEXT);
                """
            )
            self._db.execute("INSERT OR REPLACE INTO meta VALUES ('schema', ?)", (SCHEMA_VERSION,))

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ---- files -------------------------------------------------------------
    def get_files(self) -> dict[str, FileInfo]:
        with self._lock:
            rows = self._db.execute("SELECT path, size, mtime, hash, binary, minified FROM files").fetchall()
        return {r[0]: FileInfo(r[1], r[2], r[3], bool(r[4]), bool(r[5])) for r in rows}

    def set_files(self, files: dict[str, FileInfo]) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM files")
            self._db.executemany(
                "INSERT INTO files VALUES (?,?,?,?,?,?)",
                [(p, f.size, f.mtime, f.hash, int(f.binary), int(f.minified)) for p, f in files.items()],
            )

    def remove_paths(self, paths: list[str]) -> None:
        if not paths:
            return
        with self._lock, self._db:
            for p in paths:
                self._db.execute("DELETE FROM findings WHERE path=?", (p,))
                self._db.execute("DELETE FROM engine_files WHERE path=?", (p,))
                self._db.execute("DELETE FROM surface WHERE path=?", (p,))

    # ---- per-file engines ---------------------------------------------------
    def engine_state(self, engine: str) -> dict[str, str]:
        with self._lock:
            rows = self._db.execute("SELECT path, hash FROM engine_files WHERE engine=?", (engine,)).fetchall()
        return dict(rows)

    def replace_file_results(self, engine: str, scanned: dict[str, str], findings: list[Finding]) -> None:
        with self._lock, self._db:
            for p in scanned:
                self._db.execute("DELETE FROM findings WHERE engine=? AND path=?", (engine, p))
            self._db.executemany(
                "INSERT OR REPLACE INTO engine_files VALUES (?,?,?)",
                [(engine, p, h) for p, h in scanned.items()],
            )
            self._db.executemany(
                "INSERT INTO findings VALUES (?,?,?)",
                [(engine, f.path, json.dumps(f.to_dict())) for f in findings if f.path in scanned],
            )

    # ---- whole-project engines ---------------------------------------------
    def project_key(self, engine: str) -> str | None:
        with self._lock:
            row = self._db.execute("SELECT key FROM engine_project WHERE engine=?", (engine,)).fetchone()
        return row[0] if row else None

    def replace_project_results(self, engine: str, key: str, findings: list[Finding]) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM findings WHERE engine=?", (engine,))
            self._db.execute("INSERT OR REPLACE INTO engine_project VALUES (?,?)", (engine, key))
            self._db.executemany(
                "INSERT INTO findings VALUES (?,?,?)",
                [(engine, f.path, json.dumps(f.to_dict())) for f in findings],
            )

    def clear_engine(self, engine: str) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM findings WHERE engine=?", (engine,))
            self._db.execute("DELETE FROM engine_files WHERE engine=?", (engine,))
            self._db.execute("DELETE FROM engine_project WHERE engine=?", (engine,))

    def all_findings(self) -> list[Finding]:
        with self._lock:
            rows = self._db.execute("SELECT data FROM findings").fetchall()
        return [Finding.from_dict(json.loads(r[0])) for r in rows]

    # ---- risk signals (attack surface) --------------------------------------
    def surface_hashes(self) -> dict[str, str]:
        with self._lock:
            return dict(self._db.execute("SELECT path, hash FROM surface").fetchall())

    def set_surface(self, items: dict[str, tuple[str, list]]) -> None:
        with self._lock, self._db:
            self._db.executemany(
                "INSERT OR REPLACE INTO surface VALUES (?,?,?)",
                [(p, h, json.dumps(d)) for p, (h, d) in items.items()],
            )

    def all_surface(self) -> dict[str, list]:
        with self._lock:
            rows = self._db.execute("SELECT path, data FROM surface").fetchall()
        return {p: json.loads(d) for p, d in rows}

    # ---- misc ---------------------------------------------------------------
    def get_meta(self, key: str, default=None):
        with self._lock:
            row = self._db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set_meta(self, key: str, value) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, json.dumps(value)))
