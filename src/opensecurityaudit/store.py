"""Keeps the results of earlier scans, so that two of them can be compared."""

from __future__ import annotations

import gzip
import sqlite3
from pathlib import Path

from .core.models import ScanResult


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        path.chmod(0o600)
        self.db.executescript("CREATE TABLE IF NOT EXISTS scan(id TEXT PRIMARY KEY, target TEXT, started TEXT, folder TEXT, result BLOB); CREATE TABLE IF NOT EXISTS seen(target TEXT, mark TEXT, first TEXT, last TEXT, PRIMARY KEY(target, mark));")

    def first_seen(self, result: ScanResult) -> None:
        target, now = result.metadata.target, result.metadata.started_at
        for item in result.findings:
            self.db.execute("INSERT INTO seen VALUES (?,?,?,?) ON CONFLICT(target, mark) DO UPDATE SET last = excluded.last", (target, item.fingerprint, now, now))
            item.first_seen, item.last_seen = self.db.execute("SELECT first, last FROM seen WHERE target = ? AND mark = ?", (target, item.fingerprint)).fetchone()
        self.db.commit()

    def save(self, result: ScanResult, folder: Path) -> None:
        self.db.execute("INSERT OR REPLACE INTO scan VALUES (?,?,?,?,?)", (result.metadata.scan_id, result.metadata.target, result.metadata.started_at, str(folder), gzip.compress(result.model_dump_json().encode())))
        self.db.commit()

    def latest(self, target: str = "") -> tuple[ScanResult, Path] | None:
        row = self.db.execute("SELECT result, folder FROM scan WHERE ? IN ('', target) ORDER BY started DESC, rowid DESC LIMIT 1", (target,)).fetchone()
        return _load(row)

    def get(self, scan_id: str) -> tuple[ScanResult, Path] | None:
        rows = self.db.execute("SELECT result, folder FROM scan WHERE id = ? OR substr(id, 1, ?) = ?", (scan_id, len(scan_id), scan_id)).fetchall()
        return _load(rows[0]) if len(rows) == 1 else None

    def listing(self, limit: int = 20) -> list[tuple[str, str, str]]:
        return self.db.execute("SELECT id, target, started FROM scan ORDER BY started DESC, rowid DESC LIMIT ?", (limit,)).fetchall()


def _load(row: tuple | None) -> tuple[ScanResult, Path] | None:
    return (ScanResult.model_validate_json(gzip.decompress(row[0])), Path(row[1])) if row else None
