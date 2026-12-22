"""SQLite storage for scan runs: a local file in the data folder, no external database.

Findings are stored as the scanner made them: code snippets and notes are already masked, so the database holds
no secret values. Access tokens are never stored.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path

from mi_scan.effort import EffortConfig
from mi_scan.model import RepoResult, Target

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    name TEXT,
    who TEXT,
    organization TEXT,
    status TEXT NOT NULL,
    created TEXT NOT NULL,
    finished TEXT,
    error TEXT,
    targets TEXT NOT NULL,
    totals TEXT,
    effort TEXT,
    settings TEXT,
    repos TEXT
);
CREATE INDEX IF NOT EXISTS runs_created ON runs(created DESC);
"""
_LIGHT = "id, name, who, organization, status, created, finished, error, targets, totals"


@dataclass
class StoredRun:
    id: str
    name: str
    who: str
    organization: str
    status: str
    created: str
    finished: str
    error: str
    targets: list[Target]
    totals: dict
    effort: EffortConfig | None = None
    settings: dict = field(default_factory=dict)
    repos: list[RepoResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        """The light form, for the list of past runs."""
        return {"id": self.id, "name": self.name, "who": self.who, "organization": self.organization,
                "status": self.status, "created": self.created, "finished": self.finished, "error": self.error,
                "targets": [t.to_dict() for t in self.targets], "totals": self.totals}


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(_SCHEMA)
            self._db.execute("UPDATE runs SET status='failed', error='Interrupted: the server stopped during the scan' "
                             "WHERE status='running'")
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _exec(self, sql: str, args: tuple = ()) -> int:
        with self._lock:
            cur = self._db.execute(sql, args)
            self._db.commit()
            return cur.rowcount

    def create(self, run_id: str, name: str, who: str, organization: str, created: str, targets: list[Target]) -> None:
        self._exec("INSERT INTO runs (id, name, who, organization, status, created, targets) VALUES (?,?,?,?,?,?,?)",
                   (run_id, name, who, organization, "running", created, json.dumps([t.to_dict() for t in targets])))

    def finish(self, run_id: str, status: str, finished: str, error: str, totals: dict, effort: EffortConfig,
               settings: dict, repos: list[RepoResult]) -> None:
        self._exec("UPDATE runs SET status=?, finished=?, error=?, totals=?, effort=?, settings=?, repos=? WHERE id=?",
                   (status, finished, error[:2000], json.dumps(totals), json.dumps(effort.to_dict()),
                    json.dumps(settings), json.dumps([r.to_dict() for r in repos]), run_id))

    @staticmethod
    def _run(row: sqlite3.Row, full: bool) -> StoredRun:
        run = StoredRun(id=row["id"], name=row["name"] or "", who=row["who"] or "", organization=row["organization"] or "",
                        status=row["status"], created=row["created"], finished=row["finished"] or "",
                        error=row["error"] or "", targets=[Target.from_dict(t) for t in json.loads(row["targets"])],
                        totals=json.loads(row["totals"]) if row["totals"] else {})
        if full:
            run.effort = EffortConfig.from_dict(json.loads(row["effort"])) if row["effort"] else None
            run.settings = json.loads(row["settings"]) if row["settings"] else {}
            run.repos = [RepoResult.from_dict(r) for r in json.loads(row["repos"])] if row["repos"] else []
        return run

    def get(self, run_id: str, full: bool = True) -> StoredRun | None:
        with self._lock:
            row = self._db.execute(f"SELECT {'*' if full else _LIGHT} FROM runs WHERE id=?", (run_id,)).fetchone()
        return self._run(row, full) if row else None

    def list(self, limit: int = 200) -> list[StoredRun]:
        with self._lock:
            rows = self._db.execute(f"SELECT {_LIGHT} FROM runs ORDER BY created DESC, id DESC LIMIT ?",
                                    (limit,)).fetchall()
        return [self._run(r, False) for r in rows]

    def delete(self, run_id: str) -> bool:
        return self._exec("DELETE FROM runs WHERE id=? AND status<>'running'", (run_id,)) > 0
