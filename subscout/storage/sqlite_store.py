"""SQLite persistence: one row per host per run, so repeated scans of the
same domain give a history and a diff (new/missing hosts since last run)
without any extra bookkeeping from the caller.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from subscout.core.models import Host

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    mode TEXT NOT NULL,
    started_at REAL NOT NULL,
    finished_at REAL
);

CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id),
    name TEXT NOT NULL,
    data_json TEXT NOT NULL,
    confidence TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hosts_run ON hosts(run_id);
CREATE INDEX IF NOT EXISTS idx_hosts_name ON hosts(name);
CREATE INDEX IF NOT EXISTS idx_runs_domain ON runs(domain);
"""


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.conn = sqlite3.connect(self.path)
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def start_run(self, domain: str, mode: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO runs (domain, mode, started_at) VALUES (?, ?, ?)",
            (domain, mode, time.time()),
        )
        self.conn.commit()
        return cur.lastrowid

    def finish_run(self, run_id: int) -> None:
        self.conn.execute(
            "UPDATE runs SET finished_at = ? WHERE id = ?", (time.time(), run_id)
        )
        self.conn.commit()

    def save_hosts(self, run_id: int, hosts: list[Host]) -> None:
        rows = [
            (run_id, h.name, json.dumps(h.to_dict(), default=str), h.confidence.value, time.time())
            for h in hosts
        ]
        self.conn.executemany(
            "INSERT INTO hosts (run_id, name, data_json, confidence, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            rows,
        )
        self.conn.commit()

    def last_two_runs(self, domain: str) -> list[int]:
        cur = self.conn.execute(
            "SELECT id FROM runs WHERE domain = ? AND finished_at IS NOT NULL "
            "ORDER BY started_at DESC LIMIT 2",
            (domain,),
        )
        return [row[0] for row in cur.fetchall()]

    def host_names_for_run(self, run_id: int) -> set[str]:
        cur = self.conn.execute("SELECT name FROM hosts WHERE run_id = ?", (run_id,))
        return {row[0] for row in cur.fetchall()}

    def diff_latest(self, domain: str) -> tuple[set[str], set[str]] | None:
        """Returns (new_hosts, missing_hosts) between the two most recent
        completed runs for `domain`, or None if there's no prior run.
        """
        run_ids = self.last_two_runs(domain)
        if len(run_ids) < 2:
            return None
        latest, previous = run_ids
        latest_names = self.host_names_for_run(latest)
        previous_names = self.host_names_for_run(previous)
        return latest_names - previous_names, previous_names - latest_names

    def close(self) -> None:
        self.conn.close()
