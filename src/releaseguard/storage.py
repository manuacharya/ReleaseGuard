"""Local SQLite schema and connection management."""

import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

SCHEMA = """
CREATE TABLE IF NOT EXISTS repositories (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    repository_id TEXT NOT NULL REFERENCES repositories(id),
    created_at TEXT NOT NULL,
    snapshot TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scan_history ON scans(repository_id, created_at DESC, id DESC);
"""


class Storage:
    def __init__(self, path: Path):
        self.path = path
        with self.connect() as connection:
            connection.executescript(SCHEMA)

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as connection, connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.row_factory = sqlite3.Row
            yield connection

    def register(self, path: Path) -> dict:
        with self.connect() as connection:
            connection.execute(
                "INSERT OR IGNORE INTO repositories (id, path, name) VALUES (?, ?, ?)",
                (uuid4().hex, str(path), path.name),
            )
            row = connection.execute(
                "SELECT id, path, name FROM repositories WHERE path = ?",
                (str(path),),
            ).fetchone()
        return dict(row)

    def repositories(self, roots: tuple[Path, ...], limit: int, offset: int) -> list[dict]:
        conditions = " OR ".join("(path = ? OR instr(path, ?) = 1)" for _ in roots)
        arguments = [part for root in roots for part in (root.as_posix(), f"{root.as_posix()}/")]
        query = f"SELECT id, path, name FROM repositories WHERE {conditions} ORDER BY name, id LIMIT ? OFFSET ?"
        with self.connect() as connection:
            rows = connection.execute(query, (*arguments, limit, offset))
            return [dict(row) for row in rows]

    def repository(self, identifier: str) -> dict | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT id, path, name FROM repositories WHERE id = ?",
                (identifier,),
            ).fetchone()
        return dict(row) if row else None

    def save_scan(self, repository_id: str, snapshot: dict) -> dict:
        identifier = uuid4().hex
        created_at = datetime.now(UTC).isoformat(timespec="microseconds")
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO scans (id, repository_id, created_at, snapshot) VALUES (?, ?, ?, ?)",
                (identifier, repository_id, created_at, json.dumps(snapshot)),
            )
        return {
            "id": identifier,
            "repository_id": repository_id,
            "created_at": created_at,
            "status": "completed",
            "snapshot": snapshot,
        }

    def scan(self, identifier: str) -> dict | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT id, repository_id, created_at, snapshot FROM scans WHERE id = ?",
                (identifier,),
            ).fetchone()
        return (
            dict(row) | {"status": "completed", "snapshot": json.loads(row["snapshot"])}
            if row
            else None
        )

    def history(self, repository_id: str, limit: int, offset: int) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT id, repository_id, created_at,
                    json_extract(snapshot, '$.readiness.state') AS readiness,
                    json_extract(snapshot, '$.audit.status') AS audit_status,
                    json_extract(snapshot, '$.audit.mode') AS audit_mode,
                    json_array_length(snapshot, '$.findings') AS finding_count
                FROM scans WHERE repository_id = ?
                ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?
                """,
                (repository_id, limit, offset),
            )
            return [dict(row) for row in rows]
