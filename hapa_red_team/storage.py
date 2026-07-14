"""SQLite append-only event ledger with a verifiable hash chain."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any, Iterable

from .util import canonical_json, utc_now


class EventStore:
    def __init__(self, state_root: str | os.PathLike[str]):
        self.state_root = Path(state_root).expanduser().resolve()
        self.state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.state_root.chmod(0o700)
        except OSError:
            pass
        self.path = self.state_root / "events.sqlite3"
        self._lock = threading.RLock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    aggregate_type TEXT NOT NULL,
                    aggregate_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE
                );
                CREATE INDEX IF NOT EXISTS events_aggregate_idx
                    ON events(aggregate_type, aggregate_id, sequence);
                CREATE INDEX IF NOT EXISTS events_type_idx
                    ON events(event_type, sequence);
                CREATE TRIGGER IF NOT EXISTS events_no_update
                    BEFORE UPDATE ON events
                    BEGIN SELECT RAISE(ABORT, 'event ledger is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS events_no_delete
                    BEFORE DELETE ON events
                    BEGIN SELECT RAISE(ABORT, 'event ledger is append-only'); END;
                """
            )
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    @staticmethod
    def _digest(
        event_id: str,
        aggregate_type: str,
        aggregate_id: str,
        event_type: str,
        occurred_at: str,
        payload_json: str,
        previous_hash: str,
    ) -> str:
        material = "\n".join(
            (
                event_id,
                aggregate_type,
                aggregate_id,
                event_type,
                occurred_at,
                payload_json,
                previous_hash,
            )
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def append(
        self,
        aggregate_type: str,
        aggregate_id: str,
        event_type: str,
        payload: dict[str, Any],
        *,
        occurred_at: str | None = None,
        event_id: str | None = None,
    ) -> dict[str, Any]:
        if not all((aggregate_type, aggregate_id, event_type)):
            raise ValueError("event identity fields are required")
        payload_json = canonical_json(payload)
        occurred_at = occurred_at or utc_now()
        event_id = event_id or f"evt-{uuid.uuid4().hex}"
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            previous = connection.execute(
                "SELECT event_hash FROM events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            previous_hash = previous["event_hash"] if previous else "GENESIS"
            event_hash = self._digest(
                event_id,
                aggregate_type,
                aggregate_id,
                event_type,
                occurred_at,
                payload_json,
                previous_hash,
            )
            cursor = connection.execute(
                """INSERT INTO events(
                       event_id, aggregate_type, aggregate_id, event_type,
                       occurred_at, payload_json, previous_hash, event_hash
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    event_id,
                    aggregate_type,
                    aggregate_id,
                    event_type,
                    occurred_at,
                    payload_json,
                    previous_hash,
                    event_hash,
                ),
            )
            sequence = cursor.lastrowid
        return {
            "sequence": sequence,
            "event_id": event_id,
            "aggregate_type": aggregate_type,
            "aggregate_id": aggregate_id,
            "event_type": event_type,
            "occurred_at": occurred_at,
            "payload": payload,
            "previous_hash": previous_hash,
            "event_hash": event_hash,
        }

    def events(
        self,
        *,
        event_type: str | None = None,
        aggregate_type: str | None = None,
        aggregate_id: str | None = None,
        after: int = 0,
        limit: int = 5000,
    ) -> list[dict[str, Any]]:
        clauses = ["sequence > ?"]
        values: list[Any] = [after]
        for column, value in (
            ("event_type", event_type),
            ("aggregate_type", aggregate_type),
            ("aggregate_id", aggregate_id),
        ):
            if value is not None:
                clauses.append(f"{column} = ?")
                values.append(value)
        values.append(max(1, min(int(limit), 10000)))
        sql = (
            "SELECT * FROM events WHERE "
            + " AND ".join(clauses)
            + " ORDER BY sequence ASC LIMIT ?"
        )
        with self._connect() as connection:
            rows = connection.execute(sql, values).fetchall()
        return [self._row(row) for row in rows]

    def aggregate_events(self, aggregate_type: str, aggregate_id: str) -> list[dict[str, Any]]:
        return list(self.iter_events(aggregate_type=aggregate_type, aggregate_id=aggregate_id))

    def iter_events(
        self,
        *,
        event_type: str | None = None,
        aggregate_type: str | None = None,
        aggregate_id: str | None = None,
        after: int = 0,
        page_size: int = 1000,
    ):
        """Page through the complete matching stream without a hidden projection cutoff."""
        cursor = max(0, int(after))
        size = max(1, min(int(page_size), 10000))
        while True:
            page = self.events(
                event_type=event_type,
                aggregate_type=aggregate_type,
                aggregate_id=aggregate_id,
                after=cursor,
                limit=size,
            )
            if not page:
                return
            for event in page:
                yield event
            cursor = page[-1]["sequence"]
            if len(page) < size:
                return

    def find_by_payload(self, event_type: str, key: str, value: object) -> dict[str, Any] | None:
        # JSON1 is not assumed to exist. Page the full matching stream in Python.
        for event in self.iter_events(event_type=event_type):
            if event["payload"].get(key) == value:
                return event
        return None

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM events WHERE event_id = ?", (event_id,)
            ).fetchone()
        return self._row(row) if row is not None else None

    def append_in_connection(
        self,
        connection: sqlite3.Connection,
        aggregate_type: str,
        aggregate_id: str,
        event_type: str,
        payload: dict[str, Any],
        *,
        occurred_at: str | None = None,
        event_id: str | None = None,
    ) -> dict[str, Any]:
        """Append to the canonical chain inside a caller-owned transaction.

        Operational projections sometimes need to mutate a queue/lease table and
        record the corresponding append-only fact atomically.  Callers must pass
        a connection with an active transaction against this store's database.
        The method never commits or rolls back that transaction.
        """
        if not connection.in_transaction:
            raise ValueError("append_in_connection requires an active transaction")
        if not all((aggregate_type, aggregate_id, event_type)):
            raise ValueError("event identity fields are required")
        occurred_at = occurred_at or utc_now()
        event_id = event_id or f"evt-{uuid.uuid4().hex}"
        payload_json = canonical_json(payload)
        previous = connection.execute(
            "SELECT event_hash FROM events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous_hash = previous["event_hash"] if previous else "GENESIS"
        event_hash = self._digest(
            event_id,
            aggregate_type,
            aggregate_id,
            event_type,
            occurred_at,
            payload_json,
            previous_hash,
        )
        cursor = connection.execute(
            """INSERT INTO events(
                   event_id, aggregate_type, aggregate_id, event_type,
                   occurred_at, payload_json, previous_hash, event_hash
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event_id,
                aggregate_type,
                aggregate_id,
                event_type,
                occurred_at,
                payload_json,
                previous_hash,
                event_hash,
            ),
        )
        return {
            "sequence": cursor.lastrowid,
            "event_id": event_id,
            "aggregate_type": aggregate_type,
            "aggregate_id": aggregate_id,
            "event_type": event_type,
            "occurred_at": occurred_at,
            "payload": payload,
            "previous_hash": previous_hash,
            "event_hash": event_hash,
        }

    def head(self) -> dict[str, Any]:
        """Return constant-time ledger head metadata without verifying history."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT sequence, occurred_at, event_hash FROM events "
                "ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        if row is None:
            return {"sequence": 0, "occurred_at": None, "event_hash": "GENESIS"}
        return {
            "sequence": int(row["sequence"]),
            "occurred_at": row["occurred_at"],
            "event_hash": row["event_hash"],
        }

    def quick_check(self) -> dict[str, Any]:
        """Run SQLite's bounded structural check; this is not a chain audit."""
        with self._connect() as connection:
            result = str(connection.execute("PRAGMA quick_check").fetchone()[0])
        return {"ok": result == "ok", "result": result}

    def append_transaction(
        self,
        records: Iterable[
            tuple[str, str, str, dict[str, Any], str]
        ],
    ) -> list[dict[str, Any]]:
        """Atomically append records with caller-supplied deterministic event IDs."""
        appended: list[dict[str, Any]] = []
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            previous = connection.execute(
                "SELECT event_hash FROM events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            previous_hash = previous["event_hash"] if previous else "GENESIS"
            for aggregate_type, aggregate_id, event_type, payload, event_id in records:
                if not all(
                    (aggregate_type, aggregate_id, event_type, event_id)
                ):
                    raise ValueError("event identity fields are required")
                payload_json = canonical_json(payload)
                occurred_at = utc_now()
                event_hash = self._digest(
                    event_id,
                    aggregate_type,
                    aggregate_id,
                    event_type,
                    occurred_at,
                    payload_json,
                    previous_hash,
                )
                cursor = connection.execute(
                    """INSERT INTO events(
                           event_id, aggregate_type, aggregate_id, event_type,
                           occurred_at, payload_json, previous_hash, event_hash
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        event_id,
                        aggregate_type,
                        aggregate_id,
                        event_type,
                        occurred_at,
                        payload_json,
                        previous_hash,
                        event_hash,
                    ),
                )
                appended.append(
                    {
                        "sequence": cursor.lastrowid,
                        "event_id": event_id,
                        "aggregate_type": aggregate_type,
                        "aggregate_id": aggregate_id,
                        "event_type": event_type,
                        "occurred_at": occurred_at,
                        "payload": payload,
                        "previous_hash": previous_hash,
                        "event_hash": event_hash,
                    }
                )
                previous_hash = event_hash
        return appended

    def append_many(
        self, records: Iterable[tuple[str, str, str, dict[str, Any]]]
    ) -> int:
        """Append a batch in one transaction while preserving the global hash chain."""
        count = 0
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            previous = connection.execute(
                "SELECT event_hash FROM events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            previous_hash = previous["event_hash"] if previous else "GENESIS"
            for aggregate_type, aggregate_id, event_type, payload in records:
                if not all((aggregate_type, aggregate_id, event_type)):
                    raise ValueError("event identity fields are required")
                payload_json = canonical_json(payload)
                occurred_at = utc_now()
                event_id = f"evt-{uuid.uuid4().hex}"
                event_hash = self._digest(
                    event_id,
                    aggregate_type,
                    aggregate_id,
                    event_type,
                    occurred_at,
                    payload_json,
                    previous_hash,
                )
                connection.execute(
                    """INSERT INTO events(
                           event_id, aggregate_type, aggregate_id, event_type,
                           occurred_at, payload_json, previous_hash, event_hash
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        event_id,
                        aggregate_type,
                        aggregate_id,
                        event_type,
                        occurred_at,
                        payload_json,
                        previous_hash,
                        event_hash,
                    ),
                )
                previous_hash = event_hash
                count += 1
        return count

    def count(self) -> int:
        with self._connect() as connection:
            return int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def verify_chain(self) -> dict[str, Any]:
        previous_hash = "GENESIS"
        checked = 0
        with self._connect() as connection:
            rows: Iterable[sqlite3.Row] = connection.execute(
                "SELECT * FROM events ORDER BY sequence ASC"
            ).fetchall()
        for row in rows:
            expected = self._digest(
                row["event_id"],
                row["aggregate_type"],
                row["aggregate_id"],
                row["event_type"],
                row["occurred_at"],
                row["payload_json"],
                previous_hash,
            )
            if row["previous_hash"] != previous_hash or row["event_hash"] != expected:
                return {"ok": False, "checked": checked, "failed_sequence": row["sequence"]}
            previous_hash = row["event_hash"]
            checked += 1
        return {"ok": True, "checked": checked, "head": previous_hash}

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "sequence": row["sequence"],
            "event_id": row["event_id"],
            "aggregate_type": row["aggregate_type"],
            "aggregate_id": row["aggregate_id"],
            "event_type": row["event_type"],
            "occurred_at": row["occurred_at"],
            "payload": json.loads(row["payload_json"]),
            "previous_hash": row["previous_hash"],
            "event_hash": row["event_hash"],
        }
