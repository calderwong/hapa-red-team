"""Durable Action Inbox, Security Cases, and truthful Today projection."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping, Sequence

from .operations import _as_datetime, _iso, _safe_identifier, sanitize_operational_payload
from .storage import EventStore
from .util import canonical_json, content_hash, sanitize_text


INBOX_KINDS = {"watcher", "grant", "finding", "repair", "integration", "outbox"}
INBOX_PRIORITIES = {"critical", "high", "medium", "low"}
INBOX_STATES = {"open", "acknowledged", "snoozed", "resolved"}
INBOX_ACTIONS = {
    "acknowledge",
    "assign",
    "subscribe",
    "snooze",
    "escalate",
    "set_due",
    "set_next_action",
    "resolve",
    "reopen",
}
CASE_LINK_KINDS = {
    "scope",
    "run",
    "evidence",
    "verification",
    "decision",
    "repair",
    "retest",
    "regression",
    "memory",
    "xp",
    "reward",
    "receipt",
}
CASE_STATES = {"open", "investigating", "repairing", "verifying", "resolved", "regressed"}


def _json(value: str | None, default: Any) -> Any:
    return json.loads(value) if value else default


class CoordinationDatabase:
    def __init__(self, store: EventStore):
        self.store = store
        self._lock = threading.RLock()
        self._initialize()

    def _initialize(self) -> None:
        with self.store._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS coord_inbox (
                    item_id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL UNIQUE,
                    kind TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    source_kind TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    source_event_id TEXT,
                    state TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL,
                    owner_id TEXT,
                    subscribers_json TEXT NOT NULL,
                    due_at TEXT,
                    next_action TEXT NOT NULL,
                    snoozed_until TEXT,
                    escalated_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_action_receipt_id TEXT,
                    CHECK(kind IN ('watcher','grant','finding','repair','integration','outbox')),
                    CHECK(priority IN ('critical','high','medium','low')),
                    CHECK(state IN ('open','acknowledged','snoozed','resolved'))
                );
                CREATE INDEX IF NOT EXISTS coord_inbox_state_idx
                    ON coord_inbox(state, priority, updated_at);

                CREATE TABLE IF NOT EXISTS coord_inbox_actions (
                    receipt_id TEXT PRIMARY KEY,
                    item_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    before_hash TEXT NOT NULL,
                    after_json TEXT NOT NULL,
                    acted_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS coord_inbox_actions_item_idx
                    ON coord_inbox_actions(item_id, acted_at);
                CREATE TRIGGER IF NOT EXISTS coord_inbox_actions_no_update
                    BEFORE UPDATE ON coord_inbox_actions
                    BEGIN SELECT RAISE(ABORT, 'Inbox actions are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS coord_inbox_actions_no_delete
                    BEFORE DELETE ON coord_inbox_actions
                    BEGIN SELECT RAISE(ABORT, 'Inbox actions are append-only'); END;

                CREATE TABLE IF NOT EXISTS coord_cases (
                    case_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    state TEXT NOT NULL,
                    owner_id TEXT,
                    next_action TEXT NOT NULL,
                    due_at TEXT,
                    source_event_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    CHECK(severity IN ('critical','high','medium','low','info')),
                    CHECK(state IN ('open','investigating','repairing','verifying','resolved','regressed'))
                );

                CREATE TABLE IF NOT EXISTS coord_case_links (
                    link_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    ref_id TEXT NOT NULL,
                    source_event_id TEXT NOT NULL,
                    receipt_id TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    linked_at TEXT NOT NULL,
                    UNIQUE(case_id, kind, ref_id),
                    CHECK(kind IN ('scope','run','evidence','verification','decision','repair','retest','regression','memory','xp','reward','receipt'))
                );
                CREATE INDEX IF NOT EXISTS coord_case_links_case_idx
                    ON coord_case_links(case_id, linked_at);
                CREATE TRIGGER IF NOT EXISTS coord_case_links_no_update
                    BEFORE UPDATE ON coord_case_links
                    BEGIN SELECT RAISE(ABORT, 'Case links are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS coord_case_links_no_delete
                    BEFORE DELETE ON coord_case_links
                    BEGIN SELECT RAISE(ABORT, 'Case links are append-only'); END;

                CREATE TABLE IF NOT EXISTS coord_case_actions (
                    receipt_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    before_hash TEXT NOT NULL,
                    after_json TEXT NOT NULL,
                    acted_at TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS coord_case_actions_no_update
                    BEFORE UPDATE ON coord_case_actions
                    BEGIN SELECT RAISE(ABORT, 'Case actions are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS coord_case_actions_no_delete
                    BEFORE DELETE ON coord_case_actions
                    BEGIN SELECT RAISE(ABORT, 'Case actions are append-only'); END;

                CREATE TABLE IF NOT EXISTS coord_inbox_filters (
                    filter_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    criteria_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_action_receipt_id TEXT NOT NULL,
                    UNIQUE(owner_id, name),
                    CHECK(state IN ('active','deleted'))
                );
                CREATE TABLE IF NOT EXISTS coord_inbox_filter_actions (
                    receipt_id TEXT PRIMARY KEY,
                    filter_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    criteria_hash TEXT NOT NULL,
                    acted_at TEXT NOT NULL,
                    CHECK(action IN ('saved','deleted'))
                );
                CREATE TRIGGER IF NOT EXISTS coord_inbox_filter_actions_no_update
                    BEFORE UPDATE ON coord_inbox_filter_actions
                    BEGIN SELECT RAISE(ABORT, 'Inbox filter actions are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS coord_inbox_filter_actions_no_delete
                    BEFORE DELETE ON coord_inbox_filter_actions
                    BEGIN SELECT RAISE(ABORT, 'Inbox filter actions are append-only'); END;
                """
            )
            self._migrate_case_link_contract(connection)

    @staticmethod
    def _migrate_case_link_contract(connection: sqlite3.Connection) -> None:
        schema = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='coord_case_links'"
        ).fetchone()
        if schema is None or "'decision'" in str(schema["sql"]):
            return
        connection.execute("DROP INDEX IF EXISTS coord_case_links_case_idx")
        connection.execute("DROP TABLE IF EXISTS coord_case_links_rt21")
        connection.execute(
            """CREATE TABLE coord_case_links_rt21 (
                   link_id TEXT PRIMARY KEY,
                   case_id TEXT NOT NULL,
                   kind TEXT NOT NULL,
                   ref_id TEXT NOT NULL,
                   source_event_id TEXT NOT NULL,
                   receipt_id TEXT NOT NULL,
                   summary TEXT NOT NULL,
                   linked_at TEXT NOT NULL,
                   UNIQUE(case_id, kind, ref_id),
                   CHECK(kind IN ('scope','run','evidence','verification','decision','repair','retest','regression','memory','xp','reward','receipt'))
               )"""
        )
        connection.execute(
            """INSERT INTO coord_case_links_rt21(
                   link_id, case_id, kind, ref_id, source_event_id, receipt_id,
                   summary, linked_at
               ) SELECT link_id, case_id, kind, ref_id, source_event_id, receipt_id,
                        summary, linked_at FROM coord_case_links"""
        )
        connection.execute("DROP TABLE coord_case_links")
        connection.execute("ALTER TABLE coord_case_links_rt21 RENAME TO coord_case_links")
        connection.execute(
            """CREATE INDEX coord_case_links_case_idx
               ON coord_case_links(case_id, linked_at)"""
        )
        connection.execute(
            """CREATE TRIGGER coord_case_links_no_update
               BEFORE UPDATE ON coord_case_links
               BEGIN SELECT RAISE(ABORT, 'Case links are append-only'); END"""
        )
        connection.execute(
            """CREATE TRIGGER coord_case_links_no_delete
               BEFORE DELETE ON coord_case_links
               BEGIN SELECT RAISE(ABORT, 'Case links are append-only'); END"""
        )


class InboxStore(CoordinationDatabase):
    """Deduplicated local attention queue with receipt-backed mutations."""

    @staticmethod
    def _item(row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        item = dict(row)
        item["subscribers"] = _json(item.pop("subscribers_json"), [])
        item["mutation_supported"] = True
        return item

    def observe(
        self,
        kind: str,
        source_id: str,
        *,
        title: str,
        summary: str,
        priority: str,
        source_event_id: str | None,
        source_kind: str | None = None,
        next_action: str = "Review the source record",
        due_at: datetime | str | None = None,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        if kind not in INBOX_KINDS:
            raise ValueError("Inbox kind is invalid")
        if priority not in INBOX_PRIORITIES:
            raise ValueError("Inbox priority is invalid")
        source_id = _safe_identifier(source_id, "Inbox source id")
        source_kind = _safe_identifier(source_kind or kind, "Inbox source kind")
        source_event_id = (
            _safe_identifier(source_event_id, "Inbox source event")
            if source_event_id is not None
            else None
        )
        safe_title = sanitize_text(title, limit=180)
        safe_summary = sanitize_text(summary, limit=600)
        safe_next = sanitize_text(next_action, limit=240)
        if not safe_title or not safe_summary or not safe_next:
            raise ValueError("Inbox copy and next action are required")
        current = _iso(now)
        due = _iso(due_at) if due_at is not None else None
        fingerprint = hashlib.sha256(f"{kind}:{source_kind}:{source_id}".encode()).hexdigest()
        item_id = f"inbox-{fingerprint[:32]}"
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM coord_inbox WHERE fingerprint=?", (fingerprint,)
            ).fetchone()
            if row is None:
                state = "open"
                occurrences = 1
                created = current
                owner = None
                subscribers = []
                snoozed_until = escalated_at = last_receipt = None
                event_type = "coordination.inbox.opened"
            else:
                state = "open" if row["state"] == "resolved" else row["state"]
                if state == "snoozed" and row["snoozed_until"] and row["snoozed_until"] <= current:
                    state = "open"
                occurrences = int(row["occurrence_count"]) + 1
                created = row["created_at"]
                owner = row["owner_id"]
                subscribers = _json(row["subscribers_json"], [])
                snoozed_until = row["snoozed_until"] if state == "snoozed" else None
                escalated_at = row["escalated_at"]
                last_receipt = row["last_action_receipt_id"]
                event_type = (
                    "coordination.inbox.reopened"
                    if row["state"] == "resolved"
                    else "coordination.inbox.observed"
                )
            connection.execute(
                """INSERT INTO coord_inbox(
                       item_id, fingerprint, kind, priority, title, summary,
                       source_kind, source_id, source_event_id, state,
                       occurrence_count, owner_id, subscribers_json, due_at,
                       next_action, snoozed_until, escalated_at, created_at,
                       updated_at, last_action_receipt_id
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(item_id) DO UPDATE SET
                       priority=excluded.priority, title=excluded.title,
                       summary=excluded.summary,
                       source_event_id=excluded.source_event_id,
                       state=excluded.state,
                       occurrence_count=excluded.occurrence_count,
                       due_at=COALESCE(coord_inbox.due_at, excluded.due_at),
                       next_action=excluded.next_action,
                       snoozed_until=excluded.snoozed_until,
                       updated_at=excluded.updated_at""",
                (
                    item_id,
                    fingerprint,
                    kind,
                    priority,
                    safe_title,
                    safe_summary,
                    source_kind,
                    source_id,
                    source_event_id,
                    state,
                    occurrences,
                    owner,
                    canonical_json(subscribers),
                    due,
                    safe_next,
                    snoozed_until,
                    escalated_at,
                    created,
                    current,
                    last_receipt,
                ),
            )
            self.store.append_in_connection(
                connection,
                "inbox_item",
                item_id,
                event_type,
                {
                    "item_id": item_id,
                    "fingerprint": fingerprint,
                    "kind": kind,
                    "priority": priority,
                    "source_kind": source_kind,
                    "source_id": source_id,
                    "source_event_id": source_event_id,
                    "state": state,
                    "occurrence_count": occurrences,
                },
                occurred_at=current,
            )
            updated = connection.execute(
                "SELECT * FROM coord_inbox WHERE item_id=?", (item_id,)
            ).fetchone()
        return self._item(updated)

    def act(
        self,
        item_id: str,
        action: str,
        *,
        actor_id: str,
        owner_id: str | None = None,
        subscriber_id: str | None = None,
        until: datetime | str | None = None,
        due_at: datetime | str | None = None,
        next_action: str | None = None,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        item_id = _safe_identifier(item_id, "Inbox item id")
        actor_id = _safe_identifier(actor_id, "Inbox actor id")
        if action not in INBOX_ACTIONS:
            raise ValueError("Inbox action is invalid")
        current_dt = _as_datetime(now)
        current = _iso(current_dt)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM coord_inbox WHERE item_id=?", (item_id,)
            ).fetchone()
            if row is None:
                raise KeyError(item_id)
            before = self._item(row)
            state = row["state"]
            owner = row["owner_id"]
            subscribers = set(_json(row["subscribers_json"], []))
            snoozed_until = row["snoozed_until"]
            escalated_at = row["escalated_at"]
            due = row["due_at"]
            next_value = row["next_action"]
            priority = row["priority"]
            if action == "acknowledge":
                if state == "resolved":
                    raise ValueError("resolved Inbox work cannot be acknowledged")
                state = "acknowledged"
            elif action == "assign":
                owner = _safe_identifier(owner_id, "Inbox owner id")
            elif action == "subscribe":
                subscribers.add(
                    _safe_identifier(subscriber_id or actor_id, "Inbox subscriber id")
                )
            elif action == "snooze":
                wake = _as_datetime(until)
                if wake <= current_dt or wake > current_dt + timedelta(days=30):
                    raise ValueError("Inbox snooze window is invalid")
                state = "snoozed"
                snoozed_until = _iso(wake)
            elif action == "escalate":
                priority = {
                    "low": "medium",
                    "medium": "high",
                    "high": "critical",
                    "critical": "critical",
                }[priority]
                escalated_at = current
            elif action == "set_due":
                if due_at is None:
                    raise ValueError("Inbox due date is required")
                due = _iso(due_at)
            elif action == "set_next_action":
                next_value = sanitize_text(next_action, limit=240)
                if not next_value:
                    raise ValueError("Inbox next action is required")
            elif action == "resolve":
                state = "resolved"
                snoozed_until = None
            elif action == "reopen":
                if state != "resolved":
                    raise ValueError("only resolved Inbox work can be reopened")
                state = "open"
            after_projection = {
                **before,
                "state": state,
                "priority": priority,
                "owner_id": owner,
                "subscribers": sorted(subscribers),
                "due_at": due,
                "next_action": next_value,
                "snoozed_until": snoozed_until,
                "escalated_at": escalated_at,
                "updated_at": current,
            }
            after_projection.pop("mutation_supported", None)
            receipt_id = f"inbox-receipt-{uuid.uuid4().hex}"
            connection.execute(
                """UPDATE coord_inbox SET state=?, priority=?, owner_id=?,
                       subscribers_json=?, due_at=?, next_action=?, snoozed_until=?,
                       escalated_at=?, updated_at=?, last_action_receipt_id=?
                   WHERE item_id=?""",
                (
                    state,
                    priority,
                    owner,
                    canonical_json(sorted(subscribers)),
                    due,
                    next_value,
                    snoozed_until,
                    escalated_at,
                    current,
                    receipt_id,
                    item_id,
                ),
            )
            connection.execute(
                """INSERT INTO coord_inbox_actions(
                       receipt_id, item_id, action, actor_id, before_hash,
                       after_json, acted_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    receipt_id,
                    item_id,
                    action,
                    actor_id,
                    content_hash(before),
                    canonical_json(after_projection),
                    current,
                ),
            )
            self.store.append_in_connection(
                connection,
                "inbox_item",
                item_id,
                f"coordination.inbox.{action}",
                {
                    "receipt_id": receipt_id,
                    "item_id": item_id,
                    "action": action,
                    "actor_id": actor_id,
                    "state": state,
                    "priority": priority,
                    "owner_id": owner,
                    "due_at": due,
                    "next_action": next_value,
                },
                occurred_at=current,
                event_id=f"evt-{receipt_id}",
            )
            updated = connection.execute(
                "SELECT * FROM coord_inbox WHERE item_id=?", (item_id,)
            ).fetchone()
        result = self._item(updated)
        result["action_receipt"] = {
            "receipt_id": receipt_id,
            "action": action,
            "actor_id": actor_id,
            "acted_at": current,
        }
        return result

    def list_items(
        self,
        *,
        states: Iterable[str] | None = None,
        kinds: Iterable[str] | None = None,
        priorities: Iterable[str] | None = None,
        owner_id: str | None = None,
        subscriber_id: str | None = None,
        due_before: datetime | str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        values: list[Any] = []
        for column, requested, allowed in (
            ("state", states, INBOX_STATES),
            ("kind", kinds, INBOX_KINDS),
            ("priority", priorities, INBOX_PRIORITIES),
        ):
            if requested:
                entries = list(requested)
                if set(entries) - allowed:
                    raise ValueError(f"Inbox {column} filter is invalid")
                clauses.append(f"{column} IN ({','.join('?' for _ in entries)})")
                values.extend(entries)
        if owner_id is not None:
            clauses.append("owner_id=?")
            values.append(_safe_identifier(owner_id, "Inbox owner id"))
        if due_before is not None:
            clauses.append("due_at IS NOT NULL AND due_at<=?")
            values.append(_iso(due_before))
        query = "SELECT * FROM coord_inbox"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY CASE priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, updated_at DESC LIMIT ?"
        values.append(max(1, min(int(limit), 1000)))
        with self.store._connect() as connection:
            rows = connection.execute(query, values).fetchall()
        items = [self._item(row) for row in rows]
        if subscriber_id is not None:
            subscriber = _safe_identifier(subscriber_id, "Inbox subscriber id")
            items = [item for item in items if subscriber in item["subscribers"]]
        return items

    def drill_source(self, item_id: str) -> dict[str, Any]:
        item_id = _safe_identifier(item_id, "Inbox item id")
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM coord_inbox WHERE item_id=?", (item_id,)
            ).fetchone()
        if row is None:
            raise KeyError(item_id)
        item = self._item(row)
        event_id = item.get("source_event_id")
        event = self.store.get_event(event_id) if event_id else None
        return {
            "item": item,
            "source_status": "verified" if event else "unknown_missing",
            "source_event": event,
        }

    def action_history(self, item_id: str, *, limit: int = 500) -> list[dict[str, Any]]:
        item_id = _safe_identifier(item_id, "Inbox item id")
        with self.store._connect() as connection:
            rows = connection.execute(
                """SELECT * FROM coord_inbox_actions WHERE item_id=?
                   ORDER BY acted_at, receipt_id LIMIT ?""",
                (item_id, max(1, min(int(limit), 1000))),
            ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["after"] = _json(item.pop("after_json"), {})
            receipt_event = self.store.get_event(f"evt-{item['receipt_id']}")
            item["receipt_status"] = (
                "verified" if receipt_event is not None else "unknown_missing"
            )
            item["receipt_event"] = receipt_event
            result.append(item)
        return result

    @staticmethod
    def _filter_criteria(criteria: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(criteria, Mapping):
            raise ValueError("Inbox filter criteria must be an object")
        unknown = set(criteria) - {
            "states",
            "kinds",
            "priorities",
            "owner_id",
            "subscriber_id",
            "due_before",
        }
        if unknown:
            raise ValueError("Inbox filter criteria contain unsupported fields")
        result: dict[str, Any] = {}
        for field, allowed in (
            ("states", INBOX_STATES),
            ("kinds", INBOX_KINDS),
            ("priorities", INBOX_PRIORITIES),
        ):
            if field in criteria:
                raw = criteria[field]
                if (
                    not isinstance(raw, Sequence)
                    or isinstance(raw, (str, bytes))
                    or not raw
                    or len(raw) > len(allowed)
                ):
                    raise ValueError(f"Inbox saved {field} filter is invalid")
                values = [str(value) for value in raw]
                if set(values) - allowed:
                    raise ValueError(f"Inbox saved {field} filter is invalid")
                result[field] = sorted(set(values))
        for field in ("owner_id", "subscriber_id"):
            if criteria.get(field) is not None:
                result[field] = _safe_identifier(criteria[field], f"Inbox filter {field}")
        if criteria.get("due_before") is not None:
            result["due_before"] = _iso(criteria["due_before"])
        if not result:
            raise ValueError("Inbox filter must contain at least one criterion")
        return result

    @staticmethod
    def _saved_filter(row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        item = dict(row)
        item["criteria"] = _json(item.pop("criteria_json"), {})
        return item

    def save_filter(
        self,
        owner_id: str,
        name: str,
        criteria: Mapping[str, Any],
        *,
        actor_id: str,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        owner_id = _safe_identifier(owner_id, "Inbox filter owner id")
        actor_id = _safe_identifier(actor_id, "Inbox filter actor id")
        safe_name = sanitize_text(name, limit=80)
        if not safe_name:
            raise ValueError("Inbox filter name is required")
        safe_criteria = self._filter_criteria(criteria)
        current = _iso(now)
        filter_id = "inbox-filter-" + hashlib.sha256(
            f"{owner_id}:{safe_name}".encode("utf-8")
        ).hexdigest()[:32]
        receipt_id = f"inbox-filter-receipt-{uuid.uuid4().hex}"
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT * FROM coord_inbox_filters WHERE owner_id=? AND name=?",
                (owner_id, safe_name),
            ).fetchone()
            created_at = existing["created_at"] if existing else current
            connection.execute(
                """INSERT INTO coord_inbox_filters(
                       filter_id, owner_id, name, criteria_json, state, created_at,
                       updated_at, last_action_receipt_id
                   ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?)
                   ON CONFLICT(filter_id) DO UPDATE SET criteria_json=excluded.criteria_json,
                       state='active', updated_at=excluded.updated_at,
                       last_action_receipt_id=excluded.last_action_receipt_id""",
                (
                    filter_id,
                    owner_id,
                    safe_name,
                    canonical_json(safe_criteria),
                    created_at,
                    current,
                    receipt_id,
                ),
            )
            connection.execute(
                """INSERT INTO coord_inbox_filter_actions(
                       receipt_id, filter_id, action, actor_id, criteria_hash, acted_at
                   ) VALUES (?, ?, 'saved', ?, ?, ?)""",
                (receipt_id, filter_id, actor_id, content_hash(safe_criteria), current),
            )
            self.store.append_in_connection(
                connection,
                "inbox_filter",
                filter_id,
                "coordination.inbox_filter.saved",
                {
                    "receipt_id": receipt_id,
                    "filter_id": filter_id,
                    "owner_id": owner_id,
                    "actor_id": actor_id,
                    "criteria_hash": content_hash(safe_criteria),
                },
                occurred_at=current,
                event_id=f"evt-{receipt_id}",
            )
            row = connection.execute(
                "SELECT * FROM coord_inbox_filters WHERE filter_id=?", (filter_id,)
            ).fetchone()
        return self._saved_filter(row)

    def delete_filter(
        self,
        filter_id: str,
        *,
        actor_id: str,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        filter_id = _safe_identifier(filter_id, "Inbox filter id")
        actor_id = _safe_identifier(actor_id, "Inbox filter actor id")
        current = _iso(now)
        receipt_id = f"inbox-filter-receipt-{uuid.uuid4().hex}"
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM coord_inbox_filters WHERE filter_id=?", (filter_id,)
            ).fetchone()
            if row is None:
                raise KeyError(filter_id)
            connection.execute(
                """UPDATE coord_inbox_filters SET state='deleted', updated_at=?,
                       last_action_receipt_id=? WHERE filter_id=?""",
                (current, receipt_id, filter_id),
            )
            connection.execute(
                """INSERT INTO coord_inbox_filter_actions(
                       receipt_id, filter_id, action, actor_id, criteria_hash, acted_at
                   ) VALUES (?, ?, 'deleted', ?, ?, ?)""",
                (
                    receipt_id,
                    filter_id,
                    actor_id,
                    content_hash(_json(row["criteria_json"], {})),
                    current,
                ),
            )
            self.store.append_in_connection(
                connection,
                "inbox_filter",
                filter_id,
                "coordination.inbox_filter.deleted",
                {
                    "receipt_id": receipt_id,
                    "filter_id": filter_id,
                    "actor_id": actor_id,
                },
                occurred_at=current,
                event_id=f"evt-{receipt_id}",
            )
            updated = connection.execute(
                "SELECT * FROM coord_inbox_filters WHERE filter_id=?", (filter_id,)
            ).fetchone()
        return self._saved_filter(updated)

    def list_saved_filters(
        self, *, owner_id: str | None = None, include_deleted: bool = False
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        values: list[Any] = []
        if owner_id is not None:
            clauses.append("owner_id=?")
            values.append(_safe_identifier(owner_id, "Inbox filter owner id"))
        if not include_deleted:
            clauses.append("state='active'")
        query = "SELECT * FROM coord_inbox_filters"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY owner_id, name"
        with self.store._connect() as connection:
            rows = connection.execute(query, values).fetchall()
        return [self._saved_filter(row) for row in rows]

    def apply_saved_filter(self, filter_id: str, *, limit: int = 500) -> list[dict[str, Any]]:
        filter_id = _safe_identifier(filter_id, "Inbox filter id")
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM coord_inbox_filters WHERE filter_id=? AND state='active'",
                (filter_id,),
            ).fetchone()
        if row is None:
            raise KeyError(filter_id)
        criteria = _json(row["criteria_json"], {})
        return self.list_items(**criteria, limit=limit)

    def filter_history(self, filter_id: str, *, limit: int = 500) -> list[dict[str, Any]]:
        filter_id = _safe_identifier(filter_id, "Inbox filter id")
        with self.store._connect() as connection:
            rows = connection.execute(
                """SELECT * FROM coord_inbox_filter_actions WHERE filter_id=?
                   ORDER BY acted_at, receipt_id LIMIT ?""",
                (filter_id, max(1, min(int(limit), 1000))),
            ).fetchall()
        return [dict(row) for row in rows]


class CaseStore(CoordinationDatabase):
    """One coherent, source-linked story for a security finding."""

    @staticmethod
    def _case(row: sqlite3.Row | None) -> dict[str, Any]:
        return dict(row) if row is not None else {}

    def create(
        self,
        finding_id: str,
        *,
        title: str,
        severity: str,
        source_event_id: str,
        owner_id: str | None = None,
        next_action: str = "Review the finding and evidence",
        due_at: datetime | str | None = None,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        finding_id = _safe_identifier(finding_id, "Case finding id")
        source_event_id = _safe_identifier(source_event_id, "Case source event")
        if severity not in {"critical", "high", "medium", "low", "info"}:
            raise ValueError("Case severity is invalid")
        owner = _safe_identifier(owner_id, "Case owner id") if owner_id else None
        safe_title = sanitize_text(title, limit=180)
        safe_next = sanitize_text(next_action, limit=240)
        if not safe_title or not safe_next:
            raise ValueError("Case title and next action are required")
        current = _iso(now)
        case_id = "case-" + hashlib.sha256(finding_id.encode()).hexdigest()[:32]
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT * FROM coord_cases WHERE finding_id=?", (finding_id,)
            ).fetchone()
            if existing is not None:
                if existing["source_event_id"] != source_event_id:
                    raise ValueError("Case finding replay conflicts with its source event")
                return self._case(existing)
            connection.execute(
                """INSERT INTO coord_cases(
                       case_id, finding_id, title, severity, state, owner_id,
                       next_action, due_at, source_event_id, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?)""",
                (
                    case_id,
                    finding_id,
                    safe_title,
                    severity,
                    owner,
                    safe_next,
                    _iso(due_at) if due_at is not None else None,
                    source_event_id,
                    current,
                    current,
                ),
            )
            self.store.append_in_connection(
                connection,
                "security_case",
                case_id,
                "coordination.case.opened",
                {
                    "case_id": case_id,
                    "finding_id": finding_id,
                    "severity": severity,
                    "owner_id": owner,
                    "source_event_id": source_event_id,
                },
                occurred_at=current,
            )
            row = connection.execute(
                "SELECT * FROM coord_cases WHERE case_id=?", (case_id,)
            ).fetchone()
        return self._case(row)

    def link(
        self,
        case_id: str,
        kind: str,
        ref_id: str,
        *,
        source_event_id: str,
        receipt_id: str,
        summary: str,
        linked_at: datetime | str | None = None,
    ) -> dict[str, Any]:
        case_id = _safe_identifier(case_id, "Case id")
        if kind not in CASE_LINK_KINDS:
            raise ValueError("Case link kind is invalid")
        ref_id = _safe_identifier(ref_id, "Case reference id")
        source_event_id = _safe_identifier(source_event_id, "Case source event")
        receipt_id = _safe_identifier(receipt_id, "Case receipt id")
        safe_summary = sanitize_text(summary, limit=400)
        if not safe_summary:
            raise ValueError("Case link summary is required")
        current = _iso(linked_at)
        link_id = "case-link-" + hashlib.sha256(
            f"{case_id}:{kind}:{ref_id}".encode()
        ).hexdigest()[:32]
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            case = connection.execute(
                "SELECT * FROM coord_cases WHERE case_id=?", (case_id,)
            ).fetchone()
            if case is None:
                raise KeyError(case_id)
            existing = connection.execute(
                """SELECT * FROM coord_case_links WHERE case_id=?
                   AND kind=? AND ref_id=?""",
                (case_id, kind, ref_id),
            ).fetchone()
            if existing is not None:
                item = dict(existing)
                if (
                    item["source_event_id"] != source_event_id
                    or item["receipt_id"] != receipt_id
                    or item["summary"] != safe_summary
                ):
                    raise ValueError("Case link replay conflicts with its receipt")
                return item
            connection.execute(
                """INSERT INTO coord_case_links(
                       link_id, case_id, kind, ref_id, source_event_id,
                       receipt_id, summary, linked_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    link_id,
                    case_id,
                    kind,
                    ref_id,
                    source_event_id,
                    receipt_id,
                    safe_summary,
                    current,
                ),
            )
            self.store.append_in_connection(
                connection,
                "security_case",
                case_id,
                "coordination.case.linked",
                {
                    "case_id": case_id,
                    "link_id": link_id,
                    "kind": kind,
                    "ref_id": ref_id,
                    "source_event_id": source_event_id,
                    "receipt_id": receipt_id,
                },
                occurred_at=current,
                event_id=f"evt-{link_id}",
            )
            row = connection.execute(
                "SELECT * FROM coord_case_links WHERE link_id=?", (link_id,)
            ).fetchone()
        return dict(row) if row else {}

    def act(
        self,
        case_id: str,
        *,
        actor_id: str,
        state: str | None = None,
        owner_id: str | None = None,
        next_action: str | None = None,
        due_at: datetime | str | None = None,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        case_id = _safe_identifier(case_id, "Case id")
        actor_id = _safe_identifier(actor_id, "Case actor id")
        if state is not None and state not in CASE_STATES:
            raise ValueError("Case state is invalid")
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM coord_cases WHERE case_id=?", (case_id,)
            ).fetchone()
            if row is None:
                raise KeyError(case_id)
            before = dict(row)
            resolved_state = state or row["state"]
            resolved_owner = (
                _safe_identifier(owner_id, "Case owner id")
                if owner_id is not None
                else row["owner_id"]
            )
            resolved_next = (
                sanitize_text(next_action, limit=240)
                if next_action is not None
                else row["next_action"]
            )
            if not resolved_next:
                raise ValueError("Case next action is required")
            resolved_due = _iso(due_at) if due_at is not None else row["due_at"]
            after = {
                **before,
                "state": resolved_state,
                "owner_id": resolved_owner,
                "next_action": resolved_next,
                "due_at": resolved_due,
                "updated_at": current,
            }
            action = "regressed" if resolved_state == "regressed" else "updated"
            receipt_id = f"case-receipt-{uuid.uuid4().hex}"
            connection.execute(
                """UPDATE coord_cases SET state=?, owner_id=?, next_action=?,
                       due_at=?, updated_at=? WHERE case_id=?""",
                (
                    resolved_state,
                    resolved_owner,
                    resolved_next,
                    resolved_due,
                    current,
                    case_id,
                ),
            )
            connection.execute(
                """INSERT INTO coord_case_actions(
                       receipt_id, case_id, action, actor_id, before_hash,
                       after_json, acted_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    receipt_id,
                    case_id,
                    action,
                    actor_id,
                    content_hash(before),
                    canonical_json(after),
                    current,
                ),
            )
            self.store.append_in_connection(
                connection,
                "security_case",
                case_id,
                f"coordination.case.{action}",
                {
                    "receipt_id": receipt_id,
                    "case_id": case_id,
                    "state": resolved_state,
                    "owner_id": resolved_owner,
                    "next_action": resolved_next,
                    "due_at": resolved_due,
                    "actor_id": actor_id,
                },
                occurred_at=current,
                event_id=f"evt-{receipt_id}",
            )
            updated = connection.execute(
                "SELECT * FROM coord_cases WHERE case_id=?", (case_id,)
            ).fetchone()
        result = self._case(updated)
        result["action_receipt_id"] = receipt_id
        return result

    def timeline(self, case_id: str) -> dict[str, Any]:
        case_id = _safe_identifier(case_id, "Case id")
        with self.store._connect() as connection:
            case = connection.execute(
                "SELECT * FROM coord_cases WHERE case_id=?", (case_id,)
            ).fetchone()
            links = connection.execute(
                """SELECT * FROM coord_case_links WHERE case_id=?
                   ORDER BY linked_at, link_id""",
                (case_id,),
            ).fetchall()
            actions = connection.execute(
                """SELECT * FROM coord_case_actions WHERE case_id=?
                   ORDER BY acted_at, receipt_id""",
                (case_id,),
            ).fetchall()
        if case is None:
            raise KeyError(case_id)
        case_item = self._case(case)
        items: list[dict[str, Any]] = []
        source_missing = 0
        receipt_missing = 0
        finding_event = self.store.get_event(case_item["source_event_id"])
        if finding_event is None:
            source_missing += 1
        for row in links:
            item = dict(row)
            source = self.store.get_event(item["source_event_id"])
            receipt_event = self.store.get_event(item["receipt_id"])
            item["source_status"] = "verified" if source is not None else "unknown_missing"
            item["source_event"] = source
            item["receipt_status"] = (
                "verified" if receipt_event is not None else "unknown_missing"
            )
            item["receipt_event"] = receipt_event
            source_missing += int(source is None)
            receipt_missing += int(receipt_event is None)
            items.append(item)
        action_items: list[dict[str, Any]] = []
        for row in actions:
            action = dict(row)
            action["after"] = _json(action.pop("after_json"), {})
            receipt_event = self.store.get_event(f"evt-{action['receipt_id']}")
            action["receipt_status"] = (
                "verified" if receipt_event is not None else "unknown_missing"
            )
            action["receipt_event"] = receipt_event
            receipt_missing += int(receipt_event is None)
            action_items.append(action)
        kinds = {item["kind"] for item in items}
        missing_lifecycle = sorted(CASE_LINK_KINDS - kinds)
        return {
            "schema": "hapa.red-team.security-case.v1",
            "case": case_item,
            "finding_source_status": "verified" if finding_event else "unknown_missing",
            "finding_source_event": finding_event,
            "timeline": items,
            "action_history": action_items,
            "linked_kinds": sorted(kinds),
            "missing_lifecycle_kinds": missing_lifecycle,
            "lifecycle_truth": "complete" if not missing_lifecycle else "unknown_incomplete",
            "source_truth": "verified" if source_missing == 0 else "unknown",
            "receipt_truth": "verified" if receipt_missing == 0 else "unknown",
            "verified_owner_receipts": sum(
                item["receipt_status"] == "verified" for item in items
            ),
            "aggregate_state": (
                case_item["state"]
                if source_missing == 0
                and receipt_missing == 0
                and not missing_lifecycle
                else "unknown"
            ),
        }

    def action_history(self, case_id: str, *, limit: int = 500) -> list[dict[str, Any]]:
        case_id = _safe_identifier(case_id, "Case id")
        with self.store._connect() as connection:
            rows = connection.execute(
                """SELECT * FROM coord_case_actions WHERE case_id=?
                   ORDER BY acted_at, receipt_id LIMIT ?""",
                (case_id, max(1, min(int(limit), 1000))),
            ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["after"] = _json(item.pop("after_json"), {})
            receipt_event = self.store.get_event(f"evt-{item['receipt_id']}")
            item["receipt_status"] = (
                "verified" if receipt_event is not None else "unknown_missing"
            )
            item["receipt_event"] = receipt_event
            result.append(item)
        return result

    def list_cases(self, *, states: Iterable[str] | None = None, limit: int = 500) -> list[dict[str, Any]]:
        query = "SELECT * FROM coord_cases"
        values: list[Any] = []
        if states:
            requested = list(states)
            if set(requested) - CASE_STATES:
                raise ValueError("Case state filter is invalid")
            query += " WHERE state IN (" + ",".join("?" for _ in requested) + ")"
            values.extend(requested)
        query += " ORDER BY updated_at DESC, case_id LIMIT ?"
        values.append(max(1, min(int(limit), 1000)))
        with self.store._connect() as connection:
            rows = connection.execute(query, values).fetchall()
        return [self._case(row) for row in rows]


class CommandCenter(CoordinationDatabase):
    """Bounded Today projection where missing or stale data is never green."""

    def __init__(self, store: EventStore, inbox: InboxStore | None = None):
        super().__init__(store)
        self.inbox = inbox or InboxStore(store)

    def snapshot(
        self,
        *,
        telemetry: Mapping[str, Any] | None,
        coverage: Mapping[str, Any] | None,
        slo_results: Sequence[Mapping[str, Any]] | None,
        since: datetime | str | None = None,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        started = time.monotonic()
        current = _as_datetime(now)
        change_since = (
            _as_datetime(since) if since is not None else current - timedelta(days=1)
        )
        telemetry_value = sanitize_operational_payload(telemetry or {})
        coverage_value = sanitize_operational_payload(coverage or {})
        slo_values = [sanitize_operational_payload(item) for item in (slo_results or [])[:100]]
        active_items = self.inbox.list_items(
            states=["open", "acknowledged", "snoozed"], limit=100
        )
        with self.store._connect() as connection:
            changed_candidates = (
                int(
                    connection.execute(
                        "SELECT COUNT(*) FROM ops_candidates WHERE review_required=1"
                    ).fetchone()[0]
                )
                if connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ops_candidates'"
                ).fetchone()
                else None
            )
            next_plan = (
                connection.execute(
                    """SELECT plan_id, next_due_at FROM ops_watch_plans
                       WHERE enabled=1 ORDER BY next_due_at LIMIT 1"""
                ).fetchone()
                if connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ops_watch_plans'"
                ).fetchone()
                else None
            )
            change_events = connection.execute(
                """SELECT event_id, event_type, occurred_at FROM events
                   WHERE occurred_at>=? AND (
                       event_type IN (
                           'ops.candidate.drift_review_required',
                           'coordination.inbox.opened',
                           'coordination.inbox.reopened',
                           'finding.created',
                           'finding.regressed',
                           'ops.supervisor.failure_recorded',
                           'delivery.item.failed',
                           'delivery.item.quarantined'
                       )
                       OR event_type LIKE '%grant%expir%'
                   ) ORDER BY sequence DESC LIMIT 100""",
                (_iso(change_since),),
            ).fetchall()
        freshness = telemetry_value.get("freshness") if isinstance(telemetry_value, Mapping) else None
        freshness_state = freshness.get("state") if isinstance(freshness, Mapping) else "unknown"
        coverage_counts = coverage_value.get("counts") if isinstance(coverage_value, Mapping) else None
        gaps = (
            int(coverage_counts.get("stale", 0)) + int(coverage_counts.get("never", 0))
            if isinstance(coverage_counts, Mapping)
            else None
        )
        breached = [item for item in slo_values if item.get("status") == "breached"]
        unknown_slos = [
            item for item in slo_values if item.get("status") == "insufficient_data"
        ]
        top_risks = [
            {
                "item_id": item["item_id"],
                "kind": item["kind"],
                "priority": item["priority"],
                "title": item["title"],
                "owner_id": item["owner_id"],
                "next_action": item["next_action"],
                "source_event_id": item["source_event_id"],
            }
            for item in active_items
            if item["priority"] in {"critical", "high"}
        ][:10]
        def source_drill(value: Mapping[str, Any] | None) -> dict[str, Any]:
            raw: list[Any] = []
            if isinstance(value, Mapping):
                if value.get("source_event_id") is not None:
                    raw.append(value["source_event_id"])
                source_ids = value.get("source_event_ids")
                if isinstance(source_ids, Sequence) and not isinstance(
                    source_ids, (str, bytes)
                ):
                    raw.extend(list(source_ids)[:100])
            identifiers: list[str] = []
            for candidate in raw:
                try:
                    identifier = _safe_identifier(candidate, "source event id")
                except ValueError:
                    continue
                if identifier not in identifiers:
                    identifiers.append(identifier)
            verified = [
                identifier
                for identifier in identifiers
                if self.store.get_event(identifier) is not None
            ]
            return {
                "status": (
                    "verified"
                    if identifiers and len(verified) == len(identifiers)
                    else "unknown_missing"
                ),
                "source_event_ids": identifiers,
                "verified_event_ids": verified,
            }

        telemetry_drill = source_drill(telemetry_value)
        coverage_drill = source_drill(coverage_value)
        slo_source_ids: list[str] = []
        for item in slo_values:
            drill = source_drill(item)
            slo_source_ids.extend(drill["source_event_ids"])
        slo_drill = source_drill({"source_event_ids": sorted(set(slo_source_ids))})
        missing = []
        if not telemetry:
            missing.append("telemetry")
        if not coverage:
            missing.append("coverage")
        if not slo_results:
            missing.append("slo")
        if changed_candidates is None:
            missing.append("candidate_inventory")
        if telemetry and telemetry_drill["status"] != "verified":
            missing.append("telemetry_source_events")
        if coverage and coverage_drill["status"] != "verified":
            missing.append("coverage_source_events")
        if slo_results and slo_drill["status"] != "verified":
            missing.append("slo_source_events")
        if missing or freshness_state in {"unknown", "stale"} or unknown_slos:
            state = "unknown"
        elif top_risks or breached or (gaps or 0) > 0:
            state = "attention"
        else:
            state = "clear"
        duration_ms = round((time.monotonic() - started) * 1000, 3)
        return {
            "schema": "hapa.red-team.today.v1",
            "observed_at": _iso(current),
            "state": state,
            "freshness": freshness if isinstance(freshness, Mapping) else {"state": "unknown"},
            "changes": {
                "candidate_reviews_required": changed_candidates,
                "unknown": changed_candidates is None,
                "since": _iso(change_since),
                "window_source": "last_visit" if since is not None else "default_24h",
                "event_count": len(change_events),
                "items": [dict(row) for row in change_events],
            },
            "next_watch": (
                {"plan_id": next_plan["plan_id"], "next_due_at": next_plan["next_due_at"]}
                if next_plan
                else {"state": "unknown_or_not_scheduled"}
            ),
            "top_risks": top_risks,
            "coverage_gaps": gaps,
            "slo": {
                "items": slo_values,
                "breached": len(breached),
                "unknown": len(unknown_slos) if slo_values else None,
            },
            "missing_sources": missing,
            "source_drill": {
                "telemetry": telemetry_drill,
                "coverage": coverage_drill,
                "slo": slo_drill,
            },
            "heartbeat": {
                "state": (
                    "no_change"
                    if not change_events and not top_risks and not breached and not (gaps or 0)
                    else "changes_present"
                ),
                "observed_at": _iso(current),
                "source_truth": "verified" if not missing else "unknown",
            },
            "generated_in_ms": duration_ms,
            "within_ten_second_budget": duration_ms < 10_000,
        }


__all__ = ["CaseStore", "CommandCenter", "InboxStore"]
