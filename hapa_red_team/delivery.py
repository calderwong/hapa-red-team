"""Receipt-backed, disabled-by-default Sentinel Mesh delivery and digests."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable, Mapping, Sequence

from .operations import (
    IdempotencyConflict,
    LeaseConflict,
    WatchPlanStore,
    _as_datetime,
    _iso,
    _safe_identifier,
    sanitize_operational_payload,
)
from .storage import EventStore
from .util import canonical_json, content_hash, sanitize_text, utc_now


DELIVERY_STATES = {
    "pending",
    "delivering",
    "retry_wait",
    "acknowledged",
    "failed",
    "quarantined",
    "cancelled",
}
TERMINAL_DELIVERY_STATES = {"acknowledged", "failed", "quarantined", "cancelled"}
LEGACY_DELIVERY_STATES = {"dead_letter"}
DELIVERY_CLASSES = {"routine", "immediate"}
IMMEDIATE_REASONS = {
    "critical_finding",
    "watcher_gap",
    "integrity_gap",
    "grant_expiry",
    "replay_detected",
    "delivery_failure",
}
_RAW_EVIDENCE_KEY = re.compile(
    r"(?i)(?:^|[_-])(raw|raw_evidence|request_body|response_body|evidence_bytes|"
    r"packet_capture|shellcode|exploit_payload|private_key|credential)(?:$|[_-])"
)


@dataclass(frozen=True)
class ConnectorContract:
    """Static ownership boundary for an independently enabled Hapa adapter."""

    connector_id: str
    owner_id: str
    purpose: str
    write_capability: str | None
    read_only: bool = False

    def public(self) -> dict[str, Any]:
        return {
            "schema": "hapa.red-team.delivery-connector-contract.v1",
            "connector_id": self.connector_id,
            "owner_id": self.owner_id,
            "purpose": self.purpose,
            "write_capability": self.write_capability,
            "read_only": self.read_only,
            "opt_in": True,
            "receipt_required": self.write_capability is not None,
        }


CONNECTOR_CONTRACTS: dict[str, ConnectorContract] = {
    "hapa-telemetry": ConnectorContract(
        "hapa-telemetry", "hapa-telemetry", "sanitized posture telemetry",
        "telemetry.register",
    ),
    "overwatch": ConnectorContract(
        "overwatch", "overwatch", "sanitized project and alert projection",
        "overwatch.ingest",
    ),
    "open-tasks": ConnectorContract(
        "open-tasks", "open-tasks", "repair task handoff",
        "tasks.create",
    ),
    "overwind": ConnectorContract(
        "overwind", "overwind", "receipt-backed replication",
        "records.replicate",
    ),
    "second-brain": ConnectorContract(
        "second-brain", "second-brain", "Avatar memory and security briefing promotion",
        "memory.promote",
    ),
    "avatar-memory": ConnectorContract(
        "avatar-memory", "second-brain", "Avatar memory promotion alias",
        "memory.promote",
    ),
    "hapa-bank": ConnectorContract(
        "hapa-bank", "hapa-bank", "reward proposal and settlement status observation",
        None, read_only=True,
    ),
}


class ReceiptError(RuntimeError):
    """A connector returned no valid owner acknowledgement."""


class ConnectorDisabled(RuntimeError):
    """The operator has not enabled this cross-node connector."""


def _delivery_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    item = dict(row)
    item["envelope"] = json.loads(item.pop("envelope_json"))
    receipt_json = item.pop("receipt_json")
    item["receipt"] = json.loads(receipt_json) if receipt_json else None
    return item


class DeliveryOutbox:
    """Durable delivery attempts where remote truth requires an owner receipt."""

    def __init__(self, store: EventStore):
        self.store = store
        self._lock = threading.RLock()
        self._initialize()

    def _initialize(self) -> None:
        with self.store._connect() as connection:
            existing = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='delivery_items'"
            ).fetchone()
            if existing is not None:
                legacy_sql = str(existing["sql"] or "")
                if "'failed'" not in legacy_sql or "'quarantined'" not in legacy_sql:
                    connection.execute(
                        "ALTER TABLE delivery_items RENAME TO delivery_items_legacy_rt22"
                    )
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS delivery_connectors (
                    connector_id TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL DEFAULT 0,
                    approved_by TEXT,
                    approved_at TEXT,
                    failure_count INTEGER NOT NULL DEFAULT 0,
                    circuit_open_until TEXT,
                    updated_at TEXT NOT NULL,
                    CHECK(enabled IN (0,1))
                );
                CREATE TABLE IF NOT EXISTS delivery_items (
                    delivery_id TEXT PRIMARY KEY,
                    connector_id TEXT NOT NULL,
                    record_kind TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    envelope_json TEXT NOT NULL,
                    envelope_hash TEXT NOT NULL,
                    delivery_class TEXT NOT NULL DEFAULT 'routine',
                    immediate_reason TEXT,
                    priority INTEGER NOT NULL DEFAULT 0,
                    state TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL,
                    available_at TEXT NOT NULL,
                    lease_owner TEXT,
                    lease_expires_at TEXT,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_error_code TEXT,
                    last_error_summary TEXT,
                    receipt_id TEXT,
                    receipt_owner TEXT,
                    receipt_hash TEXT,
                    receipt_json TEXT,
                    acknowledged_at TEXT,
                    local_acknowledged_by TEXT,
                    local_acknowledged_at TEXT,
                    snoozed_until TEXT,
                    escalation_level INTEGER NOT NULL DEFAULT 0,
                    escalated_to TEXT,
                    escalated_by TEXT,
                    escalated_at TEXT,
                    operator_action_count INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY(connector_id) REFERENCES delivery_connectors(connector_id),
                    CHECK(delivery_class IN ('routine','immediate')),
                    CHECK(state IN ('pending','delivering','retry_wait','acknowledged','failed','quarantined','cancelled'))
                );
                CREATE INDEX IF NOT EXISTS delivery_items_available_idx
                    ON delivery_items(connector_id, state, available_at, created_at);
                CREATE INDEX IF NOT EXISTS delivery_items_lease_idx
                    ON delivery_items(state, lease_expires_at);
                CREATE TABLE IF NOT EXISTS delivery_operator_receipts (
                    action_receipt_id TEXT PRIMARY KEY,
                    delivery_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    action_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    FOREIGN KEY(delivery_id) REFERENCES delivery_items(delivery_id)
                );
                CREATE INDEX IF NOT EXISTS delivery_operator_receipts_item_idx
                    ON delivery_operator_receipts(delivery_id, occurred_at);
                CREATE TRIGGER IF NOT EXISTS delivery_operator_receipts_no_update
                    BEFORE UPDATE ON delivery_operator_receipts
                    BEGIN SELECT RAISE(ABORT, 'delivery operator receipts are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS delivery_operator_receipts_no_delete
                    BEFORE DELETE ON delivery_operator_receipts
                    BEGIN SELECT RAISE(ABORT, 'delivery operator receipts are append-only'); END;
                """
            )
            legacy = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='delivery_items_legacy_rt22'"
            ).fetchone()
            if legacy is not None:
                connection.execute(
                    """INSERT INTO delivery_items(
                           delivery_id, connector_id, record_kind, record_id,
                           envelope_json, envelope_hash, delivery_class,
                           state, attempt_count, max_attempts, available_at,
                           lease_owner, lease_expires_at, idempotency_key,
                           created_at, updated_at, last_error_code,
                           last_error_summary, receipt_id, receipt_owner,
                           receipt_hash, receipt_json, acknowledged_at
                       )
                       SELECT delivery_id, connector_id, record_kind, record_id,
                           envelope_json, envelope_hash, 'routine',
                           CASE state WHEN 'dead_letter' THEN 'quarantined' ELSE state END,
                           attempt_count, max_attempts, available_at,
                           lease_owner, lease_expires_at, idempotency_key,
                           created_at, updated_at, last_error_code,
                           last_error_summary, receipt_id, receipt_owner,
                           receipt_hash, receipt_json, acknowledged_at
                       FROM delivery_items_legacy_rt22"""
                )
                connection.execute("DROP TABLE delivery_items_legacy_rt22")
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS delivery_items_available_idx "
                    "ON delivery_items(connector_id, state, available_at, created_at)"
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS delivery_items_lease_idx "
                    "ON delivery_items(state, lease_expires_at)"
                )
                self.store.append_in_connection(
                    connection,
                    "delivery_projection",
                    "delivery-items",
                    "delivery.projection.migrated",
                    {
                        "schema": "hapa.red-team.delivery-projection-migration.v1",
                        "from_state": "dead_letter",
                        "to_state": "quarantined",
                        "remote_truth": False,
                    },
                )

    @staticmethod
    def connector_contracts() -> list[dict[str, Any]]:
        """Return the closed adapter inventory without enabling any connector."""
        return [
            CONNECTOR_CONTRACTS[key].public()
            for key in sorted(CONNECTOR_CONTRACTS)
        ]

    @staticmethod
    def _contract(connector_id: str) -> ConnectorContract:
        contract = CONNECTOR_CONTRACTS.get(connector_id)
        if contract is None:
            raise ConnectorDisabled("connector is not in the reviewed adapter inventory")
        return contract

    @staticmethod
    def _reject_raw_evidence(value: Any, *, _depth: int = 0) -> None:
        if _depth > 8:
            return
        if isinstance(value, Mapping):
            for key, item in value.items():
                if _RAW_EVIDENCE_KEY.search(str(key)):
                    raise ValueError("delivery envelopes cannot contain raw evidence or credentials")
                DeliveryOutbox._reject_raw_evidence(item, _depth=_depth + 1)
        elif isinstance(value, (list, tuple)):
            for item in list(value)[:256]:
                DeliveryOutbox._reject_raw_evidence(item, _depth=_depth + 1)

    @staticmethod
    def _defer_for_windows(
        current: datetime,
        quiet_hours: Sequence[Mapping[str, Any]],
        maintenance_windows: Sequence[Mapping[str, Any]],
    ) -> tuple[datetime, str | None]:
        quiet = WatchPlanStore._normalize_quiet_hours(quiet_hours)
        maintenance = WatchPlanStore._normalize_maintenance_windows(maintenance_windows)
        row = {
            "quiet_hours_json": canonical_json(quiet),
            "maintenance_windows_json": canonical_json(maintenance),
            "interval_seconds": 3600,
        }
        reason = WatchPlanStore._suppression(row, current)
        if reason is None:
            return current, None
        return _as_datetime(WatchPlanStore._next_allowed(row, current)), reason

    def configure_connector(
        self,
        connector_id: str,
        *,
        enabled: bool,
        actor_id: str,
        explicit_approval: bool = False,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        connector_id = _safe_identifier(connector_id, "connector id")
        actor_id = _safe_identifier(actor_id, "actor id")
        contract = self._contract(connector_id)
        if enabled and contract.read_only:
            raise ConnectorDisabled(
                f"{connector_id} is read-only until a reviewed native mutation contract exists"
            )
        if enabled and not explicit_approval:
            raise ConnectorDisabled("enabling a connector requires explicit operator approval")
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """INSERT INTO delivery_connectors(
                       connector_id, enabled, approved_by, approved_at,
                       failure_count, circuit_open_until, updated_at
                   ) VALUES (?, ?, ?, ?, 0, NULL, ?)
                   ON CONFLICT(connector_id) DO UPDATE SET enabled=excluded.enabled,
                       approved_by=excluded.approved_by,
                       approved_at=excluded.approved_at,
                       failure_count=CASE WHEN excluded.enabled=0 THEN 0 ELSE failure_count END,
                       circuit_open_until=CASE WHEN excluded.enabled=0 THEN NULL ELSE circuit_open_until END,
                       updated_at=excluded.updated_at""",
                (
                    connector_id,
                    int(bool(enabled)),
                    actor_id if enabled else None,
                    current if enabled else None,
                    current,
                ),
            )
            self.store.append_in_connection(
                connection,
                "delivery_connector",
                connector_id,
                "delivery.connector.enabled" if enabled else "delivery.connector.disabled",
                {
                    "connector_id": connector_id,
                    "owner_id": contract.owner_id,
                    "write_capability": contract.write_capability,
                    "enabled": bool(enabled),
                    "actor_id": actor_id,
                    "explicit_approval": bool(explicit_approval),
                },
                occurred_at=current,
            )
            row = connection.execute(
                "SELECT * FROM delivery_connectors WHERE connector_id=?", (connector_id,)
            ).fetchone()
        return self._connector(row)

    def connector(self, connector_id: str) -> dict[str, Any] | None:
        connector_id = _safe_identifier(connector_id, "connector id")
        self._contract(connector_id)
        with self.store._connect() as connection:
            return self._connector(
                connection.execute(
                    "SELECT * FROM delivery_connectors WHERE connector_id=?", (connector_id,)
                ).fetchone()
            )

    def enqueue(
        self,
        connector_id: str,
        record_kind: str,
        record_id: str,
        envelope: Mapping[str, Any],
        *,
        idempotency_key: str,
        max_attempts: int = 5,
        available_at: datetime | str | None = None,
        delivery_class: str = "routine",
        immediate_reason: str | None = None,
        severity: str = "info",
        quiet_hours: Sequence[Mapping[str, Any]] = (),
        maintenance_windows: Sequence[Mapping[str, Any]] = (),
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        connector_id = _safe_identifier(connector_id, "connector id")
        contract = self._contract(connector_id)
        if contract.read_only:
            raise ConnectorDisabled(
                f"{connector_id} does not accept delivery mutations"
            )
        record_kind = _safe_identifier(record_kind, "record kind")
        record_id = _safe_identifier(record_id, "record id")
        idempotency_key = _safe_identifier(idempotency_key, "idempotency key")
        delivery_class = str(delivery_class).strip().lower()
        if delivery_class not in DELIVERY_CLASSES:
            raise ValueError("delivery class must be routine or immediate")
        reason = str(immediate_reason or "").strip().lower() or None
        if delivery_class == "immediate":
            if reason not in IMMEDIATE_REASONS:
                raise ValueError("immediate delivery reason is not allowlisted")
            if reason == "critical_finding" and str(severity).lower() != "critical":
                raise ValueError("only critical findings qualify for immediate delivery")
        elif reason is not None:
            raise ValueError("routine delivery cannot claim an immediate reason")
        if not 1 <= int(max_attempts) <= 20:
            raise ValueError("delivery max_attempts must be between 1 and 20")
        self._reject_raw_evidence(envelope)
        safe_envelope = sanitize_operational_payload(envelope)
        envelope_hash = content_hash(safe_envelope)
        digest = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()
        delivery_id = f"delivery-{digest[:32]}"
        current_dt = _as_datetime(now)
        current = _iso(current_dt)
        available_dt = _as_datetime(available_at) if available_at is not None else current_dt
        suppression_reason = None
        if delivery_class == "routine":
            available_dt, suppression_reason = self._defer_for_windows(
                available_dt, quiet_hours, maintenance_windows
            )
        available = _iso(available_dt)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """INSERT INTO delivery_connectors(
                       connector_id, enabled, failure_count, updated_at
                   ) VALUES (?, 0, 0, ?) ON CONFLICT(connector_id) DO NOTHING""",
                (connector_id, current),
            )
            existing = connection.execute(
                "SELECT * FROM delivery_items WHERE idempotency_key=?", (idempotency_key,)
            ).fetchone()
            if existing is not None:
                item = _delivery_row(existing)
                if (
                    item is None
                    or item["connector_id"] != connector_id
                    or item["record_kind"] != record_kind
                    or item["record_id"] != record_id
                    or item["envelope_hash"] != envelope_hash
                    or item["delivery_class"] != delivery_class
                    or item["immediate_reason"] != reason
                ):
                    raise IdempotencyConflict("delivery idempotency key belongs to different content")
                return item
            connection.execute(
                """INSERT INTO delivery_items(
                       delivery_id, connector_id, record_kind, record_id,
                       envelope_json, envelope_hash, delivery_class,
                       immediate_reason, priority, state, attempt_count,
                       max_attempts, available_at, idempotency_key, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?, ?, ?)""",
                (
                    delivery_id,
                    connector_id,
                    record_kind,
                    record_id,
                    canonical_json(safe_envelope),
                    envelope_hash,
                    delivery_class,
                    reason,
                    100 if delivery_class == "immediate" else 0,
                    int(max_attempts),
                    available,
                    idempotency_key,
                    current,
                    current,
                ),
            )
            self.store.append_in_connection(
                connection,
                "delivery",
                delivery_id,
                "delivery.item.queued",
                {
                    "delivery_id": delivery_id,
                    "connector_id": connector_id,
                    "record_kind": record_kind,
                    "record_id": record_id,
                    "envelope_hash": envelope_hash,
                    "idempotency_key": idempotency_key,
                    "delivery_class": delivery_class,
                    "immediate_reason": reason,
                    "suppression_reason": suppression_reason,
                    "available_at": available,
                    "remote_truth": False,
                },
                occurred_at=current,
                event_id=f"evt-delivery-queued-{digest}",
            )
            row = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
        return _delivery_row(row) or {}

    def lease(
        self,
        connector_id: str,
        worker_id: str,
        *,
        lease_seconds: float = 30,
        now: datetime | str | None = None,
    ) -> dict[str, Any] | None:
        connector_id = _safe_identifier(connector_id, "connector id")
        worker_id = _safe_identifier(worker_id, "worker id")
        if not 1 <= float(lease_seconds) <= 3600:
            raise ValueError("delivery lease is outside the bounded range")
        current = _as_datetime(now)
        current_iso = _iso(current)
        expires = _iso(current + timedelta(seconds=float(lease_seconds)))
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connector = connection.execute(
                "SELECT * FROM delivery_connectors WHERE connector_id=?", (connector_id,)
            ).fetchone()
            if connector is None or not bool(connector["enabled"]):
                raise ConnectorDisabled("connector is disabled")
            if connector["circuit_open_until"] and connector["circuit_open_until"] > current_iso:
                return None
            row = connection.execute(
                """SELECT * FROM delivery_items
                   WHERE connector_id=? AND state IN ('pending','retry_wait')
                     AND available_at<=?
                   ORDER BY priority DESC, available_at, created_at LIMIT 1""",
                (connector_id, current_iso),
            ).fetchone()
            if row is None:
                return None
            connection.execute(
                """UPDATE delivery_items SET state='delivering',
                       attempt_count=attempt_count+1, lease_owner=?,
                       lease_expires_at=?, updated_at=? WHERE delivery_id=?""",
                (worker_id, expires, current_iso, row["delivery_id"]),
            )
            self.store.append_in_connection(
                connection,
                "delivery",
                row["delivery_id"],
                "delivery.item.leased",
                {
                    "delivery_id": row["delivery_id"],
                    "connector_id": connector_id,
                    "worker_id": worker_id,
                    "attempt": int(row["attempt_count"]) + 1,
                    "lease_expires_at": expires,
                },
                occurred_at=current_iso,
            )
            leased = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (row["delivery_id"],)
            ).fetchone()
        return _delivery_row(leased)

    def acknowledge(
        self,
        delivery_id: str,
        worker_id: str,
        receipt: Mapping[str, Any],
        *,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        delivery_id = _safe_identifier(delivery_id, "delivery id")
        worker_id = _safe_identifier(worker_id, "worker id")
        if not isinstance(receipt, Mapping):
            raise ReceiptError("connector did not return a receipt object")
        safe_receipt = sanitize_operational_payload(receipt)
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
            if row is None:
                raise LeaseConflict("delivery does not exist")
            validated = self._validate_receipt(row, safe_receipt, current)
            receipt_id = validated["receipt_id"]
            receipt_owner = validated["owner"]
            acknowledged_at = validated["acknowledged_at"]
            receipt_hash = content_hash(validated)
            if row["state"] == "acknowledged":
                if row["receipt_hash"] == receipt_hash:
                    return _delivery_row(row) or {}
                raise ReceiptError("delivery was already acknowledged by a different receipt")
            if row["state"] != "delivering" or row["lease_owner"] != worker_id:
                raise LeaseConflict("delivery is not leased by this worker")
            if row["lease_expires_at"] <= current:
                raise LeaseConflict("delivery lease has expired")
            duplicate = connection.execute(
                """SELECT delivery_id FROM delivery_items
                   WHERE connector_id=? AND receipt_id=? AND delivery_id<>?""",
                (row["connector_id"], receipt_id, delivery_id),
            ).fetchone()
            if duplicate is not None:
                raise ReceiptError("owner receipt is already bound to another delivery")
            connection.execute(
                """UPDATE delivery_items SET state='acknowledged', lease_owner=NULL,
                       lease_expires_at=NULL, receipt_id=?, receipt_owner=?,
                       receipt_hash=?, receipt_json=?, acknowledged_at=?, updated_at=?,
                       last_error_code=NULL, last_error_summary=NULL
                   WHERE delivery_id=?""",
                (
                    receipt_id,
                    receipt_owner,
                    receipt_hash,
                    canonical_json(validated),
                    acknowledged_at,
                    current,
                    delivery_id,
                ),
            )
            connection.execute(
                """UPDATE delivery_connectors SET failure_count=0,
                       circuit_open_until=NULL, updated_at=? WHERE connector_id=?""",
                (current, row["connector_id"]),
            )
            self.store.append_in_connection(
                connection,
                "delivery",
                delivery_id,
                "delivery.item.acknowledged",
                {
                    "delivery_id": delivery_id,
                    "connector_id": row["connector_id"],
                    "record_kind": row["record_kind"],
                    "record_id": row["record_id"],
                    "receipt_id": receipt_id,
                    "receipt_owner": receipt_owner,
                    "receipt_hash": receipt_hash,
                    "acknowledged_at": acknowledged_at,
                    "remote_truth": True,
                },
                occurred_at=current,
            )
            updated = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
        return _delivery_row(updated) or {}

    def _validate_receipt(
        self,
        row: Mapping[str, Any],
        receipt: Mapping[str, Any],
        current: str,
    ) -> dict[str, Any]:
        required = {
            "schema",
            "receipt_id",
            "owner",
            "delivery_id",
            "idempotency_key",
            "envelope_hash",
            "record_kind",
            "record_id",
            "acknowledged_at",
        }
        missing = sorted(required - set(receipt))
        if missing:
            raise ReceiptError("owner receipt is missing exact delivery bindings")
        if receipt.get("schema") != "hapa.owner-delivery-receipt.v1":
            raise ReceiptError("owner receipt schema is not supported")
        receipt_id = _safe_identifier(receipt.get("receipt_id"), "receipt id")
        owner = _safe_identifier(receipt.get("owner"), "receipt owner")
        contract = self._contract(str(row["connector_id"]))
        expected = {
            "owner": contract.owner_id,
            "delivery_id": row["delivery_id"],
            "idempotency_key": row["idempotency_key"],
            "envelope_hash": row["envelope_hash"],
            "record_kind": row["record_kind"],
            "record_id": row["record_id"],
        }
        if any(str(receipt.get(key)) != str(value) for key, value in expected.items()):
            raise ReceiptError("owner receipt does not bind the exact delivery contract")
        acknowledged_at = _iso(receipt.get("acknowledged_at"))
        if _as_datetime(acknowledged_at) > _as_datetime(current) + timedelta(minutes=5):
            raise ReceiptError("owner receipt acknowledgement time is implausibly future-dated")
        return {
            "schema": "hapa.owner-delivery-receipt.v1",
            "receipt_id": receipt_id,
            **expected,
            "acknowledged_at": acknowledged_at,
        }

    def fail(
        self,
        delivery_id: str,
        worker_id: str,
        *,
        error_code: str,
        error_summary: str,
        retryable: bool = True,
        quarantine: bool = False,
        backoff_seconds: float = 10,
        circuit_threshold: int = 3,
        circuit_cooldown_seconds: float = 60,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        delivery_id = _safe_identifier(delivery_id, "delivery id")
        worker_id = _safe_identifier(worker_id, "worker id")
        error_code = _safe_identifier(error_code, "error code")
        summary = sanitize_text(error_summary, limit=300)
        if backoff_seconds < 0 or not 1 <= circuit_threshold <= 100:
            raise ValueError("delivery retry policy is invalid")
        current = _as_datetime(now)
        current_iso = _iso(current)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
            if row is None or row["state"] != "delivering" or row["lease_owner"] != worker_id:
                raise LeaseConflict("delivery is not leased by this worker")
            if row["lease_expires_at"] <= current_iso:
                raise LeaseConflict("delivery lease has expired")
            retry = bool(
                not quarantine
                and retryable
                and int(row["attempt_count"]) < int(row["max_attempts"])
            )
            if quarantine or (retryable and not retry):
                state = "quarantined"
            elif retry:
                state = "retry_wait"
            else:
                state = "failed"
            available = _iso(current + timedelta(seconds=float(backoff_seconds))) if retry else current_iso
            connector = connection.execute(
                "SELECT * FROM delivery_connectors WHERE connector_id=?", (row["connector_id"],)
            ).fetchone()
            failures = int(connector["failure_count"]) + 1
            circuit_open = (
                _iso(current + timedelta(seconds=float(circuit_cooldown_seconds)))
                if failures >= int(circuit_threshold)
                else None
            )
            connection.execute(
                """UPDATE delivery_items SET state=?, available_at=?, lease_owner=NULL,
                       lease_expires_at=NULL, updated_at=?, last_error_code=?,
                       last_error_summary=? WHERE delivery_id=?""",
                (state, available, current_iso, error_code, summary, delivery_id),
            )
            connection.execute(
                """UPDATE delivery_connectors SET failure_count=?, circuit_open_until=?,
                       updated_at=? WHERE connector_id=?""",
                (failures, circuit_open, current_iso, row["connector_id"]),
            )
            self.store.append_in_connection(
                connection,
                "delivery",
                delivery_id,
                (
                    "delivery.item.retry_scheduled"
                    if retry
                    else "delivery.item.quarantined"
                    if state == "quarantined"
                    else "delivery.item.failed"
                ),
                {
                    "delivery_id": delivery_id,
                    "connector_id": row["connector_id"],
                    "attempt": int(row["attempt_count"]),
                    "error_code": error_code,
                    "error_summary": summary,
                    "retryable": bool(retryable),
                    "resulting_state": state,
                    "available_at": available if retry else None,
                    "circuit_open_until": circuit_open,
                    "remote_truth": False,
                },
                occurred_at=current_iso,
            )
            updated = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
        return _delivery_row(updated) or {}

    def deliver_once(
        self,
        connector_id: str,
        worker_id: str,
        handler: Callable[[dict[str, Any], dict[str, Any]], Mapping[str, Any]],
        *,
        lease_seconds: float = 30,
        now: datetime | str | None = None,
    ) -> dict[str, Any] | None:
        item = self.lease(
            connector_id, worker_id, lease_seconds=lease_seconds, now=now
        )
        if item is None:
            return None
        try:
            receipt = handler(item["envelope"], item)
            if not isinstance(receipt, Mapping):
                raise ReceiptError("connector did not return a receipt object")
            return self.acknowledge(item["delivery_id"], worker_id, receipt, now=now)
        except ReceiptError as exc:
            return self.fail(
                item["delivery_id"], worker_id, error_code="invalid_receipt",
                error_summary=str(exc), retryable=False, quarantine=True, now=now
            )
        except Exception as exc:
            return self.fail(
                item["delivery_id"], worker_id, error_code="connector_error",
                error_summary=type(exc).__name__, retryable=True, now=now
            )

    def recover_expired(
        self, *, now: datetime | str | None = None, limit: int = 100
    ) -> dict[str, int]:
        current = _iso(now)
        retried = quarantined = 0
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """SELECT * FROM delivery_items WHERE state='delivering'
                   AND lease_expires_at<=? ORDER BY lease_expires_at LIMIT ?""",
                (current, max(1, min(int(limit), 1000))),
            ).fetchall()
            for row in rows:
                retry = int(row["attempt_count"]) < int(row["max_attempts"])
                state = "retry_wait" if retry else "quarantined"
                retried += int(retry)
                quarantined += int(not retry)
                connection.execute(
                    """UPDATE delivery_items SET state=?, available_at=?,
                           lease_owner=NULL, lease_expires_at=NULL, updated_at=?,
                           last_error_code='lease_expired',
                           last_error_summary='Delivery worker lease expired.'
                       WHERE delivery_id=?""",
                    (state, current, current, row["delivery_id"]),
                )
                self.store.append_in_connection(
                    connection,
                    "delivery",
                    row["delivery_id"],
                    "delivery.item.lease_recovered" if retry else "delivery.item.quarantined",
                    {
                        "delivery_id": row["delivery_id"],
                        "connector_id": row["connector_id"],
                        "resulting_state": state,
                        "remote_truth": False,
                    },
                    occurred_at=current,
                )
        return {
            "recovered": retried,
            "quarantined": quarantined,
            "dead_lettered": quarantined,
        }

    def receipt_contract(self, delivery_id: str) -> dict[str, Any]:
        """Return the exact fields the native owner must bind in its receipt."""
        delivery_id = _safe_identifier(delivery_id, "delivery id")
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
        if row is None:
            raise KeyError(delivery_id)
        contract = self._contract(row["connector_id"])
        return {
            "schema": "hapa.owner-delivery-receipt.v1",
            "receipt_id": "<native-owner-receipt-id>",
            "owner": contract.owner_id,
            "delivery_id": row["delivery_id"],
            "idempotency_key": row["idempotency_key"],
            "envelope_hash": row["envelope_hash"],
            "record_kind": row["record_kind"],
            "record_id": row["record_id"],
            "acknowledged_at": "<owner-timestamp>",
        }

    def preview(self, delivery_id: str) -> dict[str, Any]:
        """Return a sanitized, non-mutating send preview."""
        delivery_id = _safe_identifier(delivery_id, "delivery id")
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
        item = _delivery_row(row)
        if item is None:
            raise KeyError(delivery_id)
        connector = self.connector(item["connector_id"])
        return {
            "schema": "hapa.red-team.delivery-preview.v1",
            "delivery_id": delivery_id,
            "connector": connector,
            "record_kind": item["record_kind"],
            "record_id": item["record_id"],
            "delivery_class": item["delivery_class"],
            "immediate_reason": item["immediate_reason"],
            "state": item["state"],
            "available_at": item["available_at"],
            "envelope_hash": item["envelope_hash"],
            "envelope": item["envelope"],
            "receipt_contract": self.receipt_contract(delivery_id),
            "sendable_now": bool(
                connector
                and connector["enabled"]
                and item["state"] in {"pending", "retry_wait"}
                and item["available_at"] <= _iso()
            ),
            "remote_truth": item["state"] == "acknowledged",
        }

    def operator_acknowledge(
        self,
        delivery_id: str,
        actor_id: str,
        *,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        """Acknowledge operator attention without claiming owner delivery truth."""
        delivery_id = _safe_identifier(delivery_id, "delivery id")
        actor_id = _safe_identifier(actor_id, "actor id")
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = self._require_item(connection, delivery_id)
            connection.execute(
                """UPDATE delivery_items SET local_acknowledged_by=?,
                       local_acknowledged_at=?, operator_action_count=operator_action_count+1,
                       updated_at=? WHERE delivery_id=?""",
                (actor_id, current, current, delivery_id),
            )
            receipt = self._operator_receipt(
                connection, row, "acknowledge", actor_id, {}, current
            )
            updated = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
        return {"item": _delivery_row(updated), "action_receipt": receipt}

    def snooze(
        self,
        delivery_id: str,
        actor_id: str,
        *,
        until: datetime | str,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        delivery_id = _safe_identifier(delivery_id, "delivery id")
        actor_id = _safe_identifier(actor_id, "actor id")
        current_dt = _as_datetime(now)
        until_dt = _as_datetime(until)
        if until_dt <= current_dt or until_dt > current_dt + timedelta(days=30):
            raise ValueError("delivery snooze must be in the next 30 days")
        current = _iso(current_dt)
        until_iso = _iso(until_dt)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = self._require_item(connection, delivery_id, states={"pending", "retry_wait"})
            connection.execute(
                """UPDATE delivery_items SET available_at=?, snoozed_until=?,
                       operator_action_count=operator_action_count+1, updated_at=?
                   WHERE delivery_id=?""",
                (until_iso, until_iso, current, delivery_id),
            )
            receipt = self._operator_receipt(
                connection, row, "snooze", actor_id, {"until": until_iso}, current
            )
            updated = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
        return {"item": _delivery_row(updated), "action_receipt": receipt}

    def escalate(
        self,
        delivery_id: str,
        actor_id: str,
        *,
        to: str,
        level: int = 1,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        delivery_id = _safe_identifier(delivery_id, "delivery id")
        actor_id = _safe_identifier(actor_id, "actor id")
        destination = _safe_identifier(to, "escalation destination")
        if not 1 <= int(level) <= 5:
            raise ValueError("escalation level must be between 1 and 5")
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = self._require_item(connection, delivery_id)
            connection.execute(
                """UPDATE delivery_items SET escalation_level=?, escalated_to=?,
                       escalated_by=?, escalated_at=?, priority=MAX(priority, ?),
                       operator_action_count=operator_action_count+1, updated_at=?
                   WHERE delivery_id=?""",
                (
                    int(level), destination, actor_id, current,
                    100 + int(level), current, delivery_id,
                ),
            )
            receipt = self._operator_receipt(
                connection, row, "escalate", actor_id,
                {"to": destination, "level": int(level)}, current,
            )
            updated = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
        return {"item": _delivery_row(updated), "action_receipt": receipt}

    def send_now(
        self,
        delivery_id: str,
        actor_id: str,
        *,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        """Override local deferral only; connector consent and receipt gates remain."""
        delivery_id = _safe_identifier(delivery_id, "delivery id")
        actor_id = _safe_identifier(actor_id, "actor id")
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = self._require_item(connection, delivery_id, states={"pending", "retry_wait"})
            connection.execute(
                """UPDATE delivery_items SET state='pending', available_at=?,
                       snoozed_until=NULL, operator_action_count=operator_action_count+1,
                       updated_at=? WHERE delivery_id=?""",
                (current, current, delivery_id),
            )
            receipt = self._operator_receipt(
                connection, row, "send_now", actor_id,
                {"connector_still_requires_opt_in": True}, current,
            )
            updated = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
        return {"item": _delivery_row(updated), "action_receipt": receipt}

    def replay_quarantined(
        self,
        delivery_id: str,
        actor_id: str,
        *,
        expected_envelope_hash: str,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        """Replay the same idempotent owner operation after explicit review."""
        delivery_id = _safe_identifier(delivery_id, "delivery id")
        actor_id = _safe_identifier(actor_id, "actor id")
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = self._require_item(
                connection, delivery_id, states={"failed", "quarantined"}
            )
            if row["envelope_hash"] != str(expected_envelope_hash):
                raise IdempotencyConflict("delivery replay envelope hash is stale")
            connection.execute(
                """UPDATE delivery_items SET state='pending', attempt_count=0,
                       available_at=?, lease_owner=NULL, lease_expires_at=NULL,
                       last_error_code=NULL, last_error_summary=NULL,
                       receipt_id=NULL, receipt_owner=NULL, receipt_hash=NULL,
                       receipt_json=NULL, acknowledged_at=NULL,
                       operator_action_count=operator_action_count+1, updated_at=?
                   WHERE delivery_id=?""",
                (current, current, delivery_id),
            )
            receipt = self._operator_receipt(
                connection, row, "replay", actor_id,
                {
                    "envelope_hash": row["envelope_hash"],
                    "idempotency_key": row["idempotency_key"],
                    "remote_truth": False,
                }, current,
            )
            updated = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
        return {"item": _delivery_row(updated), "action_receipt": receipt}

    def history(self, delivery_id: str, *, limit: int = 200) -> dict[str, Any]:
        delivery_id = _safe_identifier(delivery_id, "delivery id")
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
            ).fetchone()
            receipts = connection.execute(
                """SELECT * FROM delivery_operator_receipts WHERE delivery_id=?
                   ORDER BY occurred_at, action_receipt_id LIMIT ?""",
                (delivery_id, max(1, min(int(limit), 1000))),
            ).fetchall()
        if row is None:
            raise KeyError(delivery_id)
        return {
            "schema": "hapa.red-team.delivery-history.v1",
            "item": _delivery_row(row),
            "operator_actions": [
                {
                    **{key: value for key, value in dict(receipt).items() if key != "payload_json"},
                    "payload": json.loads(receipt["payload_json"]),
                }
                for receipt in receipts
            ],
            "events": self.store.aggregate_events("delivery", delivery_id)[-limit:],
        }

    @staticmethod
    def _require_item(
        connection: sqlite3.Connection,
        delivery_id: str,
        *,
        states: set[str] | None = None,
    ) -> sqlite3.Row:
        row = connection.execute(
            "SELECT * FROM delivery_items WHERE delivery_id=?", (delivery_id,)
        ).fetchone()
        if row is None:
            raise KeyError(delivery_id)
        if states is not None and row["state"] not in states:
            raise ValueError("delivery state does not permit this operator action")
        return row

    def _operator_receipt(
        self,
        connection: sqlite3.Connection,
        row: Mapping[str, Any],
        action: str,
        actor_id: str,
        payload: Mapping[str, Any],
        occurred_at: str,
    ) -> dict[str, Any]:
        safe_payload = sanitize_operational_payload(payload)
        body = {
            "schema": "hapa.red-team.delivery-operator-action.v1",
            "delivery_id": row["delivery_id"],
            "connector_id": row["connector_id"],
            "action": _safe_identifier(action, "delivery action"),
            "actor_id": actor_id,
            "envelope_hash": row["envelope_hash"],
            "payload": safe_payload,
            "occurred_at": occurred_at,
            "remote_truth": False,
        }
        action_hash = content_hash(body)
        receipt_id = f"delivery-action-{uuid.uuid4().hex}"
        connection.execute(
            """INSERT INTO delivery_operator_receipts(
                   action_receipt_id, delivery_id, action, actor_id,
                   action_hash, payload_json, occurred_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                receipt_id, row["delivery_id"], action, actor_id,
                action_hash, canonical_json(safe_payload), occurred_at,
            ),
        )
        self.store.append_in_connection(
            connection,
            "delivery",
            row["delivery_id"],
            f"delivery.operator.{action}",
            {**body, "action_receipt_id": receipt_id, "action_hash": action_hash},
            occurred_at=occurred_at,
            event_id=f"evt-{receipt_id}",
        )
        return {**body, "action_receipt_id": receipt_id, "action_hash": action_hash}

    def list_items(
        self,
        *,
        connector_id: str | None = None,
        states: Sequence[str] | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        values: list[Any] = []
        if connector_id is not None:
            clauses.append("connector_id=?")
            values.append(_safe_identifier(connector_id, "connector id"))
        if states:
            requested = set(states)
            if requested - DELIVERY_STATES - LEGACY_DELIVERY_STATES:
                raise ValueError("delivery state is invalid")
            expanded = set(requested - LEGACY_DELIVERY_STATES)
            if requested & LEGACY_DELIVERY_STATES:
                expanded.update({"failed", "quarantined"})
            clauses.append("state IN (" + ",".join("?" for _ in expanded) + ")")
            values.extend(sorted(expanded))
        query = "SELECT * FROM delivery_items"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at DESC, delivery_id LIMIT ?"
        values.append(max(1, min(int(limit), 1000)))
        with self.store._connect() as connection:
            rows = connection.execute(query, values).fetchall()
        return [_delivery_row(row) or {} for row in rows]

    def stats(self) -> dict[str, Any]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT state, COUNT(*) AS count FROM delivery_items GROUP BY state"
            ).fetchall()
            oldest = connection.execute(
                """SELECT created_at FROM delivery_items
                   WHERE state IN ('pending','retry_wait') ORDER BY created_at LIMIT 1"""
            ).fetchone()
            enabled = int(
                connection.execute(
                    "SELECT COUNT(*) FROM delivery_connectors WHERE enabled=1"
                ).fetchone()[0]
            )
        counts = {state: 0 for state in DELIVERY_STATES}
        counts.update({row["state"]: int(row["count"]) for row in rows})
        return {
            "counts": counts,
            "pending": counts["pending"] + counts["retry_wait"],
            "delivering": counts["delivering"],
            "acknowledged": counts["acknowledged"],
            "failed": counts["failed"],
            "quarantined": counts["quarantined"],
            "dead_letter": counts["failed"] + counts["quarantined"],
            "enabled_connectors": enabled,
            "oldest_pending_at": oldest["created_at"] if oldest else None,
        }

    @staticmethod
    def _connector(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        item = dict(row)
        item["enabled"] = bool(item["enabled"])
        contract = CONNECTOR_CONTRACTS.get(item["connector_id"])
        if contract is not None:
            item["contract"] = contract.public()
        return item


class DigestBuilder:
    """Create sanitized daily/weekly operator briefings without publishing them."""

    def build(
        self,
        *,
        kind: str,
        period_end: datetime | str | None = None,
        telemetry: Mapping[str, Any] | None = None,
        alerts: Sequence[Mapping[str, Any]] | None = None,
        slo_results: Sequence[Mapping[str, Any]] | None = None,
        coverage: Mapping[str, Any] | None = None,
        delivery: Mapping[str, Any] | None = None,
        security_summary: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if kind not in {"daily", "weekly"}:
            raise ValueError("digest kind must be daily or weekly")
        end = _as_datetime(period_end)
        start = end - timedelta(days=1 if kind == "daily" else 7)
        safe_telemetry = sanitize_operational_payload(telemetry or {})
        safe_alerts = [sanitize_operational_payload(item) for item in list(alerts or [])[:20]]
        safe_slos = [sanitize_operational_payload(item) for item in list(slo_results or [])[:20]]
        safe_coverage = sanitize_operational_payload(coverage or {})
        safe_delivery = sanitize_operational_payload(delivery or {})
        safe_security = sanitize_operational_payload(security_summary or {})
        active_alerts = [item for item in safe_alerts if item.get("state") != "resolved"]
        breached = [item for item in safe_slos if item.get("status") == "breached"]
        changes = int(safe_security.get("new_findings", 0) or 0) + int(
            safe_security.get("regressions", 0) or 0
        )
        if not active_alerts and not breached and not changes:
            headline = "No important security changes require attention."
        else:
            headline = (
                f"{len(active_alerts)} active alert(s), {len(breached)} breached SLO(s), "
                f"and {changes} new or regressed finding(s) need review."
            )
        top_alert_lines = [
            f"- [{str(item.get('severity', 'info')).upper()}] {sanitize_text(item.get('title', 'Alert'), limit=120)}"
            for item in active_alerts[:10]
        ] or ["- No active alerts."]
        coverage_counts = safe_coverage.get("counts", {}) if isinstance(safe_coverage, dict) else {}
        delivery_pending = safe_delivery.get("pending", 0) if isinstance(safe_delivery, dict) else 0
        markdown = "\n".join(
            [
                f"# Hapa Red Team {kind.title()} Security Briefing",
                "",
                f"Period: {_iso(start)} to {_iso(end)}",
                "",
                f"## What changed\n\n{headline}",
                "",
                "## Needs attention",
                "",
                *top_alert_lines,
                "",
                "## Coverage and delivery",
                "",
                f"- Fresh coverage: {int(coverage_counts.get('fresh', 0) or 0)}",
                f"- Stale coverage: {int(coverage_counts.get('stale', 0) or 0)}",
                f"- Never observed: {int(coverage_counts.get('never', 0) or 0)}",
                f"- Pending receipt-backed deliveries: {int(delivery_pending or 0)}",
                "",
                "This briefing contains sanitized summaries only; raw evidence remains local.",
            ]
        )
        body = {
            "kind": kind,
            "period_start": _iso(start),
            "period_end": _iso(end),
            "headline": headline,
            "telemetry": safe_telemetry,
            "alerts": safe_alerts,
            "slo_results": safe_slos,
            "coverage": safe_coverage,
            "delivery": safe_delivery,
            "security_summary": safe_security,
            "contains_raw_evidence": False,
            "visibility": "private",
        }
        digest_hash = content_hash(body)
        return {
            "schema": "hapa.red-team.security-digest.v1",
            "id": f"digest-{kind}-{end.strftime('%Y%m%d')}-{digest_hash.split(':', 1)[1][:12]}",
            **body,
            "digest_hash": digest_hash,
            "markdown": markdown,
            "publication_state": "local_preview",
            "owner_receipt_id": None,
        }


__all__ = [
    "ConnectorDisabled",
    "DeliveryOutbox",
    "DigestBuilder",
    "ReceiptError",
]
