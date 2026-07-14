"""Durable, local-first Sentinel Mesh operational primitives.

The tables in this module are mutable operational projections.  Every material
state transition is also appended to :class:`EventStore` in the same SQLite
transaction, preserving the canonical append-only truth plane.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Mapping, Sequence

from .policy import PolicyDenied, validate_local_url
from .storage import EventStore
from .util import canonical_json, content_hash, sanitize_text, utc_now


JOB_STATES = {
    "queued",
    "leased",
    "running",
    "retry_wait",
    "succeeded",
    "quarantined",
    "cancelled",
}
TERMINAL_JOB_STATES = {"succeeded", "quarantined", "cancelled"}
LEGACY_JOB_STATES = {"dead_letter"}
ALLOWED_CANDIDATE_STATES = {"candidate", "approved", "ignored", "quarantined"}
ALLOWED_CRITICALITIES = {"critical", "high", "medium", "low"}
ALLOWED_DATA_CLASSES = {"public", "internal", "confidential", "restricted"}
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$")
_SENSITIVE_KEY = re.compile(
    r"(?i)(authorization|cookie|credential|password|passwd|secret|token|api[_-]?key|private[_-]?key)"
)
_MAX_OPERATIONAL_JSON_BYTES = 32 * 1024


class IdempotencyConflict(RuntimeError):
    """An idempotency key was reused for different work."""


class LeaseConflict(RuntimeError):
    """A worker attempted to mutate work it does not currently lease."""


class RetryableJobError(RuntimeError):
    """A worker failure that may be retried within the configured budget."""

    def __init__(self, code: str, summary: str):
        super().__init__(summary)
        self.code = _safe_identifier(code, "error code")


class PermanentJobError(RuntimeError):
    """A worker failure that should move directly to quarantine."""

    def __init__(self, code: str, summary: str):
        super().__init__(summary)
        self.code = _safe_identifier(code, "error code")


class CancelledJobError(RuntimeError):
    """A cooperative worker cancellation."""


def _safe_identifier(value: object, label: str = "identifier") -> str:
    result = str(value or "").strip()
    if not _IDENTIFIER.fullmatch(result):
        raise ValueError(f"{label} is invalid")
    return result


def _as_datetime(value: datetime | str | None = None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime | str | None = None) -> str:
    parsed = _as_datetime(value)
    return parsed.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _from_json(value: str | None) -> Any:
    return json.loads(value) if value else None


def sanitize_operational_payload(value: Any, *, _depth: int = 0) -> Any:
    """Bound and scrub an operational payload before it reaches local state.

    Runtime credentials belong in Hapa Keys or process-local secret references,
    never in job, delivery, telemetry, alert, or audit payloads.
    """
    if _depth > 8:
        return "[TRUNCATED_DEPTH]"
    if isinstance(value, Mapping):
        safe: dict[str, Any] = {}
        for index, (raw_key, item) in enumerate(value.items()):
            if index >= 128:
                safe["_truncated_keys"] = True
                break
            key = sanitize_text(raw_key, limit=120)
            safe[key] = (
                "[REDACTED]"
                if _SENSITIVE_KEY.search(key)
                else sanitize_operational_payload(item, _depth=_depth + 1)
            )
        result: Any = safe
    elif isinstance(value, (list, tuple)):
        result = [
            sanitize_operational_payload(item, _depth=_depth + 1)
            for item in list(value)[:256]
        ]
        if len(value) > 256:
            result.append("[TRUNCATED_ITEMS]")
    elif isinstance(value, str):
        result = sanitize_text(value, limit=2000)
    elif value is None or isinstance(value, (bool, int, float)):
        result = value
    else:
        result = sanitize_text(value, limit=500)
    if _depth == 0 and len(canonical_json(result).encode("utf-8")) > _MAX_OPERATIONAL_JSON_BYTES:
        raise ValueError("operational payload exceeds the bounded local limit")
    return result


def _row_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    result = dict(row)
    for key in tuple(result):
        if key.endswith("_json"):
            result[key.removesuffix("_json")] = _from_json(result.pop(key))
    if "enabled" in result:
        result["enabled"] = bool(result["enabled"])
    return result


class OperationsDatabase:
    """Idempotently install Sentinel Mesh operational projections."""

    def __init__(self, store: EventStore):
        self.store = store
        self._lock = threading.RLock()
        self._initialize()

    def _initialize(self) -> None:
        with self.store._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS ops_jobs (
                    job_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    state TEXT NOT NULL,
                    priority INTEGER NOT NULL DEFAULT 0,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL,
                    available_at TEXT NOT NULL,
                    deadline_at TEXT,
                    lease_owner TEXT,
                    lease_expires_at TEXT,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    correlation_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_error_code TEXT,
                    last_error_summary TEXT,
                    result_json TEXT,
                    CHECK(state IN ('queued','leased','running','retry_wait','succeeded','quarantined','cancelled'))
                );
                CREATE INDEX IF NOT EXISTS ops_jobs_available_idx
                    ON ops_jobs(state, available_at, priority DESC, created_at);
                CREATE INDEX IF NOT EXISTS ops_jobs_lease_idx
                    ON ops_jobs(state, lease_expires_at);
                CREATE TRIGGER IF NOT EXISTS ops_jobs_immutable_contract_fields
                    BEFORE UPDATE ON ops_jobs
                    WHEN NEW.job_id != OLD.job_id
                      OR NEW.kind != OLD.kind
                      OR NEW.payload_json != OLD.payload_json
                      OR NEW.payload_hash != OLD.payload_hash
                      OR NEW.max_attempts != OLD.max_attempts
                      OR COALESCE(NEW.deadline_at, '') != COALESCE(OLD.deadline_at, '')
                      OR NEW.idempotency_key != OLD.idempotency_key
                      OR NEW.correlation_id != OLD.correlation_id
                      OR NEW.created_at != OLD.created_at
                    BEGIN SELECT RAISE(ABORT, 'job contract fields are immutable'); END;

                CREATE TABLE IF NOT EXISTS ops_job_contracts (
                    job_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    scope_snapshot_json TEXT NOT NULL,
                    scope_snapshot_hash TEXT NOT NULL,
                    budget_json TEXT NOT NULL,
                    budget_hash TEXT NOT NULL,
                    lease_policy_json TEXT NOT NULL,
                    lease_policy_hash TEXT NOT NULL,
                    max_attempts INTEGER NOT NULL,
                    deadline_at TEXT,
                    idempotency_key TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS ops_job_contracts_no_update
                    BEFORE UPDATE ON ops_job_contracts
                    BEGIN SELECT RAISE(ABORT, 'job contracts are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS ops_job_contracts_no_delete
                    BEFORE DELETE ON ops_job_contracts
                    BEGIN SELECT RAISE(ABORT, 'job contracts are immutable'); END;

                CREATE TABLE IF NOT EXISTS ops_job_attempt_receipts (
                    receipt_id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL,
                    attempt_number INTEGER NOT NULL,
                    budget_attempt_number INTEGER NOT NULL,
                    worker_id TEXT NOT NULL,
                    leased_at TEXT NOT NULL,
                    lease_expires_at TEXT NOT NULL,
                    lease_seconds REAL NOT NULL,
                    UNIQUE(job_id, attempt_number)
                );
                CREATE INDEX IF NOT EXISTS ops_job_attempt_receipts_job_idx
                    ON ops_job_attempt_receipts(job_id, attempt_number);
                CREATE TRIGGER IF NOT EXISTS ops_job_attempt_receipts_no_update
                    BEFORE UPDATE ON ops_job_attempt_receipts
                    BEGIN SELECT RAISE(ABORT, 'job attempt receipts are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS ops_job_attempt_receipts_no_delete
                    BEFORE DELETE ON ops_job_attempt_receipts
                    BEGIN SELECT RAISE(ABORT, 'job attempt receipts are immutable'); END;

                CREATE TABLE IF NOT EXISTS ops_job_outputs (
                    output_id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL,
                    output_key TEXT NOT NULL,
                    attempt_number INTEGER NOT NULL,
                    worker_id TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    result_hash TEXT NOT NULL,
                    committed_at TEXT NOT NULL,
                    UNIQUE(job_id, output_key)
                );
                CREATE INDEX IF NOT EXISTS ops_job_outputs_job_idx
                    ON ops_job_outputs(job_id, committed_at);
                CREATE TRIGGER IF NOT EXISTS ops_job_outputs_no_update
                    BEFORE UPDATE ON ops_job_outputs
                    BEGIN SELECT RAISE(ABORT, 'job outputs are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS ops_job_outputs_no_delete
                    BEFORE DELETE ON ops_job_outputs
                    BEGIN SELECT RAISE(ABORT, 'job outputs are immutable'); END;

                CREATE TABLE IF NOT EXISTS ops_watch_plans (
                    plan_id TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL DEFAULT 0,
                    target_id TEXT NOT NULL,
                    card_id TEXT NOT NULL,
                    scope_grant_id TEXT NOT NULL,
                    interval_seconds REAL NOT NULL,
                    jitter_seconds REAL NOT NULL DEFAULT 0,
                    next_due_at TEXT NOT NULL,
                    last_enqueued_at TEXT,
                    missed_policy TEXT NOT NULL,
                    request_budget INTEGER NOT NULL,
                    time_budget_seconds REAL NOT NULL,
                    priority INTEGER NOT NULL DEFAULT 0,
                    target_selection_json TEXT NOT NULL DEFAULT '{}',
                    card_selection_json TEXT NOT NULL DEFAULT '{}',
                    quiet_hours_json TEXT NOT NULL DEFAULT '[]',
                    maintenance_windows_json TEXT NOT NULL DEFAULT '[]',
                    timezone_name TEXT NOT NULL DEFAULT 'UTC',
                    scope_snapshot_json TEXT NOT NULL DEFAULT '{}',
                    budget_json TEXT NOT NULL DEFAULT '{}',
                    generation INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    CHECK(enabled IN (0,1)),
                    CHECK(interval_seconds >= 5),
                    CHECK(jitter_seconds >= 0),
                    CHECK(missed_policy IN ('coalesce','catch_up_one'))
                );
                CREATE INDEX IF NOT EXISTS ops_watch_plans_due_idx
                    ON ops_watch_plans(enabled, next_due_at);

                CREATE TABLE IF NOT EXISTS ops_watch_plan_contracts (
                    plan_id TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    target_selection_json TEXT NOT NULL,
                    target_selection_hash TEXT NOT NULL,
                    card_selection_json TEXT NOT NULL,
                    card_selection_hash TEXT NOT NULL,
                    scope_snapshot_json TEXT NOT NULL,
                    scope_snapshot_hash TEXT NOT NULL,
                    budget_json TEXT NOT NULL,
                    budget_hash TEXT NOT NULL,
                    cadence_json TEXT NOT NULL,
                    cadence_hash TEXT NOT NULL,
                    quiet_hours_json TEXT NOT NULL,
                    maintenance_windows_json TEXT NOT NULL,
                    missed_policy TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY(plan_id, generation)
                );
                CREATE TRIGGER IF NOT EXISTS ops_watch_plan_contracts_no_update
                    BEFORE UPDATE ON ops_watch_plan_contracts
                    BEGIN SELECT RAISE(ABORT, 'watch plan contracts are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS ops_watch_plan_contracts_no_delete
                    BEFORE DELETE ON ops_watch_plan_contracts
                    BEGIN SELECT RAISE(ABORT, 'watch plan contracts are immutable'); END;

                CREATE TABLE IF NOT EXISTS ops_supervisor_leases (
                    lease_name TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    heartbeat_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ops_supervisor_controls (
                    lease_name TEXT PRIMARY KEY,
                    desired_state TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    changed_by TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    changed_at TEXT NOT NULL,
                    CHECK(desired_state IN ('running','draining','stopped'))
                );

                CREATE TABLE IF NOT EXISTS ops_supervisor_runtime (
                    lease_name TEXT PRIMARY KEY,
                    restart_epoch INTEGER NOT NULL DEFAULT 0,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    backoff_until TEXT,
                    circuit_open_until TEXT,
                    last_started_at TEXT,
                    last_stopped_at TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ops_supervisor_receipts (
                    receipt_id TEXT PRIMARY KEY,
                    lease_name TEXT NOT NULL,
                    action TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    actor_id TEXT,
                    status TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ops_supervisor_receipts_lease_idx
                    ON ops_supervisor_receipts(lease_name, observed_at);
                CREATE TRIGGER IF NOT EXISTS ops_supervisor_receipts_no_update
                    BEFORE UPDATE ON ops_supervisor_receipts
                    BEGIN SELECT RAISE(ABORT, 'supervisor receipts are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS ops_supervisor_receipts_no_delete
                    BEFORE DELETE ON ops_supervisor_receipts
                    BEGIN SELECT RAISE(ABORT, 'supervisor receipts are immutable'); END;

                CREATE TABLE IF NOT EXISTS ops_candidates (
                    node_id TEXT PRIMARY KEY,
                    base_url TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    service_type TEXT NOT NULL,
                    health_state TEXT NOT NULL,
                    capabilities_hash TEXT NOT NULL,
                    supported_operations_json TEXT NOT NULL,
                    source TEXT NOT NULL,
                    state TEXT NOT NULL,
                    approved_target_id TEXT,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    reviewed_at TEXT,
                    owner_id TEXT NOT NULL DEFAULT 'unknown',
                    owner_contact TEXT NOT NULL DEFAULT '',
                    criticality TEXT NOT NULL DEFAULT 'medium',
                    data_class TEXT NOT NULL DEFAULT 'internal',
                    maintenance_windows_json TEXT NOT NULL DEFAULT '[]',
                    provenance_json TEXT NOT NULL DEFAULT '{}',
                    relationships_hash TEXT NOT NULL DEFAULT '',
                    ownership_hash TEXT NOT NULL DEFAULT '',
                    policy_hash TEXT NOT NULL DEFAULT '',
                    candidate_fingerprint TEXT NOT NULL DEFAULT '',
                    reviewed_fingerprint TEXT,
                    review_required INTEGER NOT NULL DEFAULT 1,
                    scope_draft_json TEXT,
                    CHECK(state IN ('candidate','approved','ignored','quarantined'))
                );

                CREATE TABLE IF NOT EXISTS ops_candidate_drift (
                    drift_id TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL,
                    categories_json TEXT NOT NULL,
                    prior_fingerprint TEXT NOT NULL,
                    current_fingerprint TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    CHECK(prior_fingerprint != current_fingerprint)
                );
                CREATE INDEX IF NOT EXISTS ops_candidate_drift_node_idx
                    ON ops_candidate_drift(node_id, observed_at);
                CREATE TRIGGER IF NOT EXISTS ops_candidate_drift_no_update
                    BEFORE UPDATE ON ops_candidate_drift
                    BEGIN SELECT RAISE(ABORT, 'candidate drift is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS ops_candidate_drift_no_delete
                    BEFORE DELETE ON ops_candidate_drift
                    BEGIN SELECT RAISE(ABORT, 'candidate drift is append-only'); END;

                CREATE TABLE IF NOT EXISTS ops_coverage (
                    target_id TEXT NOT NULL,
                    card_id TEXT NOT NULL,
                    last_attempt_at TEXT,
                    last_success_at TEXT,
                    last_status TEXT NOT NULL,
                    last_run_id TEXT,
                    observation_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(target_id, card_id)
                );

                CREATE TABLE IF NOT EXISTS ops_coverage_expectations (
                    target_id TEXT NOT NULL,
                    card_id TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    criticality TEXT NOT NULL,
                    cadence_seconds REAL NOT NULL,
                    continuous_safe INTEGER NOT NULL,
                    policy_digest TEXT NOT NULL,
                    estimated_requests INTEGER NOT NULL,
                    estimated_seconds REAL NOT NULL,
                    estimated_cost_units REAL NOT NULL,
                    active INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(target_id, card_id),
                    CHECK(continuous_safe IN (0,1)),
                    CHECK(active IN (0,1)),
                    CHECK(cadence_seconds >= 5),
                    CHECK(estimated_requests >= 1),
                    CHECK(estimated_seconds > 0),
                    CHECK(estimated_cost_units >= 0)
                );

                CREATE TABLE IF NOT EXISTS ops_coverage_observations (
                    observation_id TEXT PRIMARY KEY,
                    target_id TEXT NOT NULL,
                    card_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    successful INTEGER NOT NULL,
                    attempted_at TEXT NOT NULL,
                    run_id TEXT,
                    CHECK(successful IN (0,1))
                );
                CREATE INDEX IF NOT EXISTS ops_coverage_observations_pair_idx
                    ON ops_coverage_observations(target_id, card_id, attempted_at);
                CREATE TRIGGER IF NOT EXISTS ops_coverage_observations_no_update
                    BEFORE UPDATE ON ops_coverage_observations
                    BEGIN SELECT RAISE(ABORT, 'coverage observations are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS ops_coverage_observations_no_delete
                    BEFORE DELETE ON ops_coverage_observations
                    BEGIN SELECT RAISE(ABORT, 'coverage observations are append-only'); END;
                """
            )
            self._migrate_job_quarantine_state(connection)
            # These additive migrations keep state roots created by RT-14 usable.
            existing_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(ops_watch_plans)").fetchall()
            }
            additions = {
                "target_selection_json": "TEXT NOT NULL DEFAULT '{}'",
                "card_selection_json": "TEXT NOT NULL DEFAULT '{}'",
                "quiet_hours_json": "TEXT NOT NULL DEFAULT '[]'",
                "maintenance_windows_json": "TEXT NOT NULL DEFAULT '[]'",
                "timezone_name": "TEXT NOT NULL DEFAULT 'UTC'",
                "scope_snapshot_json": "TEXT NOT NULL DEFAULT '{}'",
                "budget_json": "TEXT NOT NULL DEFAULT '{}'",
            }
            for name, definition in additions.items():
                if name not in existing_columns:
                    connection.execute(
                        f"ALTER TABLE ops_watch_plans ADD COLUMN {name} {definition}"
                    )
            runtime_columns = {
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(ops_supervisor_runtime)"
                ).fetchall()
            }
            if "backoff_until" not in runtime_columns:
                connection.execute(
                    "ALTER TABLE ops_supervisor_runtime ADD COLUMN backoff_until TEXT"
                )
            attempt_columns = {
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(ops_job_attempt_receipts)"
                ).fetchall()
            }
            if "budget_attempt_number" not in attempt_columns:
                connection.execute(
                    """ALTER TABLE ops_job_attempt_receipts
                       ADD COLUMN budget_attempt_number INTEGER NOT NULL DEFAULT 0"""
                )
            candidate_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(ops_candidates)").fetchall()
            }
            candidate_additions = {
                "owner_id": "TEXT NOT NULL DEFAULT 'unknown'",
                "owner_contact": "TEXT NOT NULL DEFAULT ''",
                "criticality": "TEXT NOT NULL DEFAULT 'medium'",
                "data_class": "TEXT NOT NULL DEFAULT 'internal'",
                "maintenance_windows_json": "TEXT NOT NULL DEFAULT '[]'",
                "provenance_json": "TEXT NOT NULL DEFAULT '{}'",
                "relationships_hash": "TEXT NOT NULL DEFAULT ''",
                "ownership_hash": "TEXT NOT NULL DEFAULT ''",
                "policy_hash": "TEXT NOT NULL DEFAULT ''",
                "candidate_fingerprint": "TEXT NOT NULL DEFAULT ''",
                "reviewed_fingerprint": "TEXT",
                "review_required": "INTEGER NOT NULL DEFAULT 1",
                "scope_draft_json": "TEXT",
            }
            for name, definition in candidate_additions.items():
                if name not in candidate_columns:
                    connection.execute(
                        f"ALTER TABLE ops_candidates ADD COLUMN {name} {definition}"
                    )
            # Capture the persisted invariants of RT-14 rows once.  This does not
            # invent authorization: scope is derived only from the already-stored
            # payload/plan identifier, and the exact target/Card IDs already exist.
            legacy_jobs = connection.execute(
                """SELECT j.* FROM ops_jobs j
                   LEFT JOIN ops_job_contracts c ON c.job_id=j.job_id
                   WHERE c.job_id IS NULL"""
            ).fetchall()
            default_lease_policy = {
                "minimum_seconds": 1.0,
                "maximum_seconds": 3600.0,
                "renewable": True,
            }
            for row in legacy_jobs:
                payload = _from_json(row["payload_json"]) or {}
                scope = (
                    {"scope_grant_id": payload.get("scope_grant_id")}
                    if isinstance(payload, Mapping) and payload.get("scope_grant_id")
                    else {}
                )
                budget = {
                    key: payload[key]
                    for key in ("request_budget", "time_budget_seconds")
                    if isinstance(payload, Mapping) and key in payload
                }
                connection.execute(
                    """INSERT INTO ops_job_contracts(
                           job_id, kind, payload_hash, scope_snapshot_json,
                           scope_snapshot_hash, budget_json, budget_hash,
                           lease_policy_json, lease_policy_hash, max_attempts,
                           deadline_at, idempotency_key, created_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        row["job_id"], row["kind"], row["payload_hash"],
                        canonical_json(scope), content_hash(scope),
                        canonical_json(budget), content_hash(budget),
                        canonical_json(default_lease_policy),
                        content_hash(default_lease_policy), int(row["max_attempts"]),
                        row["deadline_at"], row["idempotency_key"], row["created_at"],
                    ),
                )
            legacy_plans = connection.execute(
                """SELECT p.* FROM ops_watch_plans p
                   LEFT JOIN ops_watch_plan_contracts c
                     ON c.plan_id=p.plan_id AND c.generation=p.generation
                   WHERE c.plan_id IS NULL"""
            ).fetchall()
            for row in legacy_plans:
                target_selection = {"mode": "exact", "target_ids": [row["target_id"]]}
                card_selection = {"mode": "exact", "card_ids": [row["card_id"]]}
                scope = {"scope_grant_id": row["scope_grant_id"]}
                budget = {
                    "request_budget": int(row["request_budget"]),
                    "time_budget_seconds": float(row["time_budget_seconds"]),
                }
                cadence = {
                    "interval_seconds": float(row["interval_seconds"]),
                    "jitter_seconds": float(row["jitter_seconds"]),
                    "timezone_name": "UTC",
                }
                connection.execute(
                    """UPDATE ops_watch_plans SET target_selection_json=?,
                           card_selection_json=?, quiet_hours_json='[]',
                           maintenance_windows_json='[]', timezone_name='UTC',
                           scope_snapshot_json=?, budget_json=? WHERE plan_id=?""",
                    (
                        canonical_json(target_selection), canonical_json(card_selection),
                        canonical_json(scope), canonical_json(budget), row["plan_id"],
                    ),
                )
                connection.execute(
                    """INSERT INTO ops_watch_plan_contracts(
                           plan_id, generation, target_selection_json,
                           target_selection_hash, card_selection_json,
                           card_selection_hash, scope_snapshot_json,
                           scope_snapshot_hash, budget_json, budget_hash,
                           cadence_json, cadence_hash, quiet_hours_json,
                           maintenance_windows_json, missed_policy, created_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', '[]', ?, ?)""",
                    (
                        row["plan_id"], int(row["generation"]),
                        canonical_json(target_selection), content_hash(target_selection),
                        canonical_json(card_selection), content_hash(card_selection),
                        canonical_json(scope), content_hash(scope), canonical_json(budget),
                        content_hash(budget), canonical_json(cadence), content_hash(cadence),
                        row["missed_policy"], row["created_at"],
                    ),
                )

    def _migrate_job_quarantine_state(self, connection: sqlite3.Connection) -> None:
        """Replace the legacy dead-letter projection with RT-15 quarantine.

        SQLite cannot alter a CHECK constraint in place.  The rebuild is one
        transaction, preserves every job field, and records a canonical receipt
        for each legacy poisoned job whose projection name changes.
        """

        schema = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='ops_jobs'"
        ).fetchone()
        if schema is None or "'quarantined'" in str(schema["sql"]):
            return
        legacy_quarantined = connection.execute(
            "SELECT job_id, correlation_id FROM ops_jobs WHERE state='dead_letter'"
        ).fetchall()
        connection.execute("BEGIN IMMEDIATE")
        try:
            connection.execute("DROP TRIGGER IF EXISTS ops_jobs_immutable_contract_fields")
            connection.execute("DROP INDEX IF EXISTS ops_jobs_available_idx")
            connection.execute("DROP INDEX IF EXISTS ops_jobs_lease_idx")
            connection.execute("ALTER TABLE ops_jobs RENAME TO ops_jobs_legacy_rt15")
            connection.execute(
                """CREATE TABLE ops_jobs (
                       job_id TEXT PRIMARY KEY,
                       kind TEXT NOT NULL,
                       payload_json TEXT NOT NULL,
                       payload_hash TEXT NOT NULL,
                       state TEXT NOT NULL,
                       priority INTEGER NOT NULL DEFAULT 0,
                       attempt_count INTEGER NOT NULL DEFAULT 0,
                       max_attempts INTEGER NOT NULL,
                       available_at TEXT NOT NULL,
                       deadline_at TEXT,
                       lease_owner TEXT,
                       lease_expires_at TEXT,
                       idempotency_key TEXT NOT NULL UNIQUE,
                       correlation_id TEXT NOT NULL,
                       created_at TEXT NOT NULL,
                       updated_at TEXT NOT NULL,
                       last_error_code TEXT,
                       last_error_summary TEXT,
                       result_json TEXT,
                       CHECK(state IN (
                           'queued','leased','running','retry_wait','succeeded',
                           'quarantined','cancelled'
                       ))
                   )"""
            )
            connection.execute(
                """INSERT INTO ops_jobs(
                       job_id, kind, payload_json, payload_hash, state, priority,
                       attempt_count, max_attempts, available_at, deadline_at,
                       lease_owner, lease_expires_at, idempotency_key,
                       correlation_id, created_at, updated_at, last_error_code,
                       last_error_summary, result_json
                   )
                   SELECT job_id, kind, payload_json, payload_hash,
                          CASE state WHEN 'dead_letter' THEN 'quarantined' ELSE state END,
                          priority, attempt_count, max_attempts, available_at,
                          deadline_at, lease_owner, lease_expires_at,
                          idempotency_key, correlation_id, created_at, updated_at,
                          last_error_code, last_error_summary, result_json
                   FROM ops_jobs_legacy_rt15"""
            )
            connection.execute("DROP TABLE ops_jobs_legacy_rt15")
            connection.execute(
                """CREATE INDEX ops_jobs_available_idx
                   ON ops_jobs(state, available_at, priority DESC, created_at)"""
            )
            connection.execute(
                """CREATE INDEX ops_jobs_lease_idx
                   ON ops_jobs(state, lease_expires_at)"""
            )
            connection.execute(
                """CREATE TRIGGER ops_jobs_immutable_contract_fields
                   BEFORE UPDATE ON ops_jobs
                   WHEN NEW.job_id != OLD.job_id
                     OR NEW.kind != OLD.kind
                     OR NEW.payload_json != OLD.payload_json
                     OR NEW.payload_hash != OLD.payload_hash
                     OR NEW.max_attempts != OLD.max_attempts
                     OR COALESCE(NEW.deadline_at, '') != COALESCE(OLD.deadline_at, '')
                     OR NEW.idempotency_key != OLD.idempotency_key
                     OR NEW.correlation_id != OLD.correlation_id
                     OR NEW.created_at != OLD.created_at
                   BEGIN SELECT RAISE(ABORT, 'job contract fields are immutable'); END"""
            )
            for row in legacy_quarantined:
                digest = hashlib.sha256(str(row["job_id"]).encode("utf-8")).hexdigest()
                self.store.append_in_connection(
                    connection,
                    "ops_job",
                    row["job_id"],
                    "ops.job.quarantine_state_migrated",
                    {
                        "job_id": row["job_id"],
                        "prior_state": "dead_letter",
                        "state": "quarantined",
                        "correlation_id": row["correlation_id"],
                    },
                    event_id=f"evt-ops-job-quarantine-migration-{digest}",
                )
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()


class DurableJobQueue(OperationsDatabase):
    """SQLite-backed jobs with cross-process leases and deterministic retries."""

    def enqueue(
        self,
        kind: str,
        payload: Mapping[str, Any],
        *,
        idempotency_key: str,
        priority: int = 0,
        max_attempts: int = 3,
        available_at: datetime | str | None = None,
        deadline_at: datetime | str | None = None,
        correlation_id: str | None = None,
        scope_snapshot: Mapping[str, Any] | None = None,
        budget: Mapping[str, Any] | None = None,
        lease_policy: Mapping[str, Any] | None = None,
        _connection: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        kind = _safe_identifier(kind, "job kind")
        idempotency_key = _safe_identifier(idempotency_key, "idempotency key")
        if not 1 <= int(max_attempts) <= 20:
            raise ValueError("max_attempts must be between 1 and 20")
        if not -1000 <= int(priority) <= 1000:
            raise ValueError("priority is outside the bounded range")
        safe_payload = sanitize_operational_payload(payload)
        payload_json = canonical_json(safe_payload)
        payload_hash = content_hash(safe_payload)
        digest = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()
        job_id = f"job-{digest[:32]}"
        correlation_id = _safe_identifier(
            correlation_id or f"corr-{digest[:24]}", "correlation id"
        )
        available = _iso(available_at)
        deadline = _iso(deadline_at) if deadline_at is not None else None
        if deadline is not None and deadline <= available:
            raise ValueError("job deadline must be later than availability")
        safe_scope = sanitize_operational_payload(
            scope_snapshot
            if scope_snapshot is not None
            else (
                {"scope_grant_id": safe_payload.get("scope_grant_id")}
                if isinstance(safe_payload, Mapping) and safe_payload.get("scope_grant_id")
                else {}
            )
        )
        safe_budget = sanitize_operational_payload(
            budget
            if budget is not None
            else {
                key: safe_payload[key]
                for key in ("request_budget", "time_budget_seconds")
                if isinstance(safe_payload, Mapping) and key in safe_payload
            }
        )
        safe_lease_policy = sanitize_operational_payload(
            lease_policy
            or {
                "minimum_seconds": 1.0,
                "maximum_seconds": 3600.0,
                "renewable": True,
            }
        )
        if not isinstance(safe_lease_policy, Mapping):
            raise ValueError("lease policy must be an object")
        lease_minimum = float(safe_lease_policy.get("minimum_seconds", 1.0))
        lease_maximum = float(safe_lease_policy.get("maximum_seconds", 3600.0))
        if not 1 <= lease_minimum <= lease_maximum <= 3600:
            raise ValueError("lease policy bounds are invalid")
        safe_lease_policy = {
            **safe_lease_policy,
            "minimum_seconds": lease_minimum,
            "maximum_seconds": lease_maximum,
            "renewable": bool(safe_lease_policy.get("renewable", True)),
        }
        contract_values = {
            "scope_snapshot_json": canonical_json(safe_scope),
            "scope_snapshot_hash": content_hash(safe_scope),
            "budget_json": canonical_json(safe_budget),
            "budget_hash": content_hash(safe_budget),
            "lease_policy_json": canonical_json(safe_lease_policy),
            "lease_policy_hash": content_hash(safe_lease_policy),
        }
        now = utc_now()
        connection_context = (
            nullcontext(_connection) if _connection is not None else self.store._connect()
        )
        with self._lock, connection_context as connection:
            if _connection is None:
                connection.execute("BEGIN IMMEDIATE")
            elif not connection.in_transaction:
                raise ValueError("internal enqueue connection requires an active transaction")
            existing = connection.execute(
                "SELECT * FROM ops_jobs WHERE idempotency_key = ?", (idempotency_key,)
            ).fetchone()
            if existing is not None:
                item = _row_dict(existing)
                if item is None or item["payload_hash"] != payload_hash or item["kind"] != kind:
                    raise IdempotencyConflict("idempotency key belongs to different work")
                contract = connection.execute(
                    "SELECT * FROM ops_job_contracts WHERE job_id=?", (item["job_id"],)
                ).fetchone()
                if contract is None:
                    # A pre-RT-15 state root is upgraded using the already-persisted
                    # job invariants; no mutable projection value is overwritten.
                    connection.execute(
                        """INSERT INTO ops_job_contracts(
                               job_id, kind, payload_hash, scope_snapshot_json,
                               scope_snapshot_hash, budget_json, budget_hash,
                               lease_policy_json, lease_policy_hash, max_attempts,
                               deadline_at, idempotency_key, created_at
                           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            item["job_id"], item["kind"], item["payload_hash"],
                            contract_values["scope_snapshot_json"],
                            contract_values["scope_snapshot_hash"],
                            contract_values["budget_json"],
                            contract_values["budget_hash"],
                            contract_values["lease_policy_json"],
                            contract_values["lease_policy_hash"],
                            int(item["max_attempts"]), item["deadline_at"],
                            item["idempotency_key"], item["created_at"],
                        ),
                    )
                    contract = connection.execute(
                        "SELECT * FROM ops_job_contracts WHERE job_id=?", (item["job_id"],)
                    ).fetchone()
                expected = {
                    "max_attempts": int(max_attempts),
                    "deadline_at": deadline,
                    **contract_values,
                }
                if any(contract[key] != value for key, value in expected.items()):
                    raise IdempotencyConflict(
                        "idempotency key was reused with a different immutable contract"
                    )
                return item
            connection.execute(
                """INSERT INTO ops_jobs(
                       job_id, kind, payload_json, payload_hash, state, priority,
                       attempt_count, max_attempts, available_at, deadline_at,
                       lease_owner, lease_expires_at, idempotency_key,
                       correlation_id, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, 'queued', ?, 0, ?, ?, ?, NULL, NULL, ?, ?, ?, ?)""",
                (
                    job_id,
                    kind,
                    payload_json,
                    payload_hash,
                    int(priority),
                    int(max_attempts),
                    available,
                    deadline,
                    idempotency_key,
                    correlation_id,
                    now,
                    now,
                ),
            )
            connection.execute(
                """INSERT INTO ops_job_contracts(
                       job_id, kind, payload_hash, scope_snapshot_json,
                       scope_snapshot_hash, budget_json, budget_hash,
                       lease_policy_json, lease_policy_hash, max_attempts,
                       deadline_at, idempotency_key, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    job_id, kind, payload_hash,
                    contract_values["scope_snapshot_json"],
                    contract_values["scope_snapshot_hash"],
                    contract_values["budget_json"], contract_values["budget_hash"],
                    contract_values["lease_policy_json"],
                    contract_values["lease_policy_hash"], int(max_attempts), deadline,
                    idempotency_key, now,
                ),
            )
            self.store.append_in_connection(
                connection,
                "ops_job",
                job_id,
                "ops.job.enqueued",
                {
                    "job_id": job_id,
                    "kind": kind,
                    "payload_hash": payload_hash,
                    "priority": int(priority),
                    "max_attempts": int(max_attempts),
                    "available_at": available,
                    "deadline_at": deadline,
                    "idempotency_key": idempotency_key,
                    "correlation_id": correlation_id,
                    "scope_snapshot_hash": contract_values["scope_snapshot_hash"],
                    "budget_hash": contract_values["budget_hash"],
                    "lease_policy_hash": contract_values["lease_policy_hash"],
                },
                occurred_at=now,
                event_id=f"evt-ops-enqueue-{digest}",
            )
            row = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
        return _row_dict(row) or {}

    def contract(self, job_id: str) -> dict[str, Any] | None:
        """Return the immutable execution contract captured at enqueue time."""
        job_id = _safe_identifier(job_id, "job id")
        with self.store._connect() as connection:
            return _row_dict(
                connection.execute(
                    "SELECT * FROM ops_job_contracts WHERE job_id=?", (job_id,)
                ).fetchone()
            )

    def verify_contract(self, job_id: str) -> dict[str, Any]:
        """Verify stored hashes and immutable job fields without mutating state."""
        job = self.get(job_id)
        contract = self.contract(job_id)
        if job is None or contract is None:
            return {"ok": False, "job_id": job_id, "reason": "contract_missing"}
        hash_checks = {
            "payload": job["payload_hash"] == contract["payload_hash"],
            "scope_snapshot": content_hash(contract["scope_snapshot"])
            == contract["scope_snapshot_hash"],
            "budget": content_hash(contract["budget"]) == contract["budget_hash"],
            "lease_policy": content_hash(contract["lease_policy"])
            == contract["lease_policy_hash"],
        }
        immutable_checks = {
            "kind": job["kind"] == contract["kind"],
            "max_attempts": int(job["max_attempts"]) == int(contract["max_attempts"]),
            "deadline_at": job["deadline_at"] == contract["deadline_at"],
            "idempotency_key": job["idempotency_key"] == contract["idempotency_key"],
        }
        return {
            "ok": all(hash_checks.values()) and all(immutable_checks.values()),
            "job_id": job_id,
            "hash_checks": hash_checks,
            "immutable_checks": immutable_checks,
        }

    def get(self, job_id: str) -> dict[str, Any] | None:
        job_id = _safe_identifier(job_id, "job id")
        with self.store._connect() as connection:
            return _row_dict(
                connection.execute(
                    "SELECT * FROM ops_jobs WHERE job_id = ?", (job_id,)
                ).fetchone()
            )

    def list_jobs(
        self, *, states: Sequence[str] | None = None, limit: int = 200
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 1000))
        values: list[Any] = []
        where = ""
        if states:
            invalid = set(states) - JOB_STATES - LEGACY_JOB_STATES
            if invalid:
                raise ValueError("unknown job state")
            normalized_states = tuple(
                "quarantined" if state == "dead_letter" else state for state in states
            )
            placeholders = ",".join("?" for _ in normalized_states)
            where = f" WHERE state IN ({placeholders})"
            values.extend(normalized_states)
        values.append(safe_limit)
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM ops_jobs"
                + where
                + " ORDER BY created_at DESC, job_id DESC LIMIT ?",
                values,
            ).fetchall()
        return [_row_dict(row) or {} for row in rows]

    def attempt_receipts(self, job_id: str) -> list[dict[str, Any]]:
        """Return the immutable initial lease receipt for every job attempt."""
        job_id = _safe_identifier(job_id, "job id")
        with self.store._connect() as connection:
            rows = connection.execute(
                """SELECT * FROM ops_job_attempt_receipts WHERE job_id=?
                   ORDER BY attempt_number""",
                (job_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def output(
        self, job_id: str, output_key: str | None = None
    ) -> dict[str, Any] | None:
        """Read an immutable committed domain output receipt."""
        job_id = _safe_identifier(job_id, "job id")
        key = _safe_identifier(output_key or f"job-output:{job_id}", "output key")
        with self.store._connect() as connection:
            return _row_dict(
                connection.execute(
                    "SELECT * FROM ops_job_outputs WHERE job_id=? AND output_key=?",
                    (job_id, key),
                ).fetchone()
            )

    def commit_domain_output(
        self,
        job_id: str,
        worker_id: str,
        result: Mapping[str, Any] | None = None,
        *,
        output_key: str | None = None,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        """Commit a handler result exactly once before queue acknowledgement.

        Handlers must remain side-effect free until they return.  A retry can then
        reuse this durable output without executing the handler a second time.
        """
        job_id = _safe_identifier(job_id, "job id")
        worker_id = _safe_identifier(worker_id, "worker id")
        key = _safe_identifier(output_key or f"job-output:{job_id}", "output key")
        safe_result = sanitize_operational_payload(result or {})
        result_json = canonical_json(safe_result)
        result_hash = content_hash(safe_result)
        current = _iso(now)
        output_digest = hashlib.sha256(f"{job_id}:{key}".encode("utf-8")).hexdigest()
        output_id = f"output-{output_digest[:32]}"
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT * FROM ops_job_outputs WHERE job_id=? AND output_key=?",
                (job_id, key),
            ).fetchone()
            if existing is not None:
                if existing["result_hash"] != result_hash:
                    raise IdempotencyConflict(
                        "domain output key belongs to a different result"
                    )
                return _row_dict(existing) or {}
            job = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
            if (
                job is None
                or job["state"] not in {"leased", "running"}
                or job["lease_owner"] != worker_id
                or job["lease_expires_at"] <= current
            ):
                raise LeaseConflict("domain output requires a current job lease")
            connection.execute(
                """INSERT INTO ops_job_outputs(
                       output_id, job_id, output_key, attempt_number, worker_id,
                       result_json, result_hash, committed_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    output_id, job_id, key, int(job["attempt_count"]), worker_id,
                    result_json, result_hash, current,
                ),
            )
            self.store.append_in_connection(
                connection,
                "ops_job_output",
                output_id,
                "ops.job.output_committed",
                {
                    "output_id": output_id,
                    "job_id": job_id,
                    "output_key": key,
                    "attempt": int(job["attempt_count"]),
                    "worker_id": worker_id,
                    "result_hash": result_hash,
                    "correlation_id": job["correlation_id"],
                },
                occurred_at=current,
                event_id=f"evt-ops-output-{output_digest}",
            )
            row = connection.execute(
                "SELECT * FROM ops_job_outputs WHERE output_id=?", (output_id,)
            ).fetchone()
        return _row_dict(row) or {}

    def complete_committed_output(
        self,
        job_id: str,
        worker_id: str,
        *,
        output_key: str | None = None,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        """Acknowledge a job from its existing immutable output receipt."""
        committed = self.output(job_id, output_key)
        if committed is None:
            raise ValueError("domain output has not been committed")
        return self.complete(job_id, worker_id, committed["result"], now=now)

    def lease(
        self,
        worker_id: str,
        *,
        lease_seconds: float = 30.0,
        kinds: Sequence[str] | None = None,
        now: datetime | str | None = None,
    ) -> dict[str, Any] | None:
        worker_id = _safe_identifier(worker_id, "worker id")
        if not 1 <= float(lease_seconds) <= 3600:
            raise ValueError("lease_seconds must be between 1 and 3600")
        current = _as_datetime(now)
        current_iso = _iso(current)
        expires = _iso(current + timedelta(seconds=float(lease_seconds)))
        clauses = ["state IN ('queued','retry_wait')", "available_at <= ?", "(deadline_at IS NULL OR deadline_at > ?)"]
        values: list[Any] = [current_iso, current_iso]
        if kinds:
            safe_kinds = [_safe_identifier(kind, "job kind") for kind in kinds]
            clauses.append("kind IN (" + ",".join("?" for _ in safe_kinds) + ")")
            values.extend(safe_kinds)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM ops_jobs WHERE "
                + " AND ".join(clauses)
                + " ORDER BY priority DESC, available_at ASC, created_at ASC LIMIT 1",
                values,
            ).fetchone()
            if row is None:
                return None
            job_id = row["job_id"]
            contract = connection.execute(
                "SELECT lease_policy_json FROM ops_job_contracts WHERE job_id=?",
                (job_id,),
            ).fetchone()
            if contract is not None:
                lease_policy = _from_json(contract["lease_policy_json"]) or {}
                minimum = float(lease_policy.get("minimum_seconds", 1.0))
                maximum = float(lease_policy.get("maximum_seconds", 3600.0))
                if not minimum <= float(lease_seconds) <= maximum:
                    raise ValueError("requested lease violates the immutable job policy")
            connection.execute(
                """UPDATE ops_jobs SET state='leased', lease_owner=?,
                       lease_expires_at=?, attempt_count=attempt_count+1,
                       updated_at=? WHERE job_id=?""",
                (worker_id, expires, current_iso, job_id),
            )
            attempt = int(row["attempt_count"]) + 1
            prior_receipt = connection.execute(
                """SELECT MAX(attempt_number) AS attempt_number
                   FROM ops_job_attempt_receipts WHERE job_id=?""",
                (job_id,),
            ).fetchone()
            attempt_sequence = int(prior_receipt["attempt_number"] or 0) + 1
            receipt_digest = hashlib.sha256(
                f"{job_id}:{attempt_sequence}:{worker_id}:{current_iso}".encode("utf-8")
            ).hexdigest()
            connection.execute(
                """INSERT INTO ops_job_attempt_receipts(
                       receipt_id, job_id, attempt_number, budget_attempt_number,
                       worker_id, leased_at, lease_expires_at, lease_seconds
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    f"lease-{receipt_digest[:32]}", job_id, attempt_sequence,
                    attempt, worker_id, current_iso, expires, float(lease_seconds),
                ),
            )
            self.store.append_in_connection(
                connection,
                "ops_job",
                job_id,
                "ops.job.leased",
                {
                    "job_id": job_id,
                    "worker_id": worker_id,
                    "attempt": attempt,
                    "lease_expires_at": expires,
                    "correlation_id": row["correlation_id"],
                },
                occurred_at=current_iso,
            )
            leased = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
        return _row_dict(leased)

    def start(self, job_id: str, worker_id: str, *, now: datetime | str | None = None) -> dict[str, Any]:
        return self._leased_transition(
            job_id,
            worker_id,
            from_states={"leased"},
            to_state="running",
            event_type="ops.job.started",
            now=now,
        )

    def renew(
        self,
        job_id: str,
        worker_id: str,
        *,
        lease_seconds: float = 30.0,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        job_id = _safe_identifier(job_id, "job id")
        worker_id = _safe_identifier(worker_id, "worker id")
        if not 1 <= float(lease_seconds) <= 3600:
            raise ValueError("lease_seconds must be between 1 and 3600")
        current = _as_datetime(now)
        current_iso = _iso(current)
        expires = _iso(current + timedelta(seconds=float(lease_seconds)))
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
            if row is None or row["state"] not in {"leased", "running"} or row["lease_owner"] != worker_id:
                raise LeaseConflict("job is not leased by this worker")
            if row["lease_expires_at"] <= current_iso:
                raise LeaseConflict("job lease has expired")
            contract = connection.execute(
                "SELECT lease_policy_json FROM ops_job_contracts WHERE job_id=?",
                (job_id,),
            ).fetchone()
            if contract is not None:
                policy = _from_json(contract["lease_policy_json"]) or {}
                if not bool(policy.get("renewable", True)):
                    raise LeaseConflict("immutable job policy forbids lease renewal")
                if not float(policy.get("minimum_seconds", 1.0)) <= float(
                    lease_seconds
                ) <= float(policy.get("maximum_seconds", 3600.0)):
                    raise ValueError("renewal violates the immutable job lease policy")
            connection.execute(
                "UPDATE ops_jobs SET lease_expires_at=?, updated_at=? WHERE job_id=?",
                (expires, current_iso, job_id),
            )
            self.store.append_in_connection(
                connection,
                "ops_job",
                job_id,
                "ops.job.lease_renewed",
                {
                    "job_id": job_id,
                    "worker_id": worker_id,
                    "attempt": int(row["attempt_count"]),
                    "prior_lease_expires_at": row["lease_expires_at"],
                    "lease_expires_at": expires,
                    "correlation_id": row["correlation_id"],
                },
                occurred_at=current_iso,
            )
            updated = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
        return _row_dict(updated) or {}

    def complete(
        self,
        job_id: str,
        worker_id: str,
        result: Mapping[str, Any] | None = None,
        *,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        safe_result = sanitize_operational_payload(result or {})
        return self._leased_transition(
            job_id,
            worker_id,
            from_states={"leased", "running"},
            to_state="succeeded",
            event_type="ops.job.succeeded",
            now=now,
            result=safe_result,
        )

    def fail(
        self,
        job_id: str,
        worker_id: str,
        *,
        error_code: str,
        error_summary: str,
        retryable: bool = True,
        backoff_base_seconds: float = 5.0,
        backoff_cap_seconds: float = 300.0,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        job_id = _safe_identifier(job_id, "job id")
        worker_id = _safe_identifier(worker_id, "worker id")
        error_code = _safe_identifier(error_code, "error code")
        summary = sanitize_text(error_summary, limit=300)
        if backoff_base_seconds < 0 or backoff_cap_seconds < backoff_base_seconds:
            raise ValueError("retry backoff bounds are invalid")
        current = _as_datetime(now)
        current_iso = _iso(current)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
            if row is None or row["state"] not in {"leased", "running"} or row["lease_owner"] != worker_id:
                raise LeaseConflict("job is not leased by this worker")
            attempt = int(row["attempt_count"])
            should_retry = bool(retryable and attempt < int(row["max_attempts"]))
            state = "retry_wait" if should_retry else "quarantined"
            available = current_iso
            if should_retry:
                base = min(
                    float(backoff_cap_seconds),
                    float(backoff_base_seconds) * (2 ** max(0, attempt - 1)),
                )
                jitter_ceiling = max(0, int(base * 0.2 * 1000))
                jitter_ms = (
                    int(hashlib.sha256(f"{job_id}:{attempt}".encode()).hexdigest()[:8], 16)
                    % (jitter_ceiling + 1)
                    if jitter_ceiling
                    else 0
                )
                available = _iso(current + timedelta(seconds=base, milliseconds=jitter_ms))
            connection.execute(
                """UPDATE ops_jobs SET state=?, available_at=?, lease_owner=NULL,
                       lease_expires_at=NULL, updated_at=?, last_error_code=?,
                       last_error_summary=? WHERE job_id=?""",
                (state, available, current_iso, error_code, summary, job_id),
            )
            self.store.append_in_connection(
                connection,
                "ops_job",
                job_id,
                "ops.job.retry_scheduled" if should_retry else "ops.job.quarantined",
                {
                    "job_id": job_id,
                    "attempt": attempt,
                    "error_code": error_code,
                    "error_summary": summary,
                    "retryable": bool(retryable),
                    "available_at": available if should_retry else None,
                    "correlation_id": row["correlation_id"],
                },
                occurred_at=current_iso,
            )
            updated = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
        return _row_dict(updated) or {}

    def cancel(
        self, job_id: str, *, reason: str, now: datetime | str | None = None
    ) -> dict[str, Any]:
        job_id = _safe_identifier(job_id, "job id")
        summary = sanitize_text(reason, limit=240)
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
            if row is None:
                raise KeyError(job_id)
            if row["state"] in TERMINAL_JOB_STATES:
                return _row_dict(row) or {}
            connection.execute(
                """UPDATE ops_jobs SET state='cancelled', lease_owner=NULL,
                       lease_expires_at=NULL, updated_at=?, last_error_code='cancelled',
                       last_error_summary=? WHERE job_id=?""",
                (current, summary, job_id),
            )
            self.store.append_in_connection(
                connection,
                "ops_job",
                job_id,
                "ops.job.cancelled",
                {"job_id": job_id, "reason": summary, "correlation_id": row["correlation_id"]},
                occurred_at=current,
            )
            updated = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
        return _row_dict(updated) or {}

    def recover_expired(
        self, *, now: datetime | str | None = None, limit: int = 100
    ) -> dict[str, int]:
        current = _iso(now)
        safe_limit = max(1, min(int(limit), 1000))
        retried = 0
        quarantined = 0
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """SELECT * FROM ops_jobs
                   WHERE state IN ('leased','running') AND lease_expires_at <= ?
                   ORDER BY lease_expires_at ASC LIMIT ?""",
                (current, safe_limit),
            ).fetchall()
            for row in rows:
                retry = int(row["attempt_count"]) < int(row["max_attempts"])
                state = "retry_wait" if retry else "quarantined"
                retried += int(retry)
                quarantined += int(not retry)
                connection.execute(
                    """UPDATE ops_jobs SET state=?, available_at=?, lease_owner=NULL,
                           lease_expires_at=NULL, updated_at=?,
                           last_error_code='lease_expired',
                           last_error_summary='Worker lease expired before completion.'
                       WHERE job_id=?""",
                    (state, current, current, row["job_id"]),
                )
                self.store.append_in_connection(
                    connection,
                    "ops_job",
                    row["job_id"],
                    "ops.job.lease_recovered" if retry else "ops.job.quarantined",
                    {
                        "job_id": row["job_id"],
                        "attempt": int(row["attempt_count"]),
                        "prior_worker_id": row["lease_owner"],
                        "resulting_state": state,
                        "correlation_id": row["correlation_id"],
                    },
                    occurred_at=current,
                )
            remaining = max(0, safe_limit - len(rows))
            expired_deadlines = (
                connection.execute(
                    """SELECT * FROM ops_jobs
                       WHERE state IN ('queued','retry_wait')
                         AND deadline_at IS NOT NULL AND deadline_at <= ?
                       ORDER BY deadline_at ASC LIMIT ?""",
                    (current, remaining),
                ).fetchall()
                if remaining
                else []
            )
            for row in expired_deadlines:
                quarantined += 1
                connection.execute(
                    """UPDATE ops_jobs SET state='quarantined', updated_at=?,
                           last_error_code='deadline_expired',
                           last_error_summary='Job deadline expired before a worker lease.'
                       WHERE job_id=?""",
                    (current, row["job_id"]),
                )
                self.store.append_in_connection(
                    connection,
                    "ops_job",
                    row["job_id"],
                    "ops.job.deadline_expired",
                    {
                        "job_id": row["job_id"],
                        "deadline_at": row["deadline_at"],
                        "correlation_id": row["correlation_id"],
                    },
                    occurred_at=current,
                )
        return {
            "recovered": retried,
            "quarantined": quarantined,
            # Additive compatibility for earlier telemetry/recovery callers.
            "dead_lettered": quarantined,
        }

    def replay_quarantined(
        self,
        job_id: str,
        *,
        operator_id: str,
        reset_attempts: bool = True,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        job_id = _safe_identifier(job_id, "job id")
        operator_id = _safe_identifier(operator_id, "operator id")
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
            if row is None or row["state"] != "quarantined":
                raise ValueError("only quarantined work may be replayed")
            attempts = 0 if reset_attempts else int(row["attempt_count"])
            connection.execute(
                """UPDATE ops_jobs SET state='queued', attempt_count=?,
                       available_at=?, lease_owner=NULL, lease_expires_at=NULL,
                       updated_at=?, last_error_code=NULL, last_error_summary=NULL
                   WHERE job_id=?""",
                (attempts, current, current, job_id),
            )
            self.store.append_in_connection(
                connection,
                "ops_job",
                job_id,
                "ops.job.replayed",
                {
                    "job_id": job_id,
                    "operator_id": operator_id,
                    "reset_attempts": bool(reset_attempts),
                    "correlation_id": row["correlation_id"],
                },
                occurred_at=current,
            )
            updated = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
        return _row_dict(updated) or {}

    def replay_dead_letter(
        self,
        job_id: str,
        *,
        operator_id: str,
        reset_attempts: bool = True,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        """Compatibility alias for pre-RT-15 callers."""

        return self.replay_quarantined(
            job_id,
            operator_id=operator_id,
            reset_attempts=reset_attempts,
            now=now,
        )

    def stats(self) -> dict[str, Any]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT state, COUNT(*) AS count FROM ops_jobs GROUP BY state"
            ).fetchall()
            oldest = connection.execute(
                """SELECT created_at FROM ops_jobs
                   WHERE state IN ('queued','retry_wait') ORDER BY created_at LIMIT 1"""
            ).fetchone()
        counts = {state: 0 for state in JOB_STATES}
        counts.update({row["state"]: int(row["count"]) for row in rows})
        return {
            "counts": counts,
            "queue_depth": counts["queued"] + counts["retry_wait"],
            "queue_running": counts["leased"] + counts["running"],
            "queue_completed": counts["succeeded"],
            "queue_failed": counts["quarantined"],
            "queue_quarantined": counts["quarantined"],
            "oldest_pending_at": oldest["created_at"] if oldest else None,
        }

    def _leased_transition(
        self,
        job_id: str,
        worker_id: str,
        *,
        from_states: set[str],
        to_state: str,
        event_type: str,
        now: datetime | str | None,
        result: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        job_id = _safe_identifier(job_id, "job id")
        worker_id = _safe_identifier(worker_id, "worker id")
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
            if row is None or row["state"] not in from_states or row["lease_owner"] != worker_id:
                raise LeaseConflict("job is not leased by this worker in the required state")
            if row["lease_expires_at"] <= current:
                raise LeaseConflict("job lease has expired")
            connection.execute(
                """UPDATE ops_jobs SET state=?, result_json=?, updated_at=?,
                       lease_owner=?, lease_expires_at=? WHERE job_id=?""",
                (
                    to_state,
                    canonical_json(result) if result is not None else row["result_json"],
                    current,
                    None if to_state in TERMINAL_JOB_STATES else worker_id,
                    None if to_state in TERMINAL_JOB_STATES else row["lease_expires_at"],
                    job_id,
                ),
            )
            self.store.append_in_connection(
                connection,
                "ops_job",
                job_id,
                event_type,
                {
                    "job_id": job_id,
                    "worker_id": worker_id,
                    "attempt": int(row["attempt_count"]),
                    "result_hash": content_hash(result) if result is not None else None,
                    "correlation_id": row["correlation_id"],
                },
                occurred_at=current,
            )
            updated = connection.execute(
                "SELECT * FROM ops_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
        return _row_dict(updated) or {}


class WatchPlanStore(OperationsDatabase):
    """Explicitly opt-in plans that enqueue only named bounded watch work."""

    def put_plan(
        self,
        plan_id: str,
        *,
        target_id: str,
        card_id: str,
        scope_grant_id: str,
        interval_seconds: float,
        next_due_at: datetime | str | None = None,
        jitter_seconds: float = 0,
        missed_policy: str = "coalesce",
        request_budget: int = 1,
        time_budget_seconds: float = 3.0,
        priority: int = 0,
        enabled: bool = False,
        target_selection: Mapping[str, Any] | None = None,
        card_selection: Mapping[str, Any] | None = None,
        scope_snapshot: Mapping[str, Any] | None = None,
        quiet_hours: Sequence[Mapping[str, Any]] | None = None,
        maintenance_windows: Sequence[Mapping[str, Any]] | None = None,
        timezone_name: str = "UTC",
    ) -> dict[str, Any]:
        plan_id = _safe_identifier(plan_id, "plan id")
        target_id = _safe_identifier(target_id, "target id")
        card_id = _safe_identifier(card_id, "card id")
        scope_grant_id = _safe_identifier(scope_grant_id, "scope grant id")
        if not 5 <= float(interval_seconds) <= 86400 * 30:
            raise ValueError("watch interval is outside the bounded range")
        if not 0 <= float(jitter_seconds) <= min(float(interval_seconds) / 2, 3600):
            raise ValueError("watch jitter is outside the bounded range")
        if missed_policy not in {"coalesce", "catch_up_one"}:
            raise ValueError("unknown missed-run policy")
        if not 1 <= int(request_budget) <= 100:
            raise ValueError("request budget is outside the bounded range")
        if not 0.1 <= float(time_budget_seconds) <= 3600:
            raise ValueError("time budget is outside the bounded range")
        if timezone_name != "UTC":
            raise ValueError("watch plan windows currently require the UTC timezone")
        safe_target_selection = self._exact_selection(
            target_selection, "target_ids", target_id, "target"
        )
        safe_card_selection = self._exact_selection(
            card_selection, "card_ids", card_id, "Card"
        )
        safe_scope = sanitize_operational_payload(
            scope_snapshot or {"scope_grant_id": scope_grant_id}
        )
        if not isinstance(safe_scope, Mapping):
            raise ValueError("scope snapshot must be an object")
        safe_budget = {
            "request_budget": int(request_budget),
            "time_budget_seconds": float(time_budget_seconds),
        }
        safe_quiet_hours = self._normalize_quiet_hours(quiet_hours or [])
        safe_maintenance = self._normalize_maintenance_windows(
            maintenance_windows or []
        )
        due = _iso(next_due_at)
        now = utc_now()
        spec = {
            "enabled": int(bool(enabled)),
            "target_id": target_id,
            "card_id": card_id,
            "scope_grant_id": scope_grant_id,
            "interval_seconds": float(interval_seconds),
            "jitter_seconds": float(jitter_seconds),
            "next_due_at": due,
            "missed_policy": missed_policy,
            "request_budget": int(request_budget),
            "time_budget_seconds": float(time_budget_seconds),
            "priority": int(priority),
            "target_selection_json": canonical_json(safe_target_selection),
            "card_selection_json": canonical_json(safe_card_selection),
            "quiet_hours_json": canonical_json(safe_quiet_hours),
            "maintenance_windows_json": canonical_json(safe_maintenance),
            "timezone_name": timezone_name,
            "scope_snapshot_json": canonical_json(safe_scope),
            "budget_json": canonical_json(safe_budget),
        }
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT * FROM ops_watch_plans WHERE plan_id=?", (plan_id,)
            ).fetchone()
            if existing is not None and all(existing[key] == value for key, value in spec.items()):
                return _row_dict(existing) or {}
            generation = int(existing["generation"]) + 1 if existing else 1
            created_at = existing["created_at"] if existing else now
            connection.execute(
                """INSERT INTO ops_watch_plans(
                       plan_id, enabled, target_id, card_id, scope_grant_id,
                       interval_seconds, jitter_seconds, next_due_at,
                       last_enqueued_at, missed_policy, request_budget,
                       time_budget_seconds, priority, target_selection_json,
                       card_selection_json, quiet_hours_json,
                       maintenance_windows_json, timezone_name,
                       scope_snapshot_json, budget_json, generation, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(plan_id) DO UPDATE SET
                       enabled=excluded.enabled, target_id=excluded.target_id,
                       card_id=excluded.card_id, scope_grant_id=excluded.scope_grant_id,
                       interval_seconds=excluded.interval_seconds,
                       jitter_seconds=excluded.jitter_seconds,
                       next_due_at=excluded.next_due_at,
                       missed_policy=excluded.missed_policy,
                       request_budget=excluded.request_budget,
                       time_budget_seconds=excluded.time_budget_seconds,
                       priority=excluded.priority,
                       target_selection_json=excluded.target_selection_json,
                       card_selection_json=excluded.card_selection_json,
                       quiet_hours_json=excluded.quiet_hours_json,
                       maintenance_windows_json=excluded.maintenance_windows_json,
                       timezone_name=excluded.timezone_name,
                       scope_snapshot_json=excluded.scope_snapshot_json,
                       budget_json=excluded.budget_json,
                       generation=excluded.generation,
                       updated_at=excluded.updated_at""",
                (
                    plan_id,
                    spec["enabled"],
                    target_id,
                    card_id,
                    scope_grant_id,
                    spec["interval_seconds"],
                    spec["jitter_seconds"],
                    due,
                    missed_policy,
                    spec["request_budget"],
                    spec["time_budget_seconds"],
                    spec["priority"],
                    spec["target_selection_json"],
                    spec["card_selection_json"],
                    spec["quiet_hours_json"],
                    spec["maintenance_windows_json"],
                    spec["timezone_name"],
                    spec["scope_snapshot_json"],
                    spec["budget_json"],
                    generation,
                    created_at,
                    now,
                ),
            )
            cadence = {
                "interval_seconds": spec["interval_seconds"],
                "jitter_seconds": spec["jitter_seconds"],
                "timezone_name": timezone_name,
            }
            connection.execute(
                """INSERT INTO ops_watch_plan_contracts(
                       plan_id, generation, target_selection_json,
                       target_selection_hash, card_selection_json,
                       card_selection_hash, scope_snapshot_json,
                       scope_snapshot_hash, budget_json, budget_hash,
                       cadence_json, cadence_hash, quiet_hours_json,
                       maintenance_windows_json, missed_policy, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    plan_id, generation, spec["target_selection_json"],
                    content_hash(safe_target_selection), spec["card_selection_json"],
                    content_hash(safe_card_selection), spec["scope_snapshot_json"],
                    content_hash(safe_scope), spec["budget_json"],
                    content_hash(safe_budget), canonical_json(cadence),
                    content_hash(cadence), spec["quiet_hours_json"],
                    spec["maintenance_windows_json"], missed_policy, now,
                ),
            )
            self.store.append_in_connection(
                connection,
                "watch_plan",
                plan_id,
                "ops.watch_plan.configured",
                {
                    "plan_id": plan_id,
                    **{key: value for key, value in spec.items() if key != "next_due_at"},
                    "next_due_at": due,
                    "generation": generation,
                    "target_selection_hash": content_hash(safe_target_selection),
                    "card_selection_hash": content_hash(safe_card_selection),
                    "scope_snapshot_hash": content_hash(safe_scope),
                    "budget_hash": content_hash(safe_budget),
                    "cadence_hash": content_hash(cadence),
                    "authorization_created": False,
                },
                occurred_at=now,
            )
            row = connection.execute(
                "SELECT * FROM ops_watch_plans WHERE plan_id=?", (plan_id,)
            ).fetchone()
        return _row_dict(row) or {}

    def contract(
        self, plan_id: str, generation: int | None = None
    ) -> dict[str, Any] | None:
        """Return one immutable Watch Plan generation contract."""
        plan_id = _safe_identifier(plan_id, "plan id")
        query = "SELECT * FROM ops_watch_plan_contracts WHERE plan_id=?"
        values: list[Any] = [plan_id]
        if generation is not None:
            query += " AND generation=?"
            values.append(int(generation))
        query += " ORDER BY generation DESC LIMIT 1"
        with self.store._connect() as connection:
            return _row_dict(connection.execute(query, values).fetchone())

    def set_enabled(
        self, plan_id: str, enabled: bool, *, actor_id: str, now: datetime | str | None = None
    ) -> dict[str, Any]:
        plan_id = _safe_identifier(plan_id, "plan id")
        actor_id = _safe_identifier(actor_id, "actor id")
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM ops_watch_plans WHERE plan_id=?", (plan_id,)
            ).fetchone()
            if row is None:
                raise KeyError(plan_id)
            if bool(row["enabled"]) == bool(enabled):
                return _row_dict(row) or {}
            connection.execute(
                "UPDATE ops_watch_plans SET enabled=?, updated_at=? WHERE plan_id=?",
                (int(bool(enabled)), current, plan_id),
            )
            self.store.append_in_connection(
                connection,
                "watch_plan",
                plan_id,
                "ops.watch_plan.enabled" if enabled else "ops.watch_plan.paused",
                {"plan_id": plan_id, "enabled": bool(enabled), "actor_id": actor_id},
                occurred_at=current,
            )
            updated = connection.execute(
                "SELECT * FROM ops_watch_plans WHERE plan_id=?", (plan_id,)
            ).fetchone()
        return _row_dict(updated) or {}

    def list_plans(self, *, enabled: bool | None = None, limit: int = 500) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 1000))
        query = "SELECT * FROM ops_watch_plans"
        values: list[Any] = []
        if enabled is not None:
            query += " WHERE enabled=?"
            values.append(int(bool(enabled)))
        query += " ORDER BY plan_id LIMIT ?"
        values.append(safe_limit)
        with self.store._connect() as connection:
            rows = connection.execute(query, values).fetchall()
        return [_row_dict(row) or {} for row in rows]

    def enqueue_due(
        self,
        queue: DurableJobQueue,
        *,
        now: datetime | str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        current = _as_datetime(now)
        current_iso = _iso(current)
        safe_limit = max(1, min(int(limit), 1000))
        with self.store._connect() as connection:
            rows = connection.execute(
                """SELECT * FROM ops_watch_plans
                   WHERE enabled=1 AND next_due_at <= ?
                   ORDER BY next_due_at, plan_id LIMIT ?""",
                (current_iso, safe_limit),
            ).fetchall()
        enqueued: list[dict[str, Any]] = []
        for candidate in rows:
            scheduled_for = candidate["next_due_at"]
            with self._lock, self.store._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                # Re-read under the same write transaction that will create the
                # job and advance the plan.  A concurrent pause/stop/edit wins
                # cleanly before this claim or observes the complete job after it;
                # it can never miss a job inserted between two transactions.
                row = connection.execute(
                    """SELECT * FROM ops_watch_plans
                       WHERE plan_id=? AND next_due_at=? AND enabled=1""",
                    (candidate["plan_id"], scheduled_for),
                ).fetchone()
                if row is None:
                    continue
                suppression = self._suppression(row, current)
                if suppression is not None:
                    next_due = self._next_allowed(row, current)
                    connection.execute(
                        """UPDATE ops_watch_plans SET next_due_at=?, updated_at=?
                           WHERE plan_id=? AND next_due_at=? AND enabled=1""",
                        (next_due, current_iso, row["plan_id"], scheduled_for),
                    )
                    self.store.append_in_connection(
                        connection,
                        "watch_plan",
                        row["plan_id"],
                        "ops.watch_plan.suppressed",
                        {
                            "plan_id": row["plan_id"],
                            "scheduled_for": scheduled_for,
                            "reason": suppression,
                            "next_due_at": next_due,
                            "generation": int(row["generation"]),
                        },
                        occurred_at=current_iso,
                    )
                    continue
                correlation_digest = hashlib.sha256(
                    f"{row['plan_id']}:{scheduled_for}".encode("utf-8")
                ).hexdigest()
                job = queue.enqueue(
                    "watch_cycle",
                    {
                        "plan_id": row["plan_id"],
                        "target_id": row["target_id"],
                        "card_id": row["card_id"],
                        "scope_grant_id": row["scope_grant_id"],
                        "request_budget": int(row["request_budget"]),
                        "time_budget_seconds": float(row["time_budget_seconds"]),
                        "scheduled_for": scheduled_for,
                        "continuous": True,
                    },
                    idempotency_key=f"watch:{row['plan_id']}:{scheduled_for}",
                    priority=int(row["priority"]),
                    max_attempts=3,
                    available_at=current_iso,
                    deadline_at=current
                    + timedelta(
                        seconds=max(
                            float(row["interval_seconds"]),
                            float(row["time_budget_seconds"]),
                        )
                    ),
                    correlation_id=f"watch-{correlation_digest[:24]}",
                    scope_snapshot=_from_json(row["scope_snapshot_json"]) or {},
                    budget=_from_json(row["budget_json"]) or {},
                    lease_policy={
                        "minimum_seconds": 1.0,
                        "maximum_seconds": 3600.0,
                        "renewable": True,
                    },
                    _connection=connection,
                )
                scheduled_dt = _as_datetime(scheduled_for)
                if row["missed_policy"] == "coalesce" and scheduled_dt < current:
                    base_next = current + timedelta(
                        seconds=float(row["interval_seconds"])
                    )
                else:
                    base_next = scheduled_dt + timedelta(
                        seconds=float(row["interval_seconds"])
                    )
                jitter_ms = self._jitter_ms(
                    row["plan_id"], scheduled_for, float(row["jitter_seconds"])
                )
                next_due = _iso(base_next + timedelta(milliseconds=jitter_ms))
                connection.execute(
                    """UPDATE ops_watch_plans SET next_due_at=?, last_enqueued_at=?,
                           updated_at=? WHERE plan_id=? AND next_due_at=? AND enabled=1""",
                    (next_due, current_iso, current_iso, row["plan_id"], scheduled_for),
                )
                self.store.append_in_connection(
                    connection,
                    "watch_plan",
                    row["plan_id"],
                    "ops.watch_plan.enqueued",
                    {
                        "plan_id": row["plan_id"],
                        "job_id": job["job_id"],
                        "scheduled_for": scheduled_for,
                        "next_due_at": next_due,
                    },
                    occurred_at=current_iso,
                )
                enqueued.append(job)
        return enqueued

    @staticmethod
    def _jitter_ms(plan_id: str, scheduled_for: str, jitter_seconds: float) -> int:
        ceiling = max(0, int(jitter_seconds * 1000))
        if not ceiling:
            return 0
        digest = hashlib.sha256(f"{plan_id}:{scheduled_for}".encode()).hexdigest()
        return int(digest[:8], 16) % (ceiling + 1)

    @staticmethod
    def _exact_selection(
        value: Mapping[str, Any] | None,
        key: str,
        expected_id: str,
        label: str,
    ) -> dict[str, Any]:
        selection = sanitize_operational_payload(
            value or {"mode": "exact", key: [expected_id]}
        )
        if not isinstance(selection, Mapping):
            raise ValueError(f"{label} selection must be an object")
        ids = selection.get(key)
        if selection.get("mode") != "exact" or ids != [expected_id]:
            raise ValueError(
                f"{label} selection must name only the plan's exact registered id"
            )
        return dict(selection)

    @staticmethod
    def _normalize_quiet_hours(
        windows: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        if len(windows) > 32:
            raise ValueError("quiet-hours window count exceeds the bounded limit")
        result: list[dict[str, Any]] = []
        for window in windows:
            start = str(window.get("start", ""))
            end = str(window.get("end", ""))
            for value in (start, end):
                if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", value):
                    raise ValueError("quiet-hours times must use 24-hour HH:MM")
            if start == end:
                raise ValueError("quiet-hours start and end must differ")
            days = list(window.get("days", range(7)))
            if not days or any(not isinstance(day, int) or day not in range(7) for day in days):
                raise ValueError("quiet-hours days must be UTC weekday integers 0-6")
            result.append({"start": start, "end": end, "days": sorted(set(days))})
        return result

    @staticmethod
    def _normalize_maintenance_windows(
        windows: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        if len(windows) > 64:
            raise ValueError("maintenance window count exceeds the bounded limit")
        result: list[dict[str, Any]] = []
        for window in windows:
            starts = _as_datetime(window.get("starts_at"))
            ends = _as_datetime(window.get("ends_at"))
            if ends <= starts:
                raise ValueError("maintenance window must end after it starts")
            result.append(
                {
                    "starts_at": _iso(starts),
                    "ends_at": _iso(ends),
                    "reason": sanitize_text(window.get("reason") or "maintenance", limit=120),
                }
            )
        return sorted(result, key=lambda item: (item["starts_at"], item["ends_at"]))

    @classmethod
    def _suppression(cls, row: Mapping[str, Any], current: datetime) -> str | None:
        for window in _from_json(row["maintenance_windows_json"]) or []:
            if _as_datetime(window["starts_at"]) <= current < _as_datetime(window["ends_at"]):
                return "maintenance_window"
        minute = current.hour * 60 + current.minute
        weekday = current.weekday()
        previous_weekday = (weekday - 1) % 7
        for window in _from_json(row["quiet_hours_json"]) or []:
            start_hour, start_minute = map(int, window["start"].split(":"))
            end_hour, end_minute = map(int, window["end"].split(":"))
            start = start_hour * 60 + start_minute
            end = end_hour * 60 + end_minute
            days = set(window["days"])
            active = (
                start < end and weekday in days and start <= minute < end
            ) or (
                start > end
                and (
                    (weekday in days and minute >= start)
                    or (previous_weekday in days and minute < end)
                )
            )
            if active:
                return "quiet_hours"
        return None

    @classmethod
    def _next_allowed(cls, row: Mapping[str, Any], current: datetime) -> str:
        candidate = current.replace(second=0, microsecond=0) + timedelta(minutes=1)
        for _ in range(8 * 24 * 60):
            if cls._suppression(row, candidate) is None:
                return _iso(candidate)
            candidate += timedelta(minutes=1)
        # A deliberately all-week quiet policy remains paused but is revisited at
        # the configured cadence rather than spinning or silently disabling itself.
        return _iso(current + timedelta(seconds=float(row["interval_seconds"])))


class SentinelSupervisor(OperationsDatabase):
    """Durable leader lease plus queue/schedule orchestration primitives."""

    def __init__(
        self,
        store: EventStore,
        queue: DurableJobQueue,
        plans: WatchPlanStore,
        *,
        owner_id: str,
        lease_name: str = "sentinel-mesh",
        prevention_check: Callable[[], bool] | None = None,
    ):
        self.queue = queue
        self.plans = plans
        self.owner_id = _safe_identifier(owner_id, "owner id")
        self.lease_name = _safe_identifier(lease_name, "lease name")
        self._prevention_check = prevention_check or (lambda: False)
        super().__init__(store)
        self._ensure_runtime_state()

    def bind_runtime_owner(self, owner_id: str) -> str:
        """Bind a stronger process identity before this instance takes a lease.

        The persistent LaunchAgent uses this once after launchd PID attestation.
        Rebinding an owner that already holds a live lease would orphan that
        lease and is therefore rejected.
        """

        new_owner = _safe_identifier(owner_id, "owner id")
        if new_owner == self.owner_id:
            return self.owner_id
        current = utc_now()
        with self._lock, self.store._connect() as connection:
            lease = connection.execute(
                "SELECT * FROM ops_supervisor_leases WHERE lease_name=?",
                (self.lease_name,),
            ).fetchone()
        if (
            lease is not None
            and lease["owner_id"] == self.owner_id
            and lease["expires_at"] > current
        ):
            raise LeaseConflict("a live supervisor owner cannot be rebound")
        self.owner_id = new_owner
        return self.owner_id

    def _ensure_runtime_state(self) -> None:
        current = utc_now()
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """INSERT OR IGNORE INTO ops_supervisor_controls(
                       lease_name, desired_state, generation, changed_by, reason, changed_at
                   ) VALUES (?, 'running', 1, 'system-bootstrap',
                             'Backward-compatible default control posture.', ?)""",
                (self.lease_name, current),
            )
            connection.execute(
                """INSERT OR IGNORE INTO ops_supervisor_runtime(
                       lease_name, restart_epoch, consecutive_failures,
                       backoff_until, circuit_open_until, last_started_at,
                       last_stopped_at, updated_at
                   ) VALUES (?, 0, 0, NULL, NULL, NULL, NULL, ?)""",
                (self.lease_name, current),
            )

    def control(
        self,
        action: str,
        *,
        actor_id: str,
        reason: str,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        """Persist an operator start, drain, or stop request and its receipt."""
        states = {"start": "running", "drain": "draining", "stop": "stopped"}
        if action not in states:
            raise ValueError("supervisor action must be start, drain, or stop")
        actor_id = _safe_identifier(actor_id, "actor id")
        safe_reason = sanitize_text(reason, limit=240)
        current = _iso(now)
        desired = states[action]
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM ops_supervisor_controls WHERE lease_name=?",
                (self.lease_name,),
            ).fetchone()
            generation = int(row["generation"]) + 1 if row else 1
            connection.execute(
                """INSERT INTO ops_supervisor_controls(
                       lease_name, desired_state, generation, changed_by, reason, changed_at
                   ) VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(lease_name) DO UPDATE SET
                       desired_state=excluded.desired_state,
                       generation=excluded.generation,
                       changed_by=excluded.changed_by,
                       reason=excluded.reason,
                       changed_at=excluded.changed_at""",
                (
                    self.lease_name, desired, generation, actor_id, safe_reason, current,
                ),
            )
            if action == "start":
                connection.execute(
                    """UPDATE ops_supervisor_runtime SET backoff_until=NULL,
                           circuit_open_until=NULL, consecutive_failures=0,
                           last_started_at=?, updated_at=? WHERE lease_name=?""",
                    (current, current, self.lease_name),
                )
            elif action == "stop":
                connection.execute(
                    """UPDATE ops_supervisor_runtime SET last_stopped_at=?, updated_at=?
                       WHERE lease_name=?""",
                    (current, current, self.lease_name),
                )
                connection.execute(
                    "DELETE FROM ops_supervisor_leases WHERE lease_name=? AND owner_id=?",
                    (self.lease_name, self.owner_id),
                )
            receipt = self._receipt_in_connection(
                connection,
                action=action,
                status=desired,
                observed_at=current,
                actor_id=actor_id,
                payload={
                    "desired_state": desired,
                    "generation": generation,
                    "reason": safe_reason,
                },
            )
            self.store.append_in_connection(
                connection,
                "supervisor",
                self.lease_name,
                f"ops.supervisor.{action}_requested",
                {
                    "lease_name": self.lease_name,
                    "owner_id": self.owner_id,
                    "actor_id": actor_id,
                    "desired_state": desired,
                    "generation": generation,
                    "reason": safe_reason,
                    "receipt_id": receipt["receipt_id"],
                },
                occurred_at=current,
            )
        return receipt

    def request_start(
        self, *, actor_id: str, reason: str, now: datetime | str | None = None
    ) -> dict[str, Any]:
        return self.control("start", actor_id=actor_id, reason=reason, now=now)

    def request_drain(
        self, *, actor_id: str, reason: str, now: datetime | str | None = None
    ) -> dict[str, Any]:
        return self.control("drain", actor_id=actor_id, reason=reason, now=now)

    def request_stop(
        self, *, actor_id: str, reason: str, now: datetime | str | None = None
    ) -> dict[str, Any]:
        return self.control("stop", actor_id=actor_id, reason=reason, now=now)

    def status(self, *, now: datetime | str | None = None) -> dict[str, Any]:
        current = _as_datetime(now)
        current_iso = _iso(current)
        with self.store._connect() as connection:
            control = connection.execute(
                "SELECT * FROM ops_supervisor_controls WHERE lease_name=?",
                (self.lease_name,),
            ).fetchone()
            runtime = connection.execute(
                "SELECT * FROM ops_supervisor_runtime WHERE lease_name=?",
                (self.lease_name,),
            ).fetchone()
            lease = connection.execute(
                "SELECT * FROM ops_supervisor_leases WHERE lease_name=?",
                (self.lease_name,),
            ).fetchone()
        desired = control["desired_state"] if control else "running"
        queue_stats = self.queue.stats()
        effective = desired
        if desired == "draining" and not (
            queue_stats["queue_depth"] or queue_stats["queue_running"]
        ):
            effective = "drained"
        elif desired == "running" and runtime:
            if runtime["circuit_open_until"] and runtime["circuit_open_until"] > current_iso:
                effective = "circuit_open"
            elif runtime["backoff_until"] and runtime["backoff_until"] > current_iso:
                effective = "backoff"
            elif lease and lease["owner_id"] == self.owner_id and lease["expires_at"] > current_iso:
                effective = "leader"
            else:
                effective = "standby"
        return {
            "lease_name": self.lease_name,
            "owner_id": self.owner_id,
            "desired_state": desired,
            "effective_state": effective,
            "control": dict(control) if control else None,
            "runtime": dict(runtime) if runtime else None,
            "lease": dict(lease) if lease else None,
            "queue": queue_stats,
            "observed_at": current_iso,
        }

    def receipts(self, *, limit: int = 100) -> list[dict[str, Any]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                """SELECT * FROM ops_supervisor_receipts WHERE lease_name=?
                   ORDER BY observed_at DESC, receipt_id DESC LIMIT ?""",
                (self.lease_name, max(1, min(int(limit), 1000))),
            ).fetchall()
        return [_row_dict(row) or {} for row in rows]

    def heartbeat_receipt(
        self, *, lease_seconds: float = 30.0, now: datetime | str | None = None
    ) -> dict[str, Any]:
        current = _iso(now)
        ok = self.heartbeat(lease_seconds=lease_seconds, now=current)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            receipt = self._receipt_in_connection(
                connection,
                action="heartbeat",
                status="accepted" if ok else "rejected",
                observed_at=current,
                payload={"lease_seconds": float(lease_seconds), "leader": ok},
            )
            self.store.append_in_connection(
                connection,
                "supervisor",
                self.lease_name,
                "ops.supervisor.heartbeat_recorded",
                {
                    "owner_id": self.owner_id,
                    "accepted": ok,
                    "lease_seconds": float(lease_seconds),
                    "receipt_id": receipt["receipt_id"],
                },
                occurred_at=current,
            )
        return receipt

    def record_restart(
        self, *, reason: str, now: datetime | str | None = None
    ) -> dict[str, Any]:
        current = _iso(now)
        safe_reason = sanitize_text(reason, limit=240)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """UPDATE ops_supervisor_runtime SET restart_epoch=restart_epoch+1,
                       last_started_at=?, updated_at=? WHERE lease_name=?""",
                (current, current, self.lease_name),
            )
            runtime = connection.execute(
                "SELECT * FROM ops_supervisor_runtime WHERE lease_name=?",
                (self.lease_name,),
            ).fetchone()
            receipt = self._receipt_in_connection(
                connection,
                action="restart",
                status="recorded",
                observed_at=current,
                payload={"reason": safe_reason, "restart_epoch": runtime["restart_epoch"]},
            )
            self.store.append_in_connection(
                connection,
                "supervisor",
                self.lease_name,
                "ops.supervisor.restarted",
                {**receipt["payload"], "receipt_id": receipt["receipt_id"]},
                occurred_at=current,
            )
        return receipt

    def record_supervisor_failure(
        self,
        *,
        error_code: str,
        error_summary: str,
        threshold: int = 3,
        backoff_base_seconds: float = 5.0,
        backoff_cap_seconds: float = 300.0,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        error_code = _safe_identifier(error_code, "error code")
        summary = sanitize_text(error_summary, limit=240)
        if not 1 <= int(threshold) <= 20:
            raise ValueError("supervisor circuit threshold is invalid")
        if backoff_base_seconds < 0 or backoff_cap_seconds < backoff_base_seconds:
            raise ValueError("supervisor backoff bounds are invalid")
        current = _as_datetime(now)
        current_iso = _iso(current)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            runtime = connection.execute(
                "SELECT * FROM ops_supervisor_runtime WHERE lease_name=?",
                (self.lease_name,),
            ).fetchone()
            failures = int(runtime["consecutive_failures"]) + 1
            delay = min(
                float(backoff_cap_seconds),
                float(backoff_base_seconds) * (2 ** max(0, failures - 1)),
            )
            until = _iso(current + timedelta(seconds=delay))
            circuit_until = until if failures >= int(threshold) else None
            backoff_until = None if circuit_until else until
            status = "circuit_open" if circuit_until else "backoff"
            connection.execute(
                """UPDATE ops_supervisor_runtime SET consecutive_failures=?,
                       backoff_until=?, circuit_open_until=?, updated_at=?
                   WHERE lease_name=?""",
                (failures, backoff_until, circuit_until, current_iso, self.lease_name),
            )
            receipt = self._receipt_in_connection(
                connection,
                action="failure",
                status=status,
                observed_at=current_iso,
                payload={
                    "error_code": error_code,
                    "error_summary": summary,
                    "consecutive_failures": failures,
                    "retry_at": until,
                    "threshold": int(threshold),
                },
            )
            self.store.append_in_connection(
                connection,
                "supervisor",
                self.lease_name,
                "ops.supervisor.failure_recorded",
                {**receipt["payload"], "status": status, "receipt_id": receipt["receipt_id"]},
                occurred_at=current_iso,
            )
        return receipt

    def record_supervisor_success(
        self, *, now: datetime | str | None = None
    ) -> dict[str, Any]:
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """UPDATE ops_supervisor_runtime SET consecutive_failures=0,
                       backoff_until=NULL, circuit_open_until=NULL, updated_at=?
                   WHERE lease_name=?""",
                (current, self.lease_name),
            )
            receipt = self._receipt_in_connection(
                connection,
                action="success",
                status="closed",
                observed_at=current,
                payload={"consecutive_failures": 0},
            )
            self.store.append_in_connection(
                connection,
                "supervisor",
                self.lease_name,
                "ops.supervisor.recovered",
                {
                    "owner_id": self.owner_id,
                    "consecutive_failures": 0,
                    "receipt_id": receipt["receipt_id"],
                },
                occurred_at=current,
            )
            return receipt

    def _receipt_in_connection(
        self,
        connection: sqlite3.Connection,
        *,
        action: str,
        status: str,
        observed_at: str,
        payload: Mapping[str, Any],
        actor_id: str | None = None,
    ) -> dict[str, Any]:
        safe_action = _safe_identifier(action, "supervisor receipt action")
        safe_status = _safe_identifier(status, "supervisor receipt status")
        safe_payload = sanitize_operational_payload(payload)
        receipt_id = f"supervisor-receipt-{uuid.uuid4().hex}"
        connection.execute(
            """INSERT INTO ops_supervisor_receipts(
                   receipt_id, lease_name, action, owner_id, actor_id, status,
                   observed_at, payload_json
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                receipt_id, self.lease_name, safe_action, self.owner_id, actor_id,
                safe_status, observed_at, canonical_json(safe_payload),
            ),
        )
        return {
            "receipt_id": receipt_id,
            "lease_name": self.lease_name,
            "action": safe_action,
            "owner_id": self.owner_id,
            "actor_id": actor_id,
            "status": safe_status,
            "observed_at": observed_at,
            "payload": safe_payload,
        }

    def acquire_leadership(
        self, *, lease_seconds: float = 30.0, now: datetime | str | None = None
    ) -> bool:
        if not 5 <= float(lease_seconds) <= 300:
            raise ValueError("supervisor lease must be between 5 and 300 seconds")
        current = _as_datetime(now)
        current_iso = _iso(current)
        expires = _iso(current + timedelta(seconds=float(lease_seconds)))
        acquired_new = False
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            control = connection.execute(
                "SELECT desired_state FROM ops_supervisor_controls WHERE lease_name=?",
                (self.lease_name,),
            ).fetchone()
            if control is not None and control["desired_state"] == "stopped":
                return False
            row = connection.execute(
                "SELECT * FROM ops_supervisor_leases WHERE lease_name=?", (self.lease_name,)
            ).fetchone()
            if row is not None and row["owner_id"] != self.owner_id and row["expires_at"] > current_iso:
                return False
            acquired_new = row is None or row["owner_id"] != self.owner_id or row["expires_at"] <= current_iso
            connection.execute(
                """INSERT INTO ops_supervisor_leases(lease_name, owner_id, expires_at, heartbeat_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(lease_name) DO UPDATE SET owner_id=excluded.owner_id,
                       expires_at=excluded.expires_at, heartbeat_at=excluded.heartbeat_at""",
                (self.lease_name, self.owner_id, expires, current_iso),
            )
            if acquired_new:
                receipt = self._receipt_in_connection(
                    connection,
                    action="leadership_acquired",
                    status="leader",
                    observed_at=current_iso,
                    payload={"expires_at": expires},
                )
                self.store.append_in_connection(
                    connection,
                    "supervisor",
                    self.lease_name,
                    "ops.supervisor.leadership_acquired",
                    {
                        "lease_name": self.lease_name,
                        "owner_id": self.owner_id,
                        "expires_at": expires,
                        "receipt_id": receipt["receipt_id"],
                    },
                    occurred_at=current_iso,
                )
        return True

    def heartbeat(
        self, *, lease_seconds: float = 30.0, now: datetime | str | None = None
    ) -> bool:
        if not 5 <= float(lease_seconds) <= 300:
            raise ValueError("supervisor lease must be between 5 and 300 seconds")
        current = _as_datetime(now)
        current_iso = _iso(current)
        expires = _iso(current + timedelta(seconds=float(lease_seconds)))
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                """UPDATE ops_supervisor_leases SET expires_at=?, heartbeat_at=?
                   WHERE lease_name=? AND owner_id=? AND expires_at>?""",
                (expires, current_iso, self.lease_name, self.owner_id, current_iso),
            )
        return bool(cursor.rowcount)

    def release(self, *, now: datetime | str | None = None) -> bool:
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM ops_supervisor_leases WHERE lease_name=? AND owner_id=?",
                (self.lease_name, self.owner_id),
            ).fetchone()
            if row is None:
                return False
            connection.execute(
                "DELETE FROM ops_supervisor_leases WHERE lease_name=? AND owner_id=?",
                (self.lease_name, self.owner_id),
            )
            receipt = self._receipt_in_connection(
                connection,
                action="leadership_released",
                status="released",
                observed_at=current,
                payload={"prior_expires_at": row["expires_at"]},
            )
            self.store.append_in_connection(
                connection,
                "supervisor",
                self.lease_name,
                "ops.supervisor.leadership_released",
                {
                    "lease_name": self.lease_name,
                    "owner_id": self.owner_id,
                    "receipt_id": receipt["receipt_id"],
                },
                occurred_at=current,
            )
        return True

    def tick(
        self, *, now: datetime | str | None = None, lease_seconds: float = 30.0
    ) -> dict[str, Any]:
        current = _as_datetime(now)
        if self._prevention_check():
            self.release(now=current)
            return {
                "ok": False,
                "status": "prevented",
                "owner_id": self.owner_id,
                "enqueued": [],
                "recovered": {"recovered": 0, "quarantined": 0, "dead_lettered": 0},
            }
        posture = self.status(now=current)
        if posture["desired_state"] == "stopped":
            self.release(now=current)
            return {
                "ok": True,
                "status": "stopped",
                "owner_id": self.owner_id,
                "enqueued": [],
                "recovered": {"recovered": 0, "quarantined": 0, "dead_lettered": 0},
            }
        if posture["effective_state"] in {"backoff", "circuit_open"}:
            return {
                "ok": False,
                "status": posture["effective_state"],
                "owner_id": self.owner_id,
                "enqueued": [],
                "recovered": {"recovered": 0, "quarantined": 0, "dead_lettered": 0},
            }
        if not self.acquire_leadership(lease_seconds=lease_seconds, now=current):
            return {"ok": False, "status": "standby", "owner_id": self.owner_id, "enqueued": []}
        recovered = self.queue.recover_expired(now=current)
        enqueued = (
            self.plans.enqueue_due(self.queue, now=current)
            if posture["desired_state"] == "running"
            else []
        )
        heartbeat = self.heartbeat_receipt(lease_seconds=lease_seconds, now=current)
        effective = self.status(now=current)["effective_state"]
        return {
            "ok": True,
            "status": effective if effective in {"draining", "drained"} else "leader",
            "owner_id": self.owner_id,
            "enqueued": [item["job_id"] for item in enqueued],
            "recovered": recovered,
            "heartbeat_receipt_id": heartbeat["receipt_id"],
        }

    def run_worker_once(
        self,
        worker_id: str,
        handlers: Mapping[str, Callable[[dict[str, Any], dict[str, Any]], Mapping[str, Any] | None]],
        *,
        lease_seconds: float = 30.0,
        now: datetime | str | None = None,
        after_output_commit: Callable[[dict[str, Any], dict[str, Any]], None] | None = None,
    ) -> dict[str, Any] | None:
        if self._prevention_check():
            return None
        if self.status(now=now)["desired_state"] == "stopped":
            return None
        job = self.queue.lease(worker_id, lease_seconds=lease_seconds, now=now)
        if job is None:
            return None
        if self._prevention_check():
            return self.queue.cancel(
                job["job_id"],
                reason="global run prevention engaged before worker execution",
                now=now,
            )
        self.queue.start(job["job_id"], worker_id, now=now)
        if self._prevention_check():
            return self.queue.cancel(
                job["job_id"],
                reason="global run prevention engaged before handler dispatch",
                now=now,
            )
        committed = self.queue.output(job["job_id"])
        if committed is not None:
            return self.queue.complete_committed_output(
                job["job_id"], worker_id, now=now
            )
        handler = handlers.get(job["kind"])
        if handler is None:
            return self.queue.fail(
                job["job_id"],
                worker_id,
                error_code="handler_missing",
                error_summary="No registered local handler accepts this work kind.",
                retryable=False,
                now=now,
            )
        try:
            result = handler(job["payload"], job)
        except CancelledJobError as exc:
            return self.queue.cancel(job["job_id"], reason=str(exc) or "cooperative cancellation", now=now)
        except PermanentJobError as exc:
            return self.queue.fail(
                job["job_id"], worker_id, error_code=exc.code,
                error_summary=str(exc), retryable=False, now=now
            )
        except RetryableJobError as exc:
            return self.queue.fail(
                job["job_id"], worker_id, error_code=exc.code,
                error_summary=str(exc), retryable=True, now=now
            )
        except Exception as exc:
            return self.queue.fail(
                job["job_id"], worker_id, error_code="unexpected_worker_error",
                error_summary=type(exc).__name__, retryable=True, now=now
            )
        committed = self.queue.commit_domain_output(
            job["job_id"], worker_id, result or {}, now=now
        )
        # Intentionally outside the handler exception boundary.  Tests and process
        # wrappers can inject a hard crash here; lease recovery will reuse the
        # committed output and will not invoke the handler again.
        if after_output_commit is not None:
            after_output_commit(committed, job)
        return self.queue.complete_committed_output(
            job["job_id"], worker_id, now=now
        )


class CandidateInventory(OperationsDatabase):
    """Telemetry-derived candidates; discovery never creates authorization."""

    @staticmethod
    def _candidate(row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        item = dict(row)
        for field in (
            "supported_operations_json",
            "maintenance_windows_json",
            "provenance_json",
            "scope_draft_json",
        ):
            value = item.pop(field, None)
            item[field.removesuffix("_json")] = _from_json(value)
        item["review_required"] = bool(item.get("review_required"))
        draft = item.get("scope_draft")
        item["draft_matches_current_fingerprint"] = bool(
            isinstance(draft, Mapping)
            and draft.get("candidate_fingerprint") == item.get("candidate_fingerprint")
            and not item["review_required"]
        )
        return item

    @staticmethod
    def _metadata(candidate: Mapping[str, Any]) -> Mapping[str, Any]:
        value = candidate.get("metadata")
        return value if isinstance(value, Mapping) else {}

    @staticmethod
    def _provenance(
        candidate: Mapping[str, Any],
        *,
        node_id: str,
        source: str,
        observed_at: str,
    ) -> dict[str, Any]:
        supplied = candidate.get("provenance")
        supplied = supplied if isinstance(supplied, Mapping) else {}
        source_node_id = _safe_identifier(
            supplied.get("source_node_id") or source,
            "candidate provenance source node",
        )
        source_observation_id = supplied.get("source_observation_id")
        if source_observation_id is None:
            source_observation_id = "observation-" + hashlib.sha256(
                f"{source_node_id}:{node_id}:{observed_at}".encode("utf-8")
            ).hexdigest()[:32]
        return {
            "schema": "hapa.red-team.candidate-provenance.v1",
            "source": source,
            "source_node_id": source_node_id,
            "source_observation_id": _safe_identifier(
                source_observation_id, "candidate provenance observation"
            ),
            "observed_at": observed_at,
            "authorization_asserted": False,
        }

    def ingest(
        self,
        nodes: Iterable[Mapping[str, Any]],
        *,
        observed_at: datetime | str | None = None,
        source: str = "hapa-telemetry-node",
    ) -> dict[str, Any]:
        current = _iso(observed_at)
        source = _safe_identifier(source, "inventory source")
        accepted: list[str] = []
        rejected = 0
        changed: list[str] = []
        for candidate in nodes:
            try:
                node_id = _safe_identifier(candidate.get("node_id"), "node id")
                base_url = validate_local_url(str(candidate.get("base_url", "")))
            except (ValueError, PolicyDenied):
                rejected += 1
                continue
            display_name = sanitize_text(candidate.get("display_name") or node_id, limit=120)
            service_type = sanitize_text(candidate.get("service_type") or "unknown", limit=40)
            health_state = sanitize_text(candidate.get("health") or candidate.get("status") or "unknown", limit=40)
            capabilities = sanitize_operational_payload(candidate.get("capabilities") or {})
            capabilities_hash = content_hash(capabilities)
            metadata = self._metadata(candidate)
            ownership = candidate.get("ownership")
            ownership = ownership if isinstance(ownership, Mapping) else {}
            owner_id = _safe_identifier(
                candidate.get("owner_id")
                or ownership.get("owner_id")
                or metadata.get("owner_id")
                or metadata.get("owner")
                or "unassigned",
                "candidate owner id",
            )
            owner_contact = sanitize_text(
                candidate.get("owner_contact")
                or ownership.get("contact")
                or metadata.get("owner_contact")
                or "",
                limit=160,
            )
            criticality = str(
                candidate.get("criticality") or metadata.get("criticality") or "medium"
            ).lower()
            data_class = str(
                candidate.get("data_class") or metadata.get("data_class") or "internal"
            ).lower()
            if criticality not in ALLOWED_CRITICALITIES:
                raise ValueError("candidate criticality is invalid")
            if data_class not in ALLOWED_DATA_CLASSES:
                raise ValueError("candidate data class is invalid")
            raw_windows = candidate.get("maintenance_windows")
            if raw_windows is None:
                raw_windows = metadata.get("maintenance_windows") or []
            if not isinstance(raw_windows, Sequence) or isinstance(raw_windows, (str, bytes)):
                raise ValueError("candidate maintenance windows must be a list")
            maintenance_windows = WatchPlanStore._normalize_maintenance_windows(raw_windows)
            relationships = candidate.get("relationships")
            if relationships is None and isinstance(candidate.get("last_telemetry"), Mapping):
                relationships = candidate["last_telemetry"].get("relationships")
            relationships = sanitize_operational_payload(relationships or {})
            policy = sanitize_operational_payload(
                candidate.get("policy")
                or metadata.get("policy")
                or {"authorization": "discovery_only"}
            )
            provenance = self._provenance(
                candidate,
                node_id=node_id,
                source=source,
                observed_at=current,
            )
            endpoint_hash = content_hash(
                {"base_url": base_url, "service_type": service_type}
            )
            relationships_hash = content_hash(relationships)
            ownership_hash = content_hash(
                {"owner_id": owner_id, "owner_contact": owner_contact}
            )
            policy_hash = content_hash(
                {
                    "criticality": criticality,
                    "data_class": data_class,
                    "maintenance_windows": maintenance_windows,
                    "policy": policy,
                }
            )
            candidate_fingerprint = content_hash(
                {
                    "endpoint": endpoint_hash,
                    "capabilities": capabilities_hash,
                    "relationships": relationships_hash,
                    "ownership": ownership_hash,
                    "policy": policy_hash,
                }
            )
            operations = candidate.get("supported_operations") or []
            safe_operations = [
                _safe_identifier(item, "supported operation")
                for item in list(operations)[:64]
                if isinstance(item, str) and _IDENTIFIER.fullmatch(item)
            ]
            with self._lock, self.store._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT * FROM ops_candidates WHERE node_id=?", (node_id,)
                ).fetchone()
                prior_fingerprint = str(row["candidate_fingerprint"] or "") if row else ""
                material_change = row is None or prior_fingerprint != candidate_fingerprint
                drift_categories: list[str] = []
                if row is not None and material_change:
                    if row["base_url"] != base_url or row["service_type"] != service_type:
                        drift_categories.append("endpoint")
                    if row["capabilities_hash"] != capabilities_hash:
                        drift_categories.append("capability")
                    if str(row["relationships_hash"] or "") != relationships_hash:
                        drift_categories.append("relationship")
                    if str(row["ownership_hash"] or "") != ownership_hash:
                        drift_categories.append("ownership")
                    if str(row["policy_hash"] or "") != policy_hash:
                        drift_categories.append("policy")
                state = row["state"] if row else "candidate"
                approved_target_id = row["approved_target_id"] if row else None
                first_seen = row["first_seen_at"] if row else current
                reviewed_at = row["reviewed_at"] if row else None
                reviewed_fingerprint = row["reviewed_fingerprint"] if row else None
                scope_draft_json = row["scope_draft_json"] if row else None
                review_required = int(row is None or material_change or bool(row["review_required"]))
                connection.execute(
                    """INSERT INTO ops_candidates(
                           node_id, base_url, display_name, service_type, health_state,
                           capabilities_hash, supported_operations_json, source, state,
                           approved_target_id, first_seen_at, last_seen_at, reviewed_at,
                           owner_id, owner_contact, criticality, data_class,
                           maintenance_windows_json, provenance_json,
                           relationships_hash, ownership_hash, policy_hash,
                           candidate_fingerprint, reviewed_fingerprint,
                           review_required, scope_draft_json
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(node_id) DO UPDATE SET base_url=excluded.base_url,
                           display_name=excluded.display_name,
                           service_type=excluded.service_type,
                           health_state=excluded.health_state,
                           capabilities_hash=excluded.capabilities_hash,
                           supported_operations_json=excluded.supported_operations_json,
                           source=excluded.source, last_seen_at=excluded.last_seen_at,
                           owner_id=excluded.owner_id,
                           owner_contact=excluded.owner_contact,
                           criticality=excluded.criticality,
                           data_class=excluded.data_class,
                           maintenance_windows_json=excluded.maintenance_windows_json,
                           provenance_json=excluded.provenance_json,
                           relationships_hash=excluded.relationships_hash,
                           ownership_hash=excluded.ownership_hash,
                           policy_hash=excluded.policy_hash,
                           candidate_fingerprint=excluded.candidate_fingerprint,
                           review_required=excluded.review_required""",
                    (
                        node_id, base_url, display_name, service_type, health_state,
                        capabilities_hash, canonical_json(safe_operations), source, state,
                        approved_target_id, first_seen, current, reviewed_at,
                        owner_id, owner_contact, criticality, data_class,
                        canonical_json(maintenance_windows), canonical_json(provenance),
                        relationships_hash, ownership_hash, policy_hash,
                        candidate_fingerprint, reviewed_fingerprint,
                        review_required, scope_draft_json,
                    ),
                )
                if material_change:
                    if row is not None:
                        drift_id = "drift-" + hashlib.sha256(
                            f"{node_id}:{prior_fingerprint}:{candidate_fingerprint}".encode("utf-8")
                        ).hexdigest()[:32]
                        connection.execute(
                            """INSERT OR IGNORE INTO ops_candidate_drift(
                                   drift_id, node_id, categories_json,
                                   prior_fingerprint, current_fingerprint,
                                   observed_at, source
                               ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                            (
                                drift_id,
                                node_id,
                                canonical_json(drift_categories),
                                prior_fingerprint,
                                candidate_fingerprint,
                                current,
                                source,
                            ),
                        )
                    self.store.append_in_connection(
                        connection,
                        "candidate_target",
                        node_id,
                        "ops.candidate.discovered"
                        if row is None
                        else "ops.candidate.drift_review_required",
                        {
                            "node_id": node_id,
                            "base_url": base_url,
                            "service_type": service_type,
                            "health_state": health_state,
                            "capabilities_hash": capabilities_hash,
                            "candidate_fingerprint": candidate_fingerprint,
                            "drift_categories": drift_categories,
                            "review_required": True,
                            "owner_id": owner_id,
                            "criticality": criticality,
                            "data_class": data_class,
                            "provenance": provenance,
                            "source": source,
                            "authorization_created": False,
                            "scope_changed": False,
                        },
                        occurred_at=current,
                    )
                    changed.append(node_id)
            accepted.append(node_id)
        return {"accepted": accepted, "changed": changed, "rejected": rejected, "authorization_created": False}

    def review(
        self,
        node_id: str,
        *,
        decision: str,
        actor_id: str,
        approved_target_id: str | None = None,
        draft_methods: Sequence[str] = ("GET",),
        draft_paths: Sequence[str] = ("/health",),
        draft_request_budget: int = 1,
        draft_time_budget_seconds: float = 2.0,
        draft_cost_budget_units: float = 0.0,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        node_id = _safe_identifier(node_id, "node id")
        actor_id = _safe_identifier(actor_id, "actor id")
        if decision not in ALLOWED_CANDIDATE_STATES - {"candidate"}:
            raise ValueError("candidate review decision is invalid")
        if decision == "approved" and approved_target_id is None:
            raise ValueError("approved candidates require a separately registered target id")
        if decision != "approved" and approved_target_id is not None:
            raise ValueError("only approved candidates may reference a target")
        target_id = (
            _safe_identifier(approved_target_id, "approved target id")
            if approved_target_id is not None
            else None
        )
        methods: list[str] = []
        paths: list[str] = []
        request_budget = int(draft_request_budget)
        time_budget = float(draft_time_budget_seconds)
        cost_budget = float(draft_cost_budget_units)
        if decision == "approved":
            if (
                not isinstance(draft_methods, Sequence)
                or isinstance(draft_methods, (str, bytes))
                or not draft_methods
                or len(draft_methods) > 8
            ):
                raise ValueError("scope draft methods must be a bounded list")
            for value in draft_methods:
                method = str(value).upper()
                if method not in {"GET", "HEAD", "OPTIONS"}:
                    raise ValueError("scope draft methods must remain observation-safe")
                if method not in methods:
                    methods.append(method)
            if (
                not isinstance(draft_paths, Sequence)
                or isinstance(draft_paths, (str, bytes))
                or not draft_paths
                or len(draft_paths) > 32
            ):
                raise ValueError("scope draft paths must be a bounded list")
            for value in draft_paths:
                path = str(value)
                if (
                    not path.startswith("/")
                    or "?" in path
                    or "#" in path
                    or "*" in path
                    or ".." in path.split("/")
                    or len(path) > 240
                ):
                    raise ValueError("scope draft paths must be exact local paths")
                if path not in paths:
                    paths.append(path)
            if (
                not 1 <= request_budget <= 100
                or not 0 < time_budget <= 300
                or not 0 <= cost_budget <= 10_000
            ):
                raise ValueError("scope draft budget is outside the bounded range")
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM ops_candidates WHERE node_id=?", (node_id,)
            ).fetchone()
            if row is None:
                raise KeyError(node_id)
            scope_draft = None
            if decision == "approved":
                target_draft = {
                    "target_id": target_id,
                    "base_url": row["base_url"],
                    "candidate_fingerprint": row["candidate_fingerprint"],
                    "registration_required": True,
                }
                grant_draft = {
                    "target_id": target_id,
                    "allowed_methods": methods,
                    "allowed_paths": paths,
                    "request_budget": request_budget,
                    "time_budget_seconds": time_budget,
                    "cost_budget_units": cost_budget,
                    "continuous_safe_cards_only": True,
                    "issued": False,
                }
                scope_draft = {
                    "schema": "hapa.red-team.scope-draft.v1",
                    "node_id": node_id,
                    "approved_target_id": target_id,
                    "base_url": row["base_url"],
                    "candidate_fingerprint": row["candidate_fingerprint"],
                    "target_draft": target_draft,
                    "scope_grant_draft": grant_draft,
                    "allowed_methods": methods,
                    "allowed_paths": paths,
                    "request_budget": request_budget,
                    "time_budget_seconds": time_budget,
                    "cost_budget_units": cost_budget,
                    "continuous_safe_cards_only": True,
                    "requires_scope_issuer_review": True,
                    "authorization_created": False,
                    "scope_grant_created": False,
                    "created_at": current,
                }
            connection.execute(
                """UPDATE ops_candidates SET state=?, approved_target_id=?,
                       reviewed_at=?, reviewed_fingerprint=?, review_required=0,
                       scope_draft_json=? WHERE node_id=?""",
                (
                    decision,
                    target_id,
                    current,
                    row["candidate_fingerprint"],
                    canonical_json(scope_draft) if scope_draft is not None else None,
                    node_id,
                ),
            )
            self.store.append_in_connection(
                connection,
                "candidate_target",
                node_id,
                "ops.candidate.reviewed",
                {
                    "node_id": node_id,
                    "decision": decision,
                    "actor_id": actor_id,
                    "approved_target_id": target_id,
                    "candidate_fingerprint": row["candidate_fingerprint"],
                    "scope_draft": scope_draft,
                    "authorization_created": False,
                    "scope_grant_created": False,
                },
                occurred_at=current,
            )
            updated = connection.execute(
                "SELECT * FROM ops_candidates WHERE node_id=?", (node_id,)
            ).fetchone()
        return self._candidate(updated)

    def list_candidates(self, *, state: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        if state is not None and state not in ALLOWED_CANDIDATE_STATES:
            raise ValueError("candidate state is invalid")
        query = "SELECT * FROM ops_candidates"
        values: list[Any] = []
        if state is not None:
            query += " WHERE state=?"
            values.append(state)
        query += " ORDER BY last_seen_at DESC, node_id LIMIT ?"
        values.append(max(1, min(int(limit), 1000)))
        with self.store._connect() as connection:
            rows = connection.execute(query, values).fetchall()
        return [self._candidate(row) for row in rows]

    def drift_events(self, node_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        node_id = _safe_identifier(node_id, "node id")
        with self.store._connect() as connection:
            rows = connection.execute(
                """SELECT * FROM ops_candidate_drift WHERE node_id=?
                   ORDER BY observed_at DESC, drift_id DESC LIMIT ?""",
                (node_id, max(1, min(int(limit), 1000))),
            ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["categories"] = _from_json(item.pop("categories_json"))
            result.append(item)
        return result


class CoveragePlanner(OperationsDatabase):
    """Track authorized target/Card freshness without initiating assessments."""

    def set_expectation(
        self,
        target_id: str,
        card_id: str,
        *,
        cadence_seconds: float,
        policy_digest: str,
        owner_id: str | None = None,
        criticality: str | None = None,
        continuous_safe: bool = True,
        estimated_requests: int = 1,
        estimated_seconds: float = 5.0,
        estimated_cost_units: float = 0.0,
        active: bool = True,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        target_id = _safe_identifier(target_id, "target id")
        card_id = _safe_identifier(card_id, "card id")
        if not isinstance(continuous_safe, bool) or not continuous_safe:
            raise ValueError("coverage expectations accept continuous-safe Cards only")
        cadence = float(cadence_seconds)
        if not 5 <= cadence <= 86400 * 30:
            raise ValueError("coverage cadence is outside the bounded range")
        raw_digest = str(policy_digest)
        digest = raw_digest.split(":", 1)[1] if raw_digest.startswith("sha256:") else raw_digest
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise ValueError("coverage policy digest must be lowercase SHA-256")
        requests = int(estimated_requests)
        seconds = float(estimated_seconds)
        cost = float(estimated_cost_units)
        if not 1 <= requests <= 10000 or not 0 < seconds <= 86400 or not 0 <= cost <= 1_000_000:
            raise ValueError("coverage estimate is outside the bounded range")
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            candidate = connection.execute(
                """SELECT * FROM ops_candidates WHERE approved_target_id=?
                   AND state='approved' ORDER BY reviewed_at DESC LIMIT 1""",
                (target_id,),
            ).fetchone()
            if candidate is None:
                raise ValueError("coverage target must come from an approved candidate draft")
            resolved_owner = _safe_identifier(
                owner_id or candidate["owner_id"], "coverage owner id"
            )
            resolved_criticality = str(criticality or candidate["criticality"]).lower()
            if resolved_criticality not in ALLOWED_CRITICALITIES:
                raise ValueError("coverage criticality is invalid")
            existing = connection.execute(
                """SELECT * FROM ops_coverage_expectations
                   WHERE target_id=? AND card_id=?""",
                (target_id, card_id),
            ).fetchone()
            created_at = existing["created_at"] if existing else current
            connection.execute(
                """INSERT INTO ops_coverage_expectations(
                       target_id, card_id, owner_id, criticality,
                       cadence_seconds, continuous_safe, policy_digest,
                       estimated_requests, estimated_seconds,
                       estimated_cost_units, active, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(target_id, card_id) DO UPDATE SET
                       owner_id=excluded.owner_id,
                       criticality=excluded.criticality,
                       cadence_seconds=excluded.cadence_seconds,
                       continuous_safe=excluded.continuous_safe,
                       policy_digest=excluded.policy_digest,
                       estimated_requests=excluded.estimated_requests,
                       estimated_seconds=excluded.estimated_seconds,
                       estimated_cost_units=excluded.estimated_cost_units,
                       active=excluded.active,
                       updated_at=excluded.updated_at""",
                (
                    target_id,
                    card_id,
                    resolved_owner,
                    resolved_criticality,
                    cadence,
                    f"sha256:{digest}",
                    requests,
                    seconds,
                    cost,
                    int(bool(active)),
                    created_at,
                    current,
                ),
            )
            payload = {
                "target_id": target_id,
                "card_id": card_id,
                "owner_id": resolved_owner,
                "criticality": resolved_criticality,
                "cadence_seconds": cadence,
                "continuous_safe": True,
                "policy_digest": f"sha256:{digest}",
                "estimated_requests": requests,
                "estimated_seconds": seconds,
                "estimated_cost_units": cost,
                "active": bool(active),
                "authorization_created": False,
                "work_enqueued": False,
            }
            self.store.append_in_connection(
                connection,
                "coverage_expectation",
                f"{target_id}:{card_id}",
                "ops.coverage.expectation_set",
                payload,
                occurred_at=current,
            )
            row = connection.execute(
                """SELECT * FROM ops_coverage_expectations
                   WHERE target_id=? AND card_id=?""",
                (target_id, card_id),
            ).fetchone()
        return self._expectation(row)

    @staticmethod
    def _expectation(row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        item = dict(row)
        item["continuous_safe"] = bool(item["continuous_safe"])
        item["active"] = bool(item["active"])
        return item

    def list_expectations(self, *, active_only: bool = True) -> list[dict[str, Any]]:
        query = "SELECT * FROM ops_coverage_expectations"
        if active_only:
            query += " WHERE active=1"
        query += " ORDER BY target_id, card_id"
        with self.store._connect() as connection:
            rows = connection.execute(query).fetchall()
        return [self._expectation(row) for row in rows]

    def record_observation(
        self,
        target_id: str,
        card_id: str,
        *,
        status: str,
        attempted_at: datetime | str | None = None,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        target_id = _safe_identifier(target_id, "target id")
        card_id = _safe_identifier(card_id, "card id")
        status = _safe_identifier(status, "coverage status")
        run_id = _safe_identifier(run_id, "run id") if run_id is not None else None
        current = _iso(attempted_at)
        succeeded = status in {"completed", "succeeded", "healthy"}
        observation_digest = hashlib.sha256(
            canonical_json(
                {
                    "target_id": target_id,
                    "card_id": card_id,
                    "status": status,
                    "attempted_at": current,
                    "run_id": run_id,
                }
            ).encode("utf-8")
        ).hexdigest()
        observation_id = f"coverage-observation-{observation_digest[:32]}"
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            duplicate = connection.execute(
                "SELECT 1 FROM ops_coverage_observations WHERE observation_id=?",
                (observation_id,),
            ).fetchone()
            if duplicate is not None:
                existing = connection.execute(
                    "SELECT * FROM ops_coverage WHERE target_id=? AND card_id=?",
                    (target_id, card_id),
                ).fetchone()
                return dict(existing) if existing else {}
            row = connection.execute(
                "SELECT * FROM ops_coverage WHERE target_id=? AND card_id=?",
                (target_id, card_id),
            ).fetchone()
            prior_success = row["last_success_at"] if row else None
            last_success = (
                max(current, prior_success) if succeeded and prior_success else current
            ) if succeeded else prior_success
            prior_attempt = row["last_attempt_at"] if row else None
            newest = prior_attempt is None or current >= prior_attempt
            projected_attempt = current if newest else prior_attempt
            projected_status = status if newest else row["last_status"]
            projected_run = run_id if newest else row["last_run_id"]
            count = int(row["observation_count"]) + 1 if row else 1
            connection.execute(
                """INSERT INTO ops_coverage_observations(
                       observation_id, target_id, card_id, status, successful,
                       attempted_at, run_id
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    observation_id,
                    target_id,
                    card_id,
                    status,
                    int(succeeded),
                    current,
                    run_id,
                ),
            )
            connection.execute(
                """INSERT INTO ops_coverage(
                       target_id, card_id, last_attempt_at, last_success_at,
                       last_status, last_run_id, observation_count
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(target_id, card_id) DO UPDATE SET
                       last_attempt_at=excluded.last_attempt_at,
                       last_success_at=excluded.last_success_at,
                       last_status=excluded.last_status,
                       last_run_id=excluded.last_run_id,
                       observation_count=excluded.observation_count""",
                (
                    target_id,
                    card_id,
                    projected_attempt,
                    last_success,
                    projected_status,
                    projected_run,
                    count,
                ),
            )
            self.store.append_in_connection(
                connection,
                "coverage",
                f"{target_id}:{card_id}",
                "ops.coverage.observed",
                {
                    "target_id": target_id,
                    "card_id": card_id,
                    "status": status,
                    "run_id": run_id,
                    "observation_id": observation_id,
                    "successful": succeeded,
                    "observation_count": count,
                },
                occurred_at=current,
                event_id=f"evt-{observation_id}",
            )
            updated = connection.execute(
                "SELECT * FROM ops_coverage WHERE target_id=? AND card_id=?",
                (target_id, card_id),
            ).fetchone()
        return dict(updated) if updated else {}

    def matrix(
        self,
        eligible_pairs: Iterable[tuple[str, str]] | None = None,
        *,
        cadence_seconds: float = 3600,
        ranges_seconds: Sequence[float] = (3600, 86400, 604800, 2592000),
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        if cadence_seconds < 5:
            raise ValueError("coverage cadence must be at least five seconds")
        normalized_ranges = sorted({float(value) for value in ranges_seconds})
        if (
            not normalized_ranges
            or len(normalized_ranges) > 8
            or any(value < 60 or value > 86400 * 365 for value in normalized_ranges)
        ):
            raise ValueError("coverage ranges are outside the bounded limit")
        current = _as_datetime(now)
        rows: list[dict[str, Any]] = []
        with self.store._connect() as connection:
            if eligible_pairs is None:
                expectations = connection.execute(
                    """SELECT * FROM ops_coverage_expectations
                       WHERE active=1 AND continuous_safe=1
                       ORDER BY target_id, card_id LIMIT 5000"""
                ).fetchall()
                specs = [
                    {
                        "target_id": row["target_id"],
                        "card_id": row["card_id"],
                        "cadence_seconds": float(row["cadence_seconds"]),
                        "continuous_safe": True,
                        "owner_id": row["owner_id"],
                        "criticality": row["criticality"],
                        "policy_digest": row["policy_digest"],
                        "expectation_source": "approved_candidate_expectation",
                    }
                    for row in expectations
                ]
            else:
                specs = []
                for target_id, card_id in list(eligible_pairs)[:5000]:
                    target_id = _safe_identifier(target_id, "target id")
                    card_id = _safe_identifier(card_id, "card id")
                    expectation = connection.execute(
                        """SELECT * FROM ops_coverage_expectations
                           WHERE target_id=? AND card_id=? AND active=1
                           AND continuous_safe=1""",
                        (target_id, card_id),
                    ).fetchone()
                    specs.append(
                        {
                            "target_id": target_id,
                            "card_id": card_id,
                            "cadence_seconds": float(
                                expectation["cadence_seconds"]
                                if expectation
                                else cadence_seconds
                            ),
                            "continuous_safe": bool(expectation["continuous_safe"])
                            if expectation
                            else None,
                            "owner_id": expectation["owner_id"] if expectation else None,
                            "criticality": expectation["criticality"]
                            if expectation
                            else "unknown",
                            "policy_digest": expectation["policy_digest"]
                            if expectation
                            else None,
                            "expectation_source": "approved_candidate_expectation"
                            if expectation
                            else "explicit_compatibility_pair",
                        }
                    )
            for spec in specs:
                target_id = spec["target_id"]
                card_id = spec["card_id"]
                record = connection.execute(
                    "SELECT * FROM ops_coverage WHERE target_id=? AND card_id=?",
                    (target_id, card_id),
                ).fetchone()
                last_success = (
                    _as_datetime(record["last_success_at"])
                    if record and record["last_success_at"]
                    else None
                )
                age = (current - last_success).total_seconds() if last_success else None
                pair_cadence = float(spec["cadence_seconds"])
                freshness = (
                    "never" if age is None else ("fresh" if age <= pair_cadence else "stale")
                )
                range_rows: list[dict[str, Any]] = []
                for window in normalized_ranges:
                    since = _iso(current - timedelta(seconds=window))
                    counts = connection.execute(
                        """SELECT COUNT(*) AS attempts,
                                  COALESCE(SUM(successful),0) AS successes
                           FROM ops_coverage_observations
                           WHERE target_id=? AND card_id=? AND attempted_at>=?""",
                        (target_id, card_id, since),
                    ).fetchone()
                    expected_slots = max(1, int(window // pair_cadence))
                    successes = int(counts["successes"])
                    range_rows.append(
                        {
                            "window_seconds": window,
                            "expected_slots": expected_slots,
                            "attempts": int(counts["attempts"]),
                            "successes": successes,
                            "blind_slots": max(0, expected_slots - successes),
                            "status": "covered"
                            if successes >= expected_slots
                            else ("partial" if successes else "blind"),
                        }
                    )
                rows.append(
                    {
                        **spec,
                        "freshness": freshness,
                        "last_success_at": _iso(last_success) if last_success else None,
                        "last_attempt_at": record["last_attempt_at"] if record else None,
                        "last_run_id": record["last_run_id"] if record else None,
                        "age_seconds": round(age, 3) if age is not None else None,
                        "blind_spot_seconds": round(max(0.0, age - pair_cadence), 3)
                        if age is not None
                        else None,
                        "last_status": record["last_status"] if record else "never",
                        "ranges": range_rows,
                    }
                )
        counts = {state: sum(item["freshness"] == state for item in rows) for state in ("fresh", "stale", "never")}
        return {
            "items": rows,
            "counts": counts,
            "eligible": len(rows),
            "observed_at": _iso(current),
            "authorization_created": False,
            "work_enqueued": False,
        }

    def prioritized_schedule(
        self,
        *,
        request_budget: int,
        time_budget_seconds: float,
        cost_budget_units: float,
        target_budgets: Mapping[str, Mapping[str, Any]] | None = None,
        max_items: int = 100,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        requests = int(request_budget)
        seconds = float(time_budget_seconds)
        cost = float(cost_budget_units)
        max_items = int(max_items)
        if not 0 <= requests <= 100000 or not 0 <= seconds <= 86400:
            raise ValueError("coverage planning budget is outside the bounded range")
        if not 0 <= cost <= 1_000_000 or not 1 <= max_items <= 1000:
            raise ValueError("coverage planning budget is outside the bounded range")
        normalized_target_budgets: dict[str, dict[str, float | int]] = {}
        for raw_target_id, raw_limit in (target_budgets or {}).items():
            target_id = _safe_identifier(raw_target_id, "coverage budget target id")
            if not isinstance(raw_limit, Mapping):
                raise ValueError("target coverage budget must be an object")
            target_requests = int(raw_limit.get("requests", requests))
            target_seconds = float(raw_limit.get("seconds", seconds))
            target_cost = float(raw_limit.get("cost_units", cost))
            if (
                not 0 <= target_requests <= requests
                or not 0 <= target_seconds <= seconds
                or not 0 <= target_cost <= cost
            ):
                raise ValueError("target coverage budget must fit within campaign budget")
            normalized_target_budgets[target_id] = {
                "requests": target_requests,
                "seconds": target_seconds,
                "cost_units": target_cost,
            }
        current = _as_datetime(now)
        matrix = self.matrix(now=current)
        criticality_score = {"critical": 400, "high": 300, "medium": 200, "low": 100}
        with self.store._connect() as connection:
            expectations = {
                (row["target_id"], row["card_id"]): row
                for row in connection.execute(
                    """SELECT * FROM ops_coverage_expectations
                       WHERE active=1 AND continuous_safe=1"""
                ).fetchall()
            }
            candidates = {
                row["approved_target_id"]: row
                for row in connection.execute(
                    """SELECT * FROM ops_candidates WHERE state='approved'
                       AND approved_target_id IS NOT NULL"""
                ).fetchall()
            }
        ranked: list[dict[str, Any]] = []
        review_items: list[dict[str, Any]] = []
        for item in matrix["items"]:
            pair = (item["target_id"], item["card_id"])
            expectation = expectations[pair]
            candidate = candidates.get(item["target_id"])
            review_required = bool(candidate and candidate["review_required"])
            score = criticality_score[expectation["criticality"]]
            score += 1000 if item["freshness"] == "never" else 500 if item["freshness"] == "stale" else 0
            if review_required:
                review_items.append(
                    {
                        "target_id": item["target_id"],
                        "card_id": item["card_id"],
                        "score": score + 800,
                        "reason": "candidate_drift_requires_review",
                        "work_eligible": False,
                    }
                )
                continue
            in_maintenance = False
            if candidate is not None:
                for window in _from_json(candidate["maintenance_windows_json"]) or []:
                    if _as_datetime(window["starts_at"]) <= current < _as_datetime(window["ends_at"]):
                        in_maintenance = True
                        break
            ranked.append(
                {
                    "target_id": item["target_id"],
                    "card_id": item["card_id"],
                    "score": score,
                    "freshness": item["freshness"],
                    "criticality": expectation["criticality"],
                    "estimated_requests": int(expectation["estimated_requests"]),
                    "estimated_seconds": float(expectation["estimated_seconds"]),
                    "estimated_cost_units": float(expectation["estimated_cost_units"]),
                    "in_maintenance": in_maintenance,
                }
            )
        ranked.sort(key=lambda item: (-item["score"], item["target_id"], item["card_id"]))
        planned: list[dict[str, Any]] = []
        deferred: list[dict[str, Any]] = []
        used = {"requests": 0, "seconds": 0.0, "cost_units": 0.0}
        used_by_target: dict[str, dict[str, float | int]] = {}
        for item in ranked:
            if len(planned) >= max_items:
                deferred.append({**item, "reason": "item_limit"})
                continue
            if item["in_maintenance"]:
                deferred.append({**item, "reason": "maintenance_window"})
                continue
            next_used = {
                "requests": used["requests"] + item["estimated_requests"],
                "seconds": used["seconds"] + item["estimated_seconds"],
                "cost_units": used["cost_units"] + item["estimated_cost_units"],
            }
            target_id = item["target_id"]
            target_limit = normalized_target_budgets.get(
                target_id,
                {"requests": requests, "seconds": seconds, "cost_units": cost},
            )
            target_used = used_by_target.get(
                target_id, {"requests": 0, "seconds": 0.0, "cost_units": 0.0}
            )
            next_target_used = {
                "requests": target_used["requests"] + item["estimated_requests"],
                "seconds": target_used["seconds"] + item["estimated_seconds"],
                "cost_units": target_used["cost_units"] + item["estimated_cost_units"],
            }
            if (
                next_target_used["requests"] > target_limit["requests"]
                or next_target_used["seconds"] > target_limit["seconds"]
                or next_target_used["cost_units"] > target_limit["cost_units"]
            ):
                deferred.append({**item, "reason": "target_budget"})
                continue
            if (
                next_used["requests"] > requests
                or next_used["seconds"] > seconds
                or next_used["cost_units"] > cost
            ):
                deferred.append({**item, "reason": "campaign_budget"})
                continue
            used = next_used
            used_by_target[target_id] = next_target_used
            planned.append({**item, "recommendation": "eligible_for_watch_plan"})
        return {
            "schema": "hapa.red-team.coverage-plan.v1",
            "observed_at": _iso(current),
            "planned": planned,
            "review_items": sorted(
                review_items,
                key=lambda item: (-item["score"], item["target_id"], item["card_id"]),
            ),
            "deferred": deferred,
            "budget": {
                "limit": {
                    "requests": requests,
                    "seconds": seconds,
                    "cost_units": cost,
                },
                "used": used,
                "remaining": {
                    "requests": requests - used["requests"],
                    "seconds": round(seconds - used["seconds"], 6),
                    "cost_units": round(cost - used["cost_units"], 6),
                },
                "targets": {
                    target_id: {
                        "limit": normalized_target_budgets.get(
                            target_id,
                            {
                                "requests": requests,
                                "seconds": seconds,
                                "cost_units": cost,
                            },
                        ),
                        "used": usage,
                    }
                    for target_id, usage in sorted(used_by_target.items())
                },
            },
            "authorization_created": False,
            "work_enqueued": False,
        }


__all__ = [
    "CancelledJobError",
    "CandidateInventory",
    "CoveragePlanner",
    "DurableJobQueue",
    "IdempotencyConflict",
    "LeaseConflict",
    "PermanentJobError",
    "RetryableJobError",
    "SentinelSupervisor",
    "WatchPlanStore",
    "sanitize_operational_payload",
]
