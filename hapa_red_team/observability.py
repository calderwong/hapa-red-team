"""Bounded Sentinel Mesh telemetry, health, SLO, alert, and trace models.

This module deliberately emits service-owned counters instead of machine-wide
fallback data.  Metric labels are fixed and low-cardinality; identifiers remain
in append-only traces and audit records, never in metric dimensions.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping, Sequence

from .constants import NODE_ID, SCHEMA_VERSION
from .operations import (
    DurableJobQueue,
    WatchPlanStore,
    _as_datetime,
    _iso,
    _safe_identifier,
    sanitize_operational_payload,
)
from .storage import EventStore
from .util import canonical_json, content_hash, sanitize_text, utc_now


DEFAULT_SLOS: dict[str, dict[str, Any]] = {
    "watch_schedule_timeliness": {"version": "1.0.0", "objective": 0.99, "indicator": "due_slots_enqueued_within_60s", "description": "Due watch work is enqueued on time."},
    "eligible_target_coverage": {"version": "1.0.0", "objective": 0.99, "indicator": "continuous_safe_pairs_within_cadence", "description": "Authorized target/Card pairs remain fresh."},
    "safe_run_operational_success": {"version": "1.0.0", "objective": 0.99, "indicator": "eligible_runs_without_operational_failure", "description": "Safe runs complete without operational failure."},
    "queue_start_latency": {"version": "1.0.0", "objective": 0.99, "indicator": "eligible_jobs_started_within_60s", "description": "Eligible durable work starts within the bounded queue-latency objective."},
    "alert_creation_latency": {"version": "1.0.0", "objective": 0.99, "indicator": "actionable_conditions_alerted_within_60s", "description": "Actionable conditions produce alerts promptly."},
    "delivery_ack_latency": {"version": "1.0.0", "objective": 0.95, "indicator": "enabled_deliveries_acknowledged_within_policy", "description": "Enabled local connectors return owner receipts."},
    "ledger_integrity": {"version": "1.0.0", "objective": 1.0, "indicator": "bounded_chain_checks_passing", "description": "Every deep hash-chain audit succeeds."},
}
ALERT_STATES = {"firing", "acknowledged", "snoozed", "resolved", "reopened"}
ALERT_SEVERITIES = {"critical", "high", "medium", "low", "info"}
SLI_SAMPLE_CLASSES = {
    "measured",
    "planned_pause",
    "policy_skip",
    "maintenance",
    "quiet_delivery",
}


def _table_exists(connection: sqlite3.Connection, table: str) -> bool:
    return connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone() is not None


def _age_seconds(value: str | None, now: datetime) -> float | None:
    if not value:
        return None
    return max(0.0, (now - _as_datetime(value)).total_seconds())


class ObservabilityDatabase:
    def __init__(self, store: EventStore):
        self.store = store
        self._lock = threading.RLock()
        self._initialize()

    def _initialize(self) -> None:
        with self.store._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS obs_diagnostics (
                    diagnostic_id TEXT PRIMARY KEY,
                    ok INTEGER NOT NULL,
                    checked_at TEXT NOT NULL,
                    checked_events INTEGER NOT NULL,
                    head_hash TEXT,
                    failed_sequence INTEGER,
                    duration_ms REAL NOT NULL,
                    CHECK(ok IN (0,1))
                );

                CREATE TABLE IF NOT EXISTS obs_slo_samples (
                    sample_id TEXT PRIMARY KEY,
                    slo_id TEXT NOT NULL,
                    good_count INTEGER NOT NULL,
                    total_count INTEGER NOT NULL,
                    observed_at TEXT NOT NULL,
                    attributes_json TEXT NOT NULL,
                    definition_version TEXT NOT NULL DEFAULT '1.0.0',
                    sample_class TEXT NOT NULL DEFAULT 'measured',
                    CHECK(good_count >= 0),
                    CHECK(total_count >= 1),
                    CHECK(good_count <= total_count),
                    CHECK(sample_class IN ('measured','planned_pause','policy_skip','maintenance','quiet_delivery'))
                );
                CREATE INDEX IF NOT EXISTS obs_slo_samples_window_idx
                    ON obs_slo_samples(slo_id, observed_at);
                CREATE TRIGGER IF NOT EXISTS obs_slo_samples_no_update
                    BEFORE UPDATE ON obs_slo_samples
                    BEGIN SELECT RAISE(ABORT, 'SLO samples are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS obs_slo_samples_no_delete
                    BEFORE DELETE ON obs_slo_samples
                    BEGIN SELECT RAISE(ABORT, 'SLO samples are append-only'); END;

                CREATE TABLE IF NOT EXISTS obs_alerts (
                    alert_id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL UNIQUE,
                    rule_id TEXT NOT NULL,
                    resource_key_hash TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    state TEXT NOT NULL,
                    epoch INTEGER NOT NULL DEFAULT 0,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    acknowledged_at TEXT,
                    acknowledged_by TEXT,
                    snoozed_until TEXT,
                    resolved_at TEXT,
                    resolved_by TEXT,
                    owner_id TEXT NOT NULL DEFAULT 'unassigned',
                    runbook_ref TEXT NOT NULL DEFAULT 'hapa://runbook/unassigned',
                    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
                    delivery_state TEXT NOT NULL DEFAULT 'pending',
                    delivery_suppression_reason TEXT,
                    deliver_after TEXT,
                    CHECK(severity IN ('critical','high','medium','low','info')),
                    CHECK(state IN ('firing','acknowledged','snoozed','resolved','reopened'))
                );
                CREATE INDEX IF NOT EXISTS obs_alerts_state_idx
                    ON obs_alerts(state, severity, last_seen_at);

                CREATE TABLE IF NOT EXISTS obs_lineage_edges (
                    edge_id TEXT PRIMARY KEY,
                    correlation_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    parent_stage TEXT,
                    parent_record_id TEXT,
                    linked_at TEXT NOT NULL,
                    CHECK(stage IN ('schedule','cycle','run','finding','resolution','memory','card','reward','delivery'))
                );
                CREATE UNIQUE INDEX IF NOT EXISTS obs_lineage_stage_record_idx
                    ON obs_lineage_edges(correlation_id, stage, record_id);
                CREATE INDEX IF NOT EXISTS obs_lineage_correlation_idx
                    ON obs_lineage_edges(correlation_id, linked_at);
                CREATE TRIGGER IF NOT EXISTS obs_lineage_edges_no_update
                    BEFORE UPDATE ON obs_lineage_edges
                    BEGIN SELECT RAISE(ABORT, 'lineage edges are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS obs_lineage_edges_no_delete
                    BEFORE DELETE ON obs_lineage_edges
                    BEGIN SELECT RAISE(ABORT, 'lineage edges are append-only'); END;
                """
            )
            slo_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(obs_slo_samples)").fetchall()
            }
            if "definition_version" not in slo_columns:
                connection.execute(
                    """ALTER TABLE obs_slo_samples ADD COLUMN definition_version
                       TEXT NOT NULL DEFAULT 'legacy-v0'"""
                )
            if "sample_class" not in slo_columns:
                connection.execute(
                    """ALTER TABLE obs_slo_samples ADD COLUMN sample_class
                       TEXT NOT NULL DEFAULT 'measured'"""
                )
            self._migrate_alert_contract(connection)
            self._migrate_lineage_contract(connection)

    @staticmethod
    def _migrate_alert_contract(connection: sqlite3.Connection) -> None:
        schema = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='obs_alerts'"
        ).fetchone()
        if schema is None:
            return
        columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(obs_alerts)").fetchall()
        }
        required = {
            "owner_id",
            "runbook_ref",
            "evidence_refs_json",
            "delivery_state",
            "delivery_suppression_reason",
            "deliver_after",
        }
        if "'reopened'" in str(schema["sql"]) and required <= columns:
            return
        connection.execute("DROP INDEX IF EXISTS obs_alerts_state_idx")
        connection.execute("DROP TABLE IF EXISTS obs_alerts_rt19")
        connection.execute(
            """CREATE TABLE obs_alerts_rt19 (
                   alert_id TEXT PRIMARY KEY,
                   fingerprint TEXT NOT NULL UNIQUE,
                   rule_id TEXT NOT NULL,
                   resource_key_hash TEXT NOT NULL,
                   severity TEXT NOT NULL,
                   state TEXT NOT NULL,
                   epoch INTEGER NOT NULL DEFAULT 0,
                   title TEXT NOT NULL,
                   summary TEXT NOT NULL,
                   details_json TEXT NOT NULL,
                   occurrence_count INTEGER NOT NULL,
                   first_seen_at TEXT NOT NULL,
                   last_seen_at TEXT NOT NULL,
                   acknowledged_at TEXT,
                   acknowledged_by TEXT,
                   snoozed_until TEXT,
                   resolved_at TEXT,
                   resolved_by TEXT,
                   owner_id TEXT NOT NULL DEFAULT 'unassigned',
                   runbook_ref TEXT NOT NULL DEFAULT 'hapa://runbook/unassigned',
                   evidence_refs_json TEXT NOT NULL DEFAULT '[]',
                   delivery_state TEXT NOT NULL DEFAULT 'pending',
                   delivery_suppression_reason TEXT,
                   deliver_after TEXT,
                   CHECK(severity IN ('critical','high','medium','low','info')),
                   CHECK(state IN ('firing','acknowledged','snoozed','resolved','reopened'))
               )"""
        )
        optional = {
            "owner_id": "owner_id" if "owner_id" in columns else "'unassigned'",
            "runbook_ref": "runbook_ref" if "runbook_ref" in columns else "'hapa://runbook/unassigned'",
            "evidence_refs_json": "evidence_refs_json" if "evidence_refs_json" in columns else "'[]'",
            "delivery_state": "delivery_state" if "delivery_state" in columns else "'pending'",
            "delivery_suppression_reason": (
                "delivery_suppression_reason"
                if "delivery_suppression_reason" in columns
                else "NULL"
            ),
            "deliver_after": "deliver_after" if "deliver_after" in columns else "NULL",
        }
        connection.execute(
            f"""INSERT INTO obs_alerts_rt19(
                    alert_id, fingerprint, rule_id, resource_key_hash, severity,
                    state, epoch, title, summary, details_json, occurrence_count,
                    first_seen_at, last_seen_at, acknowledged_at, acknowledged_by,
                    snoozed_until, resolved_at, resolved_by, owner_id, runbook_ref,
                    evidence_refs_json, delivery_state,
                    delivery_suppression_reason, deliver_after
                )
                SELECT alert_id, fingerprint, rule_id, resource_key_hash, severity,
                       state, epoch, title, summary, details_json, occurrence_count,
                       first_seen_at, last_seen_at, acknowledged_at, acknowledged_by,
                       snoozed_until, resolved_at, resolved_by,
                       {optional['owner_id']}, {optional['runbook_ref']},
                       {optional['evidence_refs_json']}, {optional['delivery_state']},
                       {optional['delivery_suppression_reason']}, {optional['deliver_after']}
                FROM obs_alerts"""
        )
        connection.execute("DROP TABLE obs_alerts")
        connection.execute("ALTER TABLE obs_alerts_rt19 RENAME TO obs_alerts")
        connection.execute(
            """CREATE INDEX obs_alerts_state_idx
               ON obs_alerts(state, severity, last_seen_at)"""
        )

    @staticmethod
    def _migrate_lineage_contract(connection: sqlite3.Connection) -> None:
        schema = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='obs_lineage_edges'"
        ).fetchone()
        if schema is None or all(
            f"'{stage}'" in str(schema["sql"]) for stage in ("memory", "card", "reward")
        ):
            return
        connection.execute("DROP INDEX IF EXISTS obs_lineage_stage_record_idx")
        connection.execute("DROP INDEX IF EXISTS obs_lineage_correlation_idx")
        connection.execute("DROP TABLE IF EXISTS obs_lineage_edges_rt19")
        connection.execute(
            """CREATE TABLE obs_lineage_edges_rt19 (
                   edge_id TEXT PRIMARY KEY,
                   correlation_id TEXT NOT NULL,
                   stage TEXT NOT NULL,
                   record_id TEXT NOT NULL,
                   parent_stage TEXT,
                   parent_record_id TEXT,
                   linked_at TEXT NOT NULL,
                   CHECK(stage IN ('schedule','cycle','run','finding','resolution','memory','card','reward','delivery'))
               )"""
        )
        connection.execute(
            """INSERT INTO obs_lineage_edges_rt19(
                   edge_id, correlation_id, stage, record_id, parent_stage,
                   parent_record_id, linked_at
               ) SELECT edge_id, correlation_id, stage, record_id, parent_stage,
                        parent_record_id, linked_at FROM obs_lineage_edges"""
        )
        connection.execute("DROP TABLE obs_lineage_edges")
        connection.execute("ALTER TABLE obs_lineage_edges_rt19 RENAME TO obs_lineage_edges")
        connection.execute(
            """CREATE UNIQUE INDEX obs_lineage_stage_record_idx
               ON obs_lineage_edges(correlation_id, stage, record_id)"""
        )
        connection.execute(
            """CREATE INDEX obs_lineage_correlation_idx
               ON obs_lineage_edges(correlation_id, linked_at)"""
        )
        connection.execute(
            """CREATE TRIGGER obs_lineage_edges_no_update
               BEFORE UPDATE ON obs_lineage_edges
               BEGIN SELECT RAISE(ABORT, 'lineage edges are append-only'); END"""
        )
        connection.execute(
            """CREATE TRIGGER obs_lineage_edges_no_delete
               BEFORE DELETE ON obs_lineage_edges
               BEGIN SELECT RAISE(ABORT, 'lineage edges are append-only'); END"""
        )


@dataclass(frozen=True)
class TraceContext:
    """Small W3C-shaped correlation context without an exporter dependency."""

    trace_id: str
    span_id: str
    parent_span_id: str | None = None

    @classmethod
    def new(cls, parent: "TraceContext | None" = None) -> "TraceContext":
        return cls(
            trace_id=parent.trace_id if parent else secrets.token_hex(16),
            span_id=secrets.token_hex(8),
            parent_span_id=parent.span_id if parent else None,
        )

    @property
    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-01"


@dataclass
class SpanHandle:
    name: str
    context: TraceContext
    started_at: str
    attributes: dict[str, Any] = field(default_factory=dict)
    _monotonic_started: float = field(default_factory=time.monotonic, repr=False)
    ended: bool = False


class TraceRecorder:
    """Append completed, sanitized spans to the local event truth plane."""

    def __init__(self, store: EventStore):
        self.store = store

    def start_span(
        self,
        name: str,
        *,
        parent: TraceContext | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> SpanHandle:
        safe_name = sanitize_text(name, limit=120)
        if not safe_name:
            raise ValueError("span name is required")
        return SpanHandle(
            name=safe_name,
            context=TraceContext.new(parent),
            started_at=utc_now(),
            attributes=sanitize_operational_payload(attributes or {}),
        )

    def end_span(
        self,
        span: SpanHandle,
        *,
        status: str = "ok",
        error_code: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if span.ended:
            raise ValueError("span has already ended")
        span.ended = True
        safe_status = status if status in {"ok", "error", "cancelled"} else "error"
        merged = {**span.attributes, **sanitize_operational_payload(attributes or {})}
        payload = {
            "span_name": span.name,
            "trace_id": span.context.trace_id,
            "span_id": span.context.span_id,
            "parent_span_id": span.context.parent_span_id,
            "started_at": span.started_at,
            "ended_at": utc_now(),
            "duration_ms": round((time.monotonic() - span._monotonic_started) * 1000, 3),
            "status": safe_status,
            "error_code": sanitize_text(error_code, limit=80) if error_code else None,
            "attributes": merged,
        }
        self.store.append(
            "trace",
            span.context.trace_id,
            "observability.span.completed",
            payload,
        )
        return payload


class LayeredHealth(ObservabilityDatabase):
    """Constant-time liveness/readiness plus explicit background deep audit."""

    def liveness(self, *, now: datetime | str | None = None) -> dict[str, Any]:
        return {
            "ok": True,
            "status": "alive",
            "node_id": NODE_ID,
            "observed_at": _iso(now),
        }

    def run_deep_check(self, *, now: datetime | str | None = None) -> dict[str, Any]:
        started = time.monotonic()
        result = self.store.verify_chain()
        checked_at = _iso(now)
        duration_ms = round((time.monotonic() - started) * 1000, 3)
        payload = {
            "diagnostic_id": "event_chain",
            "ok": bool(result["ok"]),
            "checked_at": checked_at,
            "checked_events": int(result.get("checked", 0)),
            "head_hash": result.get("head"),
            "failed_sequence": result.get("failed_sequence"),
            "duration_ms": duration_ms,
        }
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """INSERT INTO obs_diagnostics(
                       diagnostic_id, ok, checked_at, checked_events, head_hash,
                       failed_sequence, duration_ms
                   ) VALUES ('event_chain', ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(diagnostic_id) DO UPDATE SET ok=excluded.ok,
                       checked_at=excluded.checked_at,
                       checked_events=excluded.checked_events,
                       head_hash=excluded.head_hash,
                       failed_sequence=excluded.failed_sequence,
                       duration_ms=excluded.duration_ms""",
                (
                    int(payload["ok"]),
                    checked_at,
                    payload["checked_events"],
                    payload["head_hash"],
                    payload["failed_sequence"],
                    duration_ms,
                ),
            )
            self.store.append_in_connection(
                connection,
                "diagnostic",
                "event_chain",
                "observability.deep_check.completed",
                payload,
                occurred_at=checked_at,
            )
        return payload

    def readiness(
        self,
        *,
        queue: DurableJobQueue | None = None,
        max_deep_check_age_seconds: float = 86400,
        min_disk_free_bytes: int = 64 * 1024 * 1024,
        schedule_lateness_seconds: float = 300,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        current = _as_datetime(now)
        current_iso = _iso(current)
        database_ready = True
        try:
            head = self.store.head()
            with self.store._connect() as connection:
                connection.execute("SELECT 1").fetchone()
                diagnostic = connection.execute(
                    "SELECT * FROM obs_diagnostics WHERE diagnostic_id='event_chain'"
                ).fetchone()
                overdue = 0
                if _table_exists(connection, "ops_watch_plans"):
                    overdue = int(
                        connection.execute(
                            """SELECT COUNT(*) FROM ops_watch_plans
                               WHERE enabled=1 AND next_due_at < ?""",
                            (_iso(current - timedelta(seconds=schedule_lateness_seconds)),),
                        ).fetchone()[0]
                    )
        except sqlite3.Error:
            database_ready = False
            head = {"sequence": 0, "occurred_at": None, "event_hash": None}
            diagnostic = None
            overdue = 0
        disk_free = shutil.disk_usage(self.store.state_root).free
        disk_ready = disk_free >= int(min_disk_free_bytes)
        deep_age = _age_seconds(diagnostic["checked_at"], current) if diagnostic else None
        deep_ok = bool(diagnostic["ok"]) if diagnostic else None
        deep_fresh = deep_age is not None and deep_age <= float(max_deep_check_age_seconds)
        queue_stats = queue.stats() if queue is not None else None
        queue_ready = not queue_stats or queue_stats["queue_failed"] == 0
        ready = bool(database_ready and disk_ready and deep_ok is not False)
        degraded_reasons: list[str] = []
        if not database_ready:
            degraded_reasons.append("database_unavailable")
        if not disk_ready:
            degraded_reasons.append("disk_headroom_low")
        if deep_ok is False:
            degraded_reasons.append("event_chain_integrity_failed")
        elif not deep_fresh:
            degraded_reasons.append("deep_check_stale")
        if not queue_ready:
            degraded_reasons.append("job_quarantine_present")
        if overdue:
            degraded_reasons.append("watch_schedule_overdue")
        status = "ready" if ready and not degraded_reasons else ("degraded" if ready else "unready")
        return {
            "ok": ready,
            "status": status,
            "node_id": NODE_ID,
            "observed_at": current_iso,
            "checks": {
                "database_ready": database_ready,
                "disk_headroom_ready": disk_ready,
                "deep_chain_ok": deep_ok,
                "deep_check_fresh": deep_fresh,
                "queue_clear": queue_ready,
                "watch_schedule_current": overdue == 0,
            },
            "degraded_reasons": degraded_reasons,
            "ledger": {
                "sequence": int(head["sequence"]),
                "last_event_at": head["occurred_at"],
                "deep_checked_at": diagnostic["checked_at"] if diagnostic else None,
                "deep_check_age_seconds": round(deep_age, 3) if deep_age is not None else None,
            },
            "queue": queue_stats,
            "disk_free_bytes": int(disk_free),
        }

    @staticmethod
    def freshness(
        last_success_at: datetime | str | None,
        *,
        max_age_seconds: float,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        current = _as_datetime(now)
        age = _age_seconds(_iso(last_success_at) if last_success_at is not None else None, current)
        state = "unknown" if age is None else ("fresh" if age <= max_age_seconds else "stale")
        return {"state": state, "age_seconds": round(age, 3) if age is not None else None}


class SLOEngine(ObservabilityDatabase):
    """Append-only SLI samples and deterministic error-budget projections."""

    def __init__(self, store: EventStore, definitions: Mapping[str, Mapping[str, Any]] | None = None):
        self.definitions = {
            key: {**value} for key, value in (definitions or DEFAULT_SLOS).items()
        }
        for slo_id, definition in self.definitions.items():
            objective = float(definition["objective"])
            if not 0 < objective <= 1:
                raise ValueError(f"invalid objective for {slo_id}")
            if not isinstance(definition.get("version"), str) or not definition["version"]:
                raise ValueError(f"missing SLO definition version for {slo_id}")
            if not isinstance(definition.get("indicator"), str) or not definition["indicator"]:
                raise ValueError(f"missing SLI definition for {slo_id}")
        super().__init__(store)

    def record(
        self,
        slo_id: str,
        *,
        good_count: int,
        total_count: int,
        observed_at: datetime | str | None = None,
        attributes: Mapping[str, Any] | None = None,
        sample_class: str = "measured",
    ) -> dict[str, Any]:
        if slo_id not in self.definitions:
            raise ValueError("unknown SLO")
        if total_count < 1 or good_count < 0 or good_count > total_count:
            raise ValueError("SLO sample counts are invalid")
        if sample_class not in SLI_SAMPLE_CLASSES:
            raise ValueError("SLI sample classification is invalid")
        sample_id = f"slo-sample-{uuid.uuid4().hex}"
        current = _iso(observed_at)
        safe_attributes = sanitize_operational_payload(attributes or {})
        payload = {
            "sample_id": sample_id,
            "slo_id": slo_id,
            "good_count": int(good_count),
            "total_count": int(total_count),
            "observed_at": current,
            "attributes": safe_attributes,
            "definition_version": self.definitions[slo_id]["version"],
            "indicator": self.definitions[slo_id]["indicator"],
            "sample_class": sample_class,
            "eligible_for_objective": sample_class == "measured",
        }
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """INSERT INTO obs_slo_samples(
                       sample_id, slo_id, good_count, total_count, observed_at,
                       attributes_json, definition_version, sample_class
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    sample_id,
                    slo_id,
                    int(good_count),
                    int(total_count),
                    current,
                    canonical_json(safe_attributes),
                    self.definitions[slo_id]["version"],
                    sample_class,
                ),
            )
            self.store.append_in_connection(
                connection,
                "slo",
                slo_id,
                "observability.sli.sampled",
                payload,
                occurred_at=current,
            )
        return payload

    def evaluate(
        self,
        slo_id: str,
        *,
        window_seconds: float = 3600,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        if slo_id not in self.definitions:
            raise ValueError("unknown SLO")
        if not 60 <= float(window_seconds) <= 86400 * 365:
            raise ValueError("SLO window is outside the bounded range")
        current = _as_datetime(now)
        since = _iso(current - timedelta(seconds=float(window_seconds)))
        with self.store._connect() as connection:
            row = connection.execute(
                """SELECT COALESCE(SUM(good_count),0) AS good,
                          COALESCE(SUM(total_count),0) AS total
                   FROM obs_slo_samples WHERE slo_id=? AND observed_at>=?
                   AND sample_class='measured'""",
                (slo_id, since),
            ).fetchone()
            excluded_rows = connection.execute(
                """SELECT sample_class, COALESCE(SUM(total_count),0) AS count
                   FROM obs_slo_samples WHERE slo_id=? AND observed_at>=?
                   AND sample_class!='measured' GROUP BY sample_class""",
                (slo_id, since),
            ).fetchall()
        excluded = {item["sample_class"]: int(item["count"]) for item in excluded_rows}
        good = int(row["good"])
        total = int(row["total"])
        objective = float(self.definitions[slo_id]["objective"])
        if not total:
            return {
                "slo_id": slo_id,
                "status": "insufficient_data",
                "objective": objective,
                "definition_version": self.definitions[slo_id]["version"],
                "indicator": self.definitions[slo_id]["indicator"],
                "good": 0,
                "total": 0,
                "excluded_by_class": excluded,
                "window_seconds": float(window_seconds),
                "observed_at": _iso(current),
            }
        bad = total - good
        achieved = good / total
        allowed_bad = total * (1 - objective)
        if objective == 1:
            burn_rate = 0.0 if bad == 0 else float("inf")
            remaining = 1.0 if bad == 0 else -1.0
        else:
            burn_rate = (bad / total) / (1 - objective)
            remaining = (allowed_bad - bad) / allowed_bad if allowed_bad else 0.0
        return {
            "slo_id": slo_id,
            "status": "healthy" if achieved >= objective else "breached",
            "objective": objective,
            "definition_version": self.definitions[slo_id]["version"],
            "indicator": self.definitions[slo_id]["indicator"],
            "achieved": round(achieved, 8),
            "good": good,
            "bad": bad,
            "total": total,
            "excluded_by_class": excluded,
            "error_budget_remaining_ratio": round(remaining, 8),
            "burn_rate": "infinite" if burn_rate == float("inf") else round(burn_rate, 8),
            "window_seconds": float(window_seconds),
            "observed_at": _iso(current),
        }

    def evaluate_windows(
        self,
        slo_id: str,
        *,
        windows: Sequence[float] = (300, 3600, 21600, 86400),
        now: datetime | str | None = None,
    ) -> list[dict[str, Any]]:
        return [self.evaluate(slo_id, window_seconds=window, now=now) for window in windows]


class AlertStore(ObservabilityDatabase):
    """Deduplicated, append-only-audited operational alert lifecycle."""

    @staticmethod
    def _delivery_policy(
        *,
        severity: str,
        now: datetime,
        quiet_hours: Sequence[Mapping[str, Any]],
        maintenance_windows: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        # Critical security conditions are the one intentional quiet-hours
        # override; their evidence and alert are still recorded identically.
        if severity == "critical":
            return {
                "delivery_state": "pending",
                "delivery_suppression_reason": None,
                "deliver_after": None,
            }
        maintenance = WatchPlanStore._normalize_maintenance_windows(maintenance_windows)
        active_maintenance = [
            window
            for window in maintenance
            if _as_datetime(window["starts_at"]) <= now < _as_datetime(window["ends_at"])
        ]
        if active_maintenance:
            deliver_after = max(
                _as_datetime(window["ends_at"]) for window in active_maintenance
            )
            return {
                "delivery_state": "suppressed",
                "delivery_suppression_reason": "maintenance_window",
                "deliver_after": _iso(deliver_after),
            }
        quiet = WatchPlanStore._normalize_quiet_hours(quiet_hours)
        minute = now.hour * 60 + now.minute
        for window in quiet:
            start_hour, start_minute = map(int, window["start"].split(":"))
            end_hour, end_minute = map(int, window["end"].split(":"))
            start = start_hour * 60 + start_minute
            end = end_hour * 60 + end_minute
            weekday = now.weekday()
            active = False
            end_day_offset = 0
            if start < end:
                active = weekday in window["days"] and start <= minute < end
            else:
                if weekday in window["days"] and minute >= start:
                    active = True
                    end_day_offset = 1
                elif (weekday - 1) % 7 in window["days"] and minute < end:
                    active = True
            if active:
                ending = now.replace(
                    hour=end_hour,
                    minute=end_minute,
                    second=0,
                    microsecond=0,
                ) + timedelta(days=end_day_offset)
                if ending <= now:
                    ending += timedelta(days=1)
                return {
                    "delivery_state": "suppressed",
                    "delivery_suppression_reason": "quiet_hours",
                    "deliver_after": _iso(ending),
                }
        return {
            "delivery_state": "pending",
            "delivery_suppression_reason": None,
            "deliver_after": None,
        }

    def observe(
        self,
        rule_id: str,
        resource_key: str,
        *,
        severity: str,
        title: str,
        summary: str,
        details: Mapping[str, Any] | None = None,
        owner_id: str | None = None,
        runbook_ref: str | None = None,
        evidence_refs: Sequence[str] | None = None,
        quiet_hours: Sequence[Mapping[str, Any]] = (),
        maintenance_windows: Sequence[Mapping[str, Any]] = (),
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        rule_id = sanitize_text(rule_id, limit=100)
        if not rule_id:
            raise ValueError("alert rule is required")
        if severity not in ALERT_SEVERITIES:
            raise ValueError("alert severity is invalid")
        resource_hash = content_hash(resource_key)
        fingerprint = hashlib.sha256(f"{rule_id}:{resource_hash}".encode("utf-8")).hexdigest()
        alert_id = f"alert-{fingerprint[:32]}"
        current_dt = _as_datetime(now)
        current = _iso(current_dt)
        safe_title = sanitize_text(title, limit=160)
        safe_summary = sanitize_text(summary, limit=500)
        safe_details = sanitize_operational_payload(details or {})
        if evidence_refs is not None and len(evidence_refs) > 64:
            raise ValueError("alert evidence pointer count exceeds the bounded limit")
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM obs_alerts WHERE fingerprint=?", (fingerprint,)
            ).fetchone()
            if row is None:
                state = "firing"
                epoch = 0
                occurrences = 1
                first_seen = current
                event_type = "observability.alert.opened"
                ack_at = ack_by = snoozed = resolved_at = resolved_by = None
            else:
                was_resolved = row["state"] == "resolved"
                state = "firing" if was_resolved else row["state"]
                epoch = int(row["epoch"]) + int(was_resolved)
                occurrences = int(row["occurrence_count"]) + 1
                # Keep the alert's original first observation across epochs. The
                # explicit reopened event and incremented epoch mark recurrence;
                # resetting first_seen would erase operator history.
                first_seen = row["first_seen_at"]
                event_type = "observability.alert.reopened" if was_resolved else "observability.alert.observed"
                ack_at = None if was_resolved else row["acknowledged_at"]
                ack_by = None if was_resolved else row["acknowledged_by"]
                snoozed = None if was_resolved else row["snoozed_until"]
                resolved_at = resolved_by = None
                if state == "snoozed" and snoozed and snoozed <= current:
                    state = "firing"
                    snoozed = None
            resolved_owner = _safe_identifier(
                owner_id or (row["owner_id"] if row else "unassigned"),
                "alert owner id",
            )
            resolved_runbook = sanitize_text(
                runbook_ref
                or (row["runbook_ref"] if row else f"hapa://runbook/{rule_id}"),
                limit=240,
            )
            if not resolved_runbook.startswith("hapa://runbook/"):
                raise ValueError("alert runbook must use the Hapa runbook route")
            if evidence_refs is None:
                safe_evidence_refs = (
                    json.loads(row["evidence_refs_json"]) if row is not None else []
                )
            else:
                safe_evidence_refs = sorted(
                    {
                        _safe_identifier(value, "alert evidence pointer")
                        for value in evidence_refs
                    }
                )
            delivery = self._delivery_policy(
                severity=severity,
                now=current_dt,
                quiet_hours=quiet_hours,
                maintenance_windows=maintenance_windows,
            )
            connection.execute(
                """INSERT INTO obs_alerts(
                       alert_id, fingerprint, rule_id, resource_key_hash, severity,
                       state, epoch, title, summary, details_json, occurrence_count,
                       first_seen_at, last_seen_at, acknowledged_at, acknowledged_by,
                       snoozed_until, resolved_at, resolved_by, owner_id, runbook_ref,
                       evidence_refs_json, delivery_state,
                       delivery_suppression_reason, deliver_after
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(alert_id) DO UPDATE SET severity=excluded.severity,
                       state=excluded.state, epoch=excluded.epoch, title=excluded.title,
                       summary=excluded.summary, details_json=excluded.details_json,
                       occurrence_count=excluded.occurrence_count,
                       first_seen_at=excluded.first_seen_at,
                       last_seen_at=excluded.last_seen_at,
                       acknowledged_at=excluded.acknowledged_at,
                       acknowledged_by=excluded.acknowledged_by,
                       snoozed_until=excluded.snoozed_until,
                       resolved_at=excluded.resolved_at,
                       resolved_by=excluded.resolved_by,
                       owner_id=excluded.owner_id,
                       runbook_ref=excluded.runbook_ref,
                       evidence_refs_json=excluded.evidence_refs_json,
                       delivery_state=excluded.delivery_state,
                       delivery_suppression_reason=excluded.delivery_suppression_reason,
                       deliver_after=excluded.deliver_after""",
                (
                    alert_id, fingerprint, rule_id, resource_hash, severity, state,
                    epoch, safe_title, safe_summary, canonical_json(safe_details),
                    occurrences, first_seen, current, ack_at, ack_by, snoozed,
                    resolved_at, resolved_by, resolved_owner, resolved_runbook,
                    canonical_json(safe_evidence_refs), delivery["delivery_state"],
                    delivery["delivery_suppression_reason"], delivery["deliver_after"],
                ),
            )
            self.store.append_in_connection(
                connection,
                "alert",
                alert_id,
                event_type,
                {
                    "alert_id": alert_id,
                    "fingerprint": fingerprint,
                    "rule_id": rule_id,
                    "resource_key_hash": resource_hash,
                    "severity": severity,
                    "state": state,
                    "epoch": epoch,
                    "title": safe_title,
                    "summary": safe_summary,
                    "details": safe_details,
                    "occurrence_count": occurrences,
                    "owner_id": resolved_owner,
                    "runbook_ref": resolved_runbook,
                    "evidence_refs": safe_evidence_refs,
                    **delivery,
                    "evidence_recorded": True,
                },
                occurred_at=current,
            )
            updated = connection.execute(
                "SELECT * FROM obs_alerts WHERE alert_id=?", (alert_id,)
            ).fetchone()
        result = self._alert(updated)
        result["transition"] = event_type.rsplit(".", 1)[-1]
        return result

    def acknowledge(
        self, alert_id: str, *, actor_id: str, now: datetime | str | None = None
    ) -> dict[str, Any]:
        return self._transition(alert_id, "acknowledged", actor_id=actor_id, now=now)

    def snooze(
        self,
        alert_id: str,
        *,
        actor_id: str,
        until: datetime | str,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        current = _as_datetime(now)
        snoozed_until = _as_datetime(until)
        if snoozed_until <= current or snoozed_until > current + timedelta(days=30):
            raise ValueError("alert snooze window is invalid")
        return self._transition(
            alert_id,
            "snoozed",
            actor_id=actor_id,
            now=current,
            snoozed_until=_iso(snoozed_until),
        )

    def resolve(
        self, alert_id: str, *, actor_id: str, now: datetime | str | None = None
    ) -> dict[str, Any]:
        return self._transition(alert_id, "resolved", actor_id=actor_id, now=now)

    def list_alerts(
        self, *, states: Iterable[str] | None = None, limit: int = 200
    ) -> list[dict[str, Any]]:
        values: list[Any] = []
        query = "SELECT * FROM obs_alerts"
        if states:
            safe_states = list(states)
            if set(safe_states) - ALERT_STATES:
                raise ValueError("alert state is invalid")
            query += " WHERE state IN (" + ",".join("?" for _ in safe_states) + ")"
            values.extend(safe_states)
        query += " ORDER BY last_seen_at DESC, alert_id LIMIT ?"
        values.append(max(1, min(int(limit), 1000)))
        with self.store._connect() as connection:
            rows = connection.execute(query, values).fetchall()
        return [self._alert(row) for row in rows]

    def stats(self) -> dict[str, Any]:
        with self.store._connect() as connection:
            state_rows = connection.execute(
                "SELECT state, COUNT(*) AS count FROM obs_alerts GROUP BY state"
            ).fetchall()
            severity_rows = connection.execute(
                """SELECT severity, COUNT(*) AS count FROM obs_alerts
                   WHERE state!='resolved' GROUP BY severity"""
            ).fetchall()
            oldest = connection.execute(
                """SELECT first_seen_at FROM obs_alerts WHERE state!='resolved'
                   ORDER BY first_seen_at LIMIT 1"""
            ).fetchone()
        return {
            "states": {row["state"]: int(row["count"]) for row in state_rows},
            "active_by_severity": {row["severity"]: int(row["count"]) for row in severity_rows},
            "active": sum(int(row["count"]) for row in state_rows if row["state"] != "resolved"),
            "oldest_active_at": oldest["first_seen_at"] if oldest else None,
        }

    def noise_budget(
        self,
        *,
        window_seconds: float = 3600,
        max_unique_alerts: int = 25,
        max_notifications_per_fingerprint: int = 1,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        window = float(window_seconds)
        if not 60 <= window <= 86400 * 30:
            raise ValueError("alert noise window is outside the bounded range")
        if not 1 <= int(max_unique_alerts) <= 10000:
            raise ValueError("unique alert noise budget is invalid")
        if not 1 <= int(max_notifications_per_fingerprint) <= 100:
            raise ValueError("per-alert noise budget is invalid")
        current = _as_datetime(now)
        since = _iso(current - timedelta(seconds=window))
        with self.store._connect() as connection:
            rows = connection.execute(
                """SELECT fingerprint, severity, occurrence_count, state,
                          first_seen_at, last_seen_at
                   FROM obs_alerts WHERE last_seen_at>=?""",
                (since,),
            ).fetchall()
        unique = len(rows)
        occurrences = sum(int(row["occurrence_count"]) for row in rows)
        recommendation_count = sum(
            min(int(row["occurrence_count"]), int(max_notifications_per_fingerprint))
            for row in rows
        )
        return {
            "schema": "hapa.red-team.alert-noise-budget.v1",
            "window_seconds": window,
            "observed_at": _iso(current),
            "unique_alerts": unique,
            "occurrences": occurrences,
            "notifications_recommended": recommendation_count,
            "coalesced_occurrences": max(0, occurrences - recommendation_count),
            "limit": {
                "unique_alerts": int(max_unique_alerts),
                "notifications_per_fingerprint": int(
                    max_notifications_per_fingerprint
                ),
            },
            "status": "over_budget"
            if unique > int(max_unique_alerts)
            else "within_budget",
            "critical_immediate": sum(
                row["severity"] == "critical" and row["state"] != "resolved"
                for row in rows
            ),
        }

    def _transition(
        self,
        alert_id: str,
        state: str,
        *,
        actor_id: str,
        now: datetime | str | None,
        snoozed_until: str | None = None,
    ) -> dict[str, Any]:
        if state not in ALERT_STATES - {"firing"}:
            raise ValueError("alert transition is invalid")
        actor_id = sanitize_text(actor_id, limit=100)
        if not actor_id:
            raise ValueError("alert actor is required")
        current = _iso(now)
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM obs_alerts WHERE alert_id=?", (alert_id,)
            ).fetchone()
            if row is None:
                raise KeyError(alert_id)
            if row["state"] == "resolved" and state != "resolved":
                raise ValueError("resolved alerts reopen only when observed again")
            ack_at = current if state == "acknowledged" else row["acknowledged_at"]
            ack_by = actor_id if state == "acknowledged" else row["acknowledged_by"]
            resolved_at = current if state == "resolved" else None
            resolved_by = actor_id if state == "resolved" else None
            connection.execute(
                """UPDATE obs_alerts SET state=?, acknowledged_at=?,
                       acknowledged_by=?, snoozed_until=?, resolved_at=?,
                       resolved_by=? WHERE alert_id=?""",
                (state, ack_at, ack_by, snoozed_until, resolved_at, resolved_by, alert_id),
            )
            self.store.append_in_connection(
                connection,
                "alert",
                alert_id,
                f"observability.alert.{state}",
                {
                    "alert_id": alert_id,
                    "state": state,
                    "actor_id": actor_id,
                    "snoozed_until": snoozed_until,
                    "epoch": int(row["epoch"]),
                },
                occurred_at=current,
            )
            updated = connection.execute(
                "SELECT * FROM obs_alerts WHERE alert_id=?", (alert_id,)
            ).fetchone()
        return self._alert(updated)

    @staticmethod
    def _alert(row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        item = dict(row)
        item["details"] = json.loads(item.pop("details_json"))
        item["evidence_refs"] = json.loads(item.pop("evidence_refs_json"))
        return item


class CorrelationLedger(ObservabilityDatabase):
    """Append-only schedule-to-delivery lineage for operator drill-down."""

    _PARENT = {
        "schedule": None,
        "cycle": "schedule",
        "run": "cycle",
        "finding": "run",
        "resolution": "finding",
        "memory": "resolution",
        "card": "resolution",
        "reward": "resolution",
        "delivery": "resolution",
    }

    def link(
        self,
        correlation_id: str,
        stage: str,
        record_id: str,
        *,
        parent_record_id: str | None = None,
        linked_at: datetime | str | None = None,
    ) -> dict[str, Any]:
        correlation_id = _safe_identifier(correlation_id, "correlation id")
        record_id = _safe_identifier(record_id, "lineage record id")
        if stage not in self._PARENT:
            raise ValueError("lineage stage is invalid")
        parent_stage = self._PARENT[stage]
        if (parent_stage is None) != (parent_record_id is None):
            raise ValueError("lineage parent does not match the stage contract")
        if parent_record_id is not None:
            parent_record_id = _safe_identifier(parent_record_id, "lineage parent id")
        current = _iso(linked_at)
        edge_id = "lineage-" + hashlib.sha256(
            canonical_json(
                {
                    "correlation_id": correlation_id,
                    "stage": stage,
                    "record_id": record_id,
                    "parent_stage": parent_stage,
                    "parent_record_id": parent_record_id,
                }
            ).encode("utf-8")
        ).hexdigest()[:32]
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            same_record = connection.execute(
                """SELECT * FROM obs_lineage_edges WHERE correlation_id=?
                   AND stage=? AND record_id=?""",
                (correlation_id, stage, record_id),
            ).fetchone()
            if same_record is not None:
                existing = dict(same_record)
                if (
                    existing["parent_stage"] != parent_stage
                    or existing["parent_record_id"] != parent_record_id
                ):
                    raise ValueError("lineage replay conflicts with the recorded parent")
                return existing
            if parent_stage is not None:
                parent = connection.execute(
                    """SELECT * FROM obs_lineage_edges WHERE correlation_id=?
                       AND stage=? AND record_id=?""",
                    (correlation_id, parent_stage, parent_record_id),
                ).fetchone()
                if parent is None:
                    raise ValueError("lineage parent has not been recorded")
                if _as_datetime(parent["linked_at"]) > _as_datetime(current):
                    raise ValueError("lineage child predates its parent")
            connection.execute(
                """INSERT INTO obs_lineage_edges(
                       edge_id, correlation_id, stage, record_id, parent_stage,
                       parent_record_id, linked_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    edge_id,
                    correlation_id,
                    stage,
                    record_id,
                    parent_stage,
                    parent_record_id,
                    current,
                ),
            )
            payload = {
                "edge_id": edge_id,
                "correlation_id": correlation_id,
                "stage": stage,
                "record_id": record_id,
                "parent_stage": parent_stage,
                "parent_record_id": parent_record_id,
                "linked_at": current,
            }
            self.store.append_in_connection(
                connection,
                "correlation",
                correlation_id,
                "observability.lineage.linked",
                payload,
                occurred_at=current,
                event_id=f"evt-{edge_id}",
            )
        return payload

    def timeline(self, correlation_id: str) -> dict[str, Any]:
        correlation_id = _safe_identifier(correlation_id, "correlation id")
        with self.store._connect() as connection:
            rows = connection.execute(
                """SELECT * FROM obs_lineage_edges WHERE correlation_id=?
                   ORDER BY linked_at, edge_id""",
                (correlation_id,),
            ).fetchall()
        items = [dict(row) for row in rows]
        index = {(item["stage"], item["record_id"]): item for item in items}
        errors: list[str] = []
        for item in items:
            expected_parent = self._PARENT[item["stage"]]
            if item["parent_stage"] != expected_parent:
                errors.append(f"{item['edge_id']}:parent_stage")
            elif expected_parent is not None and (
                expected_parent,
                item["parent_record_id"],
            ) not in index:
                errors.append(f"{item['edge_id']}:missing_parent")
        stage_counts = {
            stage: sum(item["stage"] == stage for item in items) for stage in self._PARENT
        }
        return {
            "schema": "hapa.red-team.correlation-lineage.v1",
            "correlation_id": correlation_id,
            "items": items,
            "stage_counts": stage_counts,
            "complete": all(stage_counts[stage] > 0 for stage in self._PARENT),
            "valid": not errors,
            "errors": errors,
        }


class MonitoringEvaluator:
    """Project bounded operational conditions into deduplicated alerts."""

    def __init__(
        self,
        store: EventStore,
        alerts: AlertStore,
        *,
        slo: SLOEngine | None = None,
        quiet_hours: Sequence[Mapping[str, Any]] = (),
        maintenance_windows: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        self.store = store
        self.alerts = alerts
        self.slo = slo
        self.quiet_hours = tuple(quiet_hours)
        self.maintenance_windows = tuple(maintenance_windows)

    def _surface(
        self,
        *,
        rule_id: str,
        resource_key: str,
        severity: str,
        title: str,
        summary: str,
        source_at: str,
        evidence_ref: str | None,
        now: datetime,
        details: Mapping[str, Any] | None = None,
        quiet_hours: Sequence[Mapping[str, Any]] | None = None,
        maintenance_windows: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        latency = max(0.0, (now - _as_datetime(source_at)).total_seconds())
        alert = self.alerts.observe(
            rule_id,
            resource_key,
            severity=severity,
            title=title,
            summary=summary,
            details={**(details or {}), "detection_latency_seconds": round(latency, 3)},
            owner_id="overwatch",
            runbook_ref=f"hapa://runbook/{rule_id}",
            evidence_refs=[evidence_ref] if evidence_ref else [],
            quiet_hours=self.quiet_hours if quiet_hours is None else quiet_hours,
            maintenance_windows=(
                self.maintenance_windows
                if maintenance_windows is None
                else maintenance_windows
            ),
            now=now,
        )
        if self.slo is not None:
            self.slo.record(
                "alert_creation_latency",
                good_count=int(latency <= 60),
                total_count=1,
                observed_at=now,
                attributes={"rule_id": rule_id, "latency_bucket": "within_60s" if latency <= 60 else "late"},
            )
        return {**alert, "detection_latency_seconds": round(latency, 3)}

    def evaluate(
        self,
        *,
        now: datetime | str | None = None,
        watch_stale_seconds: float = 60,
        backlog_threshold: int = 10,
        queue_latency_threshold_seconds: float = 60,
        delivery_backlog_threshold: int | None = None,
        delivery_latency_threshold_seconds: float = 60,
        replay_spike_threshold: int = 3,
        crash_loop_threshold: int = 3,
        burn_rate_threshold: float = 2.0,
        noise_unique_alert_threshold: int = 25,
        recent_window_seconds: float = 60,
    ) -> dict[str, Any]:
        current = _as_datetime(now)
        if not 5 <= float(watch_stale_seconds) <= 86400 * 30:
            raise ValueError("watch stale threshold is outside policy")
        if not 1 <= int(backlog_threshold) <= 1_000_000:
            raise ValueError("backlog threshold is outside policy")
        delivery_threshold = (
            int(backlog_threshold)
            if delivery_backlog_threshold is None
            else int(delivery_backlog_threshold)
        )
        if not 5 <= float(queue_latency_threshold_seconds) <= 86400 * 30:
            raise ValueError("queue latency threshold is outside policy")
        if not 1 <= delivery_threshold <= 1_000_000:
            raise ValueError("delivery backlog threshold is outside policy")
        if not 5 <= float(delivery_latency_threshold_seconds) <= 86400 * 30:
            raise ValueError("delivery latency threshold is outside policy")
        if not 1 <= int(replay_spike_threshold) <= 100_000:
            raise ValueError("replay spike threshold is outside policy")
        if not 1 <= int(crash_loop_threshold) <= 100_000:
            raise ValueError("crash loop threshold is outside policy")
        if not 1 <= float(burn_rate_threshold) <= 1_000_000:
            raise ValueError("burn-rate threshold is outside policy")
        if not 1 <= int(noise_unique_alert_threshold) <= 100_000:
            raise ValueError("noise budget threshold is outside policy")
        if not 5 <= float(recent_window_seconds) <= 3600:
            raise ValueError("monitoring window is outside policy")
        since = _iso(current - timedelta(seconds=float(recent_window_seconds)))
        surfaced: list[dict[str, Any]] = []
        classifications: list[dict[str, Any]] = []
        with self.store._connect() as connection:
            enabled_plans: list[dict[str, Any]] = []
            watch_plan_columns: set[str] = set()
            if _table_exists(connection, "ops_watch_plans"):
                watch_plan_columns = {
                    row["name"]
                    for row in connection.execute("PRAGMA table_info(ops_watch_plans)").fetchall()
                }
                if {"plan_id", "next_due_at", "interval_seconds"} <= watch_plan_columns:
                    selected = ["plan_id", "next_due_at", "interval_seconds"]
                    for optional in ("quiet_hours_json", "maintenance_windows_json"):
                        if optional in watch_plan_columns:
                            selected.append(optional)
                    enabled_plans = [
                        dict(row)
                        for row in connection.execute(
                            f"SELECT {','.join(selected)} FROM ops_watch_plans WHERE enabled=1"
                        ).fetchall()
                    ]
                else:
                    enabled_count = int(
                        connection.execute(
                            "SELECT COUNT(*) FROM ops_watch_plans WHERE enabled=1"
                        ).fetchone()[0]
                    )
                    enabled_plans = [
                        {
                            "plan_id": f"watch-supervisor-{index + 1}",
                            "next_due_at": None,
                            "interval_seconds": float(watch_stale_seconds),
                        }
                        for index in range(enabled_count)
                    ]
            latest_watch = connection.execute(
                """SELECT event_id, aggregate_id, occurred_at, payload_json
                   FROM events WHERE event_type='watch.completed'
                   ORDER BY sequence DESC LIMIT 1"""
            ).fetchone()
            diagnostic = connection.execute(
                "SELECT * FROM obs_diagnostics WHERE diagnostic_id='event_chain'"
            ).fetchone()
            backlog = None
            if _table_exists(connection, "ops_jobs"):
                backlog = connection.execute(
                    """SELECT COUNT(*) AS count, MIN(created_at) AS oldest
                       FROM ops_jobs WHERE state IN ('queued','retry_wait')"""
                ).fetchone()
            delivery_backlog = None
            if _table_exists(connection, "delivery_items"):
                delivery_backlog = connection.execute(
                    """SELECT COUNT(*) AS count, MIN(created_at) AS oldest,
                              SUM(CASE WHEN state IN ('failed','quarantined','dead_letter')
                                       THEN 1 ELSE 0 END) AS blocked
                       FROM delivery_items
                       WHERE state IN ('pending','retry_wait','failed','quarantined','dead_letter')"""
                ).fetchone()
            recent = connection.execute(
                """SELECT event_id, aggregate_id, event_type, occurred_at, payload_json
                   FROM events WHERE occurred_at>=? AND (
                       event_type LIKE '%replay%denied%'
                       OR event_type IN (
                           'ops.job.lease_recovered',
                           'ops.supervisor.failure_recorded',
                           'ops.supervisor.restarted',
                           'finding.created',
                           'finding.regressed'
                       )
                   ) ORDER BY sequence""",
                (since,),
            ).fetchall()
            plan_event_by_id: dict[str, sqlite3.Row] = {}
            if enabled_plans and _table_exists(connection, "ops_jobs"):
                job_columns = {
                    row["name"]
                    for row in connection.execute("PRAGMA table_info(ops_jobs)").fetchall()
                }
                if {"job_id", "payload_json"} <= job_columns:
                    plan_by_job: dict[str, str] = {}
                    for row in connection.execute(
                        "SELECT job_id, payload_json FROM ops_jobs ORDER BY created_at DESC LIMIT 10000"
                    ).fetchall():
                        try:
                            payload = json.loads(row["payload_json"])
                        except (TypeError, ValueError, json.JSONDecodeError):
                            continue
                        plan_id = payload.get("plan_id") if isinstance(payload, Mapping) else None
                        if isinstance(plan_id, str):
                            plan_by_job[str(row["job_id"])] = plan_id
                    for event in connection.execute(
                        """SELECT event_id, occurred_at, payload_json FROM events
                           WHERE event_type='watch.completed'
                           ORDER BY sequence DESC LIMIT 10000"""
                    ).fetchall():
                        try:
                            payload = json.loads(event["payload_json"])
                        except (TypeError, ValueError, json.JSONDecodeError):
                            continue
                        plan_id = plan_by_job.get(str(payload.get("job_id", "")))
                        if plan_id and plan_id not in plan_event_by_id:
                            plan_event_by_id[plan_id] = event
        for plan in enabled_plans:
            plan_id = str(plan["plan_id"])
            plan_event = plan_event_by_id.get(plan_id)
            compatibility_event = (
                latest_watch
                if plan_event is None
                and len(enabled_plans) == 1
                and not {"plan_id", "next_due_at", "interval_seconds"}
                <= watch_plan_columns
                else None
            )
            event = plan_event or compatibility_event
            latest_payload = json.loads(event["payload_json"]) if event else {}
            classification = latest_payload.get("classification") or latest_payload.get("status")
            if classification in {"planned_pause", "policy_skip", "maintenance"}:
                classifications.append(
                    {
                        "condition": "watch_freshness",
                        "plan_id": plan_id,
                        "classification": classification,
                        "alerted": False,
                    }
                )
                if self.slo is not None:
                    self.slo.record(
                        "watch_schedule_timeliness",
                        good_count=0,
                        total_count=1,
                        observed_at=current,
                        sample_class=classification,
                        attributes={"plan_id_hash": content_hash(plan_id)},
                    )
                continue
            due_at = plan.get("next_due_at")
            if due_at:
                source_at = str(due_at)
                age = (current - _as_datetime(source_at)).total_seconds()
                stale = age > float(watch_stale_seconds)
            else:
                source_at = event["occurred_at"] if event else _iso(
                    current - timedelta(seconds=float(watch_stale_seconds) + 1)
                )
                age = (current - _as_datetime(source_at)).total_seconds()
                stale = event is None or age > float(watch_stale_seconds)
            if stale:
                quiet_hours = json.loads(plan.get("quiet_hours_json") or "[]")
                maintenance_windows = json.loads(
                    plan.get("maintenance_windows_json") or "[]"
                )
                surfaced.append(
                    self._surface(
                        rule_id="watch.stale",
                        resource_key=plan_id,
                        severity="high",
                        title="Continuous watch is stale",
                        summary="An enabled Watch Plan has no timely successful cycle.",
                        source_at=source_at,
                        evidence_ref=event["event_id"] if event else None,
                        now=current,
                        quiet_hours=quiet_hours,
                        maintenance_windows=maintenance_windows,
                        details={
                            "plan_id_hash": content_hash(plan_id),
                            "age_seconds": round(age, 3),
                            "threshold_seconds": float(watch_stale_seconds),
                        },
                    )
                )
        if diagnostic is not None and not bool(diagnostic["ok"]):
            surfaced.append(
                self._surface(
                    rule_id="ledger.integrity",
                    resource_key="event-chain",
                    severity="critical",
                    title="Event-chain integrity failed",
                    summary="The latest bounded integrity check did not verify.",
                    source_at=diagnostic["checked_at"],
                    evidence_ref=None,
                    now=current,
                    details={"failed_sequence": diagnostic["failed_sequence"]},
                )
            )
        if backlog is not None and int(backlog["count"]):
            queue_age = max(
                0.0,
                (current - _as_datetime(backlog["oldest"] or _iso(current))).total_seconds(),
            )
            queue_bad = (
                int(backlog["count"]) >= int(backlog_threshold)
                or queue_age > float(queue_latency_threshold_seconds)
            )
            if self.slo is not None:
                self.slo.record(
                    "queue_start_latency",
                    good_count=int(not queue_bad),
                    total_count=1,
                    observed_at=current,
                    attributes={
                        "depth_bucket": "over_threshold" if queue_bad else "within_threshold",
                        "oldest_age_seconds": round(queue_age, 3),
                    },
                )
        else:
            queue_age = 0.0
            queue_bad = False
        if backlog is not None and queue_bad:
            surfaced.append(
                self._surface(
                    rule_id="queue.backlog",
                    resource_key="durable-job-queue",
                    severity="high",
                    title="Durable work backlog exceeds policy",
                    summary="Queued or retrying work exceeds the configured noise-safe threshold.",
                    source_at=backlog["oldest"] or _iso(current),
                    evidence_ref=None,
                    now=current,
                    details={
                        "count": int(backlog["count"]),
                        "count_threshold": int(backlog_threshold),
                        "oldest_age_seconds": round(queue_age, 3),
                        "latency_threshold_seconds": float(queue_latency_threshold_seconds),
                    },
                )
            )
        if delivery_backlog is not None and int(delivery_backlog["count"]):
            delivery_age = max(
                0.0,
                (
                    current
                    - _as_datetime(delivery_backlog["oldest"] or _iso(current))
                ).total_seconds(),
            )
            blocked = int(delivery_backlog["blocked"] or 0)
            if (
                int(delivery_backlog["count"]) >= delivery_threshold
                or delivery_age > float(delivery_latency_threshold_seconds)
                or blocked > 0
            ):
                surfaced.append(
                    self._surface(
                        rule_id="delivery.backlog",
                        resource_key="delivery-outbox",
                        severity="high",
                        title="Delivery outbox requires attention",
                        summary="Pending or blocked owner delivery exceeded bounded policy.",
                        source_at=delivery_backlog["oldest"] or _iso(current),
                        evidence_ref=None,
                        now=current,
                        details={
                            "count": int(delivery_backlog["count"]),
                            "blocked": blocked,
                            "count_threshold": delivery_threshold,
                            "oldest_age_seconds": round(delivery_age, 3),
                            "latency_threshold_seconds": float(
                                delivery_latency_threshold_seconds
                            ),
                        },
                    )
                )
        replay_events = [event for event in recent if "replay" in event["event_type"]]
        crash_events = [
            event
            for event in recent
            if event["event_type"]
            in {
                "ops.job.lease_recovered",
                "ops.supervisor.failure_recorded",
                "ops.supervisor.restarted",
            }
        ]
        if len(replay_events) >= int(replay_spike_threshold):
            first = replay_events[0]
            surfaced.append(
                self._surface(
                    rule_id="security.replay",
                    resource_key="replay-window",
                    severity="high",
                    title="Replay-denial spike detected",
                    summary="Repeated denied replay events require operator attention.",
                    source_at=first["occurred_at"],
                    evidence_ref=first["event_id"],
                    now=current,
                    details={
                        "count": len(replay_events),
                        "threshold": int(replay_spike_threshold),
                        "window_seconds": float(recent_window_seconds),
                    },
                )
            )
        if len(crash_events) >= int(crash_loop_threshold):
            first = crash_events[0]
            surfaced.append(
                self._surface(
                    rule_id="supervisor.crash",
                    resource_key="supervisor-window",
                    severity="high",
                    title="Supervisor crash loop detected",
                    summary="Repeated restart, failure, or lease recovery events require attention.",
                    source_at=first["occurred_at"],
                    evidence_ref=first["event_id"],
                    now=current,
                    details={
                        "count": len(crash_events),
                        "threshold": int(crash_loop_threshold),
                        "window_seconds": float(recent_window_seconds),
                    },
                )
            )
        for event in recent:
            payload = json.loads(event["payload_json"])
            if "replay" in event["event_type"] or event in crash_events:
                continue
            if event["event_type"] == "finding.regressed":
                rule, severity, title = "finding.regression", "high", "Resolved finding regressed"
            else:
                finding_severity = str(payload.get("severity", "medium"))
                if finding_severity not in {"critical", "high"}:
                    continue
                rule, severity, title = "finding.severe", finding_severity, "Severe finding recorded"
            surfaced.append(
                self._surface(
                    rule_id=rule,
                    resource_key=str(event["aggregate_id"]),
                    severity=severity,
                    title=title,
                    summary="A bounded source event requires operator attention.",
                    source_at=event["occurred_at"],
                    evidence_ref=event["event_id"],
                    now=current,
                    details={"source_event_type": event["event_type"]},
                )
            )
        if self.slo is not None:
            for slo_id in sorted(self.slo.definitions):
                result = self.slo.evaluate(
                    slo_id,
                    window_seconds=max(60.0, float(recent_window_seconds)),
                    now=current,
                )
                burn = result.get("burn_rate")
                numeric_burn = float("inf") if burn == "infinite" else float(burn or 0)
                if result.get("status") == "breached" and numeric_burn >= float(
                    burn_rate_threshold
                ):
                    surfaced.append(
                        self._surface(
                            rule_id="slo.burn_rate",
                            resource_key=slo_id,
                            severity="high",
                            title="Service objective burn rate exceeded policy",
                            summary="A versioned SLI is consuming its error budget too quickly.",
                            source_at=result["observed_at"],
                            evidence_ref=None,
                            now=current,
                            details={
                                "slo_id": slo_id,
                                "definition_version": result["definition_version"],
                                "burn_rate": burn,
                                "threshold": float(burn_rate_threshold),
                            },
                        )
                    )
        noise = self.alerts.noise_budget(
            window_seconds=max(60.0, float(recent_window_seconds)),
            max_unique_alerts=int(noise_unique_alert_threshold),
            now=current,
        )
        if noise["status"] == "over_budget":
            surfaced.append(
                self._surface(
                    rule_id="alerts.noise_budget",
                    resource_key="alert-window",
                    severity="high",
                    title="Alert noise budget exceeded policy",
                    summary="Unique alert pressure exceeded the bounded operator budget.",
                    source_at=noise["observed_at"],
                    evidence_ref=None,
                    now=current,
                    details={
                        "unique_alerts": noise["unique_alerts"],
                        "limit": noise["limit"]["unique_alerts"],
                    },
                )
            )
        return {
            "schema": "hapa.red-team.monitor-evaluation.v1",
            "evaluated_at": _iso(current),
            "surfaced": surfaced,
            "classifications": classifications,
            "noise_budget": noise,
            "within_60_seconds": all(
                item["detection_latency_seconds"] <= 60 for item in surfaced
            ),
            "evidence_suppressed": False,
        }


class ServiceTelemetry:
    """Build the Hapa Telemetry `/v1/telemetry` response shape."""

    def __init__(
        self,
        store: EventStore,
        *,
        queue: DurableJobQueue | None = None,
        health: LayeredHealth | None = None,
        alerts: AlertStore | None = None,
    ):
        self.store = store
        self.queue = queue
        self.health = health
        self.alerts = alerts

    def snapshot(
        self,
        *,
        window_seconds: float = 3600,
        freshness_threshold_seconds: float = 300,
        scope_expiry_horizon_seconds: float = 86400,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        if not 60 <= float(window_seconds) <= 86400 * 30:
            raise ValueError("telemetry window is outside the bounded range")
        if not 30 <= float(freshness_threshold_seconds) <= 86400 * 30:
            raise ValueError("freshness threshold is outside the bounded range")
        if not 60 <= float(scope_expiry_horizon_seconds) <= 86400 * 365:
            raise ValueError("scope expiry horizon is outside the bounded range")
        current = _as_datetime(now)
        since = _iso(current - timedelta(seconds=float(window_seconds)))
        queue_stats = self.queue.stats() if self.queue is not None else {
            "queue_depth": 0,
            "queue_running": 0,
            "queue_completed": 0,
            "queue_failed": 0,
            "counts": {},
            "oldest_pending_at": None,
        }
        alert_stats = self.alerts.stats() if self.alerts is not None else {
            "active": 0,
            "states": {},
            "active_by_severity": {},
            "oldest_active_at": None,
        }
        event_types = (
            "watch.completed",
            "run.completed",
            "run.operational_error",
            "finding.created",
            "finding.regressed",
            "resolution.recorded",
            "retest.completed",
            "ops.job.succeeded",
            "ops.job.quarantined",
            # Legacy history remains countable after projection migration.
            "ops.job.dead_lettered",
        )
        counts = {event_type: 0 for event_type in event_types}
        with self.store._connect() as connection:
            placeholders = ",".join("?" for _ in event_types)
            rows = connection.execute(
                f"""SELECT event_type, COUNT(*) AS count FROM events
                    WHERE occurred_at>=? AND event_type IN ({placeholders})
                    GROUP BY event_type""",
                [since, *event_types],
            ).fetchall()
            counts.update({row["event_type"]: int(row["count"]) for row in rows})
            diagnostics = connection.execute(
                "SELECT * FROM obs_diagnostics WHERE diagnostic_id='event_chain'"
            ).fetchone()
            enabled_plans = (
                int(connection.execute("SELECT COUNT(*) FROM ops_watch_plans WHERE enabled=1").fetchone()[0])
                if _table_exists(connection, "ops_watch_plans")
                else 0
            )
            last_watch_success = self._latest_successful_watch(connection)
            kill_engaged = self._latest_kill_state(connection)
            scope_counts = self._scope_expiry_counts(
                connection,
                now=current,
                horizon_seconds=float(scope_expiry_horizon_seconds),
            )
            outbox_counts = self._outbox_counts(connection)
            delivery_counts = self._delivery_counts(connection)
            candidate_counts: dict[str, int] = {}
            if _table_exists(connection, "ops_candidates"):
                candidate_counts = {
                    row["state"]: int(row["count"])
                    for row in connection.execute(
                        "SELECT state, COUNT(*) AS count FROM ops_candidates GROUP BY state"
                    ).fetchall()
                }
            coverage_counts: dict[str, int] = {}
            if _table_exists(connection, "ops_coverage"):
                coverage_counts = {
                    row["last_status"]: int(row["count"])
                    for row in connection.execute(
                        "SELECT last_status, COUNT(*) AS count FROM ops_coverage GROUP BY last_status"
                    ).fetchall()
                }
        head = self.store.head()
        readiness = (
            self.health.readiness(queue=self.queue, now=current)
            if self.health is not None
            else {"ok": True, "status": "ready", "degraded_reasons": []}
        )
        last_success_at = last_watch_success["occurred_at"] if last_watch_success else None
        last_success_age = _age_seconds(last_success_at, current)
        if kill_engaged:
            freshness_state = "paused"
            freshness_reason = "kill_switch_engaged"
        elif enabled_plans == 0:
            freshness_state = "paused"
            freshness_reason = "continuous_watch_not_enabled"
        elif last_success_age is None:
            freshness_state = "stale"
            freshness_reason = "no_successful_watch_observed"
        elif last_success_age > float(freshness_threshold_seconds):
            freshness_state = "stale"
            freshness_reason = "last_success_exceeds_threshold"
        else:
            freshness_state = "fresh"
            freshness_reason = "last_success_within_threshold"
        degraded_reasons = set(readiness.get("degraded_reasons") or [])
        if delivery_counts["dead_letter"]:
            degraded_reasons.add("delivery_dead_letter_present")
        unavailable_reasons = {"database_unavailable"}
        hard_degraded_reasons = {
            "event_chain_integrity_failed",
            "disk_headroom_low",
            "job_quarantine_present",
            "delivery_dead_letter_present",
            "watch_schedule_overdue",
        }
        if degraded_reasons & unavailable_reasons:
            status = "unavailable"
            status_reason = sorted(degraded_reasons & unavailable_reasons)[0]
        elif degraded_reasons & hard_degraded_reasons or not readiness.get("ok", False):
            status = "degraded"
            status_reason = sorted(degraded_reasons)[0] if degraded_reasons else "readiness_failed"
        elif freshness_state == "paused":
            status = "paused"
            status_reason = freshness_reason
        elif freshness_state == "stale":
            status = "stale"
            status_reason = freshness_reason
        elif degraded_reasons:
            status = "degraded"
            status_reason = sorted(degraded_reasons)[0]
        else:
            status = "healthy"
            status_reason = "all_bounded_checks_pass"
        oldest_pending_age = _age_seconds(queue_stats.get("oldest_pending_at"), current)
        oldest_alert_age = _age_seconds(alert_stats.get("oldest_active_at"), current)
        metrics = {
            "queue_depth": int(queue_stats["queue_depth"]),
            "queue_running": int(queue_stats["queue_running"]),
            "queue_completed": int(queue_stats["queue_completed"]),
            "throughput": round(counts["ops.job.succeeded"] / max(float(window_seconds) / 60, 1), 6),
            "custom": {
                "schema": "hapa.red-team.telemetry.v1",
                "window_seconds": float(window_seconds),
                "tasks_failed": int(queue_stats["queue_failed"]),
                "watch_cycles": counts["watch.completed"],
                "runs_completed": counts["run.completed"],
                "operational_error_runs": counts["run.operational_error"],
                "findings_created": counts["finding.created"],
                "finding_regressions": counts["finding.regressed"],
                "resolutions_recorded": counts["resolution.recorded"],
                "retests_completed": counts["retest.completed"],
                "enabled_watch_plans": enabled_plans,
                "scope_active": scope_counts["active"],
                "scope_expiring_soon": scope_counts["expiring_soon"],
                "scope_expired": scope_counts["expired"],
                "scope_projection_truncated": scope_counts["truncated"],
                "card_outbox_pending": outbox_counts["cards"],
                "memory_outbox_pending": outbox_counts["memories"],
                "reward_proposals_pending": outbox_counts["reward_proposals"],
                "outbox_pending_total": outbox_counts["total"],
                "delivery_pending": delivery_counts["pending"],
                "delivery_in_flight": delivery_counts["delivering"],
                "delivery_acknowledged": delivery_counts["acknowledged"],
                "delivery_failed": delivery_counts["failed"],
                "delivery_quarantined": delivery_counts["quarantined"],
                "delivery_dead_letter": delivery_counts["dead_letter"],
                "delivery_enabled_connectors": delivery_counts["enabled_connectors"],
                "active_alerts": int(alert_stats["active"]),
                "oldest_pending_age_seconds": round(oldest_pending_age, 3) if oldest_pending_age is not None else None,
                "oldest_alert_age_seconds": round(oldest_alert_age, 3) if oldest_alert_age is not None else None,
                "ledger_sequence": int(head["sequence"]),
                "ledger_deep_check_ok": bool(diagnostics["ok"]) if diagnostics else None,
                "ledger_deep_checked_at": diagnostics["checked_at"] if diagnostics else None,
                "candidate_counts": candidate_counts,
                "coverage_status_counts": coverage_counts,
            },
        }
        return {
            "schema": "hapa.red-team.telemetry.v1",
            "node_id": NODE_ID,
            "schema_version": SCHEMA_VERSION,
            "timestamp": _iso(current),
            "status": status,
            "status_reason": status_reason,
            "health": {
                "status": status,
                "message": status_reason,
            },
            "metrics": metrics,
            "relationships": {
                "depends_on": ["hapa-keys-node", "hapa-crypto-node"],
                "provides_to": ["hapa-telemetry-node", "overwatch-node"],
                "peers": ["hapa-overwind-node", "hapa-second-brain", "hapa-bank"],
                "manages": [],
                "monitors": [],
            },
            "freshness": {
                "state": freshness_state,
                "reason": freshness_reason,
                "observed_at": _iso(current),
                "source": "watch.completed",
                "threshold_seconds": float(freshness_threshold_seconds),
                "last_success_at": last_success_at,
                "last_success_age_seconds": round(last_success_age, 3)
                if last_success_age is not None
                else None,
                "ledger_last_event_at": head["occurred_at"],
                "ledger_last_event_age_seconds": round(_age_seconds(head["occurred_at"], current), 3)
                if head["occurred_at"] else None,
            },
            "operations": {
                "scope_expiry_horizon_seconds": float(scope_expiry_horizon_seconds),
                "scopes": scope_counts,
                "outboxes": outbox_counts,
                "delivery": delivery_counts,
            },
        }

    @staticmethod
    def _latest_successful_watch(connection: sqlite3.Connection) -> dict[str, Any] | None:
        """Inspect a bounded tail; target/run identifiers are not returned."""
        rows = connection.execute(
            """SELECT occurred_at, payload_json FROM events
               WHERE event_type='watch.completed'
               ORDER BY sequence DESC LIMIT 1000"""
        ).fetchall()
        for row in rows:
            try:
                payload = json.loads(row["payload_json"])
            except (TypeError, json.JSONDecodeError):
                continue
            if payload.get("ok") is True and payload.get("status") == "completed":
                return {"occurred_at": row["occurred_at"]}
        return None

    @staticmethod
    def _latest_kill_state(connection: sqlite3.Connection) -> bool:
        row = connection.execute(
            """SELECT payload_json FROM events WHERE event_type='watch.kill_state_set'
               ORDER BY sequence DESC LIMIT 1"""
        ).fetchone()
        if row is None:
            return False
        try:
            return bool(json.loads(row["payload_json"]).get("killed"))
        except (TypeError, json.JSONDecodeError):
            return False

    @staticmethod
    def _scope_expiry_counts(
        connection: sqlite3.Connection,
        *,
        now: datetime,
        horizon_seconds: float,
    ) -> dict[str, Any]:
        limit = 10000
        rows = connection.execute(
            """SELECT aggregate_id, payload_json FROM events
               WHERE event_type='scope_grant.issued'
               ORDER BY sequence DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        latest: dict[str, dict[str, Any]] = {}
        for row in rows:
            if row["aggregate_id"] in latest:
                continue
            try:
                latest[row["aggregate_id"]] = json.loads(row["payload_json"])
            except (TypeError, json.JSONDecodeError):
                continue
        active = expired = expiring = 0
        horizon = now + timedelta(seconds=horizon_seconds)
        for payload in latest.values():
            if payload.get("status") != "active":
                continue
            try:
                expires = _as_datetime(payload.get("expires_at"))
            except (TypeError, ValueError):
                continue
            if expires <= now:
                expired += 1
            else:
                active += 1
                if expires <= horizon:
                    expiring += 1
        return {
            "active": active,
            "expiring_soon": expiring,
            "expired": expired,
            "truncated": len(rows) == limit,
        }

    @staticmethod
    def _outbox_counts(connection: sqlite3.Connection) -> dict[str, int]:
        def count(event_type: str) -> int:
            return int(
                connection.execute(
                    "SELECT COUNT(*) FROM events WHERE event_type=?", (event_type,)
                ).fetchone()[0]
            )

        cards = count("card.outbox_queued")
        memories = count("avatar.memory_recorded")
        rewards = count("reward.proposed")
        return {
            "cards": cards,
            "memories": memories,
            "reward_proposals": rewards,
            "total": cards + memories + rewards,
        }

    @staticmethod
    def _delivery_counts(connection: sqlite3.Connection) -> dict[str, int]:
        empty = {
            "pending": 0,
            "delivering": 0,
            "acknowledged": 0,
            "failed": 0,
            "quarantined": 0,
            "dead_letter": 0,
            "enabled_connectors": 0,
        }
        if not _table_exists(connection, "delivery_items"):
            return empty
        rows = connection.execute(
            "SELECT state, COUNT(*) AS count FROM delivery_items GROUP BY state"
        ).fetchall()
        counts = {row["state"]: int(row["count"]) for row in rows}
        enabled = int(
            connection.execute(
                "SELECT COUNT(*) FROM delivery_connectors WHERE enabled=1"
            ).fetchone()[0]
        )
        return {
            "pending": counts.get("pending", 0) + counts.get("retry_wait", 0),
            "delivering": counts.get("delivering", 0),
            "acknowledged": counts.get("acknowledged", 0),
            "failed": counts.get("failed", 0),
            "quarantined": counts.get("quarantined", 0),
            # Compatibility alias for older dashboards. New consumers should
            # distinguish ordinary terminal failure from security quarantine.
            "dead_letter": (
                counts.get("dead_letter", 0)
                + counts.get("failed", 0)
                + counts.get("quarantined", 0)
            ),
            "enabled_connectors": enabled,
        }


def telemetry_capabilities() -> dict[str, Any]:
    """Recommended fields for the existing protected capabilities response."""
    return {
        "service": "hapa-red-team",
        "api_version": "1.0.0",
        "node_id": NODE_ID,
        "supported_operations": [
            "health",
            "readiness",
            "telemetry",
            "durable_jobs",
            "watch_plans",
            "alerts",
            "slo_evaluation",
        ],
    }


__all__ = [
    "AlertStore",
    "CorrelationLedger",
    "DEFAULT_SLOS",
    "LayeredHealth",
    "MonitoringEvaluator",
    "SLOEngine",
    "ServiceTelemetry",
    "SpanHandle",
    "TraceContext",
    "TraceRecorder",
    "telemetry_capabilities",
]
