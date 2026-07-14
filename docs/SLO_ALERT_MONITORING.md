# SLO, Correlation, Noise, and Alert Contract

Status: local implementation; external delivery remains receipt-gated.

## Versioned service objectives

The local SLO catalog gives every definition a semantic version and a named indicator. It currently covers watch-schedule timeliness, continuous-safe coverage freshness, safe-run operational success, durable queue-start latency, alert creation latency, delivery acknowledgement latency, and ledger integrity.

SLI samples are append-only. `planned_pause`, `policy_skip`, `maintenance`, and `quiet_delivery` samples remain visible but are excluded from the measured objective. This prevents an intentional policy decision from being reported as either success or failure.

## Correlation

`CorrelationLedger` records append-only edges through the exact sequence and post-resolution branches:

`schedule -> cycle -> run -> finding -> resolution -> memory / Card / reward / delivery`

Every child must name an already-recorded parent in the same correlation. Replays are idempotent and a conflicting parent fails closed. The local timeline verifies parent presence and reports whether every stage is represented.

## Alert lifecycle

An alert carries a stable fingerprint, severity, owner, first and latest observation times, occurrence count, Hapa runbook route, bounded evidence pointers, epoch, and state. The projection uses firing, acknowledged, snoozed, and resolved; a new observation after resolution emits an explicit reopened transition, increments the epoch, and returns to firing.

Quiet hours and maintenance windows suppress delivery only. The alert and its source evidence are still recorded. Critical conditions intentionally bypass quiet-hour delivery suppression. A noise-budget projection coalesces repeated observations by fingerprint and reports unique-alert and notification pressure.

## Bounded monitor

`MonitoringEvaluator` evaluates every enabled Watch Plan independently, so a fresh Plan or manual cycle cannot mask an overdue Plan. It detects these conditions from local truth:

- stale enabled watch;
- failed event-chain integrity;
- durable queue latency or depth backlog;
- blocked or stale delivery outbox work;
- a thresholded denied-replay spike;
- a thresholded supervisor restart/failure/lease-recovery loop;
- severe finding;
- finding regression.

Each condition links its source event when available, records alert-creation latency, and writes the latency SLI. Versioned SLO burn-rate and alert-noise budget breaches also produce deduplicated incidents. The acceptance suite proves representative conditions observed within the prior minute are surfaced within 60 seconds. Planned pauses and policy skips are classified per Plan without raising stale-watch alerts.

## Evidence and verification

- Implementation: `hapa_red_team/observability.py`
- Acceptance tests: `tests/test_rt19_monitoring.py`
- Regression tests: `tests/test_operations_mesh.py`
- Alert projection: `obs_alerts`
- SLI samples: `obs_slo_samples`
- Correlation edges: `obs_lineage_edges`
- Canonical history: the Red Team append-only event store

Metrics remain fixed-cardinality. Resource identifiers and evidence pointers belong in protected local drill-down records, not telemetry labels or notifications.
