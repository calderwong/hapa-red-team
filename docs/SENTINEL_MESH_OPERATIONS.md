# Sentinel Mesh Operations

Status: local durable queue, Watch Plans, deterministic recovery, and explicit macOS per-user persistence implemented; cross-node delivery and remote assessment remain disabled until explicitly integrated and approved.

## Truth model

Sentinel Mesh separates four kinds of state:

1. The `events` table is the canonical append-only hash chain.
2. Mutable `ops_*`, `obs_*`, and `delivery_*` tables are operational projections for leases, schedules, readiness, alerts, and delivery state.
3. `ops_job_contracts`, `ops_job_attempt_receipts`, `ops_job_outputs`, `ops_watch_plan_contracts`, `ops_supervisor_receipts`, and SLO sample tables are append-only/immutable evidence guarded by database triggers.
4. Every material projection transition appends its canonical event inside the same SQLite transaction.
5. Telemetry, health, SLOs, coverage, and digests are bounded views. They are context, not authorization or remote-owner truth.

Runtime tables are installed idempotently in the existing state-root database. No new database, dependency, daemon, endpoint, credential store, or cross-node connection is created automatically.

## Operations API

`hapa_red_team.operations` provides:

- `DurableJobQueue`: idempotent enqueue, immutable scope/budget/attempt/deadline/idempotency/lease-policy contracts, cross-process lease receipts, start, renewal, completion, classified retry, deterministic bounded backoff, quarantine, explicit replay, cancellation, expired-lease recovery, deadline expiry, immutable output commit, and queue statistics. Legacy `dead_letter` job projections migrate transactionally to `quarantined`; the old replay method and recovery count remain additive compatibility aliases.
- `WatchPlanStore`: exact target/Card/scope selections with versioned immutable contracts, cadence, deterministic jitter, UTC quiet hours, explicit maintenance windows, bounded budgets, missed-run coalescing/catch-up-one, suppression receipts, and disabled-by-default enablement.
- `SentinelSupervisor`: one durable leader lease, heartbeat and lifecycle receipts, restart epochs, bounded supervisor backoff/circuit state, schedule tick, interrupted-work recovery, drain/stop/start controls, and one-job local handler dispatch.
- `CandidateInventory`: imports literal-loopback Telemetry registry rows as review candidates only. Discovery never registers a target, creates a Scope Grant, or starts a run.
- `CoveragePlanner`: records target/Card observation outcomes and projects fresh, stale, and never-observed authorized coverage.
- `RetryableJobError`, `PermanentJobError`, and `CancelledJobError`: explicit worker result classes.

Queue handlers receive only the sanitized persisted payload and job record. Runtime credentials must be resolved through Hapa Keys or process-local secret references after policy authorization; they must never be placed in a job payload.

### RT-15 execution contracts and receipts

`DurableJobQueue.enqueue()` accepts the additive keyword arguments `scope_snapshot`, `budget`, and `lease_policy`. It stores these with `kind`, `payload_hash`, `max_attempts`, `deadline_at`, and `idempotency_key` in an immutable contract. Reusing an idempotency key with a different contract fails with `IdempotencyConflict`.

The inspection APIs are:

- `contract(job_id)` and `verify_contract(job_id)` for immutable job truth.
- `attempt_receipts(job_id)` for each initial cross-process lease, including both monotonic lease sequence and retry-budget attempt number.
- `output(job_id, output_key=None)`, `commit_domain_output(...)`, and `complete_committed_output(...)` for crash-safe output acknowledgement.

`SentinelSupervisor.run_worker_once()` uses a deterministic per-job output key. It checks for an existing committed output before invoking a handler. If the process dies after output commit and before job acknowledgement, expired-lease recovery lets a new worker complete from that output without calling the handler again. `after_output_commit` is an explicit crash-injection seam used by tests.

The built-in `watch_cycle` handler has the stronger RT-15 contract. Its queue idempotency key deterministically derives the Run identity and all lifecycle event identities. Recovery validates the immutable job contract and current target/Card/Scope authority before any new scan. A completed Run is reconciled into its one Avatar-memory and Card-outbox records without rescanning. A partial signed-authority Run resumes only while its original campaign-budget reservation remains active; otherwise both the Run and job are quarantined with explainable receipts for manual review instead of spending again. Repeated recovery cannot create a same-Run repeat finding.

Watch-job insertion, its immutable contract and enqueue event, the Watch Plan advance, and the Plan enqueue receipt commit in one database transaction. A process loss anywhere in that boundary rolls all of them back, preventing orphan jobs and skipped schedule slots. Global prevention is checked before leadership, before a job lease, after lease acquisition, immediately before dispatch, and at scanner persistence checkpoints.

The generic job-output contract still cannot make arbitrary third-party handler effects exactly-once. Other handlers must remain side-effect-free until returning or reconcile their own deterministic operation identity. External writes always require the destination owner's idempotency key and acknowledgement receipt.

### Watch Plan time and selection contract

`WatchPlanStore.put_plan()` keeps its original exact `target_id`, `card_id`, and `scope_grant_id` arguments and adds `target_selection`, `card_selection`, `scope_snapshot`, `quiet_hours`, `maintenance_windows`, and `timezone_name`. Current selection mode is deliberately `exact`; a plan cannot broaden itself beyond its named registered target and Card. Current time-window support is deliberately UTC.

Quiet hours use `{"start":"HH:MM","end":"HH:MM","days":[0..6]}` where Monday is `0`. Cross-midnight windows are supported. Maintenance windows use timezone-aware `starts_at` and `ends_at` timestamps. A due plan inside either window advances to the next allowed minute, queues no work, and appends `ops.watch_plan.suppressed` with an explicit reason.

Each configured generation is available through `WatchPlanStore.contract(plan_id, generation=None)`. Cadence, jitter, selections, scope, budgets, windows, and missed-run policy cannot be mutated after that generation is recorded.

### Supervisor control contract

The additive supervisor APIs are:

- `status()` and `receipts()` for truthful desired/effective state, lease, queue, runtime, and immutable lifecycle receipts.
- `control()` plus `request_start()`, `request_drain()`, and `request_stop()` for operator-owned lifecycle changes.
- `heartbeat_receipt()` and existing Boolean `heartbeat()` for compatible heartbeat control and auditable evidence.
- `record_restart()`, `record_supervisor_failure()`, and `record_supervisor_success()` for restart epochs and bounded backoff/circuit state.

Drain stops new Watch Plan enqueue while allowing already queued/running jobs to finish; it becomes `drained` only when both pending and running counts reach zero. Stop releases this owner's leader lease and prevents worker dispatch. The legacy Boolean return shapes of `acquire_leadership()`, `heartbeat()`, and `release()` remain unchanged.

### Explicit persistent service contract

`hapa_red_team.watch_service.LaunchAgentManager` is reachable only from `watch-service-*` CLI commands. It installs one per-user macOS LaunchAgent in a disabled state, requires `--consent` again to enable/disable/uninstall, pins the resolved Python executable, application working directory, state root, interval, and per-cycle job bound, and verifies that immutable contract before each action.

Config, plist, SQLite, and log files use mode `0600`; private state/log directories use the required traversable mode `0700`. The plist has no environment variables or credentials. `RunAtLoad` and `KeepAlive` resume the watcher after failure and at the next user login after logout/reboot. Routine persistent cycles do not write stdout; operations remain in event and telemetry truth. Install/start/stop/uninstall and failed-closed activation receipts are durable. API/UI status reads only the bounded config projection and never invokes `launchctl` or exposes a service mutation route.

## Observability API

`hapa_red_team.observability` provides:

- `LayeredHealth.liveness()`: constant-time public process liveness.
- `LayeredHealth.readiness()`: protected bounded database, disk, queue, schedule, and last-deep-check readiness. It never walks the full event history.
- `LayeredHealth.run_deep_check()`: explicit complete hash-chain verification with a recorded diagnostic checkpoint.
- `ServiceTelemetry.snapshot()`: the protected Hapa `/v1/telemetry` response model.
- `telemetry_capabilities()`: recommended protected capability fields for Hapa Telemetry discovery.
- `TraceContext` and `TraceRecorder`: W3C-shaped correlation and sanitized completed-span events without an exporter dependency.
- `SLOEngine`: append-only SLI samples and deterministic window/error-budget projections.
- `AlertStore`: deduplicated alert fingerprint, epoch, occurrence, acknowledgement, snooze, resolution, and reopening lifecycle.

Telemetry top-level state is one of:

- `healthy`: bounded checks pass and an enabled watcher has a recent success.
- `degraded`: integrity, disk, queue, schedule, delivery DLQ, or another readiness condition requires attention.
- `stale`: automation is enabled but no successful watch is recent enough.
- `paused`: continuous automation is not enabled or the kill control is engaged.
- `unavailable`: the local truth store cannot be read.

Freshness always includes the threshold, source, reason, last successful watch timestamp, and age. Metrics contain service-owned queue, watch, finding, scope-expiry, outbox, delivery, alert, candidate, coverage, and ledger values. They intentionally omit machine-wide CPU/memory fallback data and dynamic target/finding labels.

## Delivery and briefing API

`hapa_red_team.delivery` provides:

- `DeliveryOutbox`: persistent sanitized envelopes, connector-specific leases, bounded retries, circuit cooldown, explicit failed/quarantined states, crash recovery, immutable operator actions, and exact native-owner receipt acknowledgement. See `docs/DELIVERY_CENTER.md`.
- `configure_connector()`: connector enablement requires an explicit operator-approval flag. A connector created by enqueue remains disabled.
- `deliver_once()`: accepts an injected local connector handler. No HTTP client, endpoint, token, or automatic writer is bundled.
- `DigestBuilder`: sanitized local-preview daily or weekly briefings with telemetry, alerts, SLO, coverage, delivery, and security-summary sections.

Delivery never claims Overwind replication, Avatar-memory promotion, Overwatch publication, task creation, or Bank settlement until an exact receipt binds the native owner, delivery ID, idempotency key, envelope hash, record kind, record ID, and acknowledgement time. Hapa Bank is read-only until a reviewed mutation contract exists. A process crash after a remote commit but before local acknowledgement can cause a retry; owner-side idempotency must return the same receipt.

## Backup and recovery API

`hapa_red_team.resilience` provides:

- `BackupManager.create_backup()`: SQLite online backup into the private state-root backup directory, mode `0600`, followed by SQLite and hash-chain verification plus a private manifest.
- `verify_backup()`: verifies a managed backup before use.
- `restore_to()`: restores only into a different inactive state root, verifies it before activation, and never starts a process automatically.
- `RecoveryManager.reconcile()`: checks SQLite/disk state and reclaims expired job and delivery leases without deleting history.
- `chaos_scenarios()`: non-destructive test recipes for crash, partition, disk, database, backup, and telemetry-freshness behavior.

In-place restore of an active state root is intentionally forbidden. There is no automatic retention, deletion, `VACUUM`, compaction, or cryptographic-erasure claim.

## Integration hooks

The application service can construct these objects with its existing `EventStore`:

```python
jobs = DurableJobQueue(store)
plans = WatchPlanStore(store)
health = LayeredHealth(store)
alerts = AlertStore(store)
telemetry = ServiceTelemetry(store, queue=jobs, health=health, alerts=alerts)
```

Recommended protected adapters:

- `GET /health` → `LayeredHealth.liveness()` only.
- `GET /v1/readiness` → `LayeredHealth.readiness()`.
- `POST /v1/diagnostics/deep` → `LayeredHealth.run_deep_check()` under write authentication.
- `GET /v1/telemetry` → `ServiceTelemetry.snapshot()`.
- API/CLI/UI queue, plan, alert, delivery, digest, and backup controls should remain receipt-gated and keep parity.

The foreground `watch` loop remains the portable local path. On macOS, the explicitly consented per-user LaunchAgent wraps that same bounded loop and therefore shares leader leasing, failure/backoff/circuit recording, interrupted-work recovery, and global prevention. A foreground process may coexist safely as standby because only one leader lease can win.

## Current limitations

- No service is installed automatically. The macOS per-user LaunchAgent requires separate, visible CLI install and enable consent; other platforms remain foreground-only until a separately reviewed user-service adapter exists.
- RT-15 contract, window, supervisor-control, receipt, output, and bounded persistent-status APIs are exposed through the service, protected API, JSON CLI, and Automation UI. The HTTP API records desired state only; it never installs, enables, disables, or starts the worker process.
- Quiet hours and maintenance windows are UTC-only until a reviewed timezone database contract is added.
- Built-in Watch Runs reconcile deterministic local effects across process loss. Arbitrary handler or remote side effects remain at-least-once unless the handler reconciles a stable operation identity or the destination honors the stable idempotency key and returns a receipt.
- No Card, memory, Overwatch, Bank, chat, email, or messaging connector handler is enabled.
- No OTLP exporter is installed; trace data is local append-only correlation evidence.
- SLI samples must be recorded by lifecycle integration points before SLOs become meaningful.
- Candidate approval points to a separately registered target; it does not create authorization.
- Scope-expiry telemetry projects the latest bounded `scope_grant.issued` tail. A future signed revocation projection should be integrated when that contract exists.
- Local outbox metrics remain local-unacknowledged truth until owner-specific delivery reconciliation is wired.
- Backup files are local private runtime artifacts; encryption and external checkpoint custody remain future Hapa Keys/Crypto work.
- Node-to-node assessment remains dry-run only.

## Verification

```bash
python3 -m unittest discover -s tests -p 'test_operations_mesh.py' -v
python3 -m unittest discover -s tests -p 'test_rt15_adversarial.py' -v
python3 -m unittest discover -s tests -p 'test_watch_service.py' -v
python3 -m unittest discover -s tests -v
python3 -m compileall -q hapa_red_team
```

The focused suites cover cross-instance lease races, immutable execution/Watch Plan contracts, atomic schedule enqueue/advance rollback, attempt receipts, lease-policy enforcement, retries and job quarantine, prevention races before lease and dispatch, and process-loss injection after scan events, findings, completion, Avatar memory, Card queueing, XP, reward proposal, remote delivery commit, and local job-output commit. They prove deterministic Watch Run recovery without duplicate findings, credit, memory, Cards, rewards, or owner-side delivery effects. They also verify legacy state migration; explicit LaunchAgent consent; exact executable/argument/cwd/state contracts; private permissions; RunAtLoad/KeepAlive; install/start/stop/uninstall receipts; tamper rejection; and absence of API/browser service mutations. Quiet/maintenance suppression, supervisor drain/stop/heartbeat/backoff/circuit receipts, candidate authorization separation, freshness, bounded telemetry, SLOs, trace correlation, delivery truth, and verified inactive-root restore remain covered.
