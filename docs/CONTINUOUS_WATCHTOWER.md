# Continuous Watchtower

Continuous mode runs registered `continuous_safe` observation Cards only. The local MVP implements deterministic response-header and unauthenticated-boundary checks for the Training Range and explicitly registered loopback services.

It never starts active validation merely because a target is on a watchlist. Validation requires a separate current Scope Grant and explicit start action.

Controls: opt-in foreground or explicitly consented per-user scheduler, quiet default, minimum five-second interval, per-run time/request budgets, concurrency one, result coalescing by target/Card/check/evidence fingerprint, cooperative kill checkpoints, and no external advisory fetch.

`watch-once` is available through API and CLI. Receipt-backed Watch Plans persist exact target/Card/Scope Grant selection, cadence, jitter, UTC quiet hours, maintenance windows, missed-run policy, and budgets. Scheduling atomically records the durable job, immutable scope and budget contract, Plan advance, and both truth receipts. Each job has a deterministic Run identity, so restart recovery reconciles completed local Run, finding, memory, and Card effects without rescanning or duplicating credit. A partial signed-authority Run whose original campaign-budget reservation is no longer active is quarantined for review rather than silently replayed.

Background scheduling is not embedded in the API server. Operators can use the visible foreground `watch` command or explicitly install and enable the CLI-only macOS per-user service. Starting either path records a restart epoch and receipt before it acquires leadership and recovers interrupted work. The LaunchAgent pins the exact executable, working directory, state root, cadence, and work ceiling; it contains no credentials, uses private config/log files, and is never auto-installed. Global prevention blocks new leadership and leases, closes the pre-dispatch race, and remains cooperatively checked during scanning. The UI labels desired/effective posture, persistent-service projection, leader heartbeat, plan/job counts, immutable receipts, last safe run, mode, target, Card, and used budgets.
