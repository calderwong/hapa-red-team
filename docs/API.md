# API

Base URL: `http://127.0.0.1:8891`. `GET /health` is public, constant-time liveness and never runs the event-chain audit. `/capabilities` and `/v1/*` are protected.

Opening `/` creates a one-hour, origin-bound read session only. It has no run, scope administration, prevention, evidence-write, reward, or federation authority. A local launcher holding the mode-`0600` bearer token may create a one-time, two-minute bootstrap with `POST /v1/session/bootstrap`; the browser exchanges it once at `/v1/session/exchange` for a short-lived session containing only the requested permissions. `GET /v1/session` reports the current permission names without exposing a credential. Reuse, expiry, wrong audience, wrong origin, unknown permissions, and CSRF-style writes fail closed.

Read routes: `/capabilities`, `/v1/overview`, `/v1/targets`, `/v1/scope-grants`, `/v1/attack-cards`, `/v1/runs`, `/v1/findings`, `/v1/avatars`, `/v1/memories`, `/v1/xp-events`, `/v1/reward-proposals`, `/v1/card-outbox`, `/v1/bank-status`, `/v1/watch-status`, `/v1/watch-plans`, `/v1/watch-plans/{id}`, `/v1/watch-plan-receipts`, `/v1/jobs`, `/v1/supervisor`, `/v1/supervisor/receipts`, `/v1/telemetry`, `/v1/readiness`, `/v1/diagnostics`, `/v1/events`, `/v1/docs`, and `/v1/smoke`.

`/v1/telemetry` reports bounded service-owned metrics, fixed-cardinality relationships, observation time, and freshness; it does not fall back to host CPU or memory data. `/v1/readiness` separates database, disk, latest background chain audit, queue, and watch-schedule state. `/v1/diagnostics` reads bounded recorded state. Only the explicit authenticated `POST /v1/diagnostics/deep` walks and records the complete event chain.

The service creates a distinct mode-`0600` `telemetry.token` in the runtime state root. That bearer has only `telemetry.read` and cannot read readiness/evidence or perform any mutation. Hapa Telemetry should resolve it at runtime through a secure credential reference; the token value must never be copied into a registry row, manifest, log, Card, memory, or Git.

Write routes are intentionally narrow: `POST /v1/bootstrap`; register a policy-validated literal-loopback target at `/v1/targets`; create an exact local grant at `/v1/scope-grants`; start a budgeted run at `/v1/runs`; execute one safe observation cycle at `/v1/watch-once` or `/v1/watcher` with `action=once`; create/edit a receipt-backed exact Watch Plan at `/v1/watch-plans`; pause, drain, resume, or stop it at `/v1/watch-plans/{id}/actions`; record supervisor start, drain, stop, or heartbeat intent at `/v1/supervisor`; verify, resolve, retest, and propose a reward through a finding action; independently approve a proposal; run an explicit deep audit; validate a dry-run federation offer; and engage/clear cooperative run prevention at `/v1/control/kill`.

Transport authentication is not actor attribution. Lifecycle bodies accept a
signed `actor_action`; its principal must be current, hold the stage duty, bind
the requested Avatar, and sign the exact resource: run
`assessment:<target_id>:<card_id>`, verify `verify:<finding_id>`, resolve
`resolve:<finding_id>`, retest `retest:<finding_id>`, and approval
`approve:<proposal_id>`. Reuse, expiry, key revocation, wrong role, wrong
resource, wrong Avatar, and session-principal mismatch fail closed. A local
Training request must instead state
`"actor_mode":"training-range-local-compatibility"`, and the service itself
must have been launched in that compatibility mode. The browser currently has
no native Hapa Keys wallet/session issuance flow, so its mutation path is
Training-only; native signed callers use API or CLI JSON envelopes.

Watch Plan and supervisor writes require the scoped `watch.manage` permission. A plan is always revalidated against one exact registered target, one continuous-safe observation Card digest, and one current local or signed Scope Grant before persistence and again before resume/execution. Supervisor `start` records desired state only. The HTTP service never installs, enables, or launches a background process. Work requires either the visible `python3 -m hapa_red_team watch` process or the separately consented CLI-only per-user service. Watch status reports the service's bounded install projection without invoking `launchctl`. Heartbeat calls from a non-owner return a durable rejected receipt rather than claiming liveness.

`POST /v1/watch-plans/challenge` is a non-mutating plan preflight. It
returns the next plan generation and exact contract hash covering target,
Card digest, Scope Grant authority, budgets, cadence, missed-run policy, and
UTC windows. The native owner signs those bindings and submits the result as
`actor_delegation` to `POST /v1/watch-plans`. No bearer, private key, or opaque
key handle is stored in the plan or job. A restarted production watcher must
rehydrate the current native public verifier through its owner boundary; an
empty in-memory registry fails supervisor start and job execution closed.

The server rejects non-canonical `Host` values. Scoped browser-session writes require both their configured canonical `Origin` and the route-specific permission; bearer clients authenticate as the local launcher with the mode-`0600` token. A successful kill receipt distinguishes confirmed stopped runs from active runs that have only received a cooperative cancellation request.

No route accepts arbitrary commands, unrestricted URLs, raw SQL, filesystem paths outside configured fixtures, or target-supplied instructions.
