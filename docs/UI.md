# UI

The Watchtower is a local-first operator console, not a marketing dashboard. It optimizes for a calm daily question: what changed, what needs attention, and what can be proved from an owning service receipt?

## Operator rooms

- **Today / Command Center** — combines freshness, changes, next watch, coverage gaps, SLO state, heartbeat, and per-source verification. When `GET /v1/today` is unavailable, the visible-record summary is labelled a snapshot fallback and every missing source remains unknown.
- **Inbox** — a source-linked queue with owner, occurrence count, due time, next action, and source receipt. Acknowledge, Assign, and Snooze are enabled only when the item advertises mutation support and the session has `inbox.manage`.
- **Cases** — preserves the complete observation-to-resolution story. A returned Case projection shows aggregate, lifecycle, source-chain, and receipt-chain truth; otherwise the existing Finding correlation is explicitly labelled `VISIBLE-RECORD FALLBACK`.
- **Automation** — creates or edits exact receipt-backed Watch Plans, controls their lifecycle, and shows supervisor receipts. The UI cannot install or enable the per-user service.
- **Coverage & Monitoring** — exposes the approved Target × continuous-safe Card matrix for 1h, 24h, 7d, and 30d; fresh, stale, never-observed, blind-slot, candidate-drift, advisory-plan, SLO, error-budget, and alert-lifecycle truth all remain distinct. A recommendation creates neither authority nor queued work.
- **Mission Composer / Guardrail Preview** — previews exact registered target, mode, Card, budgets, allowed behavior, forbidden behavior, data boundary, and prevention behavior before Start.
- **Squad / Chronicle** — separates sanitized memory preview, local/outbox/promoted lifecycle, owner receipt, corrections, XP formula, principal, zero award, reconciliation, and reversal.
- **Rewards Chamber** — separates proposal, eligibility, approval, funding readiness, settlement, regression, and reversal. A payment is shown only when an exact `hapa.bank.settlement-receipt.v1` owner receipt binds the proposal and verifies its signature, immutable hash, and ledger position.
- **Delivery Center / Integrations** — shows durable local queue state, attempts, deferrals, quarantine, local operator history, connector opt-in, and native owner receipts. Local acknowledge, snooze, escalation, send-now, and replay actions always preserve `remote_truth=false`; remote success requires the exact native owner receipt.
- **Cards and Field Manual** — provide inspectable safe capabilities and allowlisted local documentation.

## Optional operational contracts

Coverage, monitoring, Today, Inbox, Cases, Delivery, Memory Trust, XP Reconciliation, and Reward Trust are loaded independently. Each surface has three honest outcomes:

1. **Available** — render returned records and their proof.
2. **Empty** — say that zero records were returned without claiming health or completeness.
3. **Unavailable/error** — show a local Retry action and infer no security, delivery, promotion, reconciliation, or payment state.

Required canonical read failures still move the whole app into one coherent read-only demo snapshot. Optional contract failures never do.

## Mutation contracts

- Inbox: `POST /v1/inbox/{item_id}/actions` with `acknowledge`, `assign` plus `owner_id`, or `snooze` plus an absolute ISO `until`. Success requires `action_receipt.receipt_id`.
- Delivery: `POST /v1/deliveries/{delivery_id}/actions` with `acknowledge`, `snooze`, `escalate`, `send_now`, or `replay`. Success requires `action_receipt.action_receipt_id` and explicit `action_receipt.remote_truth=false`.
- The browser never supplies a trusted Inbox actor ID. Actor identity belongs to the verified server session.
- Delivery replay binds the reviewed `expected_envelope_hash`; a native owner receipt must bind owner, delivery ID, idempotency key, envelope hash, record kind/ID, and acknowledgement time.

## Release gates

Keyboard navigation, selected-record visibility, visible focus, minimum control sizes, semantic live regions, status text plus icons, high contrast, forced colors, responsive layouts, and `prefers-reduced-motion` are required. Security truth never depends on color alone, and no remote delivery, production activation, memory promotion, XP balance, or payment is implied without the corresponding verified receipt.
