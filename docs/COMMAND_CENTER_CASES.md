# Command Center, Action Inbox, and Security Cases

Status: local implementation; external task writeback remains separately receipt-gated.

## Ownership

Hapa Red Team owns security-run, finding, evidence, and Case truth. Its local Action Inbox owns the operator attention lifecycle for those records. `hapa-open-tasks-node` remains the Hapa task-truth owner for cross-application repair work; future writeback must travel through the delivery outbox and is not considered successful until Open Tasks returns an owning receipt. Overwatch and Hapa Telemetry consume sanitized posture and action projections.

The capability route is `hapa://capability/tasks-coordination`. The front-door inventory verified `hapa-open-tasks-node` exists, but its default port was occupied by the active Hapa Keys development service during this pass. No Open Tasks runtime claim or write was made.

## Today

`CommandCenter.snapshot` performs bounded projection reads only. It reports:

- telemetry freshness;
- candidate drift requiring review;
- next enabled Watch Plan;
- top critical and high Inbox items;
- stale and never-observed coverage gaps;
- SLO breach and unknown counts.
- bounded changes since an explicit last-visit time (or a declared 24-hour default);
- a no-change or changes-present heartbeat.

The response includes generation time and a ten-second objective. Telemetry, coverage, and SLO metrics must include verifiable source-event pointers. Missing data or missing drill-down events produces `unknown`; it never becomes clear or green by omission.

## Action Inbox

Watcher, grant, finding, repair, integration, and outbox observations deduplicate by a stable source fingerprint. Repeated conditions increment an occurrence count; resolved conditions reopen when observed again.

Acknowledge, assign, subscribe, snooze, escalate, set due date, set next action, resolve, and reopen update the local projection only alongside an immutable action receipt and canonical event. Named filters cover state, kind, priority, owner, subscriber, and due date; filter saves/deletes have their own append-only receipts and survive process reloads. Action-history reads verify each canonical receipt event. Every item carries a source-event pointer; drill-down reports `unknown_missing` if that event is unavailable.

Transport-supplied labels do not authorize Inbox actions. API and CLI integration must pass the already verified operator principal from the RT-14 session/RBAC boundary.

## Security Case

One Case is deterministic per finding and links these receipt-backed lifecycle records:

- scope;
- run;
- evidence;
- verification;
- decision and repair;
- retest;
- regression;
- Avatar memory;
- XP;
- reward;
- additional receipts.

Links are append-only and idempotent. Case state, owner, due date, and next action use immutable action receipts. Case drill-down independently verifies both every linked source event and every owner receipt event, including local Case-action receipts. Lifecycle completeness requires every named stage; an inapplicable branch must therefore be represented by an explicit receipt-backed decision rather than silently omitted. The aggregate reports `unknown` whenever either truth chain or lifecycle stage is missing; a UI must not infer completion from a partial timeline.

## Evidence and verification

- Implementation: `hapa_red_team/coordination.py`
- Acceptance tests: `tests/test_rt21_coordination.py`
- Canonical events: the Red Team append-only event store
- Inbox projection/actions: `coord_inbox`, `coord_inbox_actions`
- Case projection/links/actions: `coord_cases`, `coord_case_links`, `coord_case_actions`

Raw evidence, credentials, exploit material, and target secrets are not valid Inbox or Case summaries. Cases link to protected evidence receipts rather than copying artifacts.
