# Sentinel Mesh UX pass

Date: 2026-07-12
Scope: `web/index.html`, `web/app.js`, `web/styles.css`, and `tests/test_ui_static.py`
Standard: Hapa Neoblade / NeonBlade Operator v1.3

## Outcome

The Watchtower now presents a daily security-operations information architecture: Today, Inbox, Cases, Automation, Telemetry, Squad, Rewards, Integrations, and a progressive More area for Mission Composer, Training, Cards, and the Field Manual.

The original local-first safety properties remain mandatory: exact registered targets, explicit Scope Grants, finite budgets, a persistent prevention control, no arbitrary URL or command input, atomic coherent demo fallback, and no success, delivery, XP, memory promotion, or payment claim without its owning service state or receipt.

## RT-20 command semantics

- **Refresh data** performs only the generation-safe canonical read batch. It does not execute a security check.
- **Run safe watch now** is a separate guarded action. It calls `POST /v1/watch-once` with the canonical Vigil Scout Avatar identity.
- The action requires the response to contain a cycle receipt ID before it renders any receipt or completion message.
- Completed, partial/cancelled, and operational-error responses have distinct language. Only `status=completed` with `ok=true` receives the completed message.
- The receipt panel displays the cycle ID, Run Card count, operational-error count, and skipped count. Exactly one link opens the first service-returned Run Card when at least one exists.
- The UI explicitly says the action does not start a background scheduler.

## Progressive disclosure and daily workflow

1. **Today** answers what needs attention and whether safe watching is available.
2. **Inbox** prioritizes source-linked actions. Acknowledge, Assign, and Snooze remain disabled unless an item advertises mutation support.
3. **Cases** joins Run, evidence, verification, repair, retest, memory, XP, and reward state into one resident story.
4. **Automation** separates manual watch truth from future Watch Plans and scheduler truth.
5. **Telemetry** labels locally derived visible-ledger counts as a snapshot, never a historical trend.
6. **Integrations** separates local outbox state, acknowledgement, promotion, reachability, and immutable receipts.
7. **First Watch Training** is a resettable browser-session guide. It prepares an exact Training Range mission but never checks operator confirmation or starts the mission for the user.

## Route expectations

### Required current reads

Any failure in these routes switches the entire UI to one coherent read-only demo snapshot and disables mutations:

- `GET /v1/overview`
- `GET /v1/targets`
- `GET /v1/scope-grants`
- `GET /v1/attack-cards`
- `GET /v1/runs`
- `GET /v1/findings`
- `GET /v1/avatars`
- `GET /v1/memories`
- `GET /v1/xp-events`
- `GET /v1/reward-proposals`
- `GET /v1/watch-status`
- `GET /v1/card-outbox`
- `GET /v1/bank-status`
- `GET /v1/events`
- `GET /v1/docs`
- `GET /v1/smoke`

### Optional Sentinel Mesh reads

These routes fail independently. A missing route renders a capability-unavailable shell; it never activates demo fixtures and never makes the rest of the app read-only:

- `GET /v1/telemetry`
- `GET /v1/readiness`
- `GET /v1/diagnostics`
- `GET /v1/watch-plans`
- `GET /v1/jobs`
- `GET /v1/coverage`
- `GET /v1/alerts`
- `GET /v1/inbox`
- `GET /v1/cases`
- `GET /v1/deliveries`
- `GET /v1/briefings`
- `GET /v1/trust`
- `GET /v1/reward-dossiers`

### Mutations

- Wired: `POST /v1/watch-once`.
- Existing narrow writes remain wired for Runs, Finding actions, independent reward approval, and cooperative prevention.
- Future Inbox actions are prepared for `POST /v1/alerts/{id}/ack|assign|snooze`, but are enabled only when the returned item advertises mutation support. The UI requires `receipt`, `receipt_id`, or `event_id` in the response before claiming persistence.
- Watch Plan create, run, pause, and resume; delivery retry; external routing; and Training Range reset are not invoked by this UI pass. Their controls remain unavailable until the backend advertises the capability and a receipt contract.

## Accessibility and operator-safety gates

- Semantic landmarks, unique IDs, skip link, visible focus, labelled icon controls, live status regions, listbox selection, and keyboard arrow/Home/End navigation remain present.
- A persisted UI-only high-contrast toggle changes no application or security state.
- `forced-colors` support removes decorative glow dependence.
- Essential mobile labels are at least 9px; ordinary operational copy remains 10px or larger.
- At narrow width and effective 200% zoom, navigation becomes a full-screen drawer and multi-column working areas stack.
- Mobile workspace bottom reserve and safe-area inset exceed the fixed War Room height so the prevention control cannot permanently obscure content.
- Reduced motion freezes all semantic loops and collapses transitions.
- Color is never the sole status channel; state text and symbols accompany hue.

## Verification

- `node --check web/app.js` passed.
- `python3 -m unittest tests.test_ui_static -v` passed 25/25 tests.
- Full repository suite passed 83/83 tests after the UX pass.
- Python compilation passed.
- Fresh loopback smoke returned HTTP 200 for the UI, CSS, JavaScript, and all 16 required read routes.
- Fresh `POST /v1/watch-once` returned one cycle receipt with `status=completed`, `ok=true`, two Run Card IDs, zero operational errors, and zero skipped checks.
- All 13 optional Sentinel Mesh reads returned 404 in the tested current runtime and therefore exercise the intended capability-unavailable path.

## Remaining backend hooks

1. Persisted Watch Plans, scheduler lease/heartbeat, next-run truth, pause/resume, and job receipts.
2. Durable Inbox/alert acknowledgement, assignment, snooze, resolve, audit history, and actor receipts.
3. Historical telemetry buckets, coverage definitions, readiness diagnostics, metric provenance, and alert thresholds.
4. Sanitized delivery routing, retry, dedupe, dead-letter state, and delivery receipts.
5. First-class Case/briefing projections if the backend wants to replace the UI's visible-record correlation.
6. Versioned XP policy explanations, explicit reversal/correction records, reward dossiers, separation-of-duty explanations, and Bank receipt verification.
7. Automated browser accessibility and 200% zoom screenshots when a browser runner is intentionally added. This pass used static accessibility gates and live HTTP/API smoke; it does not claim a screen-reader or browser-render audit.

## Design score

| Section | Score | Evidence |
| --- | ---: | --- |
| Tokens and identity | 2/2 | Existing canonical tokens and Card hues retained; high-contrast mapping added. |
| Cards and components | 2/2 | New Inbox, integration, case-story, automation, telemetry, and training surfaces use the shared Hapa component grammar. |
| Motion | 2/2 | Existing semantic channeling and receipt motion retained; reduced-motion gate preserved. |
| Operator functionality | 2/2 | Explicit command semantics, receipt link, resident Case story, progressive IA, keyboard access, and non-obscuring mobile prevention control. |
| Protocol gates | 2/2 | Required-route atomic demo, optional-route isolation, receipt gates, and no inferred scheduler/delivery/payment state. |
| **Total** | **10/10 · Grade A** | Static gates and live API smoke passed; browser-render verification remains an explicit follow-up. |
