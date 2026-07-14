# Hapa Design Audit — Hapa Red Team Watchtower UI (2026-07-12)

Auditor: Codex `redteam_ui` · Standard: `HAPA_DESIGN_SYSTEM.md` v1.3 · Checklist: `DESIGN_AUDIT_CHECKLIST.md` v1.2

## Scope

Dependency-free local Watchtower surface:

- `web/index.html` — semantic UI shell and seven operator rooms.
- `web/styles.css` — NeonBlade token mapping, component layer, responsive layout, and motion states.
- `web/app.js` — UI/API adapter, explicit operational states, master/detail behavior, safe mutations, demo fixtures, and keyboard interactions.
- `tests/test_ui_static.py` — static protocol and accessibility gates.

This is a post-build audit of a new surface; there was no pre-existing Watchtower UI to score. The API and CLI remain adapters over the shared application service and append-only event store.

## Scorecard

| Surface | A · Tokens & Identity | B · Cards & Components | C · Motion | D · Operator Functionality | E · Protocol Gates | Total | Grade |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Watchtower UI | 2 | 2 | 2 | 2 | 2 | 10/10 | A |

The numerical grade is **A / on-standard**. Desktop and narrow layouts were rendered against the live loopback service after the static and integration gates passed.

## Evidence by section

### A. Tokens & Identity — 2/2

- The local CSS maps the canonical base, accent, semantic type, typography, geometry, and timing tokens: `web/styles.css:1`.
- Deep neutral surfaces, glass panels, luminous hairlines, corner cuts, operator micro-labels, and tabular telemetry are applied across the shell: `web/styles.css:87`, `web/styles.css:119`, `web/styles.css:145`.
- Hue semantics are token-driven for protocol, skill, Avatar, node, resource, quest, danger, and lore Cards: `web/styles.css:268`.

### B. Cards & Components — 2/2

- Records use the canonical `.hapa-card`, `.hapa-panel`, `.hapa-panel-head`, `.hapa-readout`, `.hapa-btn`, `.hapa-badge`, and `.hapa-table` grammar: `web/index.html:59`, `web/index.html:69`, `web/index.html:169`, `web/app.js:335`.
- Finding, Avatar, and capability records carry `data-card-type`, `data-granularity`, `data-state`, and `data-priority` where meaningful: `web/app.js:356`, `web/app.js:427`, `web/app.js:517`.
- Canonical Avatar identities render with Hapa-native call signs while retaining stable ecosystem IDs: `web/app.js:21`, `web/app.js:422`.
- State color is always accompanied by readable icon and text labels. Run and Finding detail surfaces include source IDs, evidence hashes, owners, and timestamps: `web/app.js:314`, `web/app.js:398`.

### C. Motion — 2/2

- Selection, channeling, scanning, materialization, watch pulse, and toast entrance are semantic state motions with finite scene transitions: `web/styles.css:119`, `web/styles.css:385`.
- Hover/selection transitions use the canonical 180–240ms range and do not alter component dimensions: `web/styles.css:1`, `web/styles.css:61`.
- Reduced motion freezes loops, removes scroll animation, and collapses transitions to a single near-instant pass: `web/styles.css:470`; stacked-inspector reveal also checks the same preference: `web/app.js:515`.

### D. Operator Functionality — 2/2

- The first screen is a working posture and run console, not a marketing page: `web/index.html:53`.
- Run selection uses a contained independently scrolling master/detail console. Finding selection uses an independently scrolling collection and resident inspector; the Avatar Chronicle pins its detail surface on desktop: `web/index.html:82`, `web/index.html:132`, `web/styles.css:205`, `web/styles.css:264`, `web/styles.css:309`.
- Selection resets inspector scroll, preserves keyboard focus on the selected source, and reveals stacked inspectors with reduced-motion-aware `scrollIntoView()`: `web/app.js:287`, `web/app.js:367`, `web/app.js:437`, `web/app.js:564`.
- Loading, demo/offline, empty, channeling, success, and persistent error states all include text and recovery where applicable: `web/index.html:47`, `web/app.js:199`, `web/app.js:567`.
- Controls meet the 38px minimum, keyboard navigation covers master lists, radiogroups, route focus, escape, and the `/` composer shortcut, and scrollbars use the NeonBlade thumb/track treatment: `web/styles.css:61`, `web/styles.css:73`, `web/app.js:674`.
- Live 1440×1000 and 390×844 captures show the responsive operator shell, persistent War Room control, readable posture hierarchy, and desktop run selection with its inspector in the same viewport.
- The visual pass exposed and closed two runtime-only defects: a nullable resolution dereference and a CSP-blocked inline progress style. The repeat capture completed without console errors.

### E. Protocol Gates — 2/2

- The UI reads the canonical service truth from `/v1/overview`, targets, grants, Attack Cards, runs, findings, Avatars, memories, XP events, reward proposals, docs, and smoke status: `web/app.js:5`.
- The loopback integration check returned HTTP 200 for all 12 canonical read routes. A safe run and the full verify/resolve/retest/reward action chain completed through the same-origin session.
- The persistent War Room control uses the narrow kill endpoint, retains a visible engaged state, and reconciles to authoritative overview truth: `web/index.html:202`, `web/styles.css:365`, `web/app.js:645`.
- Mission Composer exposes a registered-target selector rather than an arbitrary URL input and produces a plain-language allow/deny/budget preview before submission: `web/index.html:98`, `web/app.js:334`, `web/app.js:592`.
- Rewards never infer settlement. Proposed/awaiting/paid totals are separate, and a `paid` status without an immutable Bank receipt is rendered as an error rather than money paid: `web/index.html:156`, `web/app.js:468`.
- Independent approval is a visible, narrow action labeled `Approve · no payment`; confirmation and completion copy both say that approval does not transfer funds or create a Bank receipt: `web/app.js:488`, `web/app.js:495`.
- In-app documentation explains local scope, append-only records, UI/API/CLI parity, and the future signed target-executed federation boundary: `web/index.html:183`, `web/app.js:523`.

## Findings

No open design-audit findings remain for the local MVP.

## Verification

- `node --check web/app.js` — passed.
- `python3 -m unittest discover -s tests -v` — 63 tests passed after lifecycle, concurrency, recovery, and UI hardening.
- `python3 -m compileall -q hapa_red_team` — passed.
- Loopback delivery — `/`, `/styles.css`, and `/app.js` returned 200 under the app server's restrictive CSP.
- Canonical read contract — all 12 `/v1/*` read routes returned 200 under the same-origin session.
- Narrow write contract — safe run, finding verify/resolve/retest/reward, independent reward approval, and kill engage/clear calls returned structured receipts. Approval resolved to `settlement_state: unavailable` with no Bank receipt.
- Runtime visual check — live desktop and mobile reduced-motion captures completed without console errors after the null-safety, CSP, atomic-fallback, and refresh-generation fixes.

## Facelift recommendations

1. Add a future automated accessibility runner when a browser dependency is intentionally introduced.
2. Preserve the current no-inline-style CSP gate as new visualizations and progress indicators are added.
3. Link the release evidence to the Hapa Red Team approval queue: `http://127.0.0.1:5181/?project=hapa-app-hapa-red-team`.
