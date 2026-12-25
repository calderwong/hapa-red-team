# Hapa Red Team

[Interface coverage and verification](docs/FEATURE_PARITY.md)

<!-- HAPA_ECOSYSTEM_CONTEXT_START -->
## Hapa ecosystem context

Unless this repository explicitly declares a narrower, evidence-backed maturity for a particular capability, treat its Hapa-facing work as **First Pass / Prototype Stage**. Interfaces and workflows may change. There is no general promise of stability, compatibility, uptime, production support, or fitness for a particular use. A label such as **Core** describes current ecosystem importance, not production readiness; a declared release, verified state, MVP, scaffold, or archive status applies only to the named surface and supporting evidence.

Use Hapa as an artist kit. Apps and nodes are work surfaces or specialized paints; Cards and Decks are reusable swatches, recipes, constraints, and remembered techniques; agents are paintbrushes that apply and combine them; Hapa protocols keep the canvas attributable, bounded, and reversible. Start from the closest existing app, Card, agent pattern, or protocol as a **jump-off point**, adapt that pre-existing wisdom to the new problem, verify the result, and preserve source ownership, custody, licenses, attribution, and lineage.

Calder welcomes **for-profit and nonprofit teams and organizations** to suggest a clearly attributed ecosystem presence, service integration, public-interest pilot, connector, Card/Deck, agent route, or future decentralized-commerce experiment. This is an open invitation to explore, not a promise of partnership, acceptance, compatibility, decentralization, funding, commerce capability, or commercial outcome. Canonical guidance: `$HAPA_FRONT_DOOR_ROOT/docs/ECOSYSTEM_STAGE_AND_PARTICIPATION.md` ([public copy](https://github.com/calderwong/hapa/blob/main/docs/ECOSYSTEM_STAGE_AND_PARTICIPATION.md)).
<!-- HAPA_ECOSYSTEM_CONTEXT_END -->

## Place in the Hapa artist kit

Hapa Red Team is the defensive inspection brush in the kit. It turns a bounded,
authorized observation or validation into reusable evidence, Findings,
Resolutions, Chronicle records, and lessons without treating curiosity, a board
assignment, or an Avatar role as permission to attack.

| Question | Truthful answer |
| --- | --- |
| Best jump-off point for | Authorized local security observation, deterministic training-range validation, evidence review, repair tracking, and defensive-memory workflows. |
| Authority input | An exact current Scope Grant and registered loopback target or local fixture. Ambiguity fails closed. |
| Records it owns | Scope/run/evidence state, Finding and Resolution workflow, local XP, Card/memory outboxes, and reward proposals. |
| Neighboring Hapa capabilities | Keys/Crypto own key custody; Anvil evaluates Cards; Overwind acknowledges Card history; Lore/Second Brain own promoted memory; Bank alone can settle a reward. |
| What it does not provide | General remote scanning, arbitrary shell execution, automatic exploit authority, Strix execution, Card acknowledgement, memory promotion, or financial settlement. |

**Current state:** `lovable_local_mvp` is bounded to the deterministic,
local-first surfaces and checks described here. It is not a production security
service, penetration-testing authorization, or guarantee that a target is safe.

Hapa Red Team is a local-first defensive Watchtower for the Hapa ecosystem. It continuously runs non-invasive observation Cards against explicitly registered local targets, and it turns authorized security work into evidence-backed Run, Finding, Resolution, Chronicle, XP, and Reward Proposal records.

The product rule is simple: **always watching, never always attacking**.

Current status: verified lovable local MVP. This release intentionally supports deterministic observation and simulation against loopback fixtures and registered local services. Active exploit execution and remote node-to-node testing are not enabled.

## Why this exists

Hapa needs a place where a Red Team can remember what it tried, what it proved, what got fixed, and which defenses held. Hapa Red Team connects that loop to:

- Hapa Avatars and append-only memory packets;
- Hapa Finding, Resolution, and Chronicle Card outboxes, with Target, Hypothesis, and Lesson Cards planned;
- separate recon, validation, repair, and stewardship XP;
- Hapa Bank reward proposals, without claiming settlement before a real Bank receipt exists;
- Overwatch Kanban, the Hapa Wiki, the front-door node map, and Second Brain retrieval;
- a future signed, target-executed node-to-node assessment protocol.

## Source hierarchy

1. Live source, tests, manifests, endpoints, and runtime event store in this repository.
2. Hapa Protocol and Node App Standards under `$HAPA_DESKTOP_ROOT/hapa` and `$HAPA_OVERWATCH_ROOT`.
3. Hapa Worldbuilding Wiki node, flow, and capability pages.
4. Overwatch Kanban project `hapa-app-hapa-red-team`.
5. Second Brain derived retrieval and capability maps.

## Ownership and upstream attribution

| Role | Source | What it owns |
| --- | --- | --- |
| Hapa Red Team | This repository | Original Hapa policy, evidence, Cards, Avatar memory, XP, reward-proposal, UI/API/CLI, and deterministic adapter implementation. |
| Design influence | [usestrix/strix](https://github.com/usestrix/strix) at `bf29ac9fc6412231e287415f1125f190b2b44d0c` | Strix source, Apache-2.0 license, releases, and project claims. |

**Hapa relationship: Adapted design.** The Strix review is pinned to the commit above. Hapa Red Team studies Strix's orchestration, skill, budget, resume, and reporting ideas behind a separate Hapa policy boundary; it does not vendor Strix or trust Strix's authorization or sandbox defaults.

## Interfaces

The canonical node identity is `hapa-red-team-node`. The planned loopback port is `8891`.

```bash
python3 -m hapa_red_team health
python3 -m hapa_red_team readiness
python3 -m hapa_red_team telemetry
python3 -m hapa_red_team capabilities
python3 -m hapa_red_team bootstrap
python3 -m hapa_red_team --training-range-compatibility smoke
python3 -m hapa_red_team --training-range-compatibility serve --port 8891
```

When the server is running:

- UI: `http://127.0.0.1:8891/`
- Public health: `GET /health`
- Protected capability and data routes: `GET /capabilities`, `GET /v1/*`

The UI, API, and CLI are adapters over one Python application service and SQLite append-only event store.

## Safety boundary

- Continuous mode may select only Cards marked `continuous_safe`.
- Receipt-backed Watch Plans bind one exact target, one continuous-safe observation Card digest, one current Scope Grant, bounded budgets, cadence, UTC quiet hours, and maintenance windows. Authority is checked again on resume and execution.
- Continuous work can use the visible foreground `watch` command or an explicitly consented per-user macOS LaunchAgent. The persistent service is installed disabled and is controlled only by `watch-service-*` CLI commands; the API/UI cannot install or enable it. Its exact executable, working directory, state root, cadence, private logs, and install/start/stop/uninstall receipts are durable and inspectable. Live status requires installation-epoch and launchd-PID attestation; a dedicated heartbeat preserves the leader lease across long work/waits and control changes wake it promptly.
- Targets must be loopback URLs or explicit local fixtures in this release.
- Observation, simulation, and validation are distinct modes.
- Target content is untrusted evidence and cannot modify a Scope Grant.
- Raw secrets, credentials, traffic, and exploit payloads never enter shareable Cards, Avatar memories, board events, or Git.
- A finding earns no XP or money until independently verified.
- Hapa Red Team can propose a reward; only Hapa Bank can settle it. The current Bank API is read-only, so settlement remains `unavailable` until a receipt-producing write contract exists.
- Node-to-node is a signed offer/acceptance/receipt protocol scaffold. The target node must execute locally under its own policy; no general remote shell exists.

Start with the [documentation reading guide](docs/INDEX.md),
[security policy](SECURITY.md), [threat model](docs/THREAT_MODEL.md), and
[rules of engagement](docs/RULES_OF_ENGAGEMENT.md) before operating a target.

## Data ownership

Runtime state defaults to `$HAPA_RED_TEAM_STATE_ROOT` or `~/Library/Application Support/HapaRedTeam` and stays out of Git.

- Hapa Red Team owns local scopes, runs, evidence hashes, finding workflow, XP events, and outboxes.
- Hapa Keys/Crypto own key custody and native signatures. Red Team accepts only
  opaque `hapa-key:<32 lowercase hex>` handles and portable owner receipts; it
  never stores native private material.
- Hapa Anvil owns Card conformance review.
- Overwind owns acknowledged Card history and serving truth.
- Avatar/Lore/Second Brain own promoted Avatar memory.
- Overwatch owns board history.
- Hapa Bank owns financial settlement.

## Verification

```bash
python3 -m unittest discover -s tests -v
python3 -m hapa_red_team --training-range-compatibility smoke
python3 -m compileall -q hapa_red_team
```

Board verification:

```bash
cd $HAPA_OVERWATCH_KANBAN_ROOT
npm run cli -- smoke hapa-app-hapa-red-team
```

## Hapa ecosystem context

Start with `$HAPA_DESKTOP_ROOT/hapa/README.md`, `docs/NEW_AGENT_QUICKSTART.md`, and `docs/ECOSYSTEM_ARCHITECTURE.md`. The Hapa Red Team node page, Overwatch runbook, and flow explainer are added during ecosystem registration.

## License and upstream boundary

Hapa Red Team is MIT licensed under Hapa.ai / Calder Wong. Strix is an independent Apache-2.0 project; this repository records design influence and a pinned review but does not vendor Strix source. See `NOTICE.md`.
