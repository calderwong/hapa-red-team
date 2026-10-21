# Hapa Red Team documentation guide

This is a reading map for the bounded local defensive MVP. Documentation, a
board assignment, an Avatar, a reachable target or a successful health check
does not grant scanning, attack, deployment or settlement authority.

## Read before operating

1. [README](../README.md) and [agent guide](../AGENTS.md): role, native owners,
   local release boundaries and completion evidence.
2. [Security policy](../SECURITY.md), [threat model](THREAT_MODEL.md) and
   [rules of engagement](RULES_OF_ENGAGEMENT.md): exact target, current Scope
   Grant, mode, exclusions, budgets and stop conditions. Ambiguity fails closed.
3. [Quickstart](QUICKSTART.md), [CLI](CLI.md) and [API](API.md): separately
   scoped command and transport contracts. Inspect side effects before use.
4. [Architecture](ARCHITECTURE.md), [feature parity](FEATURE_PARITY.md) and
   [UI guide](UI.md): one feature spine, actor lanes and surface-specific gaps.

## Follow the relevant owner route

| Work | Read |
| --- | --- |
| Continuous observation and supervisor posture | [Continuous Watchtower](CONTINUOUS_WATCHTOWER.md) |
| Explicit per-user service installation/control | [Persistent service](PERSISTENT_WATCH_SERVICE.md) |
| Card and memory outbox boundaries | [Card/memory contract](CARD_AND_MEMORY_CONTRACT.md) |
| Finding, retest, XP and reward proof | [XP and rewards](XP_AND_REWARDS.md) |
| Local delivery receipts versus native owner truth | [Delivery Center](DELIVERY_CENTER.md) |
| SLO sample, alert and unknown-state limits | [SLO monitoring](SLO_ALERT_MONITORING.md) |
| Cases and source-backed operator projections | [Command Center cases](COMMAND_CENTER_CASES.md) |
| Node routes | [Hapa connectivity](HAPA_CONNECTIVITY.md) |
| Public source and private evidence | [Publication boundary](PUBLICATION_BOUNDARY.md) |
| Strix design influence and upstream ownership | [Pinned review](STRIX_REVIEW.md) and [notices](../NOTICE.md) |
| Proposed node-to-node contract | [Node-to-node](NODE_TO_NODE.md) |

Persistent service activation is a separate consented operation. Production
Watch work needs exact signed authority; Training compatibility is permanently
bounded and cannot become production authority by renaming it. No Strix worker,
general shell or remote-target execution is enabled by this index.

Local Card/memory/delivery records do not establish Overwind acknowledgement or
memory promotion. Reward proposals do not establish Bank settlement. Preserve
source owner receipts and distinguish each transition.

For behavior changes, follow the README/agent verification ladder and record
actual failures, skips and remaining manual checks. This navigation update
checks source, local targets and whitespace only; it does not refresh scanner,
UI, federation, persistent-service or security-acceptance evidence. This file
is repository navigation; it does not itself alter the API docs allowlist.
