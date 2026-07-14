# Architecture

## One feature spine

The Python application service owns policy, SQLite append-only events, projections, Scanner Adapters, Cards/outboxes, Avatar memories, XP, rewards, and health. CLI, loopback API, scheduler, and browser UI are adapters over it.

```mermaid
flowchart LR
  Operator --> UI["Watchtower UI"]
  Operator --> CLI["JSON CLI"]
  UI --> API["Loopback API :8891"]
  CLI --> Core["Application service"]
  API --> Core
  Keys["Hapa Keys / Crypto owner"] -->|"opaque handle receipts + public verifier"| Core
  Core --> Policy["Scope + action policy"]
  Core --> Store[("SQLite events + projections")]
  Core --> Scanner["Untrusted ScannerAdapter"]
  Scanner --> Local["Loopback fixture / registered node"]
  Core --> Outbox["Card, memory, reward outboxes"]
  Outbox -. acknowledgement required .-> Overwind["Overwind"]
  Outbox -. writer unavailable .-> Brain["Second Brain / Avatar memory"]
  Outbox -. settlement unavailable .-> Bank["Hapa Bank"]
```

## Native ownership

| Record | Native owner |
|---|---|
| Scope, run, sanitized evidence manifest, finding workflow | Hapa Red Team |
| Keys and signatures | Hapa Keys / Crypto |
| Red Team Card authoring | `hapa.redteam` origin |
| Acknowledged Card history/search | Overwind |
| Promoted Avatar memory | Avatar/Lore/Second Brain path |
| Board history | Overwatch Kanban |
| XP policy ledger | Hapa Red Team |
| Financial settlement | Hapa Bank |

Principal identity and Avatar embodiment are separate bindings. The verified
principal supplies a current key and lifecycle duty; the signed action names
the exact Avatar and resource. Run, Finding, resolution, retest, XP, memory,
and reward records retain that attribution receipt. Browser sessions and CLI
labels remain transport hints and cannot choose a production Avatar.

Watch Plans use two explicit actor lanes. The local Training Range lane uses a
mode-`0600`, restart-stable HMAC workload key and is permanently marked
non-native, non-federated, and non-fundable. The production lane stores a
public signed Watch delegation and derives one deterministic child attribution
per immutable job. No bearer, opaque key handle, or private signing material is
placed in a plan, job, or LaunchAgent.

## Run state

`draft → preflight → ready → running → review → verified|dismissed → resolution-linked → retested → closed → reward-proposed → approved → settled`

Local Scanner Adapters may complete a safe observation in one synchronous call, but all transitions remain explicit events. `cancelled`, `expired`, `quarantined`, and `disputed` are terminal or review states.

## Strix boundary

Strix is an optional future worker, never the authorization service. Exact target scope and allowed effects must be enforced outside the model at network/filesystem/tool boundaries. See `STRIX_REVIEW.md`.
