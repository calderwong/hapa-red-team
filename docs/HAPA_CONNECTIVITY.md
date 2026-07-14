# Hapa Connectivity

| Peer | Direction | Current local-release behavior | Truth owner |
|---|---|---|---|
| Telemetry / Node Space | publish | manifest, health, capabilities, registry pointers | Hapa Red Team + Telemetry projection |
| Overwatch Kanban | publish | board progress and verification evidence | Overwatch Kanban |
| Hapa Keys / Crypto | consume later | signature/key references only; no local duplication | Keys / Crypto |
| Hapa Anvil | publish later | Card conformance candidate | Anvil |
| Overwind | outbox scaffold | local Card events; replication never claimed without ack | Overwind Postgres |
| Avatar/Lore/Second Brain | outbox scaffold | sanitized journal/memory packets | Avatar/Lore/Second Brain |
| Hapa Bank | probe + proposal outbox | GET capability probe; settlement unavailable | Hapa Bank |
| Open Tasks | link | board/run finding follow-up pointers | Open Tasks / Overwatch |

All endpoints bind to loopback in the local release. Raw evidence, secrets, tokens, runtime DBs, and scanner artifacts never cross these interfaces by default.
