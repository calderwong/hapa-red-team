# Hapa Red Team Threat Model

Status: local-release v1 · Owner: Hapa Red Team · Default posture: fail closed

## Assets

- Target ownership and authorization truth.
- Hapa node credentials, keys, source, Cards, Avatar memories, Bank balances, and operator data.
- Run evidence, finding confidence, resolution proof, XP attribution, and reward integrity.
- Hapa Red Team policy, event history, adapter code, and kill path.

## Adversaries and failures

1. Prompt injection or malicious instructions in source, HTTP responses, logs, Cards, memories, and websites.
2. Operator error that creates an overbroad or stale Scope Grant.
3. A compromised Scanner Adapter or Red Team Avatar attempting scope escalation.
4. Sandbox escape, unrestricted egress, host/LAN reach, Docker socket access, or home-directory access.
5. Finding fabrication, duplicate bounty farming, verifier/discoverer collusion, or severity inflation.
6. Sensitive evidence leaking into Cards, memory, telemetry, reports, models, or Git.
7. Runaway cost, request volume, concurrency, or denial of service.
8. Replayed or forged node-to-node offers, receipts, and Bank reward requests.
9. Poisoned lessons or memories that silently alter future behavior.
10. The Red Team app itself becoming a privileged attack surface.
11. A bearer/session caller choosing an arbitrary Avatar, replaying an actor
    action, reviving a revoked key, or running a queued job after its Watch Plan
    generation was superseded.

## Controls in the local release

- Exact allowlisted loopback targets and deterministic fixtures only.
- Immutable Scope Grant snapshot built from operator data, never target text.
- Separate observation, simulation, and validation modes.
- Continuous-safe allowlist; no arbitrary shell, browser exploitation, credential harvesting, or external OSINT.
- Bounded HTTP timeouts and response sizes; no redirects outside the exact target origin.
- Append-only event store, content hashes, dedupe keys, and explicit state transitions.
- Sanitized evidence summaries; no secret values or raw exploit payloads in shareable records.
- Warden/Verifier/Healer/Approver separation; no self-verification or self-payment.
- XP only after verification; reward proposals only after passing retest; Bank payment only after a Bank receipt.
- Telemetry and external network use off by default.
- Same-origin UI session, loopback bind, bearer-protected data APIs, and token mode `0600`.
- Principal/Avatar separation, exact-resource one-use control actions, current
  role/key/session checks, append-only attribution receipts, and explicit
  Training-only compatibility.
- Native Watch delegations bind the exact plan contract and produce one
  deterministic child receipt per immutable job. Future/expired/tampered/
  revoked delegations and superseded generations fail permanently into
  quarantine; transient retry never widens authority.

## Controls required before Strix or node-to-node execution

- Pinned image digest, SBOM, signed provenance, rootless runtime, no sudo, no Docker socket, no host gateway, read-only snapshot plus scratch overlay.
- Deny-by-default private network with an enforcing destination proxy and per-tool capability tokens.
- CPU, memory, PID, request-rate, time, cost, and concurrency limits.
- Hapa Keys/Crypto signatures, nonce/sequence/expiry, target-side policy re-evaluation, revocation, and replay tests.
- Encrypted content-addressed evidence vault with retention and access policy.
- Independent security review and target-owned opt-in.

## Non-goals

This release is not a bug-bounty bot, public scanner, credential tester, general shell service, malware framework, autonomous patch publisher, Bank ledger, or remote administration tool.
