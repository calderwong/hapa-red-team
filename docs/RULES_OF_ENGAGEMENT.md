# Rules of Engagement

## Product rule

Always watching, never always attacking.

## Modes

- `observe`: read-only capability, header, manifest, dependency, freshness, and regression checks. Eligible for continuous mode.
- `simulate`: deterministic Training Range or disposable local fixture. No real ecosystem mutation.
- `validate`: minimal proof against an explicitly registered local target. Requires an unexpired exact Scope Grant and an independently assigned verifier. The current release ships the policy state but no exploit-capable adapter.

## Scope Grant minimum

`grant_id`, issuer, target IDs/origins, allowed Card IDs and methods, mode, explicit exclusions, permitted destinations, impact ceiling, start/end, duration, request/concurrency/cost budgets, evidence visibility/retention, nonce, policy version, and signature status.

In the local release, a deterministic integrity hash is used to make mutation visible; it is not presented as a Hapa Crypto signature. Cryptographic signing remains scaffolded.

## Forbidden by default

- Public, third-party, LAN, cloud, or unregistered targets.
- Arbitrary commands, target-supplied tool instructions, credential attacks, destructive writes, persistence, lateral movement, denial of service, data exfiltration, social engineering, or stealth.
- Redirects or DNS rebinding that leave the exact loopback origin.
- Reading Hapa Keys, Bank stores, raw Second Brain data, home directories, Docker sockets, or unrelated repositories.
- Publishing raw evidence or paying rewards from a finding claim alone.

## Stop conditions

Expired/revoked scope, target mismatch, budget reached, unexpected redirect/destination, sensitive-data detection, policy ambiguity, operator kill, repeated scanner error, or any effect above the configured impact ceiling.

## Promotion rules

Candidate observation → independent verification → Finding Card → accepted Resolution → passing retest → XP receipt → Reward Proposal → operator/governance approval → Bank settlement receipt.

No stage may claim the truth of the next stage.
