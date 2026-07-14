# Target-Executed Node-to-Node Assessment Protocol

Status: contract scaffold; remote execution disabled.

## Invariant

Node-to-node means the target node executes locally under its own policy. The coordinator never receives a general shell, never sends arbitrary commands, and never deploys a self-propagating agent.

## Exchange

1. Coordinator creates signed `AssessmentOffer` with target, exact Card pack, scope/policy hashes, budgets, exclusions, nonce, sequence, and expiry.
2. Target authenticates the issuer, rejects replay/expiry, intersects the offer with local policy, and returns `Acceptance` or denial.
3. Target runs its own isolated worker and returns signed `RunReceipt` plus sanitized `FindingEnvelope` pointers/hashes.
4. Both sides acknowledge idempotently. Raw artifacts remain target-owned unless a separately authorized encrypted transfer is requested.

## Required gates before activation

Hapa Keys/Crypto signatures or mTLS; revocation; target-side policy engine; durable nonce/sequence store; disconnect/retry tests; compromised-coordinator tests; encrypted artifact request; rate/cost limits; and independent security review.

The local release validates structure, expiry, target identity, and replay keys in dry-run form only.
