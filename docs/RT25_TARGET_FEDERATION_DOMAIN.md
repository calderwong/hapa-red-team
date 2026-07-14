# RT-25 target-executed federation domain

Status: isolated target-side domain implemented and adversarially tested; transport and product activation remain disabled.

## Outcome

RT-25 now has a durable target-owned domain that can prove the control flow for one defensive canary without creating remote administration. The coordinator submits a signed request. It cannot submit a command, executable, argument vector, URL, credential, payload, scanner, or tool choice. The only work order the domain can create is the fixed `sentinel_canary` action against a target-local resource identifier that the target must resolve itself.

This module is deliberately not wired into the application service, API, CLI, UI, or node manifest. No remote listener, connector, or target executor is activated by this change.

## Ownership

| Concern | Native owner |
|---|---|
| Private keys, Ed25519 operations, rotation truth, public verifiers | Hapa Keys / Hapa Crypto |
| Mutual peer enrollment, target capability, scope, delegation, local admission policy | Target node |
| Offer creation and coordinator receipt retention | Hapa Red Team coordinator |
| Queue, budget, sandbox, prevention, maintenance, kill, and clock truth | Target-local runtime owners |
| Raw evidence, encryption, retention, and dereference authorization | Target evidence vault |
| Protocol replay ledger and target lifecycle receipts | `TargetFederationStore` on the target |

Hapa Red Team consumes key and verification capabilities; it does not take custody of private key bytes. The target does not trust a board assignment, Avatar role, prompt, Card prose, bearer token, or coordinator-supplied “policy passed” field as authority.

## Security shape

```mermaid
flowchart LR
    Coordinator["Hapa Red Team coordinator"] -->|"signed offer only"| Transport["Pinned authenticated transport adapter"]
    Transport -->|"fresh local attestation"| Domain["TargetFederationDomain"]
    Keys["Hapa Keys / Crypto verifier"] --> Domain
    TargetAdmin["Target administrator"] -->|"signed capability + scope + delegation"| Domain
    LocalPolicy["Target-local policy intersection"] -->|"queue, budget, sandbox, prevention, maintenance, kill, clock, partition, approval"| Domain
    Domain -->|"fixed sentinel_canary work id"| Queue["Target-local idempotent queue"]
    Queue --> Vault["Target evidence vault"]
    Vault -->|"encrypted references only"| Domain
    Domain -->|"signed lifecycle receipts"| Coordinator
```

The `TargetLocalAuthoritySnapshot` is an in-process trust boundary. It must be built by target-owned integrations from current local state. It is intentionally a Python dataclass and has no wire deserializer. Federation input cannot provide or override it.

## Authority chain

Every executable offer is bound to four independently checked layers:

1. **Mutual enrollment** — the target signs a peer enrollment proposal. The peer signs an acceptance over the full signed-proposal digest. Both sides pin node and principal identities, current Hapa key handles, the peer transport SPKI fingerprint, protocol version, validity window, nonces, and a monotonic rotation epoch.
2. **Target capability** — the target signs the exact Card digest, reviewed worker artifact digest, sandbox profile digest, ordered activation stages, fixed action, budget ceiling, expiry, and encrypted-reference-only evidence policy.
3. **Target scope** — the target signs the local resource id, Card digest, passive methods and impact, exclusions, one-request budget, policy and maintenance identifiers, expiry, and target-owned evidence rule.
4. **Target delegation** — the target signs the enrolled peer identity and full signed capability/scope digests, maximum stage, one-canary limit, expiry, and nonce.

The peer offer then signs all four authority identifiers and digests, exact stage, one-request budget, sequence, nonce, and short validity window. Any mismatch fails before replay state changes.

## Activation ladder

The durable ladder is strictly ordered per delegation:

1. `heartbeat` — signed trust and local protocol readiness only; no work order.
2. `dry_run` — target-local policy evaluation only; no work order.
3. `training_observation` — fixed target-local `sentinel_canary` work after all execution gates pass.
4. `continuous_safe_canary` — the same fixed action, once only, after a successful Training observation and an exact target-local approval bound to the signed offer digest.

A denial does not advance the ladder. An accepted heartbeat or dry run advances immediately because neither executes. An execution stage advances only after a target-local completion reports `passed` or `finding`. The one continuous-safe use is consumed when its offer is accepted, so a retry cannot become a second canary.

That consumption is permanent across `completed`, `cancelled`, and `failed`
terminal outcomes. A failed or cancelled accepted canary does not reopen the
delegation's one-use grant.

## Target-local activation gates

Admission, work claim, and continuation re-evaluate current target state. Executable work requires all of the following:

- the protocol and execution gates are explicitly enabled;
- the requested stage is no higher than current local policy;
- local clock health is good;
- the node is online and not partitioned;
- kill and prevention states are clear;
- the maintenance window is open;
- the target queue is ready;
- a current campaign-budget reservation is available;
- the reviewed sandbox is ready;
- capability, scope, delegation, enrollment, signatures, and keys remain current;
- for `continuous_safe_canary`, continuous-safe activation is enabled and an approval receipt is bound to the exact signed-offer digest.

If the authority provider is absent, throws, returns the wrong type, reports stale state, or mismatches any offer identifier, the target issues a signed denial or refuses lifecycle progress. There is no permissive default.

## Replay, restart, cancellation, and revocation

`TargetFederationStore` is a private mode-`0600` SQLite ledger with WAL and transactional checks for:

- unique enrollment, authority, offer, and control nonces;
- monotonic sequence per peer/target pair;
- immutable identifier-to-digest binding;
- idempotent exact offer decisions, work claims, completions, cancellations, and revocations;
- durable ladder progress and one-canary consumption;
- current enrollment/delegation state after restart.

An exact offer delivery retry returns the original signed decision. A conflicting identifier, nonce, sequence, completion, or control replay is rejected. A target restart can return the same work order only to the same stable target-local claim id; the executor must treat `work_id` as its idempotency key.

Runtime validation does not coerce numbers or other JSON types into string
identifiers, digests, timestamps, stages, or evidence fields. Target receipt
verification also checks lifecycle coherence, deterministic receipt-ID
binding, exact issue/signature time, and a node-or-service workload identity;
a valid signature alone cannot turn an incoherent lifecycle document into
target execution truth.

Peer cancellation requires a current peer signature and a fresh transport attestation. Target administrators can cancel locally or terminally revoke a delegation or enrollment. Revocation cancels pending work and sets a durable cancellation request on running work. Success and finding completion are forbidden after cancellation or revocation.

## Offline and partition behavior

- A queued or delayed offer is not admitted without a fresh authenticated transport attestation and an unexpired offer.
- `offline` or `partitioned` target authority denies new admission and work claims.
- Running workers must poll `continuation_status(work_id)`. Partition, kill, revocation, expiry, or authority loss returns `permitted: false`.
- A success or finding cannot be committed while continuation is denied. A target may still record a local `cancelled` or `failed` terminal receipt.
- The domain performs no network retry itself. Transport delivery, backoff, acknowledgements, and receipt outbox behavior belong to a future target adapter.

This posture prefers a missed canary over ambiguous authority.

## Evidence boundary

Completion receipts may contain only `hapa.red-team.encrypted-evidence-reference.v1` records. Each reference is target-owned and binds an opaque reference id, vault id, content id, encrypted manifest/object/checkpoint digests, a canonical opaque Hapa key handle, retention expiry, and native evidence-AEAD assurance.

The reference contains no locator, ciphertext, plaintext, base64 body, finding prose, token, credential, URL, or transfer authority. `access_requires_separate_authorization` is always true. A finding completion requires at least one valid reference. Foreign-owner, raw, weakly encrypted, or structurally extended evidence records fail closed.

## Integration API

The isolated Python entry point is `hapa_red_team.target_federation`.

| Call | Integration responsibility | Result |
|---|---|---|
| `enroll_peer(proposal, acceptance, now=...)` | Supply target-signed proposal and peer-signed acceptance after native verifier registration | Durable signed enrollment receipt |
| `admit_offer(bundle, offer, transport=..., now=...)` | Build `TransportAttestation` only inside the authenticated target transport adapter | Signed acceptance/denial and `work_pending` |
| `claim_work(offer_id, worker_claim_id=..., now=...)` | Use a stable target-local queue claim id and execute only the returned fixed work contract | Idempotent work order and signed run receipt |
| `continuation_status(work_id, now=...)` | Poll before and during work; stop when false | Local allow/deny reason, no wire authority |
| `complete_work(work_id, outcome=..., executor_receipt_sha256=..., evidence_references=...)` | Bind a local executor receipt and target-vault references | Idempotent signed completion receipt |
| `apply_control(control, transport=..., now=...)` | Require transport for peer cancellation; target revocations remain local | Signed cancellation/revocation receipt |
| `verify_target_receipt(...)` | Verify target workload identity and receipt signature without replay mutation | Verified target principal |

Published contracts:

- `docs/contracts/target-federation-enrollment.schema.json`
- `docs/contracts/target-federation-authority-bundle.schema.json`
- `docs/contracts/target-federation-offer.schema.json`
- `docs/contracts/target-federation-control.schema.json`
- `docs/contracts/target-canary-work.schema.json`
- `docs/contracts/encrypted-evidence-reference.schema.json`
- `docs/contracts/target-federation-receipt.schema.json`

## Residual activation gates

The domain is ready for integration review, not live federation. These gates remain:

1. Build and independently review a real mTLS or equivalent authenticated transport adapter that alone can create `TransportAttestation` objects.
2. Rehydrate pinned public verifiers and key revocation state from Hapa Keys/Crypto before target readiness after every restart.
3. Implement target-owned providers for scope/policy, durable queue admission, atomic campaign-budget reservation, sandbox readiness, prevention/kill state, maintenance window, clock health, and partition detection.
4. Implement an idempotent target executor that recognizes only `sentinel_canary`, resolves `target_resource_id` locally, uses `work_id` for deduplication, and polls continuation during execution.
5. Connect a native, reviewed target evidence AEAD/vault that can truthfully issue the required assurance and references. Local compatibility encryption cannot cross the federation boundary.
6. Add a durable signed-receipt outbox, acknowledgement protocol, delivery telemetry, replay/clock/revocation alerts, and operator-visible cancellation propagation.
7. Wire API/CLI/UI only after their transport and actor boundaries can preserve these exact contracts; do not accept local-authority snapshots or transport attestations from request bodies.
8. Run independent compromised-coordinator, transport downgrade, partition, restart, budget-race, sandbox, kill-latency, key-rotation/revocation, and evidence-access reviews against the integrated target.
9. Observe heartbeat, dry-run, and Training Range stages in telemetry before a separately approved single `continuous_safe_canary` activation drill.
10. Update the node manifest, feature parity, registration, Second Brain, and Kanban only when the owning integration work truthfully exists and has receipts.

Until those gates are complete, current product truth remains: node-to-node execution is disabled.

## Verification evidence

`tests/test_rt25_target_federation.py` covers mutual pinning, native-only signatures, ordered ladder behavior, exact approval, one-canary enforcement, command-surface absence, replay and downgrade rejection, key rotation and revocation, fresh transport binding, queue/budget/sandbox/prevention/maintenance gates, partition behavior, signed cancellation, restart idempotence, and encrypted-reference-only findings.
