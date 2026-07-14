# Federation v2: target-executed canary protocol

Status: foundation only. There is no enabled Node transport in this change.

Federation v2 sends a signed assessment offer, not a command. The target validates the envelope, applies its own local policy, and either denies it or runs one built-in deterministic Training Range canary. The coordinator cannot choose an executable, argument vector, shell, credential, public URL, or arbitrary worker action.

```text
Coordinator                              Target Node
     | signed assessment_offer                |
     |--------------------------------------->|
     |                       verify signature |
     |                verify node/principal   |
     |                  consume replay record |
     |                    apply local policy  |
     | signed acceptance or denial            |
     |<---------------------------------------|
     | signed run_receipt (if accepted)       |
     |<---------------------------------------|
```

## Trust requirements

- The signer must report algorithm `ed25519` and assurance `hapa-crypto-asymmetric-native-owner`.
- The signing principal must be a node/service workload whose registered `node_id` matches the envelope issuer.
- The target must match the local node exactly.
- Messages expire in at most five minutes and tolerate only bounded clock skew.
- Signature verification happens before durable replay state changes.
- Each peer pair has monotonic sequence state plus unique message ID and nonce checks. An exact duplicate is idempotent; an inconsistent duplicate or older sequence is rejected.
- Local HMAC signatures can never activate federation.

## Canary offer

The v2 foundation accepts only `hapa.red-team.assessment-offer.v2` payloads with:

- an exact target, Scope Grant, policy, Card-pack, and worker-artifact digest;
- `fixture://training-range/...` as the target URI;
- one request, one concurrent worker, zero cost, and 100–5000 ms runtime;
- explicit exclusions;
- target-owned evidence and no raw evidence transfer;
- `mode: canary` and `canary_only: true`.

The target's policy callback returns a digest-bound decision. A malformed digest fails closed. Acceptance only permits `sentinel_canary` in the bounded worker runtime. The signed receipt says `remote_execution: false` and reports the worker's truthful sandbox assurance. The current federation harness still calls the reviewed-action compatibility lane; the digest-pinned `run_untrusted` Docker lane exists but is intentionally not wired here until a live daemon and approved canary image complete the activation drill.

## Recovery and rollout

The inbound replay ledger is durable, but the example harness response cache and outbound sequence counter are in memory. After a restart, receipt replay cannot safely reconstruct a prior result, so a duplicate offer fails closed; a reset outbound sequence would also be rejected by an established peer. A production adapter must transactionally persist the original signed acceptance/denial and receipt beside replay acceptance and allocate outbound sequences durably before enabling transport.

Rollout gates are:

1. Hapa Keys/Crypto opaque-handle Ed25519 capability available and exercised.
2. Mutual peer registration and certificate/key rotation runbook complete.
3. Durable response outbox and clock-health monitoring complete.
4. Training Range-only canary exchange observed through telemetry.
5. Suspend/revoke and replay incident drills pass.
6. Any expansion beyond canary requires a separate threat model, Card allowlist, target-owner consent contract, and OS isolation review.

`finding_envelope` and `ack` are reserved message types in the envelope vocabulary; the canary harness does not process them. Raw findings and evidence must not be placed in this transport.
