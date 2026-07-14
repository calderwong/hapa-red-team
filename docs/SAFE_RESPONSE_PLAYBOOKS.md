# Safe Response Playbooks (RT-24)

Status: domain implementation complete; intentionally not connected to the
service, API, CLI, scheduler, Watch Plans, or browser UI.

## Outcome and boundary

RT-24 turns a reviewed defensive response into a versioned, inspectable Card
without turning Hapa Red Team into an autonomous administrator. The module can
compile a signed Card into a dry-run proposal, collect exact human approvals,
coordinate a canary and manually advanced stages, record pause/kill/rollback,
and require an independent retest. It cannot execute a shell, install a
package, read a credential, publish an open-ended patch, propagate itself, or
select a coordinator-supplied tool.

The implementation is `hapa_red_team.response_playbooks`. It includes no
production adapter. Integration must register a separately reviewed adapter
whose contract exposes fixed action identifiers, fixed rollback actions, a
fixed resource kind, and an exact set of bounded scalar parameter names. One
adapter call may affect one exact resource only.

## Trust owners

- Hapa Keys owns non-exportable key custody. Hapa Crypto supplies the native
  Ed25519 opaque-handle signing and verification assurance. Local HMAC
  signatures are rejected for Cards, approvals, commands, authority decisions,
  adapter receipts, retests, and coordinator receipts. Every portable signature
  must use the canonical `hapa-key:<32 lowercase hex>` handle form.
- The target's scope/policy owner signs the short-lived authority decision.
  A Red Team coordinator assertion is never treated as target authority.
- The narrow target adapter signs the before/after result. A coordinator
  receipt cannot substitute for a target adapter receipt.
- Hapa Red Team owns the local durable projection and portable Case timeline
  receipt. Case-store wiring remains a separate integration task.

This follows the Hapa trust/keys capability route: the seal belongs to the
Keys/Crypto owners, while Red Team consumes only opaque signing capability and
portable proof. It also follows the Consul proof pattern: bounded inputs,
append-only decisions and receipts, source hashes instead of private evidence,
and no unreviewed runtime fact inferred from a plan.

The 2026-07-12 Hapa front-door inventory confirms the `hapa-keys-node`,
`hapa-crypto-node`, and Consul Node Proto source roots exist. This domain pass
did not require or claim a live owner service; activation must separately probe
the authenticated owner capabilities and retain that readiness evidence.

## Signed chain

1. A `response-playbook-card.v1` declares preconditions, effect capability,
   budgets, rollback, evidence policy, human gate, risk tier, and rollout.
2. The native-author signature binds the canonical Card bytes and artifact
   digest. Revocation blocks every new apply.
3. `preview()` intersects the Card with registered adapter contracts and an
   exact response context. The immutable proposal binds a canonical digest of
   every complete adapter contract, including owner, actions, rollback,
   parameter keys, resource kind, canary support, effect bound, and minimum
   risk. The result always has `mode: dry-run`; preview never calls an adapter.
4. Human approvers sign the proposal hash, Card digest, current scope authority
   hash, risk tier, expiry, and nonce. High and critical playbooks require at
   least two distinct approvers. Every tier requires a human approval and an
   executor distinct from all approvers.
5. The target-local authority signs the exact proposal ID and hash, target,
   Scope Grant and authority hash, policy decision, precondition snapshot,
   complete effects hash, operation, remaining budgets, prevention state,
   maintenance state, expiry, and nonce. The ledger consumes each signed
   authority decision and nonce for exactly one signed command.
6. A verified human operator signs a short-lived command for the exact proposal
   hash, expected state, scope authority hash, stage, and optional detail hash.
7. The coordinator sends one signed request to one registered adapter. The
   request carries the complete target-signed authority envelope, approval-set
   hash, exact resource, exact parameters, and immutable proposal/Card hashes.
8. The adapter returns a target-owner signed before/after receipt with an opaque
   rollback reference and evidence-manifest references. State-change truth must
   agree with the before/after hashes. Rollback additionally requires the
   current before hash to equal the original apply after hash before accepting
   the restored hash. Missing, stale, drifted, incorrectly bound, revoked, or
   non-native receipts fail closed.
9. The coordinator emits a chained signed timeline receipt. It identifies the
   target adapter receipt hashes; it does not claim to be target mutation truth.
10. Final success remains `awaiting_retest` until a distinct verified retester
    signs fresh before/after hashes and Card-compliant evidence references. The
    full signed retest envelope is retained append-only so it remains independently
    verifiable after restart; the coordinator timeline stores its hash.

## Risk and human gates

| Effective risk | Minimum current approvals | Other gates |
| --- | ---: | --- |
| Low | 1 | distinct executor, target authority, canary, manual stages, rollback, retest |
| Moderate | 1 | distinct executor, target authority, canary, manual stages, rollback, retest |
| High | 2 | two distinct humans, distinct executor, target authority, canary, rollback, retest |
| Critical | 2 | same hard minimum; a signed Card may raise it to 3 or 4 |

An adapter's minimum risk can only raise the effective tier. A Card cannot
downgrade it. Before target authority or a command is consumed, execution
recomputes each full adapter-contract digest and rejects any preview-to-run
drift, including a raised risk floor or changed adapter owner. Approvals expire
after at most one hour. Admission, status, and execution share one approval
verifier covering exact proposal binding, deterministic ID/nonce binding,
signature issue-time binding, current key revocation, and current roles. Status
reports expired, inactive, and invalid-or-revoked approvals separately and uses
the same valid set execution will consume; a revoked surplus approval cannot
make a ready projection fail, and a revoked threshold approval never counts.
Renewed approvals are append-only; an approver cannot reverse a denial on the
same proposal.

## Durable states and failure behavior

The domain projection uses:

`awaiting_approval → stage_complete → awaiting_retest → retest_passed | retest_failed`

Restrictive controls add `paused`, `killed`, and `rollback_required`. Rollback
finishes as `rolled_back` or `rollback_failed`. A verified adapter failure that
proves no state change becomes `failed_closed`; a failure after any confirmed
or partial change becomes `rollback_required`. If an adapter call has no fully
verifiable receipt, its effect is durably `outcome_unknown`, the response moves
to `rollback_required`, and recovery cannot claim success until that ambiguity
is resolved. Later stages never continue after a failure.

Pause and kill are explicit signed human commands. Kill preserves
`rollback_required` when any effect is applied, partially applied,
`outcome_unknown`, or `rollback_failed`; it cannot turn unresolved mutation
truth into terminal `killed`. Resume rechecks current approvals and target
authority. Rollback uses fresh target-local rollback authority and runs
confirmed changes in reverse recorded application order, not identifier order.
A rollback receipt must prove compare-and-swap continuity from the original
apply state. `rollback_failed` is durable and cannot be hidden by a later kill.
Revoking a Card author's key blocks new apply operations but does not strand an
already applied change: the immutable Card recorded at preview can still drive
a target-authorized, target-receipted rollback.

Commands, approvals, one-time authority decisions, proposals, ordered effects,
signed retests, and receipts are persisted in a mode-`0600` SQLite ledger.
Command IDs and nonces are replay checked, and only one command may be pending
for a proposal. A completed command returns its original signed receipt and
does not call the adapter again. If a crash leaves a command pending after its
coordinator receipt is durable, retry repairs the command projection and
returns that exact receipt; it never selects the proposal's next stage. A
pending command whose projection changed without a durable receipt remains
fail-closed for an explicit recovery ceremony. Target adapters are still
required to implement the same idempotency for the deterministic adapter
request ID; local persistence is not a substitute for target idempotency.
Rollback completion is reconstructed from every durable effect row rather than
only the effects attempted by the current process. After a crash, prior
`rolled_back`, `rollback_failed`, and `outcome_unknown` states, all persisted
rollback receipt hashes, and the true rolled-back count are retained. A durable
failure can therefore never become a false successful retry.

## Evidence and least privilege

Only content-addressed references are accepted, and every context, adapter
receipt, and retest must meet the signed Card's minimum count and allowed
classification subset:

- manifest ID;
- artifact SHA-256;
- owner node ID; and
- `sanitized-summary`, `encrypted-local`, or `target-owner-encrypted`
  classification.

There is no raw body, exploit payload, locator, credential, token, command,
executable path, script, URL, environment, or package field in the response
contract. Parameters are exact contract keys with bounded non-URL scalar
values. Concurrency is fixed at one and cost is fixed at zero. Target and
effect counts and wall-time are explicit signed budgets.

## Integration API shapes

The future service adapter should remain thin and call these domain methods:

- Card admission: `sign_response_playbook(card, signer)` and
  `verify_signed_response_playbook(envelope, registry)`.
- Proposal preview: `ResponsePlaybookEngine.preview(signed_card, context)`.
- Human gate: `record_approval(signed_approval)`.
- Apply: `execute_stage(signed_command)` with explicit stage index.
- Restrictive control: `control(signed_pause_or_resume_or_kill_command)`.
- Recovery: `rollback(signed_command)`.
- Proof of outcome: `record_retest(signed_command, signed_retest_receipt)`.
- Projection: `status(proposal_id)` and `ResponseLedger.timeline(proposal_id)`.

The authority callback has the shape
`(immutable_proposal, "apply" | "rollback") -> SignedAuthorityDecision`.
Each registered adapter has `contract`, `apply(SignedAdapterRequest)`, and
`rollback(SignedAdapterRequest)`. The adapter must independently verify the
coordinator request, embedded target authority, replay key, current prevention
state, and its own resource ownership before acting.

Published contracts:

- `docs/contracts/response-playbook.schema.json`
- `docs/contracts/response-approval.schema.json`
- `docs/contracts/response-command.schema.json`
- `docs/contracts/response-authority-decision.schema.json`
- `docs/contracts/response-adapter-receipt.schema.json`
- `docs/contracts/response-retest-receipt.schema.json`
- `docs/contracts/response-action-receipt.schema.json`

## Activation gates and residual work

RT-24 is not an activated product feature. Before wiring it into the central
runtime, all of the following remain required:

1. Define and independently review the first real target-owned adapter. Do not
   add a generic shell, file writer, HTTP mutator, or package manager.
2. Connect signed Scope Grant and policy owners to the authority callback and
   atomically reserve/release response budgets.
3. Route adapter execution through the RT-16 isolated worker and prevention
   boundary; prove cooperative cancellation while an adapter is in flight.
4. Store encrypted evidence through the RT-17 vault and link response receipts
   into the RT-21 Case timeline without copying raw evidence.
5. Add API/UI/CLI preview, approval, stage, pause, kill, rollback, and retest
   parity with explicit risk language and no hidden auto-run path.
6. Expand crash injection across target effect, adapter receipt, authority
   consumption, coordinator receipt, projection, rollback, and retest. The
   domain automatically repairs only a pending command with an already durable
   exact receipt. Ambiguous pending work, including expiry without a receipt,
   requires an explicit recovery ceremony and never receives silently extended
   authority.
7. Run independent abuse review for confused deputy, compromised coordinator,
   stale approval, replay, partial apply, rollback failure, key revocation,
   budget race, and target restart before enabling any state change.

Until those gates pass, `integration_state` remains
`domain-only-not-wired` and `unsafe_auto_execution` remains false.
