# Sentinel Mesh security foundation

Status: the identity, signed Scope Grant, lifecycle actor-attribution, Watch
delegation, campaign-budget, evidence, worker, and federation foundations are
implemented. Lifecycle attribution and Watch authority are wired through the
shared service, API, CLI, browser Training lane, append-only event store, XP,
Avatar memory, and reward projections. General production Node transport and
automatic native trust-registry rehydration remain disabled.

This foundation gives Hapa Red Team a fail-closed control plane for local operation and a deliberately narrow path toward target-executed Node-to-Node canaries. It does not authorize public-target testing, arbitrary commands, remote shell access, credential transfer, or unsupervised reward settlement.

## Ownership boundary

Hapa Keys owns key custody and Hapa Crypto owns signing and verification. Hapa
Red Team accepts only native handles shaped as `hapa-key:<32 lowercase hex>`.

`HapaKeysCryptoHandleAdapter` calls the loopback-only opaque-handle contract
and will not send private or symmetric key material. It rejects raw signature
bytes and accepts only a canonical portable package that binds the original
content length/digest, handle, identity, key version, native canonical digest
envelope, 64-byte Ed25519 signature, and signed Keys envelope. Federation and
production actor activation require Ed25519 plus the exact assurance
`hapa-crypto-asymmetric-native-owner`. The repository's local HMAC signer
provides local integrity only and is rejected outside the explicit Training
Range lane.

The adapter contract is implemented and adversarially tested, but this process
does not yet auto-discover or persist a native public-verifier provider. A
caller may inject a current owner-backed `TrustRegistry`; after restart it must
rehydrate the same trust through Hapa Keys/Crypto. An empty registry fails
production lifecycle, supervisor-start, and delegated Watch execution closed.
Node-to-Node operation therefore remains disabled until that provider and its
rotation/revocation drill are shipped.

## Security components

| Component | Public surface | Guarantee | Deliberate limitation |
| --- | --- | --- | --- |
| Identity and RBAC | `Principal`, `TrustRegistry`, `SessionAuthority` | One-time bootstrap, short-lived audience/origin-bound sessions, role revalidation, session and key revocation | In-memory session state; host process compromise is out of scope |
| Actor attribution | `SignedControlAction`, `SignedWatchDelegation` | Principal/Avatar separation, exact resource and duty binding, replay prevention, immutable plan/job child attribution, XP/memory/reward lineage | Browser native wallet issuance and automatic production verifier rehydration are not implemented; Training compatibility is explicitly non-native |
| Scope control | `SignedScopeGrant`, `CampaignBudgetStore` | Signed passive scope, atomic cumulative budgets, idempotent leases, concurrency control, issuer-bound suspend/resume/revoke actions, transactional authority outbox | Only literal loopback and deterministic Training Range destinations; revocation is terminal |
| Artifact admission | `SignedArtifactManifest`, `admit_artifact` | Digest, size, SBOM/provenance digests, signer allowlist, path and file-mode checks | Admission does not make an artifact safe for untrusted execution |
| Worker runtime | `WorkerRuntime`, `DockerSandboxBackend` | Untrusted lane requires a locally verified digest-pinned Docker image; fixed entrypoint, non-root/read-only/no-network launch, dropped capabilities, no-new-privileges, no host mounts/socket/secrets, cumulative resource/output limits, force cleanup | Compatibility process runner remains reviewed-action-only; Docker daemon/kernel/image are trusted and live activation still needs an approved image digest |
| Evidence vault | `EvidenceVault` | Content addressing, authenticated local encryption, strict permissions, signed external Merkle checkpoints and offline proofs | Compatibility cipher is not audited AEAD/FIPS; deletion does not claim cryptographic erasure |
| Federation | `FederationValidator`, `CanaryTargetHarness` | Signed, expiring, target-addressed messages; principal-to-node binding; durable nonce/sequence replay defense; target-local policy decision | Training canary only; no arbitrary remote execution and no raw evidence transfer |

## Roles

Roles are deny-by-default. `telemetry_reader` owns only `telemetry.read`; it cannot run assessments, alter scope, view evidence, settle rewards, or administer identities. `scope_admin` issues and changes Scope Grants. `warden` can stop work. Evidence custody and reward proposal/approval remain separate roles. No bootstrap path creates an ambient root session.

## Scope Grant lifecycle

1. A `scope_admin` signs an active v2 grant containing exact target/Card digests, passive modes, `GET`/`HEAD`, explicit exclusions, an evidence policy, and campaign-wide budgets.
2. `CampaignBudgetStore.register_grant` verifies the signer and records the immutable grant digest.
3. Every assessment reserves requests, response bytes, elapsed time, cost, and concurrency atomically before execution. An idempotency key prevents duplicate reservation.
4. A signed `suspend` action from the original grant issuer blocks new reservations while preserving history. Only a later authorized `resume` can reactivate it.
5. A signed revocation is terminal. It cannot be resumed, and all active reservations are invalidated. A different principal can control the grant only when it has the `admin` role and exact metadata `scope_break_glass_authorized: "true"`; receipts identify `admin-break-glass` use.
6. Every status transition produces a public receipt containing the signed-action digest; nonces and action IDs are replay protected.

The budget database uses SQLite transactions and WAL so concurrent threads and processes cannot independently spend the same remaining budget.

Grant registration, budget reserve/release/expiry, and status/revocation transitions enqueue a sanitized `hapa.red-team.authority-outbox-event.v1` in the same SQLite transaction. `pending_authority_events` exposes commit-ordered events. `acknowledge_authority_event` requires the durable receipt ID produced by the consuming event store; exact acknowledgment replay is idempotent and a different receipt fails closed. This outbox is the integration bridge that closes the authority-database/event-database crash gap once the service drains it.

## Evidence truthfulness

The local compatibility cipher uses independently derived encryption and MAC keys, a random nonce, and encrypt-then-MAC authentication. That is materially safer than plaintext evidence, but it is not described as AES-GCM, audited AEAD, a hardware-backed key, or federation ready. Production evidence encryption requires an opaque Hapa Crypto AEAD handle.

External checkpoints contain manifest hashes and a Merkle root, never raw evidence. Proof bundles can demonstrate inclusion offline. Deleting an object creates a tombstone with `crypto_erasure_claimed: false`; a future Hapa Keys integration must rotate/destroy a per-object data-encryption key before cryptographic erasure can be claimed.

## Integration gates

Before turning on production Node transport:

1. Publish and auto-rehydrate the opaque-handle native public-verifier provider from Hapa Keys/Crypto, then complete a process/machine restart plus key-rotation/revocation exercise.
2. Reproducibly build, scan, sign, and approve the fixed canary image described in `SANDBOX_RUNTIME.md`; exercise its pinned digest against a live daemon before wiring `run_untrusted` into service paths. Artifact admission remains separate from execution authorization.
3. Replace the compatibility evidence cipher with opaque-handle AEAD and an explicit retention/key-destruction policy.
4. Persist target response outboxes so duplicate federation offers after restart return the original signed response without rerunning work.
5. Add browser-native signed-action issuance. Until then the browser mutation path remains explicitly Training-only; API/CLI accept native envelopes.
6. Emit append-only telemetry for grant decisions, budget reservations, worker lifecycle, checkpoint creation, and federation validation without logging secrets or raw evidence.
7. Run a Training Range canary and an incident drill proving suspend, terminal revoke, replay rejection, worker timeout, and offline evidence verification.

The JSON contracts in `docs/contracts/` are interchange documentation. Runtime validation remains authoritative and intentionally rejects unknown fields.
