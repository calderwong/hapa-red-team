# XP and Rewards

XP is progression; Hapa Bank value is settlement. They are separate ledgers.

## XP tracks

- Recon XP — useful scoped observation.
- Validation XP — independent reproduction of a non-duplicate finding.
- Repair XP — accepted mitigation.
- Stewardship XP — passing regression guard and reusable sanitized lesson.

Unverified, duplicate, dismissed, overturned, or out-of-scope findings earn zero. Repair plus retest must be worth at least discovery. XP records are append-only. Compensating reversal events are part of the published state model but are not exposed as an operator action in the local MVP.

Every emitted XP event and Avatar memory packet retains the lifecycle actor
attribution receipt that caused it. Principal identity, Avatar embodiment,
key/assurance, permission, exact resource, and production eligibility remain
auditable without copying a credential or raw evidence.

## Reward state

`ineligible → proposed → awaiting_approval → approved → settlement_unavailable|settled|reversed`

A local proposal requires a verified finding, recorded resolution, passing retest, policy version, independent verifier, approver distinct from discoverer/verifier/resolver/retester, and idempotency key. Campaign caps and cryptographic proposal signatures belong to the future receipt-producing Bank adapter and are not claimed by this release.

Funding eligibility is also actor-derived: discovery, verification, resolution,
and retest must all be verified native-owner actions. Training Range and local
integrity receipts may exercise the complete reward UX but are explicitly
non-fundable. Approval records the independent approver attribution; Bank
settlement remains unavailable until a receipt-producing Bank write exists.

The current Hapa Bank prototype exposes GET health/capabilities/cards/transactions/guild summary only. Hapa Red Team may probe those capabilities and queue a signed/intended proposal, but it never displays `paid` without an immutable Bank receipt from a future authenticated append API.
