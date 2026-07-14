# Cards and Avatar Memory

## Card types

- Finding Card — independently verified issue with evidence hashes and remediation.
- Resolution Card — accepted mitigation plus responsible actor.
- Chronicle Card — sanitized Avatar memory summary and run/finding references.

Only verified findings are publishable Finding Cards. Local authoring uses origin namespace `hapa.redteam`. Card events remain `local-unacknowledged` until Overwind returns an acknowledgement and ledger position. Offline projections use explicit `local-stale` age/watermark labels.

Target, Hypothesis, and Lesson Cards are planned contract extensions. The local MVP does not emit them.

## Avatar squad

- Vigil Scout — reconnaissance, attack-surface observation, and discovery ownership.
- Red Reaper — independent evidence validation.
- Green Healer — repair and mitigation ownership.
- BLUE.NULL Warden — stewardship and independent bounded retest.
- Aegis Overwatch — reward-proposal approval after the repair loop closes; never settlement.

No one lane can discover, verify, approve, and settle its own reward.

## Memory packet

Hapa Red Team emits the existing Avatar journal-maintenance grammar: `journal_entry`, `state_patch`, `relationship_updates`, `memory_ledger_append`, and `next_turn_context_capsule`.

Every local packet includes sanitized summary and hash, visibility, confidence, status, promotion/outbox state, and a `references` object with the available run, finding, evidence-hash, and Scope Grant IDs. It also identifies local residency and deliberately omits raw evidence. Scope hashes, XP-event links, signer status, plural finding sets, and correction/tombstone events remain future schema extensions; the MVP does not claim them.

Second Brain currently has no public memory writer API. The app therefore owns a durable sanitized memory outbox and must not write Second Brain SQLite directly.
