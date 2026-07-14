from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from hapa_red_team.learning import OwnerReceiptError, RewardTrustCenter
from hapa_red_team.service import RedTeamService
from hapa_red_team.storage import EventStore
from hapa_red_team.util import content_hash


UTC = timezone.utc
NOW = datetime(2026, 7, 12, 12, 0, tzinfo=UTC)


def verified_actor(principal_id: str, avatar_id: str) -> dict:
    return {
        "schema": "hapa.red-team.actor-attribution.v1",
        "principal_id": principal_id,
        "principal_verified": True,
        "native_owner_verified": True,
        "avatar_id": avatar_id,
        "receipt_id": f"actor-receipt-{principal_id}",
        "verification_mode": "native-owner-test-proof",
    }


class AvatarLearningAndRewardTrustTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.service = RedTeamService(
            self.root,
            allow_legacy_loopback_scopes=True,
            allow_training_actor_compatibility=True,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def closed_training_finding(self) -> tuple[dict, dict]:
        self.service.bootstrap()
        run = self.service.run_card("card-auth-guard-v1", "target-training-range")
        finding_id = run["finding_ids"][0]
        self.service.verify_finding(finding_id)
        self.service.resolve_finding(finding_id, "Applied bounded repair.")
        self.service.retest_finding(finding_id)
        proposal = self.service.propose_reward(finding_id)
        return self.service.finding(finding_id), proposal

    def test_xp_events_explain_formula_principal_zero_and_reversal(self) -> None:
        finding, _proposal = self.closed_training_finding()
        events = self.service.xp_events()
        self.assertGreaterEqual(len(events), 4)
        required = {
            "action", "category", "formula", "policy_version", "source",
            "verified_principal", "receipt_details", "zero_award_reason",
            "reversal", "effective_delta",
        }
        self.assertTrue(all(required <= set(item) for item in events))
        self.assertTrue(all(item["formula"]["result"] == item["amount"] for item in events))
        self.assertTrue(self.service.xp_reconciliation()["balanced"])

        zero = self.service.experience_ledger.record_zero(
            avatar_id="avatar-vigil",
            action="finding.duplicate_observed",
            category="recon",
            finding_id=finding["id"],
            run_id=finding["run_id"],
            zero_award_reason="stable fingerprint already earned credit in this campaign",
            actor_attribution=finding["actor_attribution"],
            idempotency_key=f"zero-duplicate:{finding['id']}",
            now=NOW,
        )
        self.assertEqual(0, zero["effective_delta"])
        self.assertIn("already earned", zero["zero_award_reason"])

        target = next(item for item in self.service.xp_events() if item["amount"] > 0)
        before = self.service.xp_reconciliation()["ledger_total"]
        reversal = self.service.experience_ledger.reverse(
            target["event_id"],
            reason="verification was overturned by an append-only correction",
            actor_attribution=verified_actor(
                "principal-xp-auditor", "avatar-approver"
            ),
            receipt_id=f"reverse-{target['event_id']}",
            now=NOW,
        )
        after = self.service.xp_reconciliation()
        self.assertEqual(-target["amount"], reversal["reversed_delta"])
        self.assertEqual(before - target["amount"], after["ledger_total"])
        self.assertTrue(after["balanced"])
        projected = next(
            item for item in self.service.xp_events() if item["event_id"] == target["event_id"]
        )
        self.assertEqual("reversed", projected["status"])
        self.assertIsNotNone(projected["reversal"])

    def test_memory_preview_correction_and_owner_promotion_are_truthful(self) -> None:
        self.closed_training_finding()
        memory = self.service.memories()[0]
        preview = self.service.memory_trust.preview(memory["memory_id"])
        self.assertTrue(preview["sanitizer"]["passed"])
        self.assertEqual("private", preview["visibility"])
        self.assertEqual("not_promoted", preview["lifecycle"]["promoted"]["state"])
        self.assertTrue(preview["correction_path"]["append_only"])
        self.assertIn("context_update", preview)
        self.assertIn("relationship_updates", preview)

        correction = self.service.memory_trust.correct(
            memory["memory_id"],
            corrected_summary="Corrected sanitized security lesson.",
            reason="clarified the outcome without changing source evidence",
            actor_attribution=verified_actor(
                "principal-memory-editor", memory["avatar_id"]
            ),
            receipt_id="memory-correction-one",
            now=NOW,
        )
        corrected = self.service.memory_trust.preview(memory["memory_id"])
        self.assertEqual(correction["corrected_summary"], corrected["summary"])
        self.assertEqual(1, len(corrected["correction_path"]["corrections"]))

        owner_receipt = {
            "schema": "hapa.second-brain.memory-receipt.v1",
            "receipt_id": "second-brain-receipt-one",
            "owner": "second-brain",
            "memory_id": memory["memory_id"],
            "summary_hash": corrected["summary_hash"],
            "visibility": corrected["visibility"],
            "ledger_position": 42,
            "promoted_at": NOW.isoformat(),
        }
        with self.assertRaises(OwnerReceiptError):
            self.service.memory_trust.record_promotion_receipt(
                memory["memory_id"], owner_receipt, signature_verified=False
            )
        self.service.memory_trust.record_promotion_receipt(
            memory["memory_id"], owner_receipt, signature_verified=True
        )
        promoted = self.service.memory_trust.preview(memory["memory_id"])
        self.assertEqual("promoted", promoted["lifecycle"]["promoted"]["state"])
        self.assertEqual("second-brain-receipt-one", promoted["owner_receipt_id"])

    def test_training_reward_dossier_never_claims_funding_or_payment(self) -> None:
        finding, proposal = self.closed_training_finding()
        self.service.approve_reward(proposal["id"])
        dossier = self.service.reward_dossiers()[0]
        self.assertFalse(dossier["eligible_for_funding"])
        self.assertFalse(dossier["paid"])
        self.assertEqual("unavailable", dossier["payment_state"])
        gates = {item["gate"]: item for item in dossier["eligibility_gates"]}
        self.assertFalse(gates["native_actor_chain"]["passed"])
        self.assertFalse(gates["bank_mutation_capability"]["passed"])
        self.assertFalse(gates["bank_receipt"]["passed"])
        self.assertIn("amount_calculation", dossier)
        self.assertIn("anti_abuse", dossier)
        self.assertEqual(proposal["id"], dossier["proposal_id"])
        self.assertEqual(finding["severity"], dossier["amount_calculation"]["severity"])

    def test_similarity_campaign_caps_and_severity_justification_block_farming(self) -> None:
        finding, proposal = self.closed_training_finding()
        trust = RewardTrustCenter(
            self.service.store,
            campaign_count_cap=1,
            campaign_amount_minor_cap=proposal["amount_minor"],
        )
        trust.record_similarity(
            finding_id=finding["id"],
            fingerprint=finding["fingerprint"],
            source_node_id="hapa-red-team-node",
            compared_node_id="peer-red-team-node",
            similarity=0.98,
            source_receipt_id="similarity-receipt-one",
            now=NOW,
        )
        duplicate = {
            **proposal,
            "id": "reward-duplicate",
            "proposal_id": "reward-duplicate",
            "finding_id": "finding-duplicate",
        }
        duplicate_finding = {
            **finding,
            "id": "finding-duplicate",
        }
        changed_severity = "critical" if finding["severity"] != "critical" else "high"
        inflated = {**finding, "severity": changed_severity}
        dossier = trust.dossier(
            proposal,
            inflated,
            proposals=[proposal, duplicate],
            findings_by_id={
                finding["id"]: finding,
                duplicate_finding["id"]: duplicate_finding,
            },
            bank_capability={},
            now=NOW,
        )
        gates = {item["gate"]: item["passed"] for item in dossier["eligibility_gates"]}
        self.assertFalse(gates["campaign_cap"])
        self.assertFalse(gates["cross_node_similarity"])
        self.assertFalse(gates["severity_justification"])

        trust.record_severity_justification(
            finding_id=finding["id"],
            prior_severity=finding["severity"],
            current_severity=changed_severity,
            justification="independent impact evidence justified the change",
            actor_attribution=verified_actor("principal-severity-reviewer", "avatar-vera"),
            receipt_id="severity-review-one",
            now=NOW,
        )
        justified = trust.dossier(
            proposal,
            inflated,
            proposals=[proposal],
            findings_by_id={finding["id"]: inflated},
            bank_capability={},
            now=NOW,
        )
        justified_gates = {
            item["gate"]: item["passed"] for item in justified["eligibility_gates"]
        }
        self.assertTrue(justified_gates["severity_justification"])

    def test_paid_requires_two_people_and_exact_immutable_bank_receipt(self) -> None:
        store = EventStore(self.root / "bank-proof")
        trust = RewardTrustCenter(store)
        actors = {
            role: verified_actor(f"principal-{role}", f"avatar-{role}")
            for role in ("discoverer", "verifier", "resolver", "retester")
        }
        finding = {
            "id": "finding-bank-proof",
            "target_id": "target-local-proof",
            "card_id": "card-proof",
            "severity": "high",
            "status": "resolved",
            "regressions": [],
            "regression_epoch": 0,
        }
        store.append("finding", finding["id"], "finding.created", finding)
        proposal = {
            "id": "reward-bank-proof",
            "proposal_id": "reward-bank-proof",
            "finding_id": finding["id"],
            "beneficiary_avatar_id": "avatar-discoverer",
            "amount_minor": 10_000,
            "currency": "HAPA",
            "actor_chain": actors,
            "state": "approved",
            "status": "approved",
            "policy_version": "hapa.red-team.reward-policy.v2",
            "source_node_id": "hapa-red-team-node",
        }
        trust.record_approval(
            proposal,
            actor_attribution=verified_actor("principal-approver-one", "avatar-approver-one"),
            approval_receipt_id="approval-one",
            now=NOW,
        )
        one_approval = trust.dossier(
            proposal,
            finding,
            proposals=[proposal],
            findings_by_id={finding["id"]: finding},
            bank_capability={},
            now=NOW,
        )
        self.assertEqual(2, one_approval["approval_threshold"]["required"])
        self.assertFalse(one_approval["approval_threshold"]["met"])
        trust.record_approval(
            proposal,
            actor_attribution=verified_actor("principal-approver-two", "avatar-approver-two"),
            approval_receipt_id="approval-two",
            now=NOW,
        )

        capability = {
            "owner": "hapa-bank",
            "mutation_contract_reviewed": True,
            "supported_operations": ["settlement.append"],
            "receipt_schema": "hapa.bank.settlement-receipt.v1",
        }
        stable = {
            "schema": "hapa.bank.settlement-receipt.v1",
            "owner": "hapa-bank",
            "receipt_id": "bank-receipt-one",
            "proposal_id": proposal["proposal_id"],
            "proposal_hash": trust.proposal_hash(proposal),
            "beneficiary_avatar_id": proposal["beneficiary_avatar_id"],
            "amount_minor": proposal["amount_minor"],
            "currency": proposal["currency"],
            "ledger_position": 17,
            "settled_at": NOW.isoformat(),
        }
        receipt = {
            **stable,
            "immutable_hash": content_hash(stable),
            "signature": "owner-signature-proof",
        }
        tampered = {**receipt, "amount_minor": receipt["amount_minor"] + 1}
        with self.assertRaises(OwnerReceiptError):
            trust.record_bank_receipt(
                proposal,
                tampered,
                bank_capability=capability,
                verify_signature=lambda _receipt: True,
            )
        trust.record_bank_receipt(
            proposal,
            receipt,
            bank_capability=capability,
            verify_signature=lambda _receipt: True,
        )
        paid = trust.dossier(
            proposal,
            finding,
            proposals=[proposal],
            findings_by_id={finding["id"]: finding},
            bank_capability=capability,
            now=NOW,
        )
        self.assertTrue(paid["approval_threshold"]["met"])
        self.assertTrue(paid["paid"])
        self.assertEqual("paid", paid["payment_state"])
        self.assertTrue(paid["settlement_receipt"]["signature_verified"])
        self.assertEqual(17, paid["settlement_receipt"]["ledger_position"])


if __name__ == "__main__":
    unittest.main()
