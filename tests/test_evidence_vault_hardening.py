from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hapa_red_team.evidence_vault import (
    EvidenceError,
    EvidenceIntegrityError,
    EvidenceVault,
    HapaCryptoDataKeyCipher,
    LocalEtMCompatibilityCipher,
    sign_evidence_hold_action,
    verify_proof_bundle,
)
from hapa_red_team.identity import LocalHMACSigner, Principal, TrustRegistry
from hapa_red_team.util import utc_now


class _NativeOwnerTestCipher(HapaCryptoDataKeyCipher):
    def __init__(self) -> None:
        self._key_handle = "hapa-data-key:" + ("a" * 32)
        self._local = LocalEtMCompatibilityCipher.generate("local-evidence-key:native-test")
        self.run_id = "run-evidence-001"
        self.principal_id = "evidence-custodian-001"
        self.scope_grant_id = "grant-evidence-001"
        self.classification = "restricted"
        self.artifact_id = "artifact-evidence-001"
        self.destroy_calls = 0

    def encrypt(self, plaintext: bytes, *, content_sha256: str):
        return self._local.encrypt(plaintext, content_sha256=content_sha256)

    def decrypt(self, envelope, *, content_sha256: str):
        return self._local.decrypt(envelope, content_sha256=content_sha256)

    def destroy(self, *, reason: str):
        self.destroy_calls += 1
        return {
            "handle": self.key_handle,
            "status": "destroyed",
            "material_destroyed": True,
            "destroyed_at": utc_now(),
            "custody": "hapa-keys-node",
        }


class EvidenceVaultHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.signer = LocalHMACSigner.generate("key-evidence-custodian-001")
        self.principal = Principal(
            principal_id="evidence-custodian-001",
            kind="human",
            roles=("evidence_custodian",),
            key_ids=(self.signer.key_id,),
        )
        self.registry = TrustRegistry()
        self.registry.register(self.principal, [self.signer])

    def tearDown(self) -> None:
        self.temp.cleanup()

    @staticmethod
    def _provenance() -> dict:
        return {
            "schema": "hapa.red-team.evidence-provenance.v1",
            "artifact_id": "artifact-evidence-001",
            "principal_id": "evidence-custodian-001",
            "scope_grant_id": "grant-evidence-001",
            "policy_digest": "sha256:" + ("1" * 64),
            "card_digest": "sha256:" + ("2" * 64),
            "worker_digest": "sha256:" + ("3" * 64),
            "target_id": "target-training-range",
            "run_id": "run-evidence-001",
            "result_digest": "sha256:" + ("4" * 64),
            "sanitizer_version": "sanitizer-v1",
            "started_at": "2026-07-12T20:00:00Z",
            "completed_at": "2026-07-12T20:00:01Z",
        }

    def _signed_vault(self) -> EvidenceVault:
        return EvidenceVault(
            self.root / "signed-vault",
            cipher=LocalEtMCompatibilityCipher.generate("local-evidence-key:signed-test"),
            trust_registry=self.registry,
        )

    def test_signed_manifest_binds_full_provenance_and_tamper_fails(self) -> None:
        vault = self._signed_vault()
        record = vault.put(
            b"bounded private artifact",
            provenance=self._provenance(),
            manifest_signer=self.signer,
            actor_principal_id=self.principal.principal_id,
            sanitized_summary="Bounded private artifact recorded.",
        )
        manifest = vault.manifest(record.content_id)
        self.assertIsNotNone(manifest["manifest_signature"])
        self.assertEqual("sha256:" + ("2" * 64), manifest["provenance"]["card_digest"])
        self.assertEqual("sha256:" + ("3" * 64), manifest["provenance"]["worker_digest"])
        path = vault.manifests_root / f"{record.content_id.split(':', 1)[1]}.json"
        changed = json.loads(path.read_text())
        changed["provenance"]["target_id"] = "target-substituted"
        path.write_text(json.dumps(changed, sort_keys=True, separators=(",", ":")))
        with self.assertRaises(EvidenceIntegrityError):
            vault.manifest(record.content_id)

    def test_signed_legal_hold_blocks_delete_until_signed_release(self) -> None:
        vault = self._signed_vault()
        record = vault.put(
            b"held evidence",
            provenance=self._provenance(),
            manifest_signer=self.signer,
            actor_principal_id=self.principal.principal_id,
        )
        hold = sign_evidence_hold_action(
            content_id=record.content_id,
            enabled=True,
            reason="active incident and legal review",
            principal_id=self.principal.principal_id,
            signer=self.signer,
        )
        receipt = vault.set_legal_hold(
            record.content_id,
            enabled=True,
            actor_principal_id=self.principal.principal_id,
            reason="active incident and legal review",
            signed_action=hold,
        )
        self.assertTrue(receipt["legal_hold"])
        self.assertTrue(vault.hold_status(record.content_id)["legal_hold"])
        with self.assertRaises(EvidenceError):
            vault.delete(
                record.content_id,
                reason="retention elapsed",
                actor_principal_id=self.principal.principal_id,
            )
        release = sign_evidence_hold_action(
            content_id=record.content_id,
            enabled=False,
            reason="legal review released",
            principal_id=self.principal.principal_id,
            signer=self.signer,
        )
        vault.set_legal_hold(
            record.content_id,
            enabled=False,
            actor_principal_id=self.principal.principal_id,
            reason="legal review released",
            signed_action=release,
        )
        tombstone = vault.delete(
            record.content_id,
            reason="retention elapsed",
            actor_principal_id=self.principal.principal_id,
        )
        self.assertFalse(tombstone["crypto_erasure_claimed"])

    def test_classification_and_dlp_block_sensitive_export(self) -> None:
        vault = EvidenceVault(
            self.root / "classification-vault",
            cipher=LocalEtMCompatibilityCipher.generate("local-evidence-key:classification"),
        )
        sensitive = vault.put(b"Authorization: Bearer placeholder and user@example.com")
        manifest = vault.manifest(sensitive.content_id)
        self.assertEqual(["credentials", "pii"], manifest["blocked_export_categories"])
        with self.assertRaises(EvidenceError):
            vault.export_sanitized_record(
                sensitive.content_id,
                sanitized_summary="Only a bounded summary.",
                destination="hapa-card-plane",
                actor_principal_id="operator-evidence",
            )
        clean = vault.put(b"status=200; content omitted")
        exported = vault.export_sanitized_record(
            clean.content_id,
            sanitized_summary="A local response omitted a recommended header.",
            destination="hapa-card-plane",
            actor_principal_id="operator-evidence",
        )
        self.assertFalse(exported["raw_evidence_included"])
        self.assertNotIn("status=200", json.dumps(exported))

    def test_native_owner_receipt_is_required_for_crypto_erasure_claim(self) -> None:
        cipher = _NativeOwnerTestCipher()
        vault = EvidenceVault(self.root / "native-vault", cipher=cipher)
        record = vault.put(b"one encrypted run evidence bundle")
        tombstone = vault.delete(
            record.content_id,
            reason="retention elapsed",
            actor_principal_id="evidence-custodian-001",
        )
        self.assertEqual(1, cipher.destroy_calls)
        self.assertTrue(tombstone["crypto_erasure_claimed"])
        self.assertTrue(tombstone["key_destruction_receipt"]["material_destroyed"])
        self.assertEqual("deleted", tombstone["state"])

        replay = vault.delete(
            record.content_id,
            reason="retention elapsed",
            actor_principal_id="evidence-custodian-001",
        )
        self.assertEqual(tombstone, replay)
        self.assertEqual(1, cipher.destroy_calls)

    def test_pending_tombstone_recovers_after_manifest_removal(self) -> None:
        cipher = _NativeOwnerTestCipher()
        vault = EvidenceVault(self.root / "crash-vault", cipher=cipher)
        record = vault.put(b"evidence deletion crash recovery")
        completed = vault.delete(
            record.content_id,
            reason="retention elapsed",
            actor_principal_id="evidence-custodian-001",
        )
        digest = record.content_id.split(":", 1)[1]
        path = vault.tombstones_root / f"{digest}.json"
        interrupted = {**completed, "state": "destroy_pending", "deleted_at": None}
        path.write_text(json.dumps(interrupted, sort_keys=True, separators=(",", ":")))

        recovered = vault.delete(
            record.content_id,
            reason="retention elapsed",
            actor_principal_id="evidence-custodian-001",
        )
        self.assertEqual("deleted", recovered["state"])
        self.assertTrue(recovered["crypto_erasure_claimed"])
        self.assertEqual(1, cipher.destroy_calls)

    def test_external_checkpoint_binds_ledger_head_and_offline_proof(self) -> None:
        vault = self._signed_vault()
        record = vault.put(
            b"anchored evidence",
            provenance=self._provenance(),
            manifest_signer=self.signer,
            actor_principal_id=self.principal.principal_id,
        )
        checkpoint, _path = vault.create_checkpoint(
            signer=self.signer,
            signer_principal_id=self.principal.principal_id,
            external_anchor_root=self.root / "external-anchor",
            ledger_anchor={
                "schema": "hapa.red-team.ledger-anchor.v1",
                "event_count": 42,
                "chain_head_sha256": "5" * 64,
                "observed_at": "2026-07-12T20:00:02Z",
            },
        )
        proof = vault.build_proof_bundle(record.content_id, checkpoint)
        self.assertTrue(verify_proof_bundle(proof, registry=self.registry))
        self.assertEqual(
            "5" * 64,
            proof["checkpoint"]["checkpoint"]["ledger_anchor"]["chain_head_sha256"],
        )
        changed = json.loads(json.dumps(proof))
        changed["checkpoint"]["checkpoint"]["ledger_anchor"]["chain_head_sha256"] = "6" * 64
        with self.assertRaises(Exception):
            verify_proof_bundle(changed, registry=self.registry)

    def test_access_log_is_append_only_and_contains_no_raw_evidence(self) -> None:
        vault = EvidenceVault(
            self.root / "access-vault",
            cipher=LocalEtMCompatibilityCipher.generate("local-evidence-key:access"),
        )
        raw = b"raw-evidence-that-must-not-enter-access-log"
        record = vault.put(raw, actor_principal_id="operator-evidence")
        self.assertEqual(
            raw,
            vault.get(
                record.content_id,
                actor_principal_id="operator-evidence",
                reason="verification review",
            ),
        )
        lines = vault.access_log_path.read_text().splitlines()
        self.assertGreaterEqual(len(lines), 2)
        self.assertNotIn(raw.decode(), vault.access_log_path.read_text())
        self.assertEqual(0o600, vault.access_log_path.stat().st_mode & 0o777)


if __name__ == "__main__":
    unittest.main()
