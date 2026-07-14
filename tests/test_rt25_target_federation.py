from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hapa_red_team.identity import (
    LocalHMACSigner,
    Principal,
    TrustRegistry,
    canonical_bytes,
    sha256_hex,
)
from hapa_red_team.target_federation import (
    FIXED_ACTION,
    STAGES,
    SignedFederationDocument,
    TargetAuthorityBundle,
    TargetFederationAuthentication,
    TargetFederationDomain,
    TargetFederationError,
    TargetFederationGateClosed,
    TargetFederationReplay,
    TargetFederationStore,
    TargetLocalAuthoritySnapshot,
    TransportAttestation,
    build_canary_offer,
    build_encrypted_evidence_reference,
    build_enrollment_acceptance,
    build_enrollment_proposal,
    build_federation_control,
    build_target_capability,
    build_target_delegation,
    build_target_scope,
    sign_federation_document,
    verify_target_receipt,
)


UTC = timezone.utc
BASE = datetime(2026, 7, 12, 18, 0, tzinfo=UTC)
TARGET_NODE = "hapa-target-node"
PEER_NODE = "hapa-red-team-node"
TARGET_PRINCIPAL = "target-federation-owner"
PEER_PRINCIPAL = "red-team-federation-peer"
CARD_ID = "card-continuous-safe-canary"
RESOURCE_ID = "target-local-security-surface"


def moment(seconds: int = 0) -> datetime:
    return BASE + timedelta(seconds=seconds)


def nonce(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()[:32]


def digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def artifact_digest(value: SignedFederationDocument) -> str:
    return sha256_hex(canonical_bytes(value.to_dict()))


class NativeOwnerTestSigner:
    """Protocol fixture only; production uses the opaque Hapa owner bridge."""

    algorithm = "ed25519"
    assurance = "hapa-crypto-asymmetric-native-owner"

    def __init__(self, key_id: str, secret: bytes):
        self._key_id = key_id
        self._secret = secret

    @property
    def key_id(self) -> str:
        return self._key_id

    def sign_bytes(self, value: bytes) -> bytes:
        return hmac.new(self._secret, value, hashlib.sha256).digest() * 2

    def verify_bytes(self, value: bytes, signature: bytes) -> bool:
        return hmac.compare_digest(self.sign_bytes(value), signature)


class LocalGate:
    def __init__(self) -> None:
        self.protocol_enabled = True
        self.execution_enabled = True
        self.continuous_safe_enabled = True
        self.queue_ready = True
        self.budget_ready = True
        self.sandbox_ready = True
        self.prevention_clear = True
        self.maintenance_open = True
        self.kill_clear = True
        self.clock_healthy = True
        self.partition_state = "online"
        self.max_stage = "continuous_safe_canary"
        self.approve_continuous = True

    def __call__(self, request):
        approved = request.stage == "continuous_safe_canary" and self.approve_continuous
        return TargetLocalAuthoritySnapshot(
            local_node_id=request.local_node_id,
            offer_id=request.offer_id,
            enrollment_id=request.enrollment_id,
            capability_id=request.capability_id,
            scope_id=request.scope_id,
            delegation_id=request.delegation_id,
            target_resource_id=request.target_resource_id,
            card_id=request.card_id,
            policy_sha256=digest("target-local-policy"),
            max_stage=self.max_stage,
            protocol_enabled=self.protocol_enabled,
            execution_enabled=self.execution_enabled,
            continuous_safe_enabled=self.continuous_safe_enabled,
            queue_ready=self.queue_ready,
            budget_ready=self.budget_ready,
            sandbox_ready=self.sandbox_ready,
            prevention_clear=self.prevention_clear,
            maintenance_open=self.maintenance_open,
            kill_clear=self.kill_clear,
            clock_healthy=self.clock_healthy,
            partition_state=self.partition_state,
            approved_offer_sha256=request.offer_sha256 if approved else None,
            approval_receipt_sha256=digest("exact-human-approval") if approved else None,
            expires_at=(BASE + timedelta(hours=2)).isoformat(),
        )


class TargetFederationDomainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.target_signer = NativeOwnerTestSigner(
            "hapa-key:" + "1" * 32, b"target-native-owner-test-key"
        )
        self.peer_signer = NativeOwnerTestSigner(
            "hapa-key:" + "2" * 32, b"peer-native-owner-test-key"
        )
        self.rotated_peer_signer = NativeOwnerTestSigner(
            "hapa-key:" + "3" * 32, b"peer-rotated-owner-test-key"
        )
        self.registry = TrustRegistry()
        self.target_principal = Principal(
            principal_id=TARGET_PRINCIPAL,
            kind="node",
            roles=("scope_admin", "node_peer"),
            key_ids=(self.target_signer.key_id,),
            metadata={"node_id": TARGET_NODE},
        )
        self.peer_principal = Principal(
            principal_id=PEER_PRINCIPAL,
            kind="node",
            roles=("node_peer",),
            key_ids=(self.peer_signer.key_id, self.rotated_peer_signer.key_id),
            metadata={"node_id": PEER_NODE},
        )
        self.registry.register(self.target_principal, [self.target_signer])
        self.registry.register(
            self.peer_principal, [self.peer_signer, self.rotated_peer_signer]
        )
        self.gate = LocalGate()
        self.store = TargetFederationStore(self.root / "target-federation.sqlite3")
        self.domain = TargetFederationDomain(
            local_node_id=TARGET_NODE,
            receipt_principal_id=TARGET_PRINCIPAL,
            signer=self.target_signer,
            registry=self.registry,
            store=self.store,
            authority_provider=self.gate,
        )
        self.spki = digest("peer-mtls-spki")
        self.enrollment_id = "enrollment-red-team-v1"
        self.proposal = self._enroll(
            enrollment_id=self.enrollment_id,
            signer=self.peer_signer,
            key_ids=[self.peer_signer.key_id],
            spki=self.spki,
            epoch=1,
            previous=None,
        )
        self.bundle = self._bundle(self.enrollment_id, "delegation-canary-v1")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _enroll(
        self,
        *,
        enrollment_id: str,
        signer: NativeOwnerTestSigner,
        key_ids: list[str],
        spki: str,
        epoch: int,
        previous: str | None,
    ) -> SignedFederationDocument:
        issued = moment(epoch)
        proposal = sign_federation_document(
            build_enrollment_proposal(
                enrollment_id=enrollment_id,
                local_node_id=TARGET_NODE,
                local_authorizer_principal_id=TARGET_PRINCIPAL,
                peer_node_id=PEER_NODE,
                peer_principal_id=PEER_PRINCIPAL,
                peer_key_ids=key_ids,
                peer_transport_spki_sha256=spki,
                rotation_epoch=epoch,
                previous_enrollment_sha256=previous,
                issued_at=issued,
                not_before=issued,
                expires_at=issued + timedelta(days=1),
                nonce=nonce(f"proposal-{enrollment_id}"),
            ),
            signer=self.target_signer,
            signed_at=issued,
        )
        acceptance = sign_federation_document(
            build_enrollment_acceptance(
                acceptance_id=f"acceptance-{enrollment_id}",
                enrollment_id=enrollment_id,
                enrollment_proposal_sha256=artifact_digest(proposal),
                issuer_node_id=PEER_NODE,
                issuer_principal_id=PEER_PRINCIPAL,
                target_node_id=TARGET_NODE,
                peer_key_ids=key_ids,
                peer_transport_spki_sha256=spki,
                issued_at=issued,
                not_before=issued,
                expires_at=issued + timedelta(days=1),
                nonce=nonce(f"acceptance-{enrollment_id}"),
            ),
            signer=signer,
            signed_at=issued,
        )
        receipt = self.domain.enroll_peer(proposal, acceptance, now=issued)
        self.assertEqual(
            TARGET_PRINCIPAL,
            verify_target_receipt(
                receipt,
                registry=self.registry,
                expected_target_node_id=TARGET_NODE,
                now=issued,
            ).principal_id,
        )
        return proposal

    def _bundle(
        self, enrollment_id: str, delegation_id: str
    ) -> TargetAuthorityBundle:
        issued = moment(5)
        capability = sign_federation_document(
            build_target_capability(
                capability_id="capability-sentinel-canary-v1",
                target_node_id=TARGET_NODE,
                authorizer_principal_id=TARGET_PRINCIPAL,
                card_id=CARD_ID,
                card_sha256=digest("continuous-safe-card"),
                worker_artifact_sha256=digest("reviewed-worker-artifact"),
                sandbox_profile_sha256=digest("deny-by-default-sandbox"),
                allowed_stages=STAGES,
                issued_at=issued,
                not_before=issued,
                expires_at=issued + timedelta(hours=2),
                nonce=nonce(f"capability-{delegation_id}"),
            ),
            signer=self.target_signer,
            signed_at=issued,
        )
        scope = sign_federation_document(
            build_target_scope(
                scope_id=f"scope-{delegation_id}",
                target_node_id=TARGET_NODE,
                authorizer_principal_id=TARGET_PRINCIPAL,
                target_resource_id=RESOURCE_ID,
                card_id=CARD_ID,
                card_sha256=digest("continuous-safe-card"),
                maximum_stage="continuous_safe_canary",
                time_ms=1500,
                exclusions=["commands", "credentials", "raw evidence", "public targets"],
                policy_version="target-policy.v1",
                maintenance_policy_id="maintenance-window.v1",
                issued_at=issued,
                not_before=issued,
                expires_at=issued + timedelta(hours=2),
                nonce=nonce(f"scope-{delegation_id}"),
            ),
            signer=self.target_signer,
            signed_at=issued,
        )
        delegation = sign_federation_document(
            build_target_delegation(
                delegation_id=delegation_id,
                target_node_id=TARGET_NODE,
                authorizer_principal_id=TARGET_PRINCIPAL,
                delegate_node_id=PEER_NODE,
                delegate_principal_id=PEER_PRINCIPAL,
                enrollment_id=enrollment_id,
                capability_id=capability.document["capability_id"],
                capability_sha256=artifact_digest(capability),
                scope_id=scope.document["scope_id"],
                scope_sha256=artifact_digest(scope),
                maximum_stage="continuous_safe_canary",
                issued_at=issued,
                not_before=issued,
                expires_at=issued + timedelta(hours=2),
                nonce=nonce(f"delegation-{delegation_id}"),
            ),
            signer=self.target_signer,
            signed_at=issued,
        )
        return TargetAuthorityBundle(capability, scope, delegation)

    def _transport(
        self,
        when: datetime,
        *,
        signer: NativeOwnerTestSigner | None = None,
        spki: str | None = None,
    ) -> TransportAttestation:
        signer = signer or self.peer_signer
        return TransportAttestation(
            local_node_id=TARGET_NODE,
            peer_node_id=PEER_NODE,
            peer_principal_id=PEER_PRINCIPAL,
            peer_key_id=signer.key_id,
            peer_transport_spki_sha256=spki or self.spki,
            channel_binding_sha256=digest(f"channel-{when.isoformat()}"),
            authenticated_at=when.isoformat(),
            expires_at=(when + timedelta(seconds=30)).isoformat(),
        )

    def _offer(
        self,
        stage: str,
        sequence: int,
        *,
        bundle: TargetAuthorityBundle | None = None,
        enrollment_id: str | None = None,
        signer: NativeOwnerTestSigner | None = None,
        offer_id: str | None = None,
        offer_nonce: str | None = None,
        issued: datetime | None = None,
    ) -> SignedFederationDocument:
        bundle = bundle or self.bundle
        signer = signer or self.peer_signer
        issued = issued or moment(10 + sequence * 10)
        scope = bundle.scope.document
        capability = bundle.capability.document
        delegation = bundle.delegation.document
        offer_id = offer_id or f"offer-{stage}-{sequence}"
        return sign_federation_document(
            build_canary_offer(
                offer_id=offer_id,
                issuer_node_id=PEER_NODE,
                issuer_principal_id=PEER_PRINCIPAL,
                target_node_id=TARGET_NODE,
                enrollment_id=enrollment_id or self.enrollment_id,
                delegation_id=delegation["delegation_id"],
                delegation_sha256=artifact_digest(bundle.delegation),
                capability_id=capability["capability_id"],
                capability_sha256=artifact_digest(bundle.capability),
                scope_id=scope["scope_id"],
                scope_sha256=artifact_digest(bundle.scope),
                target_resource_id=RESOURCE_ID,
                card_id=CARD_ID,
                card_sha256=digest("continuous-safe-card"),
                stage=stage,
                sequence=sequence,
                time_ms=1000,
                issued_at=issued,
                not_before=issued,
                expires_at=issued + timedelta(seconds=120),
                nonce=offer_nonce or nonce(f"offer-{stage}-{sequence}"),
            ),
            signer=signer,
            signed_at=issued,
        )

    def _admit(
        self,
        stage: str,
        sequence: int,
        *,
        bundle: TargetAuthorityBundle | None = None,
        enrollment_id: str | None = None,
        signer: NativeOwnerTestSigner | None = None,
    ):
        offer = self._offer(
            stage,
            sequence,
            bundle=bundle,
            enrollment_id=enrollment_id,
            signer=signer,
        )
        when = moment(10 + sequence * 10)
        return offer, self.domain.admit_offer(
            bundle or self.bundle,
            offer,
            transport=self._transport(when, signer=signer),
            now=when,
        )

    def _through_dry_run(self) -> None:
        _, heartbeat = self._admit("heartbeat", 1)
        _, dry_run = self._admit("dry_run", 2)
        self.assertFalse(heartbeat.work_pending)
        self.assertFalse(dry_run.work_pending)

    def _through_training(self, *, finding: bool = False):
        self._through_dry_run()
        offer, admitted = self._admit("training_observation", 3)
        self.assertTrue(admitted.work_pending)
        claim = self.domain.claim_work(
            offer.document["offer_id"], worker_claim_id="target-queue-claim-001", now=moment(41)
        )
        refs = ()
        outcome = "passed"
        if finding:
            outcome = "finding"
            refs = (
                build_encrypted_evidence_reference(
                    reference_id="evidence-ref-training-001",
                    owner_node_id=TARGET_NODE,
                    vault_id="target-private-vault",
                    content_id="sha256:" + digest("private-evidence-content"),
                    manifest_sha256=digest("evidence-manifest"),
                    ciphertext_sha256=digest("encrypted-object"),
                    checkpoint_sha256=digest("external-checkpoint"),
                    key_handle="hapa-key:" + "e" * 32,
                    retention_expires_at=BASE + timedelta(days=30),
                ),
            )
        completion = self.domain.complete_work(
            claim.work["work_id"],
            outcome=outcome,
            executor_receipt_sha256=digest("local-executor-training-receipt"),
            evidence_references=refs,
            now=moment(42),
        )
        return offer, claim, completion

    def _control(
        self,
        *,
        action: str,
        subject_id: str,
        signer: NativeOwnerTestSigner,
        issuer_node_id: str,
        issuer_principal_id: str,
        sequence: int,
    ) -> SignedFederationDocument:
        when = moment(100 + sequence)
        return sign_federation_document(
            build_federation_control(
                control_id=f"control-{action}-{sequence}",
                action=action,
                subject_id=subject_id,
                issuer_node_id=issuer_node_id,
                issuer_principal_id=issuer_principal_id,
                target_node_id=TARGET_NODE,
                reason_code=f"test.{action}",
                issued_at=when,
                not_before=when,
                expires_at=when + timedelta(seconds=120),
                nonce=nonce(f"control-{action}-{sequence}"),
            ),
            signer=signer,
            signed_at=when,
        )

    def test_mutual_enrollment_is_pinned_native_and_locally_signed(self) -> None:
        self.assertEqual("active", self.store.enrollment_status(self.enrollment_id))
        with self.assertRaises(TargetFederationAuthentication):
            sign_federation_document(
                build_federation_control(
                    control_id="control-local-hmac",
                    action="revoke_enrollment",
                    subject_id=self.enrollment_id,
                    issuer_node_id=TARGET_NODE,
                    issuer_principal_id=TARGET_PRINCIPAL,
                    target_node_id=TARGET_NODE,
                    reason_code="test.local_hmac",
                    issued_at=moment(5),
                    not_before=moment(5),
                    expires_at=moment(20),
                    nonce=nonce("local-hmac"),
                ),
                signer=LocalHMACSigner.generate("local-only-key"),
                signed_at=moment(5),
            )

        other_id = "enrollment-bad-cross-binding"
        proposal = sign_federation_document(
            build_enrollment_proposal(
                enrollment_id=other_id,
                local_node_id=TARGET_NODE,
                local_authorizer_principal_id=TARGET_PRINCIPAL,
                peer_node_id=PEER_NODE,
                peer_principal_id=PEER_PRINCIPAL,
                peer_key_ids=[self.peer_signer.key_id],
                peer_transport_spki_sha256=self.spki,
                rotation_epoch=2,
                previous_enrollment_sha256=artifact_digest(self.proposal),
                issued_at=moment(2),
                not_before=moment(2),
                expires_at=moment(2) + timedelta(days=1),
                nonce=nonce("proposal-bad-cross-binding"),
            ),
            signer=self.target_signer,
            signed_at=moment(2),
        )
        acceptance = sign_federation_document(
            build_enrollment_acceptance(
                acceptance_id="acceptance-bad-cross-binding",
                enrollment_id=other_id,
                enrollment_proposal_sha256=artifact_digest(proposal),
                issuer_node_id=PEER_NODE,
                issuer_principal_id=PEER_PRINCIPAL,
                target_node_id=TARGET_NODE,
                peer_key_ids=[self.peer_signer.key_id],
                peer_transport_spki_sha256=digest("wrong-spki"),
                issued_at=moment(2),
                not_before=moment(2),
                expires_at=moment(2) + timedelta(days=1),
                nonce=nonce("acceptance-bad-cross-binding"),
            ),
            signer=self.peer_signer,
            signed_at=moment(2),
        )
        with self.assertRaises(TargetFederationAuthentication):
            self.domain.enroll_peer(proposal, acceptance, now=moment(2))

    def test_receipt_verifier_rejects_incoherent_truth_and_human_node_impersonation(self) -> None:
        _, admitted = self._admit("heartbeat", 1)

        incoherent = dict(admitted.receipt.document)
        incoherent["target_executed"] = True
        signed_incoherent = sign_federation_document(
            incoherent,
            signer=self.target_signer,
            signed_at=moment(20),
        )
        with self.assertRaises(TargetFederationError):
            verify_target_receipt(
                signed_incoherent,
                registry=self.registry,
                expected_target_node_id=TARGET_NODE,
                now=moment(20),
            )

        human_signer = NativeOwnerTestSigner(
            "hapa-key:" + "4" * 32,
            b"human-must-not-impersonate-target-workload",
        )
        human_principal_id = "human-target-operator"
        self.registry.register(
            Principal(
                principal_id=human_principal_id,
                kind="human",
                roles=("node_peer",),
                key_ids=(human_signer.key_id,),
                metadata={"node_id": TARGET_NODE},
            ),
            [human_signer],
        )
        impersonated = dict(admitted.receipt.document)
        impersonated["target_principal_id"] = human_principal_id
        signed_impersonation = sign_federation_document(
            impersonated,
            signer=human_signer,
            signed_at=moment(20),
        )
        with self.assertRaises(TargetFederationAuthentication):
            verify_target_receipt(
                signed_impersonation,
                registry=self.registry,
                expected_target_node_id=TARGET_NODE,
                now=moment(20),
            )

    def test_full_ladder_emits_only_fixed_target_local_work_and_one_canary(self) -> None:
        _, training_claim, training_completion = self._through_training(finding=True)
        self.assertEqual(FIXED_ACTION, training_claim.work["action"])
        self.assertTrue(training_claim.work["target_owned"])
        self.assertFalse(training_claim.work["remote_command"])
        self.assertNotIn("url", training_claim.work)
        self.assertNotIn("command", training_claim.work)
        self.assertEqual(
            "reference_only",
            training_completion.document["encrypted_evidence_references"][0]["disclosure"],
        )
        offer, admitted = self._admit("continuous_safe_canary", 4)
        self.assertTrue(admitted.work_pending)
        claim = self.domain.claim_work(
            offer.document["offer_id"],
            worker_claim_id="target-queue-claim-continuous",
            now=moment(51),
        )
        completion = self.domain.complete_work(
            claim.work["work_id"],
            outcome="passed",
            executor_receipt_sha256=digest("local-executor-continuous-receipt"),
            now=moment(52),
        )
        self.assertTrue(completion.document["target_executed"])
        _, repeated = self._admit("continuous_safe_canary", 5)
        self.assertFalse(repeated.work_pending)
        self.assertEqual("denial", repeated.receipt.document["receipt_type"])
        self.assertEqual(
            "gate.continuous_safe_already_used",
            repeated.receipt.document["reason_code"],
        )

    def test_continuous_safe_failure_does_not_reopen_the_one_use_grant(self) -> None:
        self._through_training()
        offer, admitted = self._admit("continuous_safe_canary", 4)
        self.assertTrue(admitted.work_pending)
        claim = self.domain.claim_work(
            offer.document["offer_id"],
            worker_claim_id="target-queue-claim-failing-continuous",
            now=moment(51),
        )
        self.domain.complete_work(
            claim.work["work_id"],
            outcome="failed",
            executor_receipt_sha256=digest("failed-continuous-executor-receipt"),
            now=moment(52),
        )

        _, repeated = self._admit("continuous_safe_canary", 5)
        self.assertFalse(repeated.work_pending)
        self.assertEqual("denial", repeated.receipt.document["receipt_type"])
        self.assertEqual(
            "gate.continuous_safe_already_used",
            repeated.receipt.document["reason_code"],
        )

    def test_continuous_safe_cancellation_does_not_reopen_the_one_use_grant(self) -> None:
        self._through_training()
        offer, admitted = self._admit("continuous_safe_canary", 4)
        self.assertTrue(admitted.work_pending)
        control = self._control(
            action="cancel_offer",
            subject_id=offer.document["offer_id"],
            signer=self.peer_signer,
            issuer_node_id=PEER_NODE,
            issuer_principal_id=PEER_PRINCIPAL,
            sequence=3,
        )
        self.domain.apply_control(
            control,
            transport=self._transport(moment(103)),
            now=moment(103),
        )

        replacement = self._offer(
            "continuous_safe_canary",
            5,
            issued=moment(104),
        )
        repeated = self.domain.admit_offer(
            self.bundle,
            replacement,
            transport=self._transport(moment(104)),
            now=moment(104),
        )
        self.assertFalse(repeated.work_pending)
        self.assertEqual("denial", repeated.receipt.document["receipt_type"])
        self.assertEqual(
            "gate.continuous_safe_already_used",
            repeated.receipt.document["reason_code"],
        )

    def test_exact_replay_is_idempotent_but_nonce_sequence_and_tamper_fail(self) -> None:
        offer, first = self._admit("heartbeat", 1)
        retry = self.domain.admit_offer(
            self.bundle,
            offer,
            transport=self._transport(moment(20)),
            now=moment(20),
        )
        self.assertEqual("duplicate", retry.replay_state)
        self.assertEqual(first.receipt.to_dict(), retry.receipt.to_dict())
        expired_retry = self.domain.admit_offer(
            self.bundle,
            offer,
            transport=self._transport(moment(200)),
            now=moment(200),
        )
        self.assertEqual("duplicate", expired_retry.replay_state)
        self.assertEqual(first.receipt.to_dict(), expired_retry.receipt.to_dict())
        same_sequence = self._offer("dry_run", 1, issued=moment(21))
        with self.assertRaises(TargetFederationReplay):
            self.domain.admit_offer(
                self.bundle,
                same_sequence,
                transport=self._transport(moment(21)),
                now=moment(21),
            )
        tampered = dict(self._offer("dry_run", 2).document)
        tampered["target_resource_id"] = "other-target-resource"
        original = self._offer("dry_run", 2)
        with self.assertRaises(TargetFederationAuthentication):
            self.domain.admit_offer(
                self.bundle,
                SignedFederationDocument(tampered, original.signature),
                transport=self._transport(moment(30)),
                now=moment(30),
            )
        self.assertEqual(1, self.store.highest_sequence(PEER_NODE, TARGET_NODE))

    def test_downgrade_expiry_and_coordinator_command_fields_fail_before_state(self) -> None:
        valid = self._offer("heartbeat", 1)
        downgrade = dict(valid.document)
        downgrade["protocol_version"] = "0.9"
        signed_downgrade = sign_federation_document(
            downgrade, signer=self.peer_signer, signed_at=moment(20)
        )
        with self.assertRaises(TargetFederationError):
            self.domain.admit_offer(
                self.bundle,
                signed_downgrade,
                transport=self._transport(moment(20)),
                now=moment(20),
            )
        command = dict(valid.document)
        command["command"] = "run coordinator-selected tool"
        signed_command = sign_federation_document(
            command, signer=self.peer_signer, signed_at=moment(20)
        )
        with self.assertRaises(TargetFederationError):
            self.domain.admit_offer(
                self.bundle,
                signed_command,
                transport=self._transport(moment(20)),
                now=moment(20),
            )
        expired = self._offer("heartbeat", 1, issued=moment(10))
        with self.assertRaises(TargetFederationGateClosed):
            self.domain.admit_offer(
                self.bundle,
                expired,
                transport=self._transport(moment(200)),
                now=moment(200),
            )
        self.assertEqual(0, self.store.highest_sequence(PEER_NODE, TARGET_NODE))

    def test_runtime_validation_does_not_coerce_non_string_contract_fields(self) -> None:
        invalid = dict(self._offer("heartbeat", 1).document)
        invalid["offer_id"] = 123456789012345678901234
        signed = sign_federation_document(
            invalid,
            signer=self.peer_signer,
            signed_at=moment(20),
        )
        with self.assertRaises(TargetFederationError):
            self.domain.admit_offer(
                self.bundle,
                signed,
                transport=self._transport(moment(20)),
                now=moment(20),
            )
        self.assertEqual(0, self.store.highest_sequence(PEER_NODE, TARGET_NODE))

    def test_nonce_reuse_across_authority_and_offer_is_transactionally_rejected(self) -> None:
        reused = self._offer(
            "heartbeat",
            1,
            offer_nonce=self.bundle.capability.document["nonce"],
        )
        with self.assertRaises(TargetFederationReplay):
            self.domain.admit_offer(
                self.bundle,
                reused,
                transport=self._transport(moment(20)),
                now=moment(20),
            )
        self.assertEqual(0, self.store.highest_sequence(PEER_NODE, TARGET_NODE))
        _, accepted = self._admit("heartbeat", 1)
        self.assertEqual("acceptance", accepted.receipt.document["receipt_type"])

    def test_target_local_queue_budget_sandbox_prevention_and_maintenance_gate(self) -> None:
        self._through_dry_run()
        cases = (
            ("execution_enabled", False, "gate.execution_disabled"),
            ("prevention_clear", False, "gate.prevention_active"),
            ("maintenance_open", False, "gate.maintenance_closed"),
            ("queue_ready", False, "gate.queue_unavailable"),
            ("budget_ready", False, "gate.budget_unavailable"),
            ("sandbox_ready", False, "gate.sandbox_unavailable"),
        )
        sequence = 3
        for field, value, reason in cases:
            with self.subTest(gate=field):
                setattr(self.gate, field, value)
                _, result = self._admit("training_observation", sequence)
                self.assertEqual("denial", result.receipt.document["receipt_type"])
                self.assertEqual(reason, result.receipt.document["reason_code"])
                setattr(self.gate, field, True)
                sequence += 1

    def test_transport_and_partition_are_fresh_fail_closed_boundaries(self) -> None:
        offer = self._offer("heartbeat", 1)
        with self.assertRaises(TargetFederationAuthentication):
            self.domain.admit_offer(
                self.bundle,
                offer,
                transport={"authenticated": True},  # type: ignore[arg-type]
                now=moment(20),
            )
        stale = self._transport(moment(1))
        with self.assertRaises(TargetFederationAuthentication):
            self.domain.admit_offer(
                self.bundle, offer, transport=stale, now=moment(100)
            )
        self.gate.partition_state = "partitioned"
        denied = self.domain.admit_offer(
            self.bundle,
            offer,
            transport=self._transport(moment(20)),
            now=moment(20),
        )
        self.assertEqual("gate.partitioned", denied.receipt.document["reason_code"])

    def test_partition_after_claim_stops_success_but_allows_cancelled_completion(self) -> None:
        self._through_dry_run()
        offer, _ = self._admit("training_observation", 3)
        claim = self.domain.claim_work(
            offer.document["offer_id"], worker_claim_id="partitioned-worker", now=moment(41)
        )
        self.gate.partition_state = "offline"
        status = self.domain.continuation_status(claim.work["work_id"], now=moment(42))
        self.assertFalse(status.permitted)
        self.assertEqual("gate.offline", status.reason_code)
        with self.assertRaises(TargetFederationGateClosed):
            self.domain.complete_work(
                claim.work["work_id"],
                outcome="passed",
                executor_receipt_sha256=digest("partitioned-success"),
                now=moment(42),
            )
        cancelled = self.domain.complete_work(
            claim.work["work_id"],
            outcome="cancelled",
            executor_receipt_sha256=digest("partitioned-cancelled"),
            now=moment(43),
        )
        self.assertEqual("cancelled", cancelled.document["state"])

    def test_peer_cancellation_is_signed_transport_bound_and_idempotent(self) -> None:
        self._through_dry_run()
        offer, _ = self._admit("training_observation", 3)
        control = self._control(
            action="cancel_offer",
            subject_id=offer.document["offer_id"],
            signer=self.peer_signer,
            issuer_node_id=PEER_NODE,
            issuer_principal_id=PEER_PRINCIPAL,
            sequence=1,
        )
        when = moment(101)
        first = self.domain.apply_control(
            control, transport=self._transport(when), now=when
        )
        second = self.domain.apply_control(
            control, transport=self._transport(when), now=when
        )
        after_expiry = self.domain.apply_control(
            control,
            transport=self._transport(moment(300)),
            now=moment(300),
        )
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.to_dict(), after_expiry.to_dict())
        self.assertEqual(
            "cancelled", self.store.offer_status(offer.document["offer_id"])["state"]
        )
        with self.assertRaises(TargetFederationGateClosed):
            self.domain.claim_work(
                offer.document["offer_id"], worker_claim_id="cancelled-worker", now=moment(102)
            )

    def test_avatar_role_cannot_impersonate_a_target_control_authorizer(self) -> None:
        self._through_dry_run()
        offer, _ = self._admit("training_observation", 3)
        avatar_signer = NativeOwnerTestSigner(
            "hapa-key:" + "4" * 32,
            b"avatar-is-display-identity-not-authority",
        )
        avatar_principal_id = "avatar-target-operator"
        self.registry.register(
            Principal(
                principal_id=avatar_principal_id,
                kind="avatar",
                roles=("scope_admin",),
                key_ids=(avatar_signer.key_id,),
                metadata={"node_id": TARGET_NODE},
            ),
            [avatar_signer],
        )
        control = self._control(
            action="cancel_offer",
            subject_id=offer.document["offer_id"],
            signer=avatar_signer,
            issuer_node_id=TARGET_NODE,
            issuer_principal_id=avatar_principal_id,
            sequence=4,
        )
        with self.assertRaises(TargetFederationAuthentication):
            self.domain.apply_control(control, now=moment(104))
        self.assertEqual(
            "accepted",
            self.store.offer_status(offer.document["offer_id"])["state"],
        )

    def test_target_revocation_is_terminal_and_stops_running_work(self) -> None:
        self._through_dry_run()
        offer, _ = self._admit("training_observation", 3)
        claim = self.domain.claim_work(
            offer.document["offer_id"], worker_claim_id="revoked-worker", now=moment(41)
        )
        control = self._control(
            action="revoke_delegation",
            subject_id=self.bundle.delegation.document["delegation_id"],
            signer=self.target_signer,
            issuer_node_id=TARGET_NODE,
            issuer_principal_id=TARGET_PRINCIPAL,
            sequence=2,
        )
        receipt = self.domain.apply_control(control, now=moment(102))
        self.assertEqual("revoked", receipt.document["state"])
        self.assertEqual(
            "revoked",
            self.store.delegation_status(self.bundle.delegation.document["delegation_id"]),
        )
        self.assertFalse(
            self.domain.continuation_status(claim.work["work_id"], now=moment(103)).permitted
        )
        with self.assertRaises(TargetFederationGateClosed):
            self.domain.complete_work(
                claim.work["work_id"],
                outcome="finding",
                executor_receipt_sha256=digest("revoked-finding"),
                evidence_references=(
                    build_encrypted_evidence_reference(
                        reference_id="evidence-revoked-finding",
                        owner_node_id=TARGET_NODE,
                        vault_id="target-private-vault",
                        content_id="sha256:" + digest("revoked-content"),
                        manifest_sha256=digest("revoked-manifest"),
                        ciphertext_sha256=digest("revoked-ciphertext"),
                        checkpoint_sha256=digest("revoked-checkpoint"),
                        key_handle="hapa-key:" + "e" * 32,
                        retention_expires_at=BASE + timedelta(days=30),
                    ),
                ),
                now=moment(103),
            )

    def test_revoked_peer_key_fails_closed_before_target_work_claim(self) -> None:
        self._through_dry_run()
        offer, _ = self._admit("training_observation", 3)
        self.registry.revoke_key(self.peer_signer.key_id)
        with self.assertRaises(TargetFederationAuthentication):
            self.domain.claim_work(
                offer.document["offer_id"], worker_claim_id="key-revoked-worker", now=moment(41)
            )

    def test_restart_preserves_claim_and_completion_idempotence(self) -> None:
        self._through_dry_run()
        offer, _ = self._admit("training_observation", 3)
        first = self.domain.claim_work(
            offer.document["offer_id"], worker_claim_id="restart-stable-claim", now=moment(41)
        )
        restarted = TargetFederationDomain(
            local_node_id=TARGET_NODE,
            receipt_principal_id=TARGET_PRINCIPAL,
            signer=self.target_signer,
            registry=self.registry,
            store=TargetFederationStore(self.store.path),
            authority_provider=self.gate,
        )
        replay = restarted.claim_work(
            offer.document["offer_id"], worker_claim_id="restart-stable-claim", now=moment(42)
        )
        self.assertEqual("duplicate", replay.replay_state)
        self.assertEqual(first.work, replay.work)
        completion = restarted.complete_work(
            first.work["work_id"],
            outcome="passed",
            executor_receipt_sha256=digest("restart-executor-receipt"),
            now=moment(43),
        )
        duplicate = restarted.complete_work(
            first.work["work_id"],
            outcome="passed",
            executor_receipt_sha256=digest("restart-executor-receipt"),
            now=moment(80),
        )
        self.assertEqual(completion.to_dict(), duplicate.to_dict())
        with self.assertRaises(TargetFederationReplay):
            restarted.complete_work(
                first.work["work_id"],
                outcome="failed",
                executor_receipt_sha256=digest("different-receipt"),
                now=moment(81),
            )

    def test_raw_foreign_or_weak_evidence_has_no_completion_representation(self) -> None:
        self._through_dry_run()
        offer, _ = self._admit("training_observation", 3)
        claim = self.domain.claim_work(
            offer.document["offer_id"], worker_claim_id="evidence-worker", now=moment(41)
        )
        reference = build_encrypted_evidence_reference(
            reference_id="evidence-reference-001",
            owner_node_id=TARGET_NODE,
            vault_id="target-private-vault",
            content_id="sha256:" + digest("secret-content"),
            manifest_sha256=digest("secret-manifest"),
            ciphertext_sha256=digest("secret-ciphertext"),
            checkpoint_sha256=digest("secret-checkpoint"),
            key_handle="hapa-key:" + "e" * 32,
            retention_expires_at=BASE + timedelta(days=30),
        )
        unsafe = dict(reference)
        unsafe["raw_evidence_included"] = True
        with self.assertRaises(TargetFederationError):
            self.domain.complete_work(
                claim.work["work_id"],
                outcome="finding",
                executor_receipt_sha256=digest("unsafe-evidence-receipt"),
                evidence_references=[unsafe],
                now=moment(42),
            )
        foreign = dict(reference)
        foreign["owner_node_id"] = "foreign-node"
        with self.assertRaises(TargetFederationError):
            self.domain.complete_work(
                claim.work["work_id"],
                outcome="finding",
                executor_receipt_sha256=digest("foreign-evidence-receipt"),
                evidence_references=[foreign],
                now=moment(42),
            )
        weak = dict(reference)
        weak["encryption_assurance"] = "local-compatibility"
        with self.assertRaises(TargetFederationError):
            self.domain.complete_work(
                claim.work["work_id"],
                outcome="finding",
                executor_receipt_sha256=digest("weak-evidence-receipt"),
                evidence_references=[weak],
                now=moment(42),
            )
        completion = self.domain.complete_work(
            claim.work["work_id"],
            outcome="finding",
            executor_receipt_sha256=digest("safe-evidence-receipt"),
            evidence_references=[reference],
            now=moment(42),
        )
        historical_replay = self.domain.complete_work(
            claim.work["work_id"],
            outcome="finding",
            executor_receipt_sha256=digest("safe-evidence-receipt"),
            evidence_references=[reference],
            now=BASE + timedelta(days=31),
        )
        self.assertEqual(completion.to_dict(), historical_replay.to_dict())
        serialized = json.dumps(completion.to_dict())
        self.assertNotIn("secret-content", serialized)
        self.assertNotIn("ciphertext_base64", serialized)

    def test_key_rotation_retires_old_enrollment_and_pin(self) -> None:
        second_id = "enrollment-red-team-v2"
        second_spki = digest("peer-mtls-spki-rotated")
        second_proposal = self._enroll(
            enrollment_id=second_id,
            signer=self.rotated_peer_signer,
            key_ids=[self.rotated_peer_signer.key_id],
            spki=second_spki,
            epoch=2,
            previous=artifact_digest(self.proposal),
        )
        self.assertEqual("rotated", self.store.enrollment_status(self.enrollment_id))
        self.assertEqual("active", self.store.enrollment_status(second_id))
        old_offer = self._offer("heartbeat", 1)
        with self.assertRaises(TargetFederationGateClosed):
            self.domain.admit_offer(
                self.bundle,
                old_offer,
                transport=self._transport(moment(20)),
                now=moment(20),
            )
        self.assertNotEqual(artifact_digest(self.proposal), artifact_digest(second_proposal))

    def test_no_target_authority_provider_means_signed_denial_never_execution(self) -> None:
        closed = TargetFederationDomain(
            local_node_id=TARGET_NODE,
            receipt_principal_id=TARGET_PRINCIPAL,
            signer=self.target_signer,
            registry=self.registry,
            store=self.store,
            authority_provider=None,
        )
        offer = self._offer("heartbeat", 1)
        result = closed.admit_offer(
            self.bundle,
            offer,
            transport=self._transport(moment(20)),
            now=moment(20),
        )
        self.assertFalse(result.work_pending)
        self.assertEqual(
            "gate.target_authority_unavailable", result.receipt.document["reason_code"]
        )

    def test_malformed_target_authority_snapshot_fails_as_a_signed_denial(self) -> None:
        def malformed_provider(request):
            fields = self.gate(request).to_dict()
            fields["policy_sha256"] = object()
            return TargetLocalAuthoritySnapshot(**fields)

        closed = TargetFederationDomain(
            local_node_id=TARGET_NODE,
            receipt_principal_id=TARGET_PRINCIPAL,
            signer=self.target_signer,
            registry=self.registry,
            store=self.store,
            authority_provider=malformed_provider,
        )
        offer = self._offer("heartbeat", 1)
        result = closed.admit_offer(
            self.bundle,
            offer,
            transport=self._transport(moment(20)),
            now=moment(20),
        )
        self.assertFalse(result.work_pending)
        self.assertEqual("denial", result.receipt.document["receipt_type"])
        self.assertEqual(
            "gate.target_authority_invalid",
            result.receipt.document["reason_code"],
        )
        verify_target_receipt(
            result.receipt,
            registry=self.registry,
            expected_target_node_id=TARGET_NODE,
            now=moment(20),
        )


class TargetFederationContractTests(unittest.TestCase):
    def test_published_contracts_are_strict_unique_draft_2020_12_json(self) -> None:
        root = Path(__file__).resolve().parents[1] / "docs" / "contracts"
        expected = {
            "encrypted-evidence-reference.schema.json": "hapa.red-team.encrypted-evidence-reference.v1",
            "target-canary-work.schema.json": "hapa.red-team.target-canary-work.v1",
            "target-federation-authority-bundle.schema.json": "hapa.red-team.target-federation-authority-bundle.v1",
            "target-federation-control.schema.json": "hapa.red-team.target-federation-control-envelope.v1",
            "target-federation-enrollment.schema.json": "hapa.red-team.target-mutual-peer-enrollment.v1",
            "target-federation-offer.schema.json": "hapa.red-team.target-canary-offer-envelope.v1",
            "target-federation-receipt.schema.json": "hapa.red-team.target-federation-receipt-envelope.v1",
        }
        identifiers: set[str] = set()
        for filename, identifier in expected.items():
            with self.subTest(contract=filename):
                contract = json.loads((root / filename).read_text())
                self.assertEqual(
                    "https://json-schema.org/draft/2020-12/schema",
                    contract["$schema"],
                )
                self.assertEqual(identifier, contract["$id"])
                self.assertEqual("object", contract["type"])
                self.assertFalse(contract["additionalProperties"])
                self.assertTrue(contract["required"])
                identifiers.add(contract["$id"])
        self.assertEqual(len(expected), len(identifiers))

    def test_offer_and_work_contracts_have_no_remote_administration_surface(self) -> None:
        root = Path(__file__).resolve().parents[1] / "docs" / "contracts"
        offer = json.loads((root / "target-federation-offer.schema.json").read_text())
        fields = set(offer["properties"]["document"]["properties"])
        self.assertFalse(
            fields
            & {
                "argv",
                "command",
                "credential",
                "executable",
                "payload",
                "secret",
                "shell",
                "token",
                "tool",
                "url",
            }
        )
        work = json.loads((root / "target-canary-work.schema.json").read_text())
        self.assertEqual(
            {"const": "sentinel_canary"}, work["properties"]["action"]
        )
        self.assertEqual({"const": False}, work["properties"]["remote_command"])
        self.assertFalse(work["additionalProperties"])


if __name__ == "__main__":
    unittest.main()
