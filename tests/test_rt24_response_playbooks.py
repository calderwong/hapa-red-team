from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hapa_red_team.identity import (
    AuthenticationError,
    LocalHMACSigner,
    Principal,
    TrustRegistry,
    canonical_bytes,
    sha256_hex,
    sign_payload,
)
from hapa_red_team.response_playbooks import (
    ADAPTER_REQUEST_SIGNATURE_PURPOSE,
    APPROVAL_SIGNATURE_PURPOSE,
    AUTHORITY_SIGNATURE_PURPOSE,
    RETEST_SIGNATURE_PURPOSE,
    AdapterActionContract,
    AdapterContract,
    AuthorityDecision,
    ResponseAuthorizationError,
    ResponseLedger,
    ResponsePlaybookEngine,
    ResponsePolicyError,
    ResponseReplay,
    SignedAdapterReceipt,
    SignedAuthorityDecision,
    SignedResponseApproval,
    SignedRetestReceipt,
    build_adapter_receipt,
    build_authority_decision,
    build_response_approval,
    build_response_command,
    build_retest_receipt,
    sign_response_playbook,
    verify_response_receipt,
)


UTC = timezone.utc
BASE = datetime.now(UTC).replace(microsecond=0) + timedelta(seconds=2)
ROOT = Path(__file__).resolve().parents[1]


def digest(value: object) -> str:
    return sha256_hex(canonical_bytes(value))


class NativeTestSigner(LocalHMACSigner):
    """Test-only verifier metadata; production uses Hapa Keys/Crypto."""

    algorithm = "ed25519"
    assurance = "hapa-crypto-asymmetric-native-owner"


EVIDENCE = [
    {
        "manifest_id": "manifest-response-one",
        "artifact_sha256": "a" * 64,
        "classification": "encrypted-local",
        "owner_node_id": "hapa-red-team-node",
    }
]


class FixtureAdapter:
    def __init__(self, registry: TrustRegistry, signer: NativeTestSigner) -> None:
        self.registry = registry
        self.signer = signer
        self.contract = AdapterContract(
            adapter_id="registry-route-guard",
            owner_node_id="target-owner-node",
            actions={
                "disable-route": AdapterActionContract(
                    action_id="disable-route",
                    rollback_action_id="restore-route",
                    allowed_parameter_keys=frozenset({"desired_state"}),
                    resource_kind="registry-route",
                    minimum_risk="high",
                )
            },
        )
        self.apply_calls: list[str] = []
        self.rollback_calls: list[str] = []
        self.receipts: dict[str, SignedAdapterReceipt] = {}
        self.before: dict[str, str] = {}
        self.fail_on: set[str] = set()
        self.partial_on: set[str] = set()
        self.rollback_fail = False
        self.rollback_drift = False
        self.bad_binding = False
        self.evidence_refs = list(EVIDENCE)

    def _verify_request(self, signed) -> dict:
        request = signed.request
        coordinator = self.registry.verify_payload(
            request,
            signed.signature,
            purpose=ADAPTER_REQUEST_SIGNATURE_PURPOSE,
            max_age_seconds=120,
            now=BASE,
        )
        self.assertions(coordinator.principal_id == request["coordinator_principal_id"])
        authority = SignedAuthorityDecision.from_dict(request["authority_decision"])
        self.assertions(digest(authority.to_dict()) == request["authority_decision_hash"])
        authority_principal = self.registry.verify_payload(
            authority.decision,
            authority.signature,
            purpose=AUTHORITY_SIGNATURE_PURPOSE,
            max_age_seconds=120,
            now=BASE,
        )
        self.assertions(
            authority_principal.principal_id
            == authority.decision["authority_principal_id"]
        )
        self.assertions(authority.decision["target_id"] == request["target_id"])
        return request

    @staticmethod
    def assertions(value: bool) -> None:
        if not value:
            raise ResponsePolicyError("target adapter rejected request authority")

    def apply(self, signed) -> SignedAdapterReceipt:
        request = self._verify_request(signed)
        request_hash = digest(request)
        cached = self.receipts.get(request["request_id"])
        if cached is not None:
            self.assertions(cached.receipt["request_sha256"] == request_hash)
            return cached
        instance = request["effect_instance_id"]
        self.apply_calls.append(instance)
        before = digest(["before", request["resource_id"]])
        self.before[instance] = before
        failed = instance in self.fail_on
        changed = not failed or instance in self.partial_on
        after = digest(["after", request["resource_id"]]) if changed else before
        rollback_reference = digest(["rollback", request["request_id"]]) if changed else None
        source = dict(request)
        if self.bad_binding:
            source["resource_id"] = "other-resource"
        receipt = build_adapter_receipt(
            source,
            adapter_principal_id="principal-response-adapter",
            status="failed" if failed else "succeeded",
            state_changed=changed,
            state_before_sha256=before,
            state_after_sha256=after,
            rollback_reference=rollback_reference,
            evidence_refs=self.evidence_refs,
            signer=self.signer,
            now=BASE,
        )
        self.receipts[request["request_id"]] = receipt
        return receipt

    def rollback(self, signed) -> SignedAdapterReceipt:
        request = self._verify_request(signed)
        request_hash = digest(request)
        cached = self.receipts.get(request["request_id"])
        if cached is not None:
            self.assertions(cached.receipt["request_sha256"] == request_hash)
            return cached
        instance = request["effect_instance_id"]
        self.rollback_calls.append(instance)
        restored = self.before[instance]
        status = "failed" if self.rollback_fail else "succeeded"
        after = digest(["rollback-failed", instance]) if self.rollback_fail else restored
        state_before = digest(["after", request["resource_id"]])
        if self.rollback_drift:
            state_before = digest(["intervening-state", request["resource_id"]])
        receipt = build_adapter_receipt(
            request,
            adapter_principal_id="principal-response-adapter",
            status=status,
            state_changed=True,
            state_before_sha256=state_before,
            state_after_sha256=after,
            rollback_reference=digest(["rollback-proof", request["request_id"]]),
            evidence_refs=self.evidence_refs,
            signer=self.signer,
            now=BASE,
        )
        self.receipts[request["request_id"]] = receipt
        return receipt


class SafeResponsePlaybookTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.registry = TrustRegistry()
        self.actors: dict[str, tuple[Principal, NativeTestSigner]] = {}
        self._register("author", "human", ("response_author",))
        self._register("approver-one", "human", ("response_approver",))
        self._register("approver-two", "human", ("response_approver",))
        self._register(
            "approver-operator", "human", ("response_approver", "response_operator")
        )
        self._register("operator", "human", ("response_operator",))
        self._register("retester", "human", ("retester",))
        self._register(
            "coordinator",
            "service",
            ("response_coordinator",),
            {"node_id": "hapa-red-team-node"},
        )
        self._register(
            "authority",
            "service",
            ("response_authority",),
            {"target_id": "target-registry"},
        )
        self._register(
            "response-adapter",
            "service",
            ("response_adapter",),
            {"adapter_id": "registry-route-guard", "node_id": "target-owner-node"},
        )
        self.adapter = FixtureAdapter(self.registry, self.actors["response-adapter"][1])
        self.authority_mode = "allow"
        self.authority_counter = 0
        self.ledger = ResponseLedger(self.root / "response.sqlite3")
        self.engine = ResponsePlaybookEngine(
            ledger=self.ledger,
            registry=self.registry,
            coordinator_principal_id=self.actors["coordinator"][0].principal_id,
            coordinator_signer=self.actors["coordinator"][1],
            authority_resolver=self.authority,
            adapters=[self.adapter],
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _register(
        self,
        name: str,
        kind: str,
        roles: tuple[str, ...],
        metadata: dict[str, str] | None = None,
    ) -> None:
        signer = NativeTestSigner.generate(
            f"hapa-key:{digest(['response-test-key', name])[:32]}"
        )
        principal = Principal(
            principal_id=f"principal-{name}",
            kind=kind,
            roles=roles,
            key_ids=(signer.key_id,),
            metadata=metadata or {},
        )
        self.registry.register(principal, [signer])
        self.actors[name] = (principal, signer)

    def card(self, *, risk: str = "high") -> dict:
        return {
            "schema": "hapa.red-team.response-playbook-card.v1",
            "playbook_id": "playbook-disable-stale-route",
            "version": "1.0.0",
            "title": "Disable one stale registry route",
            "purpose": "Contain an independently verified stale route without broader access.",
            "author_principal_id": self.actors["author"][0].principal_id,
            "risk_tier": risk,
            "preconditions": [
                {
                    "precondition_id": "verified-finding",
                    "kind": "finding_verified",
                    "source_kind": "finding",
                }
            ],
            "allowed_effects": [
                {
                    "effect_id": "disable-registry-route",
                    "adapter_id": "registry-route-guard",
                    "action_id": "disable-route",
                    "rollback_action_id": "restore-route",
                    "resource_kind": "registry-route",
                    "parameter_keys": ["desired_state"],
                }
            ],
            "budgets": {
                "max_targets": 2,
                "max_effects": 2,
                "max_duration_ms": 5000,
                "max_concurrency": 1,
                "max_cost_minor": 0,
            },
            "rollback": {
                "required": True,
                "strategy": "reverse-order",
                "deadline_seconds": 3600,
            },
            "evidence_policy": {
                "required": True,
                "raw_evidence": False,
                "minimum_refs": 1,
                "allowed_classifications": ["encrypted-local", "sanitized-summary"],
            },
            "approver_rule": {
                "minimum_approvals": 2 if risk in {"high", "critical"} else 1,
                "required_roles": ["response_approver"],
                "distinct_principals": True,
                "executor_must_be_distinct": True,
                "approval_ttl_seconds": 600,
            },
            "rollout": {
                "canary_required": True,
                "max_stage_targets": 1,
                "manual_stage_advance": True,
                "post_action_retest_required": True,
            },
            "created_at": (BASE - timedelta(hours=1)).isoformat(),
            "expires_at": (BASE + timedelta(days=1)).isoformat(),
        }

    def context(self) -> dict:
        return {
            "schema": "hapa.red-team.response-context.v1",
            "case_id": "case-stale-route",
            "finding_id": "finding-stale-route",
            "target_id": "target-registry",
            "scope_grant_id": "scope-response-registry",
            "scope_authority_hash": "b" * 64,
            "policy_decision_id": "policy-response-one",
            "policy_decision_hash": "c" * 64,
            "precondition_snapshot_hash": "d" * 64,
            "evidence_refs": EVIDENCE,
            "effects": [
                {
                    "effect_instance_id": "effect-route-one",
                    "effect_id": "disable-registry-route",
                    "resource_id": "registry-route-one",
                    "parameters": {"desired_state": "disabled"},
                },
                {
                    "effect_instance_id": "effect-route-two",
                    "effect_id": "disable-registry-route",
                    "resource_id": "registry-route-two",
                    "parameters": {"desired_state": "disabled"},
                },
            ],
            "stages": [
                {
                    "stage_index": 0,
                    "kind": "canary",
                    "effect_instance_ids": ["effect-route-one"],
                },
                {
                    "stage_index": 1,
                    "kind": "stage",
                    "effect_instance_ids": ["effect-route-two"],
                },
            ],
            "expires_at": (BASE + timedelta(hours=1)).isoformat(),
        }

    def preview(self, *, risk: str = "high") -> dict:
        signed = sign_response_playbook(
            self.card(risk=risk), signer=self.actors["author"][1], now=BASE
        )
        return self.engine.preview(signed, self.context(), now=BASE)

    def authority(self, proposal, operation):
        self.authority_counter += 1
        allowed = self.authority_mode != "deny"
        prevention = self.authority_mode == "prevented"
        authority_actor = (
            "coordinator" if self.authority_mode == "coordinator-forgery" else "authority"
        )
        signed = build_authority_decision(
            proposal,
            authority_principal_id=self.actors[authority_actor][0].principal_id,
            operation=operation,
            allowed=allowed,
            remaining_effects=10,
            remaining_duration_ms=10_000,
            signer=self.actors[authority_actor][1],
            nonce=f"authority-{operation}-{self.authority_counter}",
            reason_code="prevention-active" if prevention else ("policy-denied" if not allowed else "allowed"),
            prevention_active=prevention,
            now=BASE,
        )
        if self.authority_mode == "tampered":
            signed.decision["scope_authority_hash"] = "e" * 64
        return signed

    def approve(self, proposal: dict, *names: str) -> None:
        for index, name in enumerate(names):
            principal, signer = self.actors[name]
            approval = build_response_approval(
                proposal,
                approver_principal_id=principal.principal_id,
                decision="approve",
                signer=signer,
                nonce=f"approval-{name}-{index}",
                now=BASE,
            )
            self.engine.record_approval(approval, now=BASE)

    def command(
        self,
        proposal: dict,
        action: str,
        *,
        actor: str = "operator",
        stage_index: int | None = None,
        detail_sha256: str | None = None,
        nonce: str | None = None,
    ):
        principal, signer = self.actors[actor]
        return build_response_command(
            proposal,
            action=action,
            actor_principal_id=principal.principal_id,
            expected_state=proposal["state"],
            signer=signer,
            nonce=nonce or f"command-{action}-{proposal['current_stage']}",
            stage_index=stage_index,
            detail_sha256=detail_sha256,
            now=BASE,
        )

    def test_preview_is_dry_run_and_rejects_unsafe_or_unreviewed_adapters(self) -> None:
        proposal = self.preview()
        self.assertEqual("dry-run", proposal["mode"])
        self.assertEqual("awaiting_approval", proposal["state"])
        self.assertEqual([], self.adapter.apply_calls)
        self.assertEqual("high", proposal["risk_tier"])
        self.assertEqual(2, proposal["required_approvals"])

        unsafe = self.context()
        unsafe["effects"][0]["parameters"] = {"command": "rm"}
        signed = sign_response_playbook(
            self.card(), signer=self.actors["author"][1], now=BASE
        )
        with self.assertRaises(ResponsePolicyError):
            self.engine.preview(signed, unsafe, now=BASE)

        local = LocalHMACSigner.generate("local-playbook-key")
        with self.assertRaises(AuthenticationError):
            sign_response_playbook(self.card(), signer=local, now=BASE)
        masquerading = NativeTestSigner.generate("not-a-hapa-key-handle")
        with self.assertRaises(AuthenticationError):
            sign_response_playbook(self.card(), signer=masquerading, now=BASE)

    def test_risk_gate_requires_two_current_humans_and_executor_separation(self) -> None:
        proposal = self.preview()
        self.approve(proposal, "approver-one")
        command = self.command(proposal, "execute_stage", stage_index=0, nonce="one-approval")
        with self.assertRaises(ResponseAuthorizationError):
            self.engine.execute_stage(command, now=BASE)
        self.assertEqual([], self.adapter.apply_calls)

        second = self.actors["approver-two"]
        stale = build_response_approval(
            proposal,
            approver_principal_id=second[0].principal_id,
            decision="approve",
            signer=second[1],
            nonce="stale-approval",
            ttl_seconds=60,
            now=BASE - timedelta(minutes=2),
        )
        with self.assertRaises(ResponseAuthorizationError):
            self.engine.record_approval(stale, now=BASE)

        separate = self.preview()
        self.approve(separate, "approver-operator", "approver-two")
        same_actor = self.command(
            separate,
            "execute_stage",
            actor="approver-operator",
            stage_index=0,
            nonce="same-duty",
        )
        with self.assertRaises(ResponseAuthorizationError):
            self.engine.execute_stage(same_actor, now=BASE)

    def test_target_signed_authority_is_exact_and_prevention_fails_closed(self) -> None:
        proposal = self.preview()
        self.approve(proposal, "approver-one", "approver-two")
        for mode in ("prevented", "tampered", "deny", "coordinator-forgery"):
            self.authority_mode = mode
            command = self.command(
                proposal,
                "execute_stage",
                stage_index=0,
                nonce=f"authority-mode-{mode}",
            )
            with self.assertRaises((ResponseAuthorizationError, AuthenticationError)):
                self.engine.execute_stage(command, now=BASE)
            self.assertEqual([], self.adapter.apply_calls)
        self.assertEqual("awaiting_approval", self.ledger.get_proposal(proposal["proposal_id"])["state"])

    def test_canary_stages_are_manual_idempotent_and_end_in_signed_retest(self) -> None:
        proposal = self.preview()
        self.approve(proposal, "approver-one", "approver-two")
        first = self.command(proposal, "execute_stage", stage_index=0, nonce="execute-canary")
        canary_receipt = self.engine.execute_stage(first, now=BASE)
        self.assertEqual("stage_complete", canary_receipt.receipt["result"])
        self.assertEqual(["effect-route-one"], self.adapter.apply_calls)
        replay = self.engine.execute_stage(first, now=BASE)
        self.assertEqual(canary_receipt.to_dict(), replay.to_dict())
        self.assertEqual(["effect-route-one"], self.adapter.apply_calls)

        staged = self.ledger.get_proposal(proposal["proposal_id"])
        second = self.command(staged, "execute_stage", stage_index=1, nonce="execute-stage-two")
        final_stage = self.engine.execute_stage(second, now=BASE)
        self.assertEqual("awaiting_retest", final_stage.receipt["result"])
        self.assertEqual(["effect-route-one", "effect-route-two"], self.adapter.apply_calls)

        awaiting = self.ledger.get_proposal(proposal["proposal_id"])
        retest = build_retest_receipt(
            awaiting,
            retester_principal_id=self.actors["retester"][0].principal_id,
            passed=True,
            before_state_sha256="1" * 64,
            after_state_sha256="2" * 64,
            evidence_refs=EVIDENCE,
            signer=self.actors["retester"][1],
            nonce="retest-final",
            now=BASE,
        )
        retest_command = self.command(
            awaiting,
            "record_retest",
            actor="retester",
            detail_sha256=digest(retest.to_dict()),
            nonce="record-retest-final",
        )
        receipt = self.engine.record_retest(retest_command, retest, now=BASE)
        self.assertEqual("retest_passed", receipt.receipt["result"])
        verified, owner = verify_response_receipt(
            receipt, registry=self.registry, now=BASE
        )
        self.assertEqual(receipt.to_dict(), verified.to_dict())
        self.assertEqual("principal-coordinator", owner.principal_id)
        reloaded = ResponseLedger(self.root / "response.sqlite3")
        self.assertEqual("retest_passed", reloaded.get_proposal(proposal["proposal_id"])["state"])
        self.assertEqual(3, len(reloaded.timeline(proposal["proposal_id"])))

    def test_pending_command_crash_recovery_cannot_advance_another_stage(self) -> None:
        proposal = self.preview()
        self.approve(proposal, "approver-one", "approver-two")
        command = self.command(
            proposal,
            "execute_stage",
            stage_index=0,
            nonce="crash-after-stage-receipt",
        )
        complete_command = self.ledger.complete_command

        def crash_before_command_completion(command_id, receipt_id):
            raise RuntimeError("simulated crash after durable stage receipt")

        self.ledger.complete_command = crash_before_command_completion  # type: ignore[method-assign]
        try:
            with self.assertRaises(RuntimeError):
                self.engine.execute_stage(command, now=BASE)
        finally:
            self.ledger.complete_command = complete_command  # type: ignore[method-assign]

        self.assertEqual(["effect-route-one"], self.adapter.apply_calls)
        self.assertEqual(
            "stage_complete",
            self.ledger.get_proposal(proposal["proposal_id"])["state"],
        )
        recovered = self.engine.execute_stage(
            command, now=BASE + timedelta(hours=2)
        )
        self.assertEqual("stage_complete", recovered.receipt["result"])
        self.assertEqual(["effect-route-one"], self.adapter.apply_calls)
        self.assertEqual(1, len(self.ledger.timeline(proposal["proposal_id"])))

    def test_only_one_distinct_command_can_be_pending_per_proposal(self) -> None:
        proposal = self.preview()
        self.approve(proposal, "approver-one", "approver-two")
        first = self.command(
            proposal,
            "execute_stage",
            stage_index=0,
            nonce="pending-command-one",
        )
        self.assertEqual(("new", None), self.ledger.begin_command(first))
        second = self.command(
            proposal,
            "execute_stage",
            stage_index=0,
            nonce="pending-command-two",
        )
        with self.assertRaises(ResponseAuthorizationError):
            self.engine.execute_stage(second, now=BASE)
        self.assertEqual([], self.adapter.apply_calls)

        receipt = self.engine.execute_stage(first, now=BASE)
        self.assertEqual("stage_complete", receipt.receipt["result"])
        self.assertEqual(["effect-route-one"], self.adapter.apply_calls)

    def test_authority_is_proposal_bound_and_consumed_once(self) -> None:
        proposal = self.preview()
        other_context = self.context()
        other_context["case_id"] = "case-other-authority-binding"
        other = self.engine.preview(
            sign_response_playbook(
                self.card(), signer=self.actors["author"][1], now=BASE
            ),
            other_context,
            now=BASE,
        )
        self.approve(proposal, "approver-one", "approver-two")
        self.approve(other, "approver-one", "approver-two")
        fixed = build_authority_decision(
            proposal,
            authority_principal_id=self.actors["authority"][0].principal_id,
            operation="apply",
            allowed=True,
            remaining_effects=10,
            remaining_duration_ms=10_000,
            signer=self.actors["authority"][1],
            nonce="authority-consumed-once",
            now=BASE,
        )
        self.engine.authority_resolver = lambda _proposal, _operation: fixed

        with self.assertRaises(ResponseAuthorizationError):
            self.engine.execute_stage(
                self.command(
                    other,
                    "execute_stage",
                    stage_index=0,
                    nonce="cross-proposal-authority",
                ),
                now=BASE,
            )
        self.assertEqual([], self.adapter.apply_calls)

        self.engine.execute_stage(
            self.command(
                proposal,
                "execute_stage",
                stage_index=0,
                nonce="authority-first-use",
            ),
            now=BASE,
        )
        staged = self.ledger.get_proposal(proposal["proposal_id"])
        with self.assertRaises(ResponseReplay):
            self.engine.execute_stage(
                self.command(
                    staged,
                    "execute_stage",
                    stage_index=1,
                    nonce="authority-second-use",
                ),
                now=BASE,
            )
        self.assertEqual(["effect-route-one"], self.adapter.apply_calls)

    def test_expired_response_context_cannot_mutate_a_target(self) -> None:
        context = self.context()
        context["expires_at"] = (BASE + timedelta(seconds=1)).isoformat()
        proposal = self.engine.preview(
            sign_response_playbook(
                self.card(), signer=self.actors["author"][1], now=BASE
            ),
            context,
            now=BASE,
        )
        self.approve(proposal, "approver-one", "approver-two")
        with self.assertRaises(ResponseAuthorizationError):
            self.engine.execute_stage(
                self.command(
                    proposal,
                    "execute_stage",
                    stage_index=0,
                    nonce="execute-after-context-expiry",
                ),
                now=BASE + timedelta(seconds=2),
            )
        self.assertEqual([], self.adapter.apply_calls)

    def test_retest_runtime_contract_is_strict_and_signed_proof_survives_restart(self) -> None:
        proposal = self.preview()
        self.approve(proposal, "approver-one", "approver-two")
        self.engine.execute_stage(
            self.command(
                proposal,
                "execute_stage",
                stage_index=0,
                nonce="strict-retest-stage-one",
            ),
            now=BASE,
        )
        staged = self.ledger.get_proposal(proposal["proposal_id"])
        self.engine.execute_stage(
            self.command(
                staged,
                "execute_stage",
                stage_index=1,
                nonce="strict-retest-stage-two",
            ),
            now=BASE,
        )
        awaiting = self.ledger.get_proposal(proposal["proposal_id"])
        retester, signer = self.actors["retester"]
        valid = build_retest_receipt(
            awaiting,
            retester_principal_id=retester.principal_id,
            passed=True,
            before_state_sha256="1" * 64,
            after_state_sha256="2" * 64,
            evidence_refs=EVIDENCE,
            signer=signer,
            nonce="strict-retest-proof",
            now=BASE,
        )
        malformed_cases = {
            "bad-id": {"retest_id": "!"},
            "bad-passed": {"passed": "yes"},
            "bad-before": {"before_state_sha256": "not-a-digest"},
            "bad-nonce": {"nonce": "!"},
            "stale-time": {
                "occurred_at": "2000-01-01T00:00:00.000Z",
            },
        }
        for index, (label, changes) in enumerate(malformed_cases.items()):
            with self.subTest(case=label):
                body = {**valid.retest, **changes}
                malformed = SignedRetestReceipt(
                    body,
                    sign_payload(
                        body,
                        purpose=RETEST_SIGNATURE_PURPOSE,
                        signer=signer,
                        signed_at=body["occurred_at"],
                    ),
                )
                command = self.command(
                    awaiting,
                    "record_retest",
                    actor="retester",
                    detail_sha256=digest(malformed.to_dict()),
                    nonce=f"malformed-retest-{index}",
                )
                with self.assertRaises(
                    (ResponsePolicyError, ResponseAuthorizationError, ResponseReplay)
                ):
                    self.engine.record_retest(command, malformed, now=BASE)

        command = self.command(
            awaiting,
            "record_retest",
            actor="retester",
            detail_sha256=digest(valid.to_dict()),
            nonce="persist-valid-retest",
        )
        self.engine.record_retest(command, valid, now=BASE)
        reloaded = ResponseLedger(self.root / "response.sqlite3")
        stored = reloaded.retests(proposal["proposal_id"])
        self.assertEqual([valid.to_dict()], [item.to_dict() for item in stored])
        verified = self.registry.verify_payload(
            stored[0].retest,
            stored[0].signature,
            purpose=RETEST_SIGNATURE_PURPOSE,
            now=BASE,
        )
        self.assertEqual(retester.principal_id, verified.principal_id)
        self.assertEqual(1, len(self.engine.status(proposal["proposal_id"], now=BASE)["retests"]))

    def test_partial_failure_stops_rollout_and_reverse_rollback_is_receipted(self) -> None:
        proposal = self.preview()
        self.approve(proposal, "approver-one", "approver-two")
        first = self.command(proposal, "execute_stage", stage_index=0, nonce="partial-canary")
        self.engine.execute_stage(first, now=BASE)
        self.adapter.fail_on.add("effect-route-two")
        staged = self.ledger.get_proposal(proposal["proposal_id"])
        second = self.command(staged, "execute_stage", stage_index=1, nonce="partial-stage")
        failed = self.engine.execute_stage(second, now=BASE)
        self.assertEqual("rollback_required", failed.receipt["result"])

        required = self.ledger.get_proposal(proposal["proposal_id"])
        rollback = self.command(required, "rollback", nonce="rollback-partial")
        receipt = self.engine.rollback(rollback, now=BASE)
        self.assertEqual("rolled_back", receipt.receipt["result"])
        self.assertEqual(["effect-route-one"], self.adapter.rollback_calls)
        self.assertEqual("rolled_back", self.ledger.get_proposal(proposal["proposal_id"])["state"])

    def test_rollback_uses_recorded_application_order_not_effect_id_sorting(self) -> None:
        context = self.context()
        context["effects"][0]["effect_instance_id"] = "effect-z-first"
        context["effects"][1]["effect_instance_id"] = "effect-a-second"
        context["stages"][0]["effect_instance_ids"] = ["effect-z-first"]
        context["stages"][1]["effect_instance_ids"] = ["effect-a-second"]
        proposal = self.engine.preview(
            sign_response_playbook(
                self.card(), signer=self.actors["author"][1], now=BASE
            ),
            context,
            now=BASE,
        )
        self.approve(proposal, "approver-one", "approver-two")
        self.engine.execute_stage(
            self.command(
                proposal,
                "execute_stage",
                stage_index=0,
                nonce="ordered-apply-first",
            ),
            now=BASE,
        )
        staged = self.ledger.get_proposal(proposal["proposal_id"])
        self.engine.execute_stage(
            self.command(
                staged,
                "execute_stage",
                stage_index=1,
                nonce="ordered-apply-second",
            ),
            now=BASE,
        )
        awaiting = self.ledger.get_proposal(proposal["proposal_id"])
        self.engine.control(
            self.command(awaiting, "kill", nonce="ordered-rollback-kill"),
            now=BASE,
        )
        required = self.ledger.get_proposal(proposal["proposal_id"])
        receipt = self.engine.rollback(
            self.command(required, "rollback", nonce="ordered-rollback-run"),
            now=BASE,
        )
        self.assertEqual("rolled_back", receipt.receipt["result"])
        self.assertEqual(
            ["effect-a-second", "effect-z-first"],
            self.adapter.rollback_calls,
        )

    def test_rollback_requires_compare_and_swap_before_state(self) -> None:
        proposal = self.preview()
        self.approve(proposal, "approver-one", "approver-two")
        self.engine.execute_stage(
            self.command(
                proposal,
                "execute_stage",
                stage_index=0,
                nonce="rollback-drift-apply",
            ),
            now=BASE,
        )
        staged = self.ledger.get_proposal(proposal["proposal_id"])
        self.engine.control(
            self.command(staged, "kill", nonce="rollback-drift-kill"),
            now=BASE,
        )
        self.adapter.rollback_drift = True
        required = self.ledger.get_proposal(proposal["proposal_id"])
        receipt = self.engine.rollback(
            self.command(required, "rollback", nonce="rollback-drift-run"),
            now=BASE,
        )
        self.assertEqual("rollback_failed", receipt.receipt["result"])
        self.assertEqual(
            "rollback_failed",
            self.ledger.get_proposal(proposal["proposal_id"])["state"],
        )

    def test_rollback_failure_is_durable_and_never_reported_as_success(self) -> None:
        proposal = self.preview()
        self.approve(proposal, "approver-one", "approver-two")
        self.engine.execute_stage(
            self.command(proposal, "execute_stage", stage_index=0, nonce="rollback-failure-apply"),
            now=BASE,
        )
        staged = self.ledger.get_proposal(proposal["proposal_id"])
        self.engine.control(self.command(staged, "kill", nonce="rollback-failure-kill"), now=BASE)
        required = self.ledger.get_proposal(proposal["proposal_id"])
        self.adapter.rollback_fail = True
        receipt = self.engine.rollback(
            self.command(required, "rollback", nonce="rollback-failure-run"), now=BASE
        )
        self.assertEqual("rollback_failed", receipt.receipt["result"])
        self.assertEqual("rollback_failed", self.ledger.get_proposal(proposal["proposal_id"])["state"])
        unresolved = self.ledger.get_proposal(proposal["proposal_id"])
        with self.assertRaises(ResponseAuthorizationError):
            self.engine.control(
                self.command(
                    unresolved,
                    "kill",
                    nonce="cannot-hide-rollback-failure",
                ),
                now=BASE,
            )
        self.assertEqual(
            "rollback_failed",
            self.ledger.get_proposal(proposal["proposal_id"])["state"],
        )

    def test_rollback_retry_aggregates_every_durable_effect_outcome(self) -> None:
        proposal = self.preview()
        self.approve(proposal, "approver-one", "approver-two")
        self.engine.execute_stage(
            self.command(
                proposal,
                "execute_stage",
                stage_index=0,
                nonce="rollback-crash-apply-one",
            ),
            now=BASE,
        )
        staged = self.ledger.get_proposal(proposal["proposal_id"])
        self.engine.execute_stage(
            self.command(
                staged,
                "execute_stage",
                stage_index=1,
                nonce="rollback-crash-apply-two",
            ),
            now=BASE,
        )
        awaiting = self.ledger.get_proposal(proposal["proposal_id"])
        self.engine.control(
            self.command(awaiting, "kill", nonce="rollback-crash-kill"),
            now=BASE,
        )
        required = self.ledger.get_proposal(proposal["proposal_id"])
        command = self.command(
            required, "rollback", nonce="rollback-crash-command"
        )
        self.adapter.rollback_fail = True
        durable_set_effect = self.ledger.set_effect
        crashed = False

        def crash_after_durable_failure(*args, **kwargs):
            nonlocal crashed
            durable_set_effect(*args, **kwargs)
            state = args[2] if len(args) > 2 else kwargs.get("state")
            if state == "rollback_failed" and not crashed:
                crashed = True
                raise RuntimeError(
                    "simulated crash after durable rollback failure"
                )

        self.ledger.set_effect = crash_after_durable_failure  # type: ignore[method-assign]
        try:
            with self.assertRaises(RuntimeError):
                self.engine.rollback(command, now=BASE)
        finally:
            self.ledger.set_effect = durable_set_effect  # type: ignore[method-assign]

        after_crash = self.ledger.get_proposal(proposal["proposal_id"])
        states = {
            item["effect_instance_id"]: item["state"]
            for item in after_crash["effects_state"]
        }
        self.assertEqual("rollback_failed", states["effect-route-two"])
        self.assertEqual("applied", states["effect-route-one"])

        self.adapter.rollback_fail = False
        recovered = self.engine.rollback(command, now=BASE)
        self.assertEqual("rollback_failed", recovered.receipt["result"])
        self.assertEqual(
            ["effect-route-two"],
            recovered.receipt["detail"]["failed_effect_ids"],
        )
        self.assertEqual(1, recovered.receipt["detail"]["rolled_back_count"])
        self.assertEqual(2, len(recovered.receipt["adapter_receipt_hashes"]))
        final_states = {
            item["effect_instance_id"]: item["state"]
            for item in self.ledger.get_proposal(proposal["proposal_id"])[
                "effects_state"
            ]
        }
        self.assertEqual("rollback_failed", final_states["effect-route-two"])
        self.assertEqual("rolled_back", final_states["effect-route-one"])

    def test_pause_resume_and_kill_are_explicit_durable_commands(self) -> None:
        proposal = self.preview()
        self.approve(proposal, "approver-one", "approver-two")
        paused_receipt = self.engine.control(
            self.command(proposal, "pause", nonce="pause-response"), now=BASE
        )
        self.assertEqual("paused", paused_receipt.receipt["result"])
        paused = self.ledger.get_proposal(proposal["proposal_id"])
        resumed_receipt = self.engine.control(
            self.command(paused, "resume", nonce="resume-response"), now=BASE
        )
        self.assertEqual("awaiting_approval", resumed_receipt.receipt["result"])
        resumed = self.ledger.get_proposal(proposal["proposal_id"])
        killed = self.engine.control(
            self.command(resumed, "kill", nonce="kill-response"), now=BASE
        )
        self.assertEqual("killed", killed.receipt["result"])
        self.assertEqual([], self.adapter.apply_calls)

    def test_replay_revocation_and_false_adapter_receipts_fail_closed(self) -> None:
        proposal = self.preview()
        principal, signer = self.actors["approver-one"]
        first = build_response_approval(
            proposal,
            approver_principal_id=principal.principal_id,
            decision="approve",
            signer=signer,
            nonce="immutable-decision",
            now=BASE,
        )
        self.engine.record_approval(first, now=BASE)
        conflict = build_response_approval(
            proposal,
            approver_principal_id=principal.principal_id,
            decision="deny",
            signer=signer,
            nonce="immutable-decision",
            now=BASE,
        )
        with self.assertRaises(ResponseReplay):
            self.engine.record_approval(conflict, now=BASE)

        self.approve(proposal, "approver-two")
        self.registry.revoke_key(signer.key_id)
        status = self.engine.status(proposal["proposal_id"], now=BASE)
        self.assertEqual(1, status["approval_summary"]["current_approvals"])
        self.assertEqual(1, status["approval_summary"]["invalid_or_revoked"])
        command = self.command(proposal, "execute_stage", stage_index=0, nonce="revoked-approval")
        with self.assertRaises(ResponseAuthorizationError):
            self.engine.execute_stage(command, now=BASE)
        self.assertEqual([], self.adapter.apply_calls)

        # A fresh fixture demonstrates a target adapter cannot claim success
        # with a receipt bound to another resource.
        self.tearDown()
        self.setUp()
        proposal = self.preview()
        self.approve(proposal, "approver-one", "approver-two")
        self.adapter.bad_binding = True
        receipt = self.engine.execute_stage(
            self.command(proposal, "execute_stage", stage_index=0, nonce="bad-adapter-binding"),
            now=BASE,
        )
        self.assertEqual("rollback_required", receipt.receipt["result"])
        self.assertNotEqual("awaiting_retest", self.ledger.get_proposal(proposal["proposal_id"])["state"])
        required = self.ledger.get_proposal(proposal["proposal_id"])
        kill = self.engine.control(
            self.command(
                required,
                "kill",
                nonce="unknown-effect-kill-must-preserve-rollback",
            ),
            now=BASE,
        )
        self.assertEqual("rollback_required", kill.receipt["result"])
        required = self.ledger.get_proposal(proposal["proposal_id"])
        unresolved = self.engine.rollback(
            self.command(
                required,
                "rollback",
                nonce="unknown-effect-cannot-fake-rollback",
            ),
            now=BASE,
        )
        self.assertEqual("rollback_failed", unresolved.receipt["result"])

    def test_approval_status_and_execution_share_one_validity_evaluator(self) -> None:
        proposal = self.preview()
        principal, signer = self.actors["approver-one"]
        valid = build_response_approval(
            proposal,
            approver_principal_id=principal.principal_id,
            decision="approve",
            signer=signer,
            nonce="approval-time-binding",
            now=BASE,
        )
        wrong_time = SignedResponseApproval(
            valid.approval,
            sign_payload(
                valid.approval,
                purpose=APPROVAL_SIGNATURE_PURPOSE,
                signer=signer,
                signed_at=(BASE - timedelta(seconds=1)).isoformat(),
            ),
        )
        with self.assertRaises(ResponseAuthorizationError):
            self.engine.record_approval(wrong_time, now=BASE)

        self.approve(
            proposal,
            "approver-one",
            "approver-two",
            "approver-operator",
        )
        revoked_signer = self.actors["approver-operator"][1]
        self.registry.revoke_key(revoked_signer.key_id)
        status = self.engine.status(proposal["proposal_id"], now=BASE)
        self.assertEqual(2, status["approval_summary"]["current_approvals"])
        self.assertEqual(1, status["approval_summary"]["invalid_or_revoked"])

        receipt = self.engine.execute_stage(
            self.command(
                proposal,
                "execute_stage",
                stage_index=0,
                nonce="approval-evaluator-parity",
            ),
            now=BASE,
        )
        self.assertEqual("stage_complete", receipt.receipt["result"])
        self.assertEqual(["effect-route-one"], self.adapter.apply_calls)

    def test_adapter_contract_is_bound_to_the_approved_preview(self) -> None:
        self.adapter.contract = AdapterContract(
            adapter_id="registry-route-guard",
            owner_node_id="target-owner-node",
            actions={
                "disable-route": AdapterActionContract(
                    action_id="disable-route",
                    rollback_action_id="restore-route",
                    allowed_parameter_keys=frozenset({"desired_state"}),
                    resource_kind="registry-route",
                    minimum_risk="low",
                )
            },
        )
        proposal = self.preview(risk="low")
        self.assertEqual("low", proposal["risk_tier"])
        self.assertEqual(1, proposal["required_approvals"])
        self.approve(proposal, "approver-one")

        self.adapter.contract = AdapterContract(
            adapter_id="registry-route-guard",
            owner_node_id="target-owner-node",
            actions={
                "disable-route": AdapterActionContract(
                    action_id="disable-route",
                    rollback_action_id="restore-route",
                    allowed_parameter_keys=frozenset({"desired_state"}),
                    resource_kind="registry-route",
                    minimum_risk="critical",
                )
            },
        )
        with self.assertRaises(ResponseAuthorizationError):
            self.engine.execute_stage(
                self.command(
                    proposal,
                    "execute_stage",
                    stage_index=0,
                    nonce="adapter-risk-drift",
                ),
                now=BASE,
            )
        self.assertEqual([], self.adapter.apply_calls)
        self.assertIsNone(
            self.ledger.command_status(
                self.command(
                    proposal,
                    "execute_stage",
                    stage_index=0,
                    nonce="adapter-risk-drift",
                )
            )
        )

    def test_card_cannot_remove_rollback_or_add_open_ended_authority(self) -> None:
        unsafe = self.card()
        unsafe["rollback"]["required"] = False
        with self.assertRaises(ResponsePolicyError):
            sign_response_playbook(unsafe, signer=self.actors["author"][1], now=BASE)
        unsafe = self.card()
        unsafe["allowed_effects"][0]["parameter_keys"] = ["shell_command"]
        with self.assertRaises(ResponsePolicyError):
            sign_response_playbook(unsafe, signer=self.actors["author"][1], now=BASE)
        unsafe = self.card()
        unsafe["allowed_effects"][0]["action_id"] = "shell-command"
        with self.assertRaises(ResponsePolicyError):
            sign_response_playbook(unsafe, signer=self.actors["author"][1], now=BASE)
        unsafe = self.card()
        unsafe["budgets"]["max_concurrency"] = 2
        with self.assertRaises(ResponsePolicyError):
            sign_response_playbook(unsafe, signer=self.actors["author"][1], now=BASE)

    def test_card_evidence_policy_controls_context_adapter_and_retest(self) -> None:
        card = self.card()
        card["evidence_policy"]["allowed_classifications"] = ["encrypted-local"]
        context = self.context()
        context["evidence_refs"] = [
            {**EVIDENCE[0], "classification": "sanitized-summary"}
        ]
        signed = sign_response_playbook(
            card, signer=self.actors["author"][1], now=BASE
        )
        with self.assertRaises(ResponsePolicyError):
            self.engine.preview(signed, context, now=BASE)

        minimum_card = self.card()
        minimum_card["evidence_policy"]["minimum_refs"] = 2
        minimum_card["evidence_policy"]["allowed_classifications"] = [
            "encrypted-local"
        ]
        second_reference = {
            **EVIDENCE[0],
            "manifest_id": "manifest-response-two",
            "artifact_sha256": "f" * 64,
        }
        minimum_context = self.context()
        minimum_context["evidence_refs"] = [EVIDENCE[0], second_reference]
        proposal = self.engine.preview(
            sign_response_playbook(
                minimum_card,
                signer=self.actors["author"][1],
                now=BASE,
            ),
            minimum_context,
            now=BASE,
        )
        self.approve(proposal, "approver-one", "approver-two")
        failed = self.engine.execute_stage(
            self.command(
                proposal,
                "execute_stage",
                stage_index=0,
                nonce="adapter-evidence-below-card-minimum",
            ),
            now=BASE,
        )
        self.assertEqual("rollback_required", failed.receipt["result"])

    def test_retest_evidence_must_meet_card_minimum(self) -> None:
        card = self.card()
        card["evidence_policy"]["minimum_refs"] = 2
        card["evidence_policy"]["allowed_classifications"] = ["encrypted-local"]
        second_reference = {
            **EVIDENCE[0],
            "manifest_id": "manifest-response-two",
            "artifact_sha256": "f" * 64,
        }
        context = self.context()
        context["evidence_refs"] = [EVIDENCE[0], second_reference]
        self.adapter.evidence_refs = [EVIDENCE[0], second_reference]
        proposal = self.engine.preview(
            sign_response_playbook(
                card, signer=self.actors["author"][1], now=BASE
            ),
            context,
            now=BASE,
        )
        self.approve(proposal, "approver-one", "approver-two")
        self.engine.execute_stage(
            self.command(
                proposal,
                "execute_stage",
                stage_index=0,
                nonce="retest-minimum-stage-one",
            ),
            now=BASE,
        )
        staged = self.ledger.get_proposal(proposal["proposal_id"])
        self.engine.execute_stage(
            self.command(
                staged,
                "execute_stage",
                stage_index=1,
                nonce="retest-minimum-stage-two",
            ),
            now=BASE,
        )
        awaiting = self.ledger.get_proposal(proposal["proposal_id"])
        retest = build_retest_receipt(
            awaiting,
            retester_principal_id=self.actors["retester"][0].principal_id,
            passed=True,
            before_state_sha256="1" * 64,
            after_state_sha256="2" * 64,
            evidence_refs=EVIDENCE,
            signer=self.actors["retester"][1],
            nonce="retest-below-card-minimum",
            now=BASE,
        )
        command = self.command(
            awaiting,
            "record_retest",
            actor="retester",
            detail_sha256=digest(retest.to_dict()),
            nonce="reject-retest-below-card-minimum",
        )
        with self.assertRaises(ResponsePolicyError):
            self.engine.record_retest(command, retest, now=BASE)

    def test_published_response_contracts_parse_with_stable_ids(self) -> None:
        expected = {
            "response-playbook.schema.json": "hapa.red-team.signed-response-playbook.v1",
            "response-approval.schema.json": "hapa.red-team.signed-response-approval.v1",
            "response-command.schema.json": "hapa.red-team.signed-response-command.v1",
            "response-authority-decision.schema.json": "hapa.red-team.signed-response-authority-decision.v1",
            "response-adapter-receipt.schema.json": "hapa.red-team.signed-response-adapter-receipt.v1",
            "response-retest-receipt.schema.json": "hapa.red-team.signed-response-retest-receipt.v1",
            "response-action-receipt.schema.json": "hapa.red-team.signed-response-action-receipt.v1",
        }
        for filename, schema_id in expected.items():
            with self.subTest(filename=filename):
                schema = json.loads(
                    (ROOT / "docs" / "contracts" / filename).read_text()
                )
                self.assertEqual(schema_id, schema["$id"])
                self.assertEqual("object", schema["type"])
                self.assertFalse(schema["additionalProperties"])


if __name__ == "__main__":
    unittest.main()
