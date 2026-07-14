from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from hapa_red_team.identity import (
    AuthenticationError,
    AuthorizationError,
    LocalHMACSigner,
    Principal,
    TrustRegistry,
)
from hapa_red_team.operations import PermanentJobError
from hapa_red_team.policy import PolicyDenied
from hapa_red_team.security import (
    build_watch_delegation,
    sign_control_action,
    sign_watch_delegation,
    verify_watch_delegation,
)
from hapa_red_team.service import RedTeamService


class NativeTestSigner(LocalHMACSigner):
    """Test verifier with native assurance metadata; no production key material."""

    algorithm = "ed25519"
    assurance = "hapa-crypto-asymmetric-native-owner"


class ActorAttributionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.registry = TrustRegistry()
        self.actors = {}
        for role, avatar_id in (
            ("discoverer", "avatar-vigil"),
            ("verifier", "avatar-vera"),
            ("resolver", "avatar-patch"),
            ("retester", "avatar-steward"),
            ("reward_approver", "avatar-approver"),
        ):
            signer = NativeTestSigner.generate(f"key-native-{role}")
            principal = Principal(
                principal_id=f"principal-native-{role}",
                kind="human",
                roles=(role,),
                key_ids=(signer.key_id,),
                metadata={"avatar_id": avatar_id},
            )
            self.registry.register(principal, [signer])
            self.actors[role] = (principal, signer, avatar_id)
        self.service = RedTeamService(
            self.root,
            trust_registry=self.registry,
            allow_training_actor_compatibility=True,
        )
        self.service.bootstrap()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def action(self, role: str, permission: str, resource_id: str):
        principal, signer, avatar_id = self.actors[role]
        return sign_control_action(
            principal_id=principal.principal_id,
            avatar_id=avatar_id,
            permission=permission,
            resource_id=resource_id,
            signer=signer,
        )

    def training_plan(self, plan_id: str, *, enabled: bool = True):
        return self.service.configure_watch_plan(
            {
                "plan_id": plan_id,
                "target_id": "target-training-range",
                "card_id": "card-header-hygiene-v1",
                "scope_grant_id": "scope-training-range-v1",
                "interval_seconds": 60,
                "request_budget": 1,
                "time_budget_seconds": 3,
                "enabled": enabled,
                "actor_mode": "training-range-local-compatibility",
            }
        )

    def test_default_and_unmarked_training_paths_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as state_root:
            strict = RedTeamService(state_root)
            strict.bootstrap()
            with self.assertRaises(AuthenticationError):
                strict.run_card(
                    "card-header-hygiene-v1", "target-training-range"
                )
            with self.assertRaises(AuthorizationError):
                strict.run_card(
                    "card-header-hygiene-v1",
                    "target-training-range",
                    training_range_compatibility=True,
                )

    def test_native_lifecycle_records_actor_chain_and_rejects_replay(self) -> None:
        run_action = self.action(
            "discoverer",
            "watch.run",
            "assessment:target-training-range:card-auth-guard-v1",
        )
        run = self.service.run_card(
            "card-auth-guard-v1",
            "target-training-range",
            actor_action=run_action,
        )
        finding_id = run["finding_ids"][0]
        self.assertTrue(run["actor_attribution"]["native_owner_verified"])
        with self.assertRaises(AuthenticationError):
            self.service.run_card(
                "card-auth-guard-v1",
                "target-training-range",
                actor_action=run_action,
            )
        self.service.verify_finding(
            finding_id,
            actor_action=self.action(
                "verifier", "evidence.write", f"verify:{finding_id}"
            ),
        )
        self.service.resolve_finding(
            finding_id,
            "Bounded repair recorded.",
            actor_action=self.action(
                "resolver", "evidence.write", f"resolve:{finding_id}"
            ),
        )
        self.service.retest_finding(
            finding_id,
            actor_action=self.action(
                "retester", "evidence.write", f"retest:{finding_id}"
            ),
        )
        proposal = self.service.propose_reward(finding_id)
        self.assertTrue(proposal["verified_actor_chain"])
        self.assertTrue(proposal["native_actor_chain"])
        self.assertTrue(proposal["reward_funding_eligible"])
        approval = self.service.approve_reward(
            proposal["id"],
            actor_action=self.action(
                "reward_approver", "reward.approve", f"approve:{proposal['id']}"
            ),
        )
        self.assertTrue(approval["actor_attribution"]["principal_verified"])
        self.assertEqual("settlement_unavailable", approval["state"])
        self.assertTrue(
            all("actor_attribution" in item for item in self.service.xp_events())
        )
        self.assertTrue(
            all("actor_attribution" in item for item in self.service.memories())
        )

    def test_wrong_resource_role_avatar_session_and_revoked_key_fail(self) -> None:
        with self.assertRaises(AuthorizationError):
            self.service.run_card(
                "card-header-hygiene-v1",
                "target-training-range",
                actor_action=self.action(
                    "verifier", "evidence.write", "verify:not-a-run"
                ),
            )
        wrong_resource = self.action(
            "discoverer", "watch.run", "assessment:target-training-range:wrong-card"
        )
        with self.assertRaises(AuthorizationError):
            self.service.run_card(
                "card-header-hygiene-v1",
                "target-training-range",
                actor_action=wrong_resource,
            )
        correct = self.action(
            "discoverer",
            "watch.run",
            "assessment:target-training-range:card-header-hygiene-v1",
        )
        with self.assertRaises(AuthorizationError):
            self.service.run_card(
                "card-header-hygiene-v1",
                "target-training-range",
                actor_action=correct,
                authenticated_principal_id="principal-different-session",
            )
        self.service.register_avatar(
            {
                "id": "avatar-impostor",
                "name": "Impostor",
                "role": "reconnaissance",
                "description": "Adversarial identity-binding fixture.",
            }
        )
        with self.assertRaises(AuthorizationError):
            self.service.run_card(
                "card-header-hygiene-v1",
                "target-training-range",
                avatar_id="avatar-impostor",
                actor_action=self.action(
                    "discoverer",
                    "watch.run",
                    "assessment:target-training-range:card-header-hygiene-v1",
                ),
            )
        principal, signer, _avatar = self.actors["discoverer"]
        revoked = sign_control_action(
            principal_id=principal.principal_id,
            avatar_id="avatar-vigil",
            permission="watch.run",
            resource_id="assessment:target-training-range:card-header-hygiene-v1",
            signer=signer,
        )
        self.registry.revoke_key(signer.key_id)
        with self.assertRaises(AuthenticationError):
            self.service.run_card(
                "card-header-hygiene-v1",
                "target-training-range",
                actor_action=revoked,
            )

    def test_future_watch_delegation_is_rejected(self) -> None:
        principal, signer, avatar_id = self.actors["discoverer"]
        now = datetime.now(timezone.utc)
        with self.assertRaises(PolicyDenied):
            build_watch_delegation(
                delegation_id="delegation-future",
                issuer_principal_id=principal.principal_id,
                avatar_id=avatar_id,
                plan_id="plan-future",
                plan_generation=1,
                target_id="target-training-range",
                card_id="card-header-hygiene-v1",
                card_digest="a" * 64,
                plan_contract_hash="b" * 64,
                scope_grant_id="scope-training-range-v1",
                scope_authority_hash="sha256:" + "c" * 64,
                starts_at=now + timedelta(hours=1),
                expires_at=now + timedelta(hours=2),
                nonce="future-delegation-nonce-001",
            )
        valid = build_watch_delegation(
            delegation_id="delegation-expiry",
            issuer_principal_id=principal.principal_id,
            avatar_id=avatar_id,
            plan_id="plan-expiry",
            plan_generation=1,
            target_id="target-training-range",
            card_id="card-header-hygiene-v1",
            card_digest="a" * 64,
            plan_contract_hash="b" * 64,
            scope_grant_id="scope-training-range-v1",
            scope_authority_hash="sha256:" + "c" * 64,
            starts_at=now - timedelta(minutes=1),
            expires_at=now + timedelta(minutes=1),
            nonce="expiry-delegation-nonce-001",
        )
        signed = sign_watch_delegation(valid, signer=signer)
        with self.assertRaises(PolicyDenied):
            verify_watch_delegation(
                signed, registry=self.registry, now=now + timedelta(minutes=2)
            )

    def native_delegation(self, plan_id: str):
        challenge = self.service.watch_plan_delegation_challenge(
            {
                "plan_id": plan_id,
                "target_id": "target-training-range",
                "card_id": "card-header-hygiene-v1",
                "scope_grant_id": "scope-training-range-v1",
                "interval_seconds": 60,
                "request_budget": 1,
                "time_budget_seconds": 3,
                "enabled": True,
            }
        )
        principal, signer, avatar_id = self.actors["discoverer"]
        now = datetime.now(timezone.utc)
        delegation = build_watch_delegation(
            delegation_id=f"delegation-{plan_id}",
            issuer_principal_id=principal.principal_id,
            avatar_id=avatar_id,
            plan_id=plan_id,
            plan_generation=challenge["plan_generation"],
            target_id=challenge["target_id"],
            card_id=challenge["card_id"],
            card_digest=challenge["card_digest"],
            plan_contract_hash=challenge["plan_contract_hash"],
            scope_grant_id=challenge["scope_grant_id"],
            scope_authority_hash=challenge["scope_authority_hash"],
            starts_at=now - timedelta(minutes=1),
            expires_at=now + timedelta(hours=1),
            nonce=f"nonce-{plan_id}-native-delegation",
        )
        return sign_watch_delegation(delegation, signer=signer)

    def test_native_watch_delegation_restart_tamper_and_revocation(self) -> None:
        signed = self.native_delegation("plan-native-watch")
        tampered = signed.to_dict()
        tampered["delegation"] = dict(tampered["delegation"])
        tampered["delegation"]["plan_contract_hash"] = "0" * 64
        with self.assertRaises(AuthenticationError):
            self.service.configure_watch_plan(
                {
                    "plan_id": "plan-native-watch",
                    "target_id": "target-training-range",
                    "card_id": "card-header-hygiene-v1",
                    "scope_grant_id": "scope-training-range-v1",
                    "interval_seconds": 60,
                    "request_budget": 1,
                    "time_budget_seconds": 3,
                    "enabled": True,
                    "actor_delegation": tampered,
                }
            )
        plan = self.service.configure_watch_plan(
            {
                "plan_id": "plan-native-watch",
                "target_id": "target-training-range",
                "card_id": "card-header-hygiene-v1",
                "scope_grant_id": "scope-training-range-v1",
                "interval_seconds": 60,
                "request_budget": 1,
                "time_budget_seconds": 3,
                "enabled": True,
                "actor_delegation": signed.to_dict(),
            }
        )
        self.assertTrue(plan["actor_attribution"]["native_owner_verified"])
        restarted = RedTeamService(self.root, trust_registry=self.registry)
        authority = restarted._validate_watch_plan_actor_authority(
            restarted.watch_plan("plan-native-watch")
        )
        self.assertTrue(authority["principal_verified"])
        empty_restart = RedTeamService(self.root)
        with self.assertRaises(AuthenticationError):
            empty_restart.control_supervisor("start")

        jobs = self.service.watch_plans.enqueue_due(self.service.jobs)
        self.assertEqual(1, len(jobs))
        job = jobs[0]
        contract = self.service.jobs.contract(job["job_id"])
        self.assertIsNotNone(contract)

        discoverer, _signer, _avatar = self.actors["discoverer"]
        self.registry.revoke_key(discoverer.key_ids[0])
        with self.assertRaises(PermanentJobError):
            self.service._execute_watch_job(job["payload"], job)

    def test_native_delegated_child_is_idempotent_and_attributed(self) -> None:
        signed = self.native_delegation("plan-native-child")
        specification = {
                "plan_id": "plan-native-child",
                "target_id": "target-training-range",
                "card_id": "card-header-hygiene-v1",
                "scope_grant_id": "scope-training-range-v1",
                "interval_seconds": 60,
                "request_budget": 1,
                "time_budget_seconds": 3,
                "enabled": True,
                "actor_delegation": signed.to_dict(),
            }
        first_plan = self.service.configure_watch_plan(specification)
        repeated_plan = self.service.configure_watch_plan(specification)
        self.assertEqual(first_plan["generation"], repeated_plan["generation"])
        self.assertEqual(
            first_plan["plan_contract_hash"], repeated_plan["plan_contract_hash"]
        )
        job = self.service.watch_plans.enqueue_due(self.service.jobs)[0]
        first = self.service._execute_watch_job(job["payload"], job)
        second = self.service._execute_watch_job(job["payload"], job)
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(
            "native-watch-delegation-child",
            first["actor_attribution"]["verification_mode"],
        )
        child_receipts = list(
            self.service.store.iter_events(
                event_type="actor.watch_delegation_child_recorded"
            )
        )
        self.assertEqual(1, len(child_receipts))

    def test_training_plan_can_migrate_only_with_a_new_native_delegation(self) -> None:
        training = self.training_plan("plan-migrate-native", enabled=False)
        signed = self.native_delegation("plan-migrate-native")
        migrated = self.service.configure_watch_plan(
            {
                "plan_id": "plan-migrate-native",
                "target_id": "target-training-range",
                "card_id": "card-header-hygiene-v1",
                "scope_grant_id": "scope-training-range-v1",
                "interval_seconds": 60,
                "request_budget": 1,
                "time_budget_seconds": 3,
                "enabled": True,
                "actor_delegation": signed.to_dict(),
            }
        )
        self.assertEqual(training["generation"] + 1, migrated["generation"])
        self.assertEqual(
            "native-watch-delegation",
            migrated["scope_snapshot"]["actor_mode"],
        )
        self.assertTrue(migrated["actor_attribution"]["native_owner_verified"])

    def test_superseded_generation_is_quarantined_and_training_config_is_idempotent(self) -> None:
        first = self.training_plan("plan-training-idempotent")
        second = self.training_plan("plan-training-idempotent")
        self.assertEqual(first["generation"], second["generation"])
        self.assertEqual(first["plan_contract_hash"], second["plan_contract_hash"])
        jobs = self.service.watch_plans.enqueue_due(self.service.jobs)
        self.assertEqual(1, len(jobs))
        job = jobs[0]
        self.service.configure_watch_plan(
            {
                "plan_id": "plan-training-idempotent",
                "interval_seconds": 120,
                "actor_mode": "training-range-local-compatibility",
            }
        )
        with self.assertRaises(PermanentJobError) as denied:
            self.service._execute_watch_job(job["payload"], job)
        self.assertEqual("watch_plan_generation_superseded", denied.exception.code)

    def test_consumed_training_child_recovers_after_short_proof_expiry(self) -> None:
        self.training_plan("plan-training-expiry")
        job = self.service.watch_plans.enqueue_due(self.service.jobs)[0]
        contract = self.service.jobs.contract(job["job_id"])
        action, resource_id, operation_id = self.service._training_watch_child_action(
            payload=job["payload"], job=job, contract=contract
        )
        target = self.service._one(
            self.service.targets(), "target-training-range", "target"
        )
        self.service._authorize_lifecycle_actor(
            stage="discover",
            avatar_id="avatar-vigil",
            target=target,
            permission="watch.run",
            required_role="discoverer",
            resource_id=resource_id,
            actor_action=action,
            authenticated_principal_id=None,
            training_range_compatibility=False,
            actor_operation_id=operation_id,
        )

        future = datetime.now(timezone.utc) + timedelta(minutes=11)

        class FutureDateTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return future if tz is not None else future.replace(tzinfo=None)

        with mock.patch("hapa_red_team.service.datetime", FutureDateTime):
            run = self.service._execute_watch_job(job["payload"], job)
        self.assertEqual("completed", run["status"])
        consumed = [
            event
            for event in self.service.store.iter_events(
                event_type="actor.control_action_consumed"
            )
            if event["payload"].get("actor_operation_id") == operation_id
        ]
        self.assertEqual(1, len(consumed))


if __name__ == "__main__":
    unittest.main()
