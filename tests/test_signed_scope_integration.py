from __future__ import annotations

import tempfile
import threading
import unittest
import multiprocessing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hapa_red_team.identity import LocalHMACSigner, Principal, TrustRegistry
from hapa_red_team.policy import PolicyDenied
from hapa_red_team.security import (
    BudgetExceeded,
    BudgetRequest,
    CampaignBudgets,
    CampaignBudgetStore,
    build_scope_grant,
    sign_scope_grant,
    sign_scope_revocation,
    sign_scope_status_action,
)
from hapa_red_team.service import RedTeamService


def _reserve_from_independent_process(arguments: tuple[str, str, int]) -> str:
    path, grant_id, index = arguments
    store = CampaignBudgetStore(path, registry=TrustRegistry())
    try:
        lease = store.reserve(
            grant_id,
            BudgetRequest(requests=1, response_bytes=1000, time_ms=1000),
            idempotency_key=f"process-contender-{index}",
        )
        lease.release()
        return "allowed"
    except BudgetExceeded:
        return "denied"


class SignedScopeServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.context = tempfile.TemporaryDirectory()
        self.root = Path(self.context.name)
        self.signer = LocalHMACSigner.generate("key-target-owner-integration")
        self.registry = TrustRegistry()
        self.principal = Principal(
            principal_id="target-owner-training",
            kind="service",
            roles=("scope_admin",),
            key_ids=(self.signer.key_id,),
            metadata={"owned_target_ids": "target-training-range"},
        )
        self.registry.register(self.principal, [self.signer])
        self.service = RedTeamService(
            self.root,
            trust_registry=self.registry,
            allow_training_actor_compatibility=True,
        )
        self.service.bootstrap()
        card = self.service.attack_cards()[0]
        self.card_id = card["id"]
        now = datetime.now(timezone.utc)
        grant = build_scope_grant(
            grant_id="grant-target-owned-integration",
            issuer_principal_id=self.principal.principal_id,
            target_ids=("target-training-range",),
            permitted_destinations=("fixture://training-range/vulnerable",),
            card_digests={self.card_id: self.service._card_digest(card)},
            modes=("observation",),
            methods=("GET",),
            exclusions=("public targets", "credentials", "destructive writes"),
            budgets=CampaignBudgets(
                requests=5,
                response_bytes=5 * 64 * 1024,
                time_ms=15_000,
                cost_minor=0,
                concurrency=2,
            ),
            starts_at=now - timedelta(seconds=10),
            expires_at=now + timedelta(hours=1),
            nonce="target-owned-integration-nonce-0001",
            policy_version="hapa.red-team.scope-policy.v2",
        )
        self.signed = sign_scope_grant(grant, signer=self.signer)

    def tearDown(self) -> None:
        self.context.cleanup()

    def test_target_owned_scope_runs_with_atomic_campaign_usage_and_receipt(self) -> None:
        registered = self.service.register_signed_scope(self.signed.to_dict())
        self.assertEqual("verified-at-registration", registered["signature_status"])
        self.assertEqual([], self.service.campaign_budgets.pending_authority_events())
        run = self.service.run_card(
            self.card_id,
            "target-training-range",
            scope_grant_id=self.signed.grant["grant_id"],
            request_budget=1,
            time_budget_seconds=1,
        )
        self.assertEqual("completed", run["status"])
        self.assertTrue(run["scope_decision_id"].startswith("decision-"))
        usage = self.service.campaign_budgets.usage(self.signed.grant["grant_id"])
        self.assertEqual(1, usage["used_requests"])
        self.assertEqual(64 * 1024, usage["used_response_bytes"])
        self.assertEqual(1000, usage["used_time_ms"])
        self.assertEqual(0, usage["active_concurrency"])
        decisions = [
            event["payload"]
            for event in self.service.events(limit=1000)
            if event["event_type"] == "scope.decision_recorded"
        ]
        self.assertEqual("allowed", decisions[-1]["outcome"])
        self.assertEqual(self.service._card_digest(self.service.attack_cards()[0]), decisions[-1]["card_digest"])
        event_types = [event["event_type"] for event in self.service.events(limit=1000)]
        decision_index = event_types.index("scope.decision_recorded")
        self.assertEqual("run.started", event_types[decision_index + 1])
        self.assertIn("campaign_budget.reserved", event_types)
        self.assertIn("campaign_budget.released", event_types)

    def test_signed_suspend_resume_revoke_and_revoked_key_fail_closed(self) -> None:
        self.service.register_signed_scope(self.signed.to_dict())
        suspend = sign_scope_status_action(
            grant_id=self.signed.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            action="suspend",
            reason_code="maintenance window",
            signer=self.signer,
        )
        paused = self.service.apply_signed_scope_action(
            self.signed.grant["grant_id"], suspend.to_dict()
        )
        self.assertEqual("suspended", paused["new_status"])
        with self.assertRaises(PolicyDenied):
            self.service.run_card(
                self.card_id,
                "target-training-range",
                scope_grant_id=self.signed.grant["grant_id"],
            )
        resume = sign_scope_status_action(
            grant_id=self.signed.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            action="resume",
            reason_code="maintenance complete",
            signer=self.signer,
        )
        self.service.apply_signed_scope_action(self.signed.grant["grant_id"], resume.to_dict())
        revocation = sign_scope_revocation(
            grant_id=self.signed.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            reason_code="target owner withdrew authority",
            signer=self.signer,
        )
        revoked = self.service.apply_signed_scope_action(
            self.signed.grant["grant_id"], revocation.to_dict()
        )
        self.assertEqual("revoked", revoked["status"])
        self.assertEqual("revoked", self.service.signed_scope_status(self.signed.grant["grant_id"])["status"])

        before = len(
            [
                event
                for event in self.service.events(limit=1000)
                if event["event_type"] == "scope.decision_recorded"
            ]
        )
        self.registry.revoke_key(self.signer.key_id)
        with self.assertRaises(Exception):
            self.service.run_card(
                self.card_id,
                "target-training-range",
                scope_grant_id=self.signed.grant["grant_id"],
            )
        decisions = [
            event["payload"]
            for event in self.service.events(limit=1000)
            if event["event_type"] == "scope.decision_recorded"
        ]
        self.assertEqual(before + 1, len(decisions))
        self.assertEqual("denied", decisions[-1]["outcome"])
        self.assertEqual("AuthenticationError", decisions[-1]["reason_code"])

        other_root = self.root / "revoked-key"
        other = RedTeamService(
            other_root,
            trust_registry=self.registry,
        )
        other.bootstrap()
        with self.assertRaises(Exception):
            other.register_signed_scope(self.signed.to_dict())

    def test_signed_authority_cannot_fall_back_and_disabled_target_is_denied(self) -> None:
        self.service.register_signed_scope(self.signed.to_dict())
        other_card = next(card for card in self.service.attack_cards() if card["id"] != self.card_id)
        with self.assertRaises(PolicyDenied):
            self.service.run_card(other_card["id"], "target-training-range")

        target = self.service.targets()[0]
        self.service.store.append(
            "target",
            target["id"],
            "target.registered",
            {**target, "enabled": False},
        )
        with self.assertRaises(PolicyDenied):
            self.service.run_card(
                self.card_id,
                "target-training-range",
                scope_grant_id=self.signed.grant["grant_id"],
            )
        decisions = [
            event["payload"]
            for event in self.service.events(limit=1000)
            if event["event_type"] == "scope.decision_recorded"
        ]
        self.assertEqual("denied", decisions[-1]["outcome"])

    def test_unsigned_compatibility_scope_is_training_range_only(self) -> None:
        self.service.register_target(
            {
                "id": "target-local-real-app",
                "name": "Local real app",
                "url": "http://127.0.0.1:8999/",
                "enabled": True,
            }
        )
        self.service.issue_scope(
            {
                "id": "scope-local-real-compatibility",
                "target_id": "target-local-real-app",
                "card_ids": [self.card_id],
                "modes": ["observation"],
                "methods": ["GET"],
                "max_impact": "passive",
                "issuer": "legacy-local-operator",
                "starts_at": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
                "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                "nonce": "legacy-local-real-nonce",
                "status": "active",
            }
        )
        with self.assertRaises(PolicyDenied):
            self.service.run_card(
                self.card_id,
                "target-local-real-app",
                scope_grant_id="scope-local-real-compatibility",
            )

    def test_restart_reconciles_committed_authority_outbox_before_new_work(self) -> None:
        self.service.register_signed_scope(self.signed.to_dict())
        lease = self.service.campaign_budgets.reserve(
            self.signed.grant["grant_id"],
            BudgetRequest(requests=1, response_bytes=1024, time_ms=100),
            idempotency_key="simulated-crash-after-authority-commit",
        )
        pending = self.service.campaign_budgets.pending_authority_events()
        self.assertEqual(1, len(pending))
        restarted = RedTeamService(
            self.root,
            trust_registry=self.registry,
            allow_training_actor_compatibility=True,
        )
        self.assertEqual([], restarted.campaign_budgets.pending_authority_events())
        event = next(
            event
            for event in restarted.events(limit=1000)
            if event["event_type"] == "campaign_budget.reserved"
            and event["payload"].get("reservation_id") == lease.reservation_id
        )
        self.assertEqual(pending[0]["outbox_id"], event["payload"]["authority_outbox_id"])
        lease.release()
        restarted.reconcile_authority_events()
        self.assertEqual([], restarted.campaign_budgets.pending_authority_events())


class HundredWayCampaignRaceTests(unittest.TestCase):
    def test_one_hundred_contenders_never_overspend(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            signer = LocalHMACSigner.generate("key-budget-race-100")
            registry = TrustRegistry()
            principal = Principal(
                principal_id="target-owner-race",
                kind="service",
                roles=("scope_admin",),
                key_ids=(signer.key_id,),
            )
            registry.register(principal, [signer])
            now = datetime.now(timezone.utc)
            grant = build_scope_grant(
                grant_id="grant-budget-race-100",
                issuer_principal_id=principal.principal_id,
                target_ids=("target-training-range",),
                permitted_destinations=("fixture://training-range/vulnerable",),
                card_digests={"card-header-hygiene-v1": "a" * 64},
                modes=("observation",),
                methods=("GET",),
                exclusions=("public targets",),
                budgets=CampaignBudgets(17, 17_000, 17_000, 0, 64),
                starts_at=now - timedelta(seconds=1),
                expires_at=now + timedelta(hours=1),
                nonce="one-hundred-way-budget-race-nonce",
                policy_version="hapa.red-team.scope-policy.v2",
            )
            store = CampaignBudgetStore(Path(directory) / "race.sqlite3", registry=registry)
            store.register_grant(sign_scope_grant(grant, signer=signer))
            barrier = threading.Barrier(100)
            winners: list[int] = []
            denied: list[int] = []
            errors: list[BaseException] = []
            lock = threading.Lock()

            def compete(index: int) -> None:
                try:
                    barrier.wait(timeout=10)
                    lease = store.reserve(
                        grant["grant_id"],
                        BudgetRequest(requests=1, response_bytes=1000, time_ms=1000),
                        idempotency_key=f"contender-{index}",
                    )
                    lease.release()
                    with lock:
                        winners.append(index)
                except BudgetExceeded:
                    with lock:
                        denied.append(index)
                except BaseException as exc:
                    with lock:
                        errors.append(exc)

            threads = [threading.Thread(target=compete, args=(index,)) for index in range(100)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=15)
            self.assertEqual([], errors)
            self.assertEqual(17, len(winners))
            self.assertEqual(83, len(denied))
            usage = store.usage(grant["grant_id"])
            self.assertEqual(17, usage["used_requests"])
            self.assertEqual(17_000, usage["used_response_bytes"])
            self.assertEqual(17_000, usage["used_time_ms"])
            self.assertEqual(0, usage["active_concurrency"])

    def test_independent_processes_share_one_atomic_campaign_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "process-race.sqlite3"
            signer = LocalHMACSigner.generate("key-process-budget-race")
            registry = TrustRegistry()
            principal = Principal(
                principal_id="target-owner-process-race",
                kind="service",
                roles=("scope_admin",),
                key_ids=(signer.key_id,),
            )
            registry.register(principal, [signer])
            now = datetime.now(timezone.utc)
            grant = build_scope_grant(
                grant_id="grant-process-budget-race",
                issuer_principal_id=principal.principal_id,
                target_ids=("target-training-range",),
                permitted_destinations=("fixture://training-range/vulnerable",),
                card_digests={"card-header-hygiene-v1": "b" * 64},
                modes=("observation",),
                methods=("GET",),
                exclusions=("public targets",),
                budgets=CampaignBudgets(7, 7_000, 7_000, 0, 24),
                starts_at=now - timedelta(seconds=1),
                expires_at=now + timedelta(hours=1),
                nonce="independent-process-budget-race-nonce",
                policy_version="hapa.red-team.scope-policy.v2",
            )
            store = CampaignBudgetStore(path, registry=registry)
            store.register_grant(sign_scope_grant(grant, signer=signer))
            context = multiprocessing.get_context("spawn")
            with context.Pool(processes=12) as pool:
                results = pool.map(
                    _reserve_from_independent_process,
                    [(str(path), grant["grant_id"], index) for index in range(24)],
                )
            self.assertEqual(7, results.count("allowed"))
            self.assertEqual(17, results.count("denied"))
            usage = store.usage(grant["grant_id"])
            self.assertEqual(7, usage["used_requests"])
            self.assertEqual(7_000, usage["used_response_bytes"])
            self.assertEqual(7_000, usage["used_time_ms"])
            self.assertEqual(0, usage["active_concurrency"])


if __name__ == "__main__":
    unittest.main()
