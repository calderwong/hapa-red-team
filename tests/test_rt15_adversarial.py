from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from hapa_red_team.delivery import DeliveryOutbox
from hapa_red_team.identity import LocalHMACSigner, Principal, TrustRegistry
from hapa_red_team.security import CampaignBudgets, build_scope_grant, sign_scope_grant
from hapa_red_team.service import RedTeamService


class SimulatedProcessLoss(BaseException):
    """Fault that bypasses in-process Exception recovery like an abrupt exit."""


class RT15AdversarialTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _due_watch_job(self) -> tuple[RedTeamService, dict]:
        service = RedTeamService(
            self.root, allow_training_actor_compatibility=True
        )
        service.bootstrap()
        service.configure_watch_plan(
            {
                "plan_id": "plan-crash-recovery",
                "actor_mode": "training-range-local-compatibility",
                "target_id": "target-training-range",
                "card_id": "card-auth-guard-v1",
                "scope_grant_id": "scope-training-range-v1",
                "interval_seconds": 60,
                "request_budget": 1,
                "time_budget_seconds": 3,
                "enabled": True,
            }
        )
        tick = service.supervisor.tick(lease_seconds=10)
        self.assertEqual(1, len(tick["enqueued"]))
        job = service.jobs.get(tick["enqueued"][0])
        self.assertIsNotNone(job)
        return service, job or {}

    def _recover_watch_job(self, service: RedTeamService, job: dict) -> dict:
        future = datetime.now(timezone.utc) + timedelta(seconds=3)
        recovered = service.jobs.recover_expired(now=future)
        self.assertEqual(1, recovered["recovered"])
        completed = service.supervisor.run_worker_once(
            "worker-recovered",
            {"watch_cycle": service._execute_watch_job},
            lease_seconds=2,
            now=future,
        )
        self.assertIsNotNone(completed)
        self.assertEqual("succeeded", completed["state"])
        self.assertEqual(job["job_id"], completed["job_id"])
        return completed

    def _assert_exactly_once_watch_effects(
        self, service: RedTeamService, completed: dict
    ) -> None:
        run = completed["result"]
        run_events = service.store.aggregate_events("run", run["id"])
        self.assertEqual(
            1, sum(event["event_type"] == "run.started" for event in run_events)
        )
        self.assertEqual(
            1, sum(event["event_type"] == "run.completed" for event in run_events)
        )
        self.assertFalse(any(event["event_type"] == "run.failed" for event in run_events))
        created = [
            event
            for event in service.store.iter_events(event_type="finding.created")
            if event["payload"].get("run_id") == run["id"]
        ]
        self.assertEqual(run["finding_count"], len(created))
        repeated_same_run = [
            event
            for event in service.store.iter_events(event_type="finding.observed_again")
            if event["payload"].get("run_id") == run["id"]
        ]
        self.assertEqual([], repeated_same_run)
        memories = [
            item
            for item in service.memories()
            if item["kind"] == "run" and item["reference_id"] == run["id"]
        ]
        self.assertEqual(1, len(memories))
        cards = [
            item
            for item in service.card_outbox()
            if item["source_id"] == memories[0]["id"]
        ]
        self.assertEqual(1, len(cards))
        self.assertEqual(1, len(service.runs()))

    def test_scheduler_crash_rolls_back_job_plan_advance_and_receipts(self) -> None:
        service = RedTeamService(
            self.root, allow_training_actor_compatibility=True
        )
        service.bootstrap()
        scheduled_for = "2026-01-01T00:00:00+00:00"
        plan = service.configure_watch_plan(
            {
                "plan_id": "plan-atomic-schedule",
                "actor_mode": "training-range-local-compatibility",
                "target_id": "target-training-range",
                "card_id": "card-auth-guard-v1",
                "scope_grant_id": "scope-training-range-v1",
                "interval_seconds": 60,
                "next_due_at": scheduled_for,
                "request_budget": 1,
                "time_budget_seconds": 3,
                "enabled": True,
            }
        )
        original_enqueue = service.jobs.enqueue

        def crash_after_job_insert(*args, **kwargs):  # noqa: ANN002, ANN003
            original_enqueue(*args, **kwargs)
            raise SimulatedProcessLoss("job inserted before plan advance")

        with mock.patch.object(
            service.jobs, "enqueue", side_effect=crash_after_job_insert
        ):
            with self.assertRaises(SimulatedProcessLoss):
                service.watch_plans.enqueue_due(
                    service.jobs,
                    now=datetime(2026, 1, 1, 0, 0, 1, tzinfo=timezone.utc),
                )

        self.assertEqual([], service.jobs.list_jobs())
        current = service.watch_plan(plan["plan_id"])
        self.assertEqual(plan["next_due_at"], current["next_due_at"])
        self.assertEqual(
            [],
            list(service.store.iter_events(event_type="ops.job.enqueued")),
        )
        self.assertEqual(
            [],
            list(service.store.iter_events(event_type="ops.watch_plan.enqueued")),
        )

    def test_process_loss_at_every_watch_side_effect_boundary_converges(self) -> None:
        boundaries = (
            "run.started",
            "finding.created",
            "run.completed",
            "avatar.memory_recorded",
            "card.outbox_queued",
        )
        for boundary in boundaries:
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as directory:
                self.root = Path(directory)
                service, job = self._due_watch_job()
                fired = False
                original_append = service.store.append
                original_transaction = service.store.append_transaction

                def append(*args, **kwargs):  # noqa: ANN002, ANN003
                    nonlocal fired
                    result = original_append(*args, **kwargs)
                    event_type = args[2] if len(args) > 2 else kwargs.get("event_type")
                    if not fired and event_type == boundary:
                        fired = True
                        raise SimulatedProcessLoss(boundary)
                    return result

                def append_transaction(records):  # noqa: ANN001
                    nonlocal fired
                    material = list(records)
                    result = original_transaction(material)
                    if not fired and boundary == "run.started":
                        fired = True
                        raise SimulatedProcessLoss(boundary)
                    return result

                with mock.patch.object(service.store, "append", side_effect=append), mock.patch.object(
                    service.store, "append_transaction", side_effect=append_transaction
                ):
                    with self.assertRaises(SimulatedProcessLoss):
                        service.supervisor.run_worker_once(
                            "worker-crashed",
                            {"watch_cycle": service._execute_watch_job},
                            lease_seconds=1,
                        )
                self.assertTrue(fired)
                completed = self._recover_watch_job(service, job)
                self._assert_exactly_once_watch_effects(service, completed)

    def test_process_loss_before_queue_output_reuses_terminal_run(self) -> None:
        service, job = self._due_watch_job()
        with mock.patch.object(
            service.jobs,
            "commit_domain_output",
            side_effect=SimulatedProcessLoss("before job output"),
        ):
            with self.assertRaises(SimulatedProcessLoss):
                service.supervisor.run_worker_once(
                    "worker-crashed",
                    {"watch_cycle": service._execute_watch_job},
                    lease_seconds=1,
                )
        with mock.patch("hapa_red_team.service.scan", side_effect=AssertionError("scan replayed")):
            completed = self._recover_watch_job(service, job)
        self._assert_exactly_once_watch_effects(service, completed)

    def test_prevention_blocks_new_lease_and_pre_dispatch_race(self) -> None:
        service, job = self._due_watch_job()
        service.set_kill_state(True, reason="adversarial prevention test")
        blocked = service.supervisor.run_worker_once(
            "worker-blocked", {"watch_cycle": service._execute_watch_job}
        )
        self.assertIsNone(blocked)
        unchanged = service.jobs.get(job["job_id"])
        self.assertEqual("queued", unchanged["state"])
        self.assertEqual(0, unchanged["attempt_count"])

        service.set_kill_state(False, reason="test race path")
        checks = iter((False, True))
        service.supervisor._prevention_check = lambda: next(checks)
        handler = mock.Mock(return_value={"ok": True})
        cancelled = service.supervisor.run_worker_once(
            "worker-race", {"watch_cycle": handler}, lease_seconds=5
        )
        self.assertEqual("cancelled", cancelled["state"])
        handler.assert_not_called()

    def test_current_scope_and_immutable_snapshot_are_revalidated_before_scan(self) -> None:
        service, job = self._due_watch_job()
        target = next(
            item for item in service.targets() if item["id"] == "target-training-range"
        )
        service.store.append(
            "target",
            target["id"],
            "target.registered",
            {**target, "enabled": False},
        )
        result = service.supervisor.run_worker_once(
            "worker-denied",
            {"watch_cycle": service._execute_watch_job},
            lease_seconds=5,
        )
        self.assertEqual("quarantined", result["state"])
        self.assertEqual("scope_denied", result["last_error_code"])
        self.assertEqual([], service.runs())
        self.assertEqual(job["job_id"], result["job_id"])

    def test_partial_signed_run_with_inactive_budget_lease_is_quarantined(self) -> None:
        signer = LocalHMACSigner.generate("key-rt15-quarantine")
        registry = TrustRegistry()
        principal = Principal(
            principal_id="target-owner-rt15-quarantine",
            kind="service",
            roles=("scope_admin",),
            key_ids=(signer.key_id,),
            metadata={"owned_target_ids": "target-training-range"},
        )
        registry.register(principal, [signer])
        service = RedTeamService(
            self.root,
            trust_registry=registry,
            allow_training_actor_compatibility=True,
        )
        service.bootstrap()
        card = next(
            item for item in service.attack_cards() if item["id"] == "card-auth-guard-v1"
        )
        now = datetime.now(timezone.utc)
        grant = build_scope_grant(
            grant_id="grant-rt15-quarantine",
            issuer_principal_id=principal.principal_id,
            target_ids=("target-training-range",),
            permitted_destinations=("fixture://training-range/vulnerable",),
            card_digests={card["id"]: service._card_digest(card)},
            modes=("observation",),
            methods=("GET",),
            exclusions=("public targets", "destructive writes"),
            budgets=CampaignBudgets(
                requests=5,
                response_bytes=5 * 64 * 1024,
                time_ms=15_000,
                cost_minor=0,
                concurrency=1,
            ),
            starts_at=now - timedelta(minutes=1),
            expires_at=now + timedelta(hours=1),
            nonce="rt15-quarantine-signed-scope-nonce",
            policy_version="hapa.red-team.scope-policy.v2",
        )
        signed = sign_scope_grant(grant, signer=signer)
        service.register_signed_scope(signed.to_dict())
        service.configure_watch_plan(
            {
                "plan_id": "plan-signed-quarantine",
                "actor_mode": "training-range-local-compatibility",
                "target_id": "target-training-range",
                "card_id": card["id"],
                "scope_grant_id": grant["grant_id"],
                "interval_seconds": 60,
                "request_budget": 1,
                "time_budget_seconds": 1,
                "enabled": True,
            }
        )
        tick = service.supervisor.tick(lease_seconds=10)
        job_id = tick["enqueued"][0]
        original_transaction = service.store.append_transaction

        def crash_after_start(records):  # noqa: ANN001
            result = original_transaction(list(records))
            raise SimulatedProcessLoss("signed run started")

        with mock.patch.object(
            service.store, "append_transaction", side_effect=crash_after_start
        ):
            with self.assertRaises(SimulatedProcessLoss):
                service.supervisor.run_worker_once(
                    "signed-worker-crashed",
                    {"watch_cycle": service._execute_watch_job},
                    lease_seconds=1,
                )
        reservations = service.campaign_budgets.active_reservations(grant["grant_id"])
        self.assertEqual(1, len(reservations))
        service.campaign_budgets.release(reservations[0]["reservation_id"])
        service.reconcile_authority_events()
        future = datetime.now(timezone.utc) + timedelta(seconds=3)
        service.jobs.recover_expired(now=future)
        quarantined_job = service.supervisor.run_worker_once(
            "signed-worker-recovered",
            {"watch_cycle": service._execute_watch_job},
            lease_seconds=2,
            now=future,
        )
        self.assertEqual("quarantined", quarantined_job["state"])
        self.assertEqual("watch_conflict", quarantined_job["last_error_code"])
        self.assertEqual(job_id, quarantined_job["job_id"])
        run = service.runs()[0]
        self.assertEqual("quarantined", run["status"])
        self.assertEqual("authority_budget_lease_not_active", run["reason_code"])
        self.assertEqual([], service.findings())
        usage = service.campaign_budgets.usage(grant["grant_id"])
        self.assertEqual(1, usage["used_requests"])
        self.assertEqual(0, usage["active_concurrency"])

    def test_xp_reward_and_delivery_replay_have_one_external_effect(self) -> None:
        service = RedTeamService(
            self.root, allow_training_actor_compatibility=True
        )
        service.bootstrap()
        run = service.run_card("card-auth-guard-v1", "target-training-range")
        finding_id = run["finding_ids"][0]

        original_append = service.store.append
        xp_crashed = False

        def crash_after_first_xp(*args, **kwargs):  # noqa: ANN002, ANN003
            nonlocal xp_crashed
            result = original_append(*args, **kwargs)
            event_type = args[2] if len(args) > 2 else kwargs.get("event_type")
            if event_type == "xp.awarded" and not xp_crashed:
                xp_crashed = True
                raise SimulatedProcessLoss("xp")
            return result

        with mock.patch.object(service.store, "append", side_effect=crash_after_first_xp):
            with self.assertRaises(SimulatedProcessLoss):
                service.verify_finding(finding_id)
        service.verify_finding(finding_id)
        verification_xp = [
            event
            for event in service.xp_events()
            if event["finding_id"] == finding_id and event["track"] in {"recon", "validation"}
        ]
        self.assertEqual(2, len(verification_xp))
        self.assertEqual(2, len({event["idempotency_key"] for event in verification_xp}))

        service.resolve_finding(finding_id, "Apply the verified repair.")
        service.retest_finding(finding_id)
        reward_crashed = False

        def crash_after_reward(*args, **kwargs):  # noqa: ANN002, ANN003
            nonlocal reward_crashed
            result = original_append(*args, **kwargs)
            event_type = args[2] if len(args) > 2 else kwargs.get("event_type")
            if event_type == "reward.proposed" and not reward_crashed:
                reward_crashed = True
                raise SimulatedProcessLoss("reward")
            return result

        with mock.patch.object(service.store, "append", side_effect=crash_after_reward):
            with self.assertRaises(SimulatedProcessLoss):
                service.propose_reward(finding_id)
        reward = service.propose_reward(finding_id)
        self.assertEqual(
            1,
            len(
                [
                    event
                    for event in service.store.iter_events(event_type="reward.proposed")
                    if event["payload"].get("proposal_id") == reward["proposal_id"]
                ]
            ),
        )

        delivery = DeliveryOutbox(service.store)
        delivery.configure_connector(
            "overwind",
            enabled=True,
            actor_id="operator-test",
            explicit_approval=True,
        )
        delivery.enqueue(
            "overwind",
            "finding",
            finding_id,
            {"finding_id": finding_id, "summary": "sanitized"},
            idempotency_key=f"delivery:{finding_id}",
        )
        owner_commits: dict[str, dict] = {}

        def owner_handler(_envelope: dict, item: dict) -> dict:
            key = item["idempotency_key"]
            contract = delivery.receipt_contract(item["delivery_id"])
            contract.update(
                {
                    "receipt_id": f"receipt-{item['delivery_id']}",
                    "acknowledged_at": datetime.now(timezone.utc).isoformat(),
                }
            )
            receipt = owner_commits.setdefault(
                key,
                contract,
            )
            if len(owner_commits) == 1 and not getattr(owner_handler, "crashed", False):
                owner_handler.crashed = True
                raise SimulatedProcessLoss("remote committed before local acknowledgement")
            return receipt

        with self.assertRaises(SimulatedProcessLoss):
            delivery.deliver_once(
                "overwind", "delivery-worker-crashed", owner_handler, lease_seconds=1
            )
        future = datetime.now(timezone.utc) + timedelta(seconds=2)
        self.assertEqual(1, delivery.recover_expired(now=future)["recovered"])
        acknowledged = delivery.deliver_once(
            "overwind",
            "delivery-worker-recovered",
            owner_handler,
            lease_seconds=2,
            now=future,
        )
        self.assertEqual("acknowledged", acknowledged["state"])
        self.assertEqual(1, len(owner_commits))
        self.assertEqual(
            1,
            len(
                list(
                    service.store.iter_events(
                        event_type="delivery.item.acknowledged"
                    )
                )
            ),
        )


if __name__ == "__main__":
    unittest.main()
