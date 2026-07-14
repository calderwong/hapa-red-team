from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from hapa_red_team.observability import (
    AlertStore,
    LayeredHealth,
    SLOEngine,
    ServiceTelemetry,
    TraceRecorder,
    telemetry_capabilities,
)
from hapa_red_team.delivery import ConnectorDisabled, DeliveryOutbox, DigestBuilder
from hapa_red_team.operations import (
    CandidateInventory,
    CoveragePlanner,
    DurableJobQueue,
    IdempotencyConflict,
    LeaseConflict,
    PermanentJobError,
    RetryableJobError,
    SentinelSupervisor,
    WatchPlanStore,
)
from hapa_red_team.storage import EventStore
from hapa_red_team.resilience import BackupManager, RecoveryManager


UTC = timezone.utc
BASE = datetime(2026, 7, 12, 12, 0, tzinfo=UTC)


def moment(seconds: float = 0) -> datetime:
    return BASE + timedelta(seconds=seconds)


class OperationsMeshTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.store = EventStore(self.root)
        self.queue = DurableJobQueue(self.store)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_store_can_atomically_mutate_projection_and_append_truth(self) -> None:
        with self.store._connect() as connection:
            connection.execute("CREATE TABLE projection(id TEXT PRIMARY KEY, value TEXT)")
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("INSERT INTO projection VALUES ('one','ready')")
            event = self.store.append_in_connection(
                connection,
                "test",
                "one",
                "projection.recorded",
                {"id": "one", "state": "ready"},
            )
        self.assertEqual(1, event["sequence"])
        self.assertEqual(1, self.store.head()["sequence"])
        self.assertTrue(self.store.quick_check()["ok"])
        self.assertTrue(self.store.verify_chain()["ok"])

    def test_queue_is_idempotent_bounded_and_scrubs_credentials(self) -> None:
        job = self.queue.enqueue(
            "watch_cycle",
            {
                "target_id": "target-one",
                "authorization": "Bearer should-not-survive",
                "nested": {"password": "hunter2", "summary": "token=also-secret"},
            },
            idempotency_key="watch:one:slot-1",
            available_at=moment(),
        )
        duplicate = self.queue.enqueue(
            "watch_cycle",
            {
                "target_id": "target-one",
                "authorization": "different-secret",
                "nested": {"password": "different", "summary": "token=different"},
            },
            idempotency_key="watch:one:slot-1",
            available_at=moment(),
        )
        # Secret-bearing fields normalize to the same safe payload.
        self.assertEqual(job["job_id"], duplicate["job_id"])
        serialized = json.dumps(self.queue.get(job["job_id"]), sort_keys=True)
        self.assertNotIn("should-not-survive", serialized)
        self.assertNotIn("hunter2", serialized)
        self.assertNotIn("also-secret", serialized)
        self.assertIn("[REDACTED]", serialized)
        with self.assertRaises(IdempotencyConflict):
            self.queue.enqueue(
                "watch_cycle",
                {"target_id": "target-two"},
                idempotency_key="watch:one:slot-1",
                available_at=moment(),
            )

    def test_only_one_worker_wins_a_cross_instance_lease(self) -> None:
        self.queue.enqueue(
            "watch_cycle", {"target_id": "one"},
            idempotency_key="watch:race:1", available_at=moment()
        )
        other = DurableJobQueue(EventStore(self.root))
        barrier = threading.Barrier(3)
        winners: list[dict | None] = []

        def compete(queue: DurableJobQueue, worker: str) -> None:
            barrier.wait()
            winners.append(queue.lease(worker, now=moment(), lease_seconds=10))

        threads = [
            threading.Thread(target=compete, args=(self.queue, "worker-a")),
            threading.Thread(target=compete, args=(other, "worker-b")),
        ]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join(timeout=2)
        self.assertEqual(1, sum(item is not None for item in winners))
        self.assertEqual(1, self.queue.stats()["queue_running"])
        self.assertTrue(self.store.verify_chain()["ok"])

    def test_retry_quarantine_replay_and_expired_lease_recovery(self) -> None:
        job = self.queue.enqueue(
            "watch_cycle", {}, idempotency_key="watch:retry:1",
            available_at=moment(), max_attempts=2
        )
        first = self.queue.lease("worker-a", now=moment(), lease_seconds=5)
        self.queue.start(job["job_id"], "worker-a", now=moment(1))
        retry = self.queue.fail(
            job["job_id"], "worker-a", error_code="transport_unreachable",
            error_summary="Bearer hidden-token", retryable=True,
            backoff_base_seconds=5, backoff_cap_seconds=5, now=moment(2)
        )
        self.assertEqual("retry_wait", retry["state"])
        self.assertIsNone(self.queue.lease("worker-b", now=moment(3)))
        second = self.queue.lease("worker-b", now=moment(8), lease_seconds=5)
        self.assertIsNotNone(second)
        self.queue.start(job["job_id"], "worker-b", now=moment(9))
        dead = self.queue.fail(
            job["job_id"], "worker-b", error_code="transport_unreachable",
            error_summary="still unavailable", retryable=True, now=moment(10)
        )
        self.assertEqual("quarantined", dead["state"])
        replay = self.queue.replay_quarantined(
            job["job_id"], operator_id="operator-local", now=moment(11)
        )
        self.assertEqual("queued", replay["state"])
        self.assertEqual(0, replay["attempt_count"])
        leased = self.queue.lease("crashed-worker", now=moment(12), lease_seconds=2)
        self.assertIsNotNone(leased)
        recovered = self.queue.recover_expired(now=moment(15))
        self.assertEqual(
            {"recovered": 1, "quarantined": 0, "dead_lettered": 0}, recovered
        )
        self.assertNotIn("hidden-token", repr(self.store.events(limit=1000)))

    def test_wrong_or_expired_worker_cannot_commit(self) -> None:
        job = self.queue.enqueue(
            "watch_cycle", {}, idempotency_key="watch:lease:1", available_at=moment()
        )
        self.queue.lease("owner", now=moment(), lease_seconds=2)
        with self.assertRaises(LeaseConflict):
            self.queue.complete(job["job_id"], "intruder", {}, now=moment(1))
        with self.assertRaises(LeaseConflict):
            self.queue.start(job["job_id"], "owner", now=moment(3))

    def test_job_contract_attempt_and_lease_invariants_are_immutable(self) -> None:
        job = self.queue.enqueue(
            "watch_cycle",
            {"scope_grant_id": "scope-one", "request_budget": 2},
            idempotency_key="contract:one",
            available_at=moment(),
            deadline_at=moment(60),
            max_attempts=2,
            scope_snapshot={"scope_grant_id": "scope-one", "operations": ["GET"]},
            budget={"request_budget": 2, "time_budget_seconds": 5},
            lease_policy={
                "minimum_seconds": 1,
                "maximum_seconds": 5,
                "renewable": True,
            },
        )
        contract = self.queue.contract(job["job_id"])
        self.assertEqual("scope-one", contract["scope_snapshot"]["scope_grant_id"])
        self.assertEqual(2, contract["budget"]["request_budget"])
        self.assertEqual(2, contract["max_attempts"])
        self.assertTrue(self.queue.verify_contract(job["job_id"])["ok"])
        with self.assertRaises(IdempotencyConflict):
            self.queue.enqueue(
                "watch_cycle",
                {"scope_grant_id": "scope-one", "request_budget": 2},
                idempotency_key="contract:one",
                available_at=moment(),
                deadline_at=moment(60),
                max_attempts=2,
                scope_snapshot={"scope_grant_id": "scope-one", "operations": ["GET"]},
                budget={"request_budget": 3, "time_budget_seconds": 5},
                lease_policy={"minimum_seconds": 1, "maximum_seconds": 5},
            )
        with self.assertRaises(ValueError):
            self.queue.lease("worker-one", now=moment(), lease_seconds=6)
        leased = self.queue.lease("worker-one", now=moment(), lease_seconds=2)
        self.assertEqual(job["job_id"], leased["job_id"])
        receipt = self.queue.attempt_receipts(job["job_id"])[0]
        self.assertEqual(1, receipt["attempt_number"])
        self.assertEqual(1, receipt["budget_attempt_number"])
        self.assertEqual("worker-one", receipt["worker_id"])
        with self.store._connect() as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE ops_jobs SET max_attempts=9 WHERE job_id=?",
                    (job["job_id"],),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE ops_job_contracts SET max_attempts=9 WHERE job_id=?",
                    (job["job_id"],),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "DELETE FROM ops_job_attempt_receipts WHERE job_id=?",
                    (job["job_id"],),
                )

    def test_watch_plans_are_disabled_by_default_and_due_slots_are_idempotent(self) -> None:
        plans = WatchPlanStore(self.store)
        plan = plans.put_plan(
            "plan-one",
            target_id="target-one",
            card_id="card-header-hygiene-v1",
            scope_grant_id="scope-one",
            interval_seconds=60,
            next_due_at=moment(),
        )
        self.assertFalse(plan["enabled"])
        self.assertEqual([], plans.enqueue_due(self.queue, now=moment()))
        plans.set_enabled("plan-one", True, actor_id="operator-local", now=moment())
        first = plans.enqueue_due(self.queue, now=moment())
        second = plans.enqueue_due(self.queue, now=moment())
        self.assertEqual(1, len(first))
        self.assertEqual([], second)
        self.assertEqual(1, self.queue.stats()["queue_depth"])
        self.assertTrue(first[0]["payload"]["continuous"])

    def test_watch_plan_contract_persists_selection_windows_and_suppression(self) -> None:
        plans = WatchPlanStore(self.store)
        plan = plans.put_plan(
            "plan-windowed",
            target_id="target-one",
            card_id="card-one",
            scope_grant_id="scope-one",
            interval_seconds=60,
            jitter_seconds=5,
            next_due_at=moment(),
            enabled=True,
            quiet_hours=[{"start": "11:00", "end": "13:00", "days": [6]}],
            maintenance_windows=[
                {
                    "starts_at": moment(3600).isoformat(),
                    "ends_at": moment(7200).isoformat(),
                    "reason": "local upgrade",
                }
            ],
        )
        self.assertEqual("exact", plan["target_selection"]["mode"])
        self.assertEqual(["card-one"], plan["card_selection"]["card_ids"])
        self.assertEqual("UTC", plan["timezone_name"])
        contract = plans.contract("plan-windowed")
        self.assertEqual(1, contract["generation"])
        self.assertEqual("coalesce", contract["missed_policy"])
        self.assertEqual([], plans.enqueue_due(self.queue, now=moment()))
        updated = plans.list_plans(enabled=True)[0]
        self.assertEqual("2026-07-12T14:00:00.000Z", updated["next_due_at"])
        suppressed = [
            event for event in self.store.events(limit=1000)
            if event["event_type"] == "ops.watch_plan.suppressed"
        ]
        self.assertEqual("quiet_hours", suppressed[0]["payload"]["reason"])
        with self.store._connect() as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE ops_watch_plan_contracts SET missed_policy='catch_up_one'"
                )

    def test_supervisor_has_one_leader_and_worker_failure_taxonomy(self) -> None:
        plans = WatchPlanStore(self.store)
        leader = SentinelSupervisor(
            self.store, self.queue, plans, owner_id="supervisor-a"
        )
        standby = SentinelSupervisor(
            EventStore(self.root), DurableJobQueue(EventStore(self.root)),
            WatchPlanStore(EventStore(self.root)), owner_id="supervisor-b"
        )
        self.assertTrue(leader.acquire_leadership(now=moment(), lease_seconds=10))
        self.assertFalse(standby.acquire_leadership(now=moment(1), lease_seconds=10))
        self.assertTrue(standby.acquire_leadership(now=moment(11), lease_seconds=10))

        self.queue.enqueue(
            "local_task", {}, idempotency_key="worker:retry", available_at=moment(20), max_attempts=2
        )
        worker = SentinelSupervisor(
            self.store, self.queue, plans, owner_id="supervisor-worker"
        )
        result = worker.run_worker_once(
            "worker-local",
            {"local_task": lambda _payload, _job: (_ for _ in ()).throw(RetryableJobError("temporary", "try later"))},
            now=moment(20),
        )
        self.assertEqual("retry_wait", result["state"])

        self.queue.enqueue(
            "permanent_task", {}, idempotency_key="worker:permanent", available_at=moment(20)
        )
        result = worker.run_worker_once(
            "worker-local",
            {"permanent_task": lambda _payload, _job: (_ for _ in ()).throw(PermanentJobError("denied", "do not retry"))},
            now=moment(20),
        )
        self.assertEqual("quarantined", result["state"])

    def test_supervisor_drain_stop_heartbeat_and_circuit_receipts(self) -> None:
        plans = WatchPlanStore(self.store)
        supervisor = SentinelSupervisor(
            self.store, self.queue, plans, owner_id="supervisor-controls"
        )
        drained = supervisor.request_drain(
            actor_id="operator-local", reason="deploy safely", now=moment()
        )
        self.assertEqual("draining", drained["status"])
        tick = supervisor.tick(now=moment(1), lease_seconds=10)
        self.assertEqual("drained", tick["status"])
        self.assertIsNotNone(tick["heartbeat_receipt_id"])
        stopped = supervisor.request_stop(
            actor_id="operator-local", reason="maintenance", now=moment(2)
        )
        self.assertEqual("stopped", stopped["status"])
        self.assertEqual("stopped", supervisor.tick(now=moment(3))["status"])
        self.assertIsNone(supervisor.run_worker_once("worker-one", {}, now=moment(3)))
        supervisor.request_start(
            actor_id="operator-local", reason="maintenance complete", now=moment(4)
        )
        first = supervisor.record_supervisor_failure(
            error_code="tick_failed", error_summary="temporary",
            threshold=2, now=moment(5)
        )
        self.assertEqual("backoff", first["status"])
        self.assertEqual("backoff", supervisor.tick(now=moment(6))["status"])
        second = supervisor.record_supervisor_failure(
            error_code="tick_failed", error_summary="temporary",
            threshold=2, now=moment(11)
        )
        self.assertEqual("circuit_open", second["status"])
        self.assertEqual("circuit_open", supervisor.tick(now=moment(12))["status"])
        actions = {receipt["action"] for receipt in supervisor.receipts()}
        self.assertTrue({"drain", "heartbeat", "stop", "start", "failure"} <= actions)
        with self.store._connect() as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM ops_supervisor_receipts")

    def test_crash_after_output_commit_reuses_output_without_duplicate_handler(self) -> None:
        plans = WatchPlanStore(self.store)
        supervisor = SentinelSupervisor(
            self.store, self.queue, plans, owner_id="supervisor-crash"
        )
        job = self.queue.enqueue(
            "pure_local_task", {"value": 7}, idempotency_key="crash:output",
            available_at=moment(), max_attempts=3
        )
        calls = {"handler": 0}

        def handler(payload: dict, _job: dict) -> dict:
            calls["handler"] += 1
            return {"doubled": payload["value"] * 2}

        def crash(_output: dict, _job: dict) -> None:
            raise RuntimeError("simulated process loss after durable output")

        with self.assertRaisesRegex(RuntimeError, "simulated process loss"):
            supervisor.run_worker_once(
                "worker-crashed", {"pure_local_task": handler},
                now=moment(), lease_seconds=2, after_output_commit=crash
            )
        self.assertEqual(1, calls["handler"])
        self.assertIsNotNone(self.queue.output(job["job_id"]))
        self.queue.recover_expired(now=moment(3))
        completed = supervisor.run_worker_once(
            "worker-recovery", {"pure_local_task": handler},
            now=moment(3), lease_seconds=2
        )
        self.assertEqual("succeeded", completed["state"])
        self.assertEqual({"doubled": 14}, completed["result"])
        self.assertEqual(1, calls["handler"])
        outputs = [
            event for event in self.store.events(limit=1000)
            if event["event_type"] == "ops.job.output_committed"
        ]
        self.assertEqual(1, len(outputs))

    def test_registry_candidates_never_create_scope_or_scan_public_nodes(self) -> None:
        inventory = CandidateInventory(self.store)
        result = inventory.ingest(
            [
                {
                    "node_id": "local-node",
                    "base_url": "http://127.0.0.1:9000/",
                    "display_name": "Local Node",
                    "service_type": "api",
                    "health": "healthy",
                    "capabilities": {"token": "must-redact", "api_version": "1"},
                    "supported_operations": ["health", "telemetry"],
                },
                {"node_id": "public-node", "base_url": "https://example.com/"},
            ],
            observed_at=moment(),
        )
        self.assertEqual(["local-node"], result["accepted"])
        self.assertEqual(1, result["rejected"])
        self.assertFalse(result["authorization_created"])
        reviewed = inventory.review(
            "local-node", decision="approved", actor_id="operator-local",
            approved_target_id="target-local-node", now=moment(1)
        )
        self.assertEqual("approved", reviewed["state"])
        events = self.store.events(limit=1000)
        self.assertFalse(any(event["event_type"] == "scope.registered" for event in events))
        self.assertFalse(any(event["event_type"] == "run.started" for event in events))
        self.assertNotIn("must-redact", repr(events))

    def test_coverage_matrix_distinguishes_fresh_stale_and_never(self) -> None:
        coverage = CoveragePlanner(self.store)
        coverage.record_observation(
            "target-one", "card-one", status="completed", attempted_at=moment()
        )
        matrix = coverage.matrix(
            [("target-one", "card-one"), ("target-two", "card-one")],
            cadence_seconds=60,
            now=moment(120),
        )
        self.assertEqual({"fresh": 0, "stale": 1, "never": 1}, matrix["counts"])

    def test_layered_health_never_runs_deep_chain_on_readiness(self) -> None:
        health = LayeredHealth(self.store)
        self.assertEqual("alive", health.liveness(now=moment())["status"])
        with mock.patch.object(self.store, "verify_chain", side_effect=AssertionError("deep scan")):
            readiness = health.readiness(
                queue=self.queue,
                now=moment(),
                min_disk_free_bytes=1,
            )
        self.assertTrue(readiness["ok"])
        self.assertEqual("degraded", readiness["status"])
        self.assertIn("deep_check_stale", readiness["degraded_reasons"])
        deep = health.run_deep_check(now=moment(1))
        self.assertTrue(deep["ok"])
        ready = health.readiness(queue=self.queue, now=moment(2), min_disk_free_bytes=1)
        self.assertEqual("ready", ready["status"])

    def test_service_telemetry_is_bounded_service_data_with_freshness(self) -> None:
        alerts = AlertStore(self.store)
        health = LayeredHealth(self.store)
        health.run_deep_check(now=moment())
        self.queue.enqueue(
            "watch_cycle", {}, idempotency_key="telemetry:job", available_at=moment()
        )
        alerts.observe(
            "queue.old", "queue", severity="medium", title="Queue waiting",
            summary="Bearer telemetry-secret is hidden", now=moment(1)
        )
        snapshot = ServiceTelemetry(
            self.store, queue=self.queue, health=health, alerts=alerts
        ).snapshot(now=moment(2), window_seconds=3600)
        self.assertEqual("hapa.red-team.telemetry.v1", snapshot["schema"])
        self.assertEqual("paused", snapshot["status"])
        self.assertEqual("continuous_watch_not_enabled", snapshot["status_reason"])
        self.assertEqual("paused", snapshot["freshness"]["state"])
        self.assertEqual(300.0, snapshot["freshness"]["threshold_seconds"])
        self.assertIsNone(snapshot["freshness"]["last_success_age_seconds"])
        self.assertEqual(1, snapshot["metrics"]["queue_depth"])
        self.assertNotIn("cpu_percent", snapshot["metrics"])
        self.assertNotIn("memory_mb", snapshot["metrics"])
        self.assertEqual(1, snapshot["metrics"]["custom"]["active_alerts"])
        self.assertIn("hapa-telemetry-node", snapshot["relationships"]["provides_to"])
        self.assertNotIn("telemetry-secret", json.dumps(snapshot))
        caps = telemetry_capabilities()
        self.assertEqual("hapa-red-team", caps["service"])
        self.assertIn("telemetry", caps["supported_operations"])

    def test_telemetry_status_freshness_scope_outbox_and_delivery_detail(self) -> None:
        health = LayeredHealth(self.store)
        plans = WatchPlanStore(self.store)
        plans.put_plan(
            "plan-telemetry",
            target_id="target-one",
            card_id="card-one",
            scope_grant_id="scope-one",
            interval_seconds=60,
            next_due_at=moment(100),
            enabled=True,
        )
        self.store.append(
            "scope_grant",
            "scope-expiring",
            "scope_grant.issued",
            {
                "id": "scope-expiring",
                "status": "active",
                "expires_at": moment(200).isoformat(),
            },
            occurred_at=moment().isoformat(),
        )
        self.store.append(
            "scope_grant",
            "scope-expired",
            "scope_grant.issued",
            {
                "id": "scope-expired",
                "status": "active",
                "expires_at": moment(-1).isoformat(),
            },
            occurred_at=moment().isoformat(),
        )
        for aggregate, aggregate_id, event_type in (
            ("card", "card-outbox-one", "card.outbox_queued"),
            ("avatar", "memory-one", "avatar.memory_recorded"),
            ("finding", "reward-one", "reward.proposed"),
        ):
            self.store.append(
                aggregate, aggregate_id, event_type, {"id": aggregate_id},
                occurred_at=moment().isoformat()
            )
        delivery = DeliveryOutbox(self.store)
        item = delivery.enqueue(
            "overwind", "finding", "finding-one", {"summary": "safe"},
            idempotency_key="delivery:one", available_at=moment(), max_attempts=1
        )
        delivery.configure_connector(
            "overwind", enabled=True, actor_id="operator-local",
            explicit_approval=True, now=moment()
        )
        delivery.lease("overwind", "worker-one", now=moment(), lease_seconds=5)
        delivery.fail(
            item["delivery_id"], "worker-one", error_code="contract_rejected",
            error_summary="no receipt", retryable=False, now=moment(1)
        )
        health.run_deep_check(now=moment(2))
        telemetry = ServiceTelemetry(self.store, queue=self.queue, health=health)
        stale = telemetry.snapshot(
            now=moment(10), freshness_threshold_seconds=30,
            scope_expiry_horizon_seconds=300
        )
        self.assertEqual("degraded", stale["status"])
        self.assertEqual("delivery_dead_letter_present", stale["status_reason"])
        self.assertEqual("stale", stale["freshness"]["state"])
        self.assertEqual("no_successful_watch_observed", stale["freshness"]["reason"])
        custom = stale["metrics"]["custom"]
        self.assertEqual(1, custom["scope_active"])
        self.assertEqual(1, custom["scope_expiring_soon"])
        self.assertEqual(1, custom["scope_expired"])
        self.assertEqual(3, custom["outbox_pending_total"])
        self.assertEqual(1, custom["delivery_dead_letter"])
        self.assertEqual(1, custom["delivery_enabled_connectors"])
        self.assertEqual(1, stale["operations"]["delivery"]["dead_letter"])

        # A successful watch makes freshness explicit even though the delivery
        # DLQ correctly keeps overall status degraded.
        self.store.append(
            "watch_cycle",
            "watch-one",
            "watch.completed",
            {"id": "watch-one", "ok": True, "status": "completed"},
            occurred_at=moment(20).isoformat(),
        )
        fresh = telemetry.snapshot(now=moment(25), freshness_threshold_seconds=30)
        self.assertEqual("fresh", fresh["freshness"]["state"])
        self.assertEqual(5.0, fresh["freshness"]["last_success_age_seconds"])
        self.store.append(
            "control",
            "watchtower",
            "watch.kill_state_set",
            {"killed": True},
            occurred_at=moment(26).isoformat(),
        )
        paused = telemetry.snapshot(now=moment(27), freshness_threshold_seconds=30)
        # Hard delivery degradation remains more important than pause posture.
        self.assertEqual("degraded", paused["status"])
        self.assertEqual("paused", paused["freshness"]["state"])

    def test_slo_samples_are_append_only_and_error_budget_is_deterministic(self) -> None:
        slo = SLOEngine(self.store)
        slo.record(
            "safe_run_operational_success", good_count=98, total_count=100,
            observed_at=moment(), attributes={"token": "private"}
        )
        result = slo.evaluate(
            "safe_run_operational_success", window_seconds=3600, now=moment(30)
        )
        self.assertEqual("breached", result["status"])
        self.assertEqual(0.98, result["achieved"])
        with self.store._connect() as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE obs_slo_samples SET good_count=100")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM obs_slo_samples")
        self.assertNotIn("private", repr(self.store.events(limit=1000)))

    def test_alerts_coalesce_audit_actions_and_reopen_new_epoch(self) -> None:
        alerts = AlertStore(self.store)
        first = alerts.observe(
            "watch.stale", "target-one", severity="high", title="Watch stale",
            summary="password=hunter2 is unavailable", details={"authorization": "secret"},
            now=moment()
        )
        second = alerts.observe(
            "watch.stale", "target-one", severity="high", title="Watch stale",
            summary="Still stale", now=moment(1)
        )
        self.assertEqual(first["alert_id"], second["alert_id"])
        self.assertEqual(2, second["occurrence_count"])
        acknowledged = alerts.acknowledge(
            first["alert_id"], actor_id="avatar-steward", now=moment(2)
        )
        self.assertEqual("acknowledged", acknowledged["state"])
        resolved = alerts.resolve(
            first["alert_id"], actor_id="avatar-steward", now=moment(3)
        )
        self.assertEqual("resolved", resolved["state"])
        reopened = alerts.observe(
            "watch.stale", "target-one", severity="high", title="Watch stale",
            summary="Regression", now=moment(4)
        )
        self.assertEqual("firing", reopened["state"])
        self.assertEqual(1, reopened["epoch"])
        serialized = repr(self.store.events(limit=1000))
        self.assertNotIn("hunter2", serialized)
        self.assertNotIn("target-one", serialized)
        self.assertNotIn("secret", serialized)

    def test_trace_context_links_spans_without_leaking_secrets(self) -> None:
        traces = TraceRecorder(self.store)
        parent = traces.start_span(
            "hapa.redteam.watch", attributes={"token": "never-store", "kind": "watch"}
        )
        child = traces.start_span(
            "hapa.redteam.scan", parent=parent.context, attributes={"target": "target-one"}
        )
        child_result = traces.end_span(child, status="ok")
        parent_result = traces.end_span(parent, status="ok")
        self.assertEqual(parent_result["trace_id"], child_result["trace_id"])
        self.assertEqual(parent_result["span_id"], child_result["parent_span_id"])
        self.assertNotIn("never-store", repr(self.store.events(limit=1000)))
        self.assertEqual(55, len(parent.context.traceparent))

    def test_delivery_is_disabled_until_explicit_approval_and_requires_receipt(self) -> None:
        delivery = DeliveryOutbox(self.store)
        item = delivery.enqueue(
            "overwind",
            "finding",
            "finding-one",
            {"summary": "password=hunter2", "token": "private"},
            idempotency_key="deliver:finding-one",
            available_at=moment(),
        )
        self.assertFalse(delivery.connector("overwind")["enabled"])
        with self.assertRaises(ConnectorDisabled):
            delivery.lease("overwind", "worker-one", now=moment())
        with self.assertRaises(ConnectorDisabled):
            delivery.configure_connector(
                "overwind", enabled=True, actor_id="operator-local", now=moment()
            )
        delivery.configure_connector(
            "overwind", enabled=True, actor_id="operator-local",
            explicit_approval=True, now=moment()
        )
        leased = delivery.lease(
            "overwind", "worker-one", now=moment(), lease_seconds=5
        )
        self.assertEqual("delivering", leased["state"])
        receipt = delivery.receipt_contract(item["delivery_id"])
        receipt.update(
            {
                "receipt_id": "receipt-one",
                "acknowledged_at": moment(1).isoformat(),
                "token": "receipt-private",
            }
        )
        acknowledged = delivery.acknowledge(
            item["delivery_id"],
            "worker-one",
            receipt,
            now=moment(1),
        )
        self.assertEqual("acknowledged", acknowledged["state"])
        self.assertEqual("receipt-one", acknowledged["receipt_id"])
        self.assertTrue(
            any(
                event["event_type"] == "delivery.item.acknowledged"
                and event["payload"]["remote_truth"] is True
                for event in self.store.events(limit=1000)
            )
        )
        serialized = repr(self.store.events(limit=1000)) + repr(delivery.list_items())
        self.assertNotIn("hunter2", serialized)
        self.assertNotIn("receipt-private", serialized)

    def test_invalid_delivery_receipt_quarantines_without_truth_claim(self) -> None:
        delivery = DeliveryOutbox(self.store)
        delivery.configure_connector(
            "second-brain", enabled=True, actor_id="operator-local",
            explicit_approval=True, now=moment()
        )
        delivery.enqueue(
            "second-brain", "memory", "memory-one", {"summary": "safe"},
            idempotency_key="deliver:memory-one", available_at=moment()
        )
        result = delivery.deliver_once(
            "second-brain",
            "worker-one",
            lambda _envelope, _item: {
                "receipt_id": "receipt-wrong",
                "owner": "different-owner",
                "acknowledged_at": moment(1).isoformat(),
            },
            now=moment(),
        )
        self.assertEqual("quarantined", result["state"])
        acknowledged = [
            event for event in self.store.events(limit=1000)
            if event["event_type"] == "delivery.item.acknowledged"
        ]
        self.assertEqual([], acknowledged)

    def test_digest_is_local_preview_concise_and_sanitized(self) -> None:
        digest = DigestBuilder().build(
            kind="daily",
            period_end=moment(),
            telemetry={"status": "stale", "token": "telemetry-secret"},
            alerts=[
                {
                    "state": "firing",
                    "severity": "high",
                    "title": "password=hunter2 exposed",
                }
            ],
            slo_results=[{"slo_id": "coverage", "status": "breached"}],
            coverage={"counts": {"fresh": 2, "stale": 1, "never": 1}},
            delivery={"pending": 3},
            security_summary={"new_findings": 1, "regressions": 0},
        )
        self.assertEqual("local_preview", digest["publication_state"])
        self.assertIsNone(digest["owner_receipt_id"])
        self.assertFalse(digest["contains_raw_evidence"])
        serialized = json.dumps(digest, sort_keys=True)
        self.assertNotIn("hunter2", serialized)
        self.assertNotIn("telemetry-secret", serialized)
        self.assertIn("Needs attention", digest["markdown"])

    def test_verified_backup_restores_only_to_an_inactive_root(self) -> None:
        self.store.append("test", "one", "test.recorded", {"id": "one"})
        backups = BackupManager(self.store)
        manifest = backups.create_backup(label="manual", now=moment())
        self.assertTrue(manifest["verification"]["ok"])
        self.assertEqual(0o600, Path(manifest["path"]).stat().st_mode & 0o777)
        verified = backups.verify_backup(manifest["backup_id"])
        self.assertTrue(verified["ok"])
        destination_root = self.root / "restore-candidate"
        restored = backups.restore_to(manifest["backup_id"], destination_root)
        self.assertTrue(restored["ok"])
        self.assertFalse(restored["auto_started"])
        restored_store = EventStore(destination_root)
        self.assertTrue(restored_store.verify_chain()["ok"])
        self.assertEqual(1, restored_store.count())
        with self.assertRaises(ValueError):
            backups.restore_to(manifest["backup_id"], self.root)

    def test_recovery_reclaims_expired_job_and_delivery_leases(self) -> None:
        delivery = DeliveryOutbox(self.store)
        job = self.queue.enqueue(
            "watch_cycle", {}, idempotency_key="recover:job", available_at=moment()
        )
        self.queue.lease("crashed-job-worker", now=moment(), lease_seconds=2)
        delivery.configure_connector(
            "overwind", enabled=True, actor_id="operator-local",
            explicit_approval=True, now=moment()
        )
        delivery.enqueue(
            "overwind", "finding", "finding-one", {"summary": "safe"},
            idempotency_key="recover:delivery", available_at=moment()
        )
        delivery.lease("overwind", "crashed-delivery-worker", now=moment(), lease_seconds=2)
        recovery = RecoveryManager(
            self.store, queue=self.queue, delivery=delivery
        ).reconcile(now=moment(3), min_disk_free_bytes=1)
        self.assertTrue(recovery["ok"])
        self.assertEqual(1, recovery["jobs"]["recovered"])
        self.assertEqual(1, recovery["deliveries"]["recovered"])
        self.assertFalse(recovery["destructive_actions"])
        self.assertEqual("retry_wait", self.queue.get(job["job_id"])["state"])
        scenarios = RecoveryManager.chaos_scenarios()
        self.assertGreaterEqual(len(scenarios), 6)
        self.assertTrue(all("expected" in item for item in scenarios))

    def test_expired_deadline_and_stale_delivery_worker_fail_closed(self) -> None:
        deadline_job = self.queue.enqueue(
            "watch_cycle",
            {},
            idempotency_key="deadline:job",
            available_at=moment(),
            deadline_at=moment(2),
        )
        result = self.queue.recover_expired(now=moment(3))
        self.assertEqual(1, result["quarantined"])
        self.assertEqual(1, result["dead_lettered"])
        self.assertEqual("quarantined", self.queue.get(deadline_job["job_id"])["state"])
        self.assertEqual(
            "deadline_expired", self.queue.get(deadline_job["job_id"])["last_error_code"]
        )

        delivery = DeliveryOutbox(self.store)
        delivery.configure_connector(
            "overwind", enabled=True, actor_id="operator-local",
            explicit_approval=True, now=moment()
        )
        item = delivery.enqueue(
            "overwind", "finding", "finding-two", {"summary": "safe"},
            idempotency_key="deadline:delivery", available_at=moment()
        )
        delivery.lease("overwind", "stale-worker", now=moment(), lease_seconds=2)
        with self.assertRaises(LeaseConflict):
            delivery.fail(
                item["delivery_id"], "stale-worker", error_code="late",
                error_summary="late result", now=moment(3)
            )
        recovered = delivery.recover_expired(now=moment(3))
        self.assertEqual(1, recovered["recovered"])


if __name__ == "__main__":
    unittest.main()
