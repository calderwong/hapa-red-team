from __future__ import annotations

import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hapa_red_team.observability import (
    AlertStore,
    CorrelationLedger,
    MonitoringEvaluator,
    SLOEngine,
)
from hapa_red_team.storage import EventStore
from hapa_red_team.util import content_hash


UTC = timezone.utc
BASE = datetime(2026, 7, 12, 12, 0, tzinfo=UTC)


def moment(seconds: float = 0) -> datetime:
    return BASE + timedelta(seconds=seconds)


class MonitoringLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.store = EventStore(self.root)
        self.alerts = AlertStore(self.store)
        self.slo = SLOEngine(self.store)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_versioned_sli_excludes_planned_pause_and_policy_skip(self) -> None:
        measured = self.slo.record(
            "safe_run_operational_success",
            good_count=99,
            total_count=100,
            observed_at=moment(),
        )
        self.assertEqual("1.0.0", measured["definition_version"])
        self.assertEqual("measured", measured["sample_class"])
        self.slo.record(
            "safe_run_operational_success",
            good_count=0,
            total_count=1,
            sample_class="planned_pause",
            observed_at=moment(1),
        )
        self.slo.record(
            "safe_run_operational_success",
            good_count=0,
            total_count=1,
            sample_class="policy_skip",
            observed_at=moment(2),
        )
        result = self.slo.evaluate(
            "safe_run_operational_success", window_seconds=3600, now=moment(30)
        )
        self.assertEqual(100, result["total"])
        self.assertEqual({"planned_pause": 1, "policy_skip": 1}, result["excluded_by_class"])
        self.assertEqual("eligible_runs_without_operational_failure", result["indicator"])

    def test_correlation_lineage_is_complete_idempotent_and_append_only(self) -> None:
        lineage = CorrelationLedger(self.store)
        chain = (
            ("schedule", "schedule-one", None),
            ("cycle", "cycle-one", "schedule-one"),
            ("run", "run-one", "cycle-one"),
            ("finding", "finding-one", "run-one"),
            ("resolution", "resolution-one", "finding-one"),
            ("memory", "memory-one", "resolution-one"),
            ("card", "card-one", "resolution-one"),
            ("reward", "reward-one", "resolution-one"),
            ("delivery", "delivery-one", "resolution-one"),
        )
        for index, (stage, record_id, parent_id) in enumerate(chain):
            lineage.link(
                "corr-one",
                stage,
                record_id,
                parent_record_id=parent_id,
                linked_at=moment(index),
            )
        replay = lineage.link(
            "corr-one",
            "delivery",
            "delivery-one",
            parent_record_id="resolution-one",
            linked_at=moment(20),
        )
        self.assertEqual("delivery-one", replay["record_id"])
        timeline = lineage.timeline("corr-one")
        self.assertTrue(timeline["valid"])
        self.assertTrue(timeline["complete"])
        self.assertEqual(9, len(timeline["items"]))
        with self.assertRaises(ValueError):
            lineage.link(
                "corr-two",
                "run",
                "run-orphan",
                parent_record_id="cycle-missing",
            )
        with self.store._connect() as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM obs_lineage_edges")

    def test_lineage_schema_migrates_without_losing_legacy_edges(self) -> None:
        other = tempfile.TemporaryDirectory()
        try:
            store = EventStore(Path(other.name))
            with store._connect() as connection:
                connection.execute(
                    """CREATE TABLE obs_lineage_edges(
                           edge_id TEXT PRIMARY KEY, correlation_id TEXT NOT NULL,
                           stage TEXT NOT NULL, record_id TEXT NOT NULL,
                           parent_stage TEXT, parent_record_id TEXT, linked_at TEXT NOT NULL,
                           CHECK(stage IN ('schedule','cycle','run','finding','resolution','delivery'))
                       )"""
                )
                connection.execute(
                    "INSERT INTO obs_lineage_edges VALUES ('legacy-edge','legacy-corr','schedule','legacy-schedule',NULL,NULL,?)",
                    (moment().isoformat(),),
                )
            lineage = CorrelationLedger(store)
            self.assertEqual(
                "legacy-schedule",
                lineage.timeline("legacy-corr")["items"][0]["record_id"],
            )
            with store._connect() as connection:
                schema = connection.execute(
                    "SELECT sql FROM sqlite_master WHERE name='obs_lineage_edges'"
                ).fetchone()[0]
            self.assertIn("'memory'", schema)
        finally:
            other.cleanup()

    def test_alert_contract_suppresses_delivery_not_evidence_and_reopens(self) -> None:
        high = self.alerts.observe(
            "watch.stale",
            "watch-supervisor",
            severity="high",
            title="Continuous watch is stale",
            summary="The watcher requires attention.",
            owner_id="overwatch",
            runbook_ref="hapa://runbook/watch.stale",
            evidence_refs=["evidence-check-one"],
            quiet_hours=[{"start": "11:00", "end": "13:00", "days": [6]}],
            now=moment(),
        )
        self.assertEqual("suppressed", high["delivery_state"])
        self.assertEqual("quiet_hours", high["delivery_suppression_reason"])
        self.assertEqual("overwatch", high["owner_id"])
        self.assertEqual(["evidence-check-one"], high["evidence_refs"])
        event = self.store.events(event_type="observability.alert.opened", limit=10)[0]
        self.assertTrue(event["payload"]["evidence_recorded"])

        critical = self.alerts.observe(
            "ledger.integrity",
            "event-chain",
            severity="critical",
            title="Integrity failed",
            summary="The event chain did not verify.",
            owner_id="overwatch",
            quiet_hours=[{"start": "11:00", "end": "13:00", "days": [6]}],
            now=moment(),
        )
        self.assertEqual("pending", critical["delivery_state"])
        resolved = self.alerts.resolve(high["alert_id"], actor_id="operator-one", now=moment(1))
        self.assertEqual("resolved", resolved["state"])
        reopened = self.alerts.observe(
            "watch.stale",
            "watch-supervisor",
            severity="high",
            title="Continuous watch is stale",
            summary="The condition returned.",
            now=moment(2),
        )
        self.assertEqual("firing", reopened["state"])
        self.assertEqual("reopened", reopened["transition"])
        self.assertEqual(1, reopened["epoch"])
        self.assertEqual(high["first_seen_at"], reopened["first_seen_at"])
        noise = self.alerts.noise_budget(now=moment(3))
        self.assertGreaterEqual(noise["coalesced_occurrences"], 1)
        self.assertEqual("within_budget", noise["status"])

    def test_monitor_surfaces_required_conditions_within_sixty_seconds(self) -> None:
        with self.store._connect() as connection:
            connection.execute(
                "CREATE TABLE ops_watch_plans(enabled INTEGER NOT NULL)"
            )
            connection.execute("INSERT INTO ops_watch_plans VALUES (1)")
            connection.execute(
                "CREATE TABLE ops_jobs(state TEXT NOT NULL, created_at TEXT NOT NULL)"
            )
            connection.executemany(
                "INSERT INTO ops_jobs VALUES ('queued', ?)",
                [(moment(1).isoformat(),), (moment(2).isoformat(),)],
            )
            connection.execute(
                """INSERT INTO obs_diagnostics(
                       diagnostic_id, ok, checked_at, checked_events, head_hash,
                       failed_sequence, duration_ms
                   ) VALUES ('event_chain', 0, ?, 12, NULL, 7, 1.0)""",
                (moment(20).isoformat(),),
            )
        self.store.append(
            "watch_cycle",
            "cycle-old",
            "watch.completed",
            {"ok": True, "status": "completed"},
            occurred_at=moment(1).isoformat(),
        )
        for aggregate, event_type, payload in (
            ("principal-one", "security.replay.denied", {"reason": "nonce"}),
            ("job-one", "ops.job.lease_recovered", {"reason": "expired"}),
            ("finding-one", "finding.created", {"severity": "critical"}),
            ("finding-two", "finding.regressed", {"severity": "high"}),
        ):
            self.store.append(
                "source",
                aggregate,
                event_type,
                payload,
                occurred_at=moment(30).isoformat(),
            )
        result = MonitoringEvaluator(self.store, self.alerts, slo=self.slo).evaluate(
            now=moment(60),
            watch_stale_seconds=30,
            backlog_threshold=2,
            replay_spike_threshold=1,
            crash_loop_threshold=1,
            recent_window_seconds=60,
        )
        rules = {item["rule_id"] for item in result["surfaced"]}
        self.assertEqual(
            {
                "watch.stale",
                "ledger.integrity",
                "queue.backlog",
                "security.replay",
                "supervisor.crash",
                "finding.severe",
                "finding.regression",
                "slo.burn_rate",
            },
            rules,
        )
        self.assertTrue(result["within_60_seconds"])
        self.assertFalse(result["evidence_suppressed"])

    def test_planned_pause_is_classified_without_a_stale_alert(self) -> None:
        with self.store._connect() as connection:
            connection.execute(
                "CREATE TABLE ops_watch_plans(enabled INTEGER NOT NULL)"
            )
            connection.execute("INSERT INTO ops_watch_plans VALUES (1)")
        self.store.append(
            "watch_cycle",
            "cycle-pause",
            "watch.completed",
            {"ok": False, "status": "planned_pause", "classification": "planned_pause"},
            occurred_at=moment().isoformat(),
        )
        result = MonitoringEvaluator(self.store, self.alerts, slo=self.slo).evaluate(
            now=moment(120), watch_stale_seconds=30
        )
        self.assertEqual([], result["surfaced"])
        self.assertEqual("planned_pause", result["classifications"][0]["classification"])
        slo = self.slo.evaluate(
            "watch_schedule_timeliness", window_seconds=3600, now=moment(121)
        )
        self.assertEqual({"planned_pause": 1}, slo["excluded_by_class"])

    def test_each_watch_plan_is_evaluated_without_global_masking(self) -> None:
        with self.store._connect() as connection:
            connection.execute(
                """CREATE TABLE ops_watch_plans(
                       plan_id TEXT, next_due_at TEXT, interval_seconds REAL,
                       enabled INTEGER, quiet_hours_json TEXT,
                       maintenance_windows_json TEXT
                   )"""
            )
            connection.executemany(
                "INSERT INTO ops_watch_plans VALUES (?, ?, 30, 1, '[]', '[]')",
                [
                    ("plan-fresh", moment(300).isoformat()),
                    ("plan-stale", moment(1).isoformat()),
                ],
            )
        # A recent manual/global cycle must not make the overdue Plan appear fresh.
        self.store.append(
            "watch_cycle",
            "cycle-global",
            "watch.completed",
            {"ok": True, "status": "completed"},
            occurred_at=moment(59).isoformat(),
        )
        result = MonitoringEvaluator(self.store, self.alerts, slo=self.slo).evaluate(
            now=moment(60), watch_stale_seconds=30
        )
        stale = [item for item in result["surfaced"] if item["rule_id"] == "watch.stale"]
        self.assertEqual(1, len(stale))
        self.assertEqual(content_hash("plan-stale"), stale[0]["details"]["plan_id_hash"])

    def test_delivery_backlog_and_event_spike_thresholds_are_bounded(self) -> None:
        with self.store._connect() as connection:
            connection.execute(
                """CREATE TABLE delivery_items(
                       state TEXT NOT NULL, created_at TEXT NOT NULL
                   )"""
            )
            connection.execute(
                "INSERT INTO delivery_items VALUES ('quarantined', ?)",
                (moment(1).isoformat(),),
            )
        for index in range(2):
            self.store.append(
                "security",
                f"principal-{index}",
                "security.replay.denied",
                {"reason": "nonce"},
                occurred_at=moment(30 + index).isoformat(),
            )
        below = MonitoringEvaluator(self.store, self.alerts, slo=self.slo).evaluate(
            now=moment(60),
            replay_spike_threshold=3,
            crash_loop_threshold=3,
            delivery_backlog_threshold=10,
            delivery_latency_threshold_seconds=300,
        )
        rules = {item["rule_id"] for item in below["surfaced"]}
        self.assertIn("delivery.backlog", rules)  # quarantined is immediately blocked
        self.assertNotIn("security.replay", rules)
        self.store.append(
            "security",
            "principal-two",
            "security.replay.denied",
            {"reason": "nonce"},
            occurred_at=moment(32).isoformat(),
        )
        at_threshold = MonitoringEvaluator(
            self.store, self.alerts, slo=self.slo
        ).evaluate(now=moment(60), replay_spike_threshold=3, crash_loop_threshold=3)
        self.assertIn(
            "security.replay",
            {item["rule_id"] for item in at_threshold["surfaced"]},
        )

    def test_monitor_uses_global_quiet_policy_without_suppressing_evidence(self) -> None:
        with self.store._connect() as connection:
            connection.execute(
                "CREATE TABLE ops_jobs(state TEXT NOT NULL, created_at TEXT NOT NULL)"
            )
            connection.execute(
                "INSERT INTO ops_jobs VALUES ('queued', ?)",
                (moment().isoformat(),),
            )
        monitor = MonitoringEvaluator(
            self.store,
            self.alerts,
            slo=self.slo,
            quiet_hours=[{"start": "11:00", "end": "13:00", "days": [6]}],
        )
        result = monitor.evaluate(
            now=moment(60), backlog_threshold=1, queue_latency_threshold_seconds=300
        )
        backlog = next(item for item in result["surfaced"] if item["rule_id"] == "queue.backlog")
        self.assertEqual("suppressed", backlog["delivery_state"])
        self.assertEqual("quiet_hours", backlog["delivery_suppression_reason"])
        self.assertTrue(
            self.store.events(event_type="observability.alert.opened", limit=10)
        )


if __name__ == "__main__":
    unittest.main()
