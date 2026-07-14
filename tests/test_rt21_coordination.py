from __future__ import annotations

import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hapa_red_team.coordination import CaseStore, CommandCenter, InboxStore
from hapa_red_team.storage import EventStore


UTC = timezone.utc
BASE = datetime(2026, 7, 12, 12, 0, tzinfo=UTC)


def moment(seconds: float = 0) -> datetime:
    return BASE + timedelta(seconds=seconds)


class CommandCenterCoordinationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.store = EventStore(self.root)
        self.inbox = InboxStore(self.store)
        self.cases = CaseStore(self.store)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def event(self, event_id: str, aggregate_id: str, event_type: str, seconds: int = 0):
        return self.store.append(
            "source",
            aggregate_id,
            event_type,
            {"record_id": aggregate_id, "sanitized": True},
            occurred_at=moment(seconds).isoformat(),
            event_id=event_id,
        )

    def test_inbox_deduplicates_and_every_operator_action_has_a_receipt(self) -> None:
        self.event("evt-finding-one", "finding-one", "finding.created")
        first = self.inbox.observe(
            "finding",
            "finding-one",
            title="Unsafe response header",
            summary="A bounded finding requires review.",
            priority="high",
            source_event_id="evt-finding-one",
            next_action="Assign an owner",
            now=moment(),
        )
        second = self.inbox.observe(
            "finding",
            "finding-one",
            title="Unsafe response header",
            summary="The same finding remains open.",
            priority="high",
            source_event_id="evt-finding-one",
            next_action="Assign an owner",
            now=moment(1),
        )
        self.assertEqual(first["item_id"], second["item_id"])
        self.assertEqual(2, second["occurrence_count"])
        item_id = first["item_id"]
        assigned = self.inbox.act(
            item_id,
            "assign",
            actor_id="operator-one",
            owner_id="avatar-defender",
            now=moment(2),
        )
        self.assertEqual("avatar-defender", assigned["owner_id"])
        self.inbox.act(
            item_id,
            "subscribe",
            actor_id="operator-one",
            subscriber_id="avatar-observer",
            now=moment(3),
        )
        self.inbox.act(
            item_id,
            "set_due",
            actor_id="operator-one",
            due_at=moment(100),
            now=moment(4),
        )
        self.inbox.act(
            item_id,
            "set_next_action",
            actor_id="operator-one",
            next_action="Verify the repair in Training Range",
            now=moment(5),
        )
        self.inbox.act(item_id, "acknowledge", actor_id="operator-one", now=moment(6))
        self.inbox.act(item_id, "escalate", actor_id="operator-one", now=moment(7))
        snoozed = self.inbox.act(
            item_id,
            "snooze",
            actor_id="operator-one",
            until=moment(200),
            now=moment(8),
        )
        self.assertEqual("snoozed", snoozed["state"])
        resolved = self.inbox.act(
            item_id, "resolve", actor_id="operator-one", now=moment(9)
        )
        self.assertEqual("resolved", resolved["state"])
        reopened = self.inbox.observe(
            "finding",
            "finding-one",
            title="Unsafe response header",
            summary="Regression returned.",
            priority="critical",
            source_event_id="evt-finding-one",
            next_action="Open the regression case",
            now=moment(10),
        )
        self.assertEqual("open", reopened["state"])
        self.assertEqual("critical", reopened["priority"])
        filtered = self.inbox.list_items(
            states=["open"],
            owner_id="avatar-defender",
            subscriber_id="avatar-observer",
            due_before=moment(101),
        )
        self.assertEqual([item_id], [item["item_id"] for item in filtered])
        drill = self.inbox.drill_source(item_id)
        self.assertEqual("verified", drill["source_status"])
        self.assertEqual("evt-finding-one", drill["source_event"]["event_id"])
        with self.store._connect() as connection:
            action_count = connection.execute(
                "SELECT COUNT(*) FROM coord_inbox_actions"
            ).fetchone()[0]
            self.assertEqual(8, action_count)
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM coord_inbox_actions")
        history = self.inbox.action_history(item_id)
        self.assertEqual(8, len(history))
        self.assertTrue(all(item["receipt_status"] == "verified" for item in history))

        saved = self.inbox.save_filter(
            "operator-one",
            "My urgent findings",
            {
                "states": ["open"],
                "kinds": ["finding"],
                "priorities": ["critical", "high"],
                "owner_id": "avatar-defender",
            },
            actor_id="operator-one",
            now=moment(11),
        )
        reloaded = InboxStore(self.store)
        self.assertEqual(saved["filter_id"], reloaded.list_saved_filters()[0]["filter_id"])
        self.assertEqual([item_id], [item["item_id"] for item in reloaded.apply_saved_filter(saved["filter_id"])])
        self.assertEqual(1, len(reloaded.filter_history(saved["filter_id"])))

    def test_inbox_missing_source_is_unknown_never_success(self) -> None:
        item = self.inbox.observe(
            "integration",
            "connector-one",
            title="Connector needs review",
            summary="No source receipt was returned.",
            priority="medium",
            source_event_id="evt-missing",
            now=moment(),
        )
        drill = self.inbox.drill_source(item["item_id"])
        self.assertEqual("unknown_missing", drill["source_status"])
        self.assertIsNone(drill["source_event"])

    def test_case_connects_the_full_security_story_to_source_events(self) -> None:
        kinds = (
            "scope",
            "run",
            "evidence",
            "verification",
            "decision",
            "repair",
            "retest",
            "regression",
            "memory",
            "xp",
            "reward",
            "receipt",
        )
        self.event("evt-finding-case", "finding-case", "finding.created")
        case = self.cases.create(
            "finding-case",
            title="Training Range header finding",
            severity="high",
            source_event_id="evt-finding-case",
            owner_id="avatar-defender",
            now=moment(),
        )
        for index, kind in enumerate(kinds, 1):
            event_id = f"evt-{kind}-case"
            ref_id = f"{kind}-one"
            self.event(event_id, ref_id, f"{kind}.recorded", index)
            self.cases.link(
                case["case_id"],
                kind,
                ref_id,
                source_event_id=event_id,
                receipt_id=event_id,
                summary=f"Sanitized {kind} lifecycle record.",
                linked_at=moment(index),
            )
        updated = self.cases.act(
            case["case_id"],
            actor_id="operator-case",
            state="resolved",
            next_action="Monitor for regression",
            due_at=moment(500),
            now=moment(20),
        )
        self.assertEqual("resolved", updated["state"])
        story = self.cases.timeline(case["case_id"])
        self.assertEqual("verified", story["source_truth"])
        self.assertEqual("resolved", story["aggregate_state"])
        self.assertEqual("complete", story["lifecycle_truth"])
        self.assertEqual([], story["missing_lifecycle_kinds"])
        self.assertEqual(set(kinds), set(story["linked_kinds"]))
        self.assertTrue(all(item["source_status"] == "verified" for item in story["timeline"]))
        self.assertTrue(all(item["receipt_status"] == "verified" for item in story["timeline"]))
        self.assertEqual("verified", story["receipt_truth"])
        self.assertEqual(1, len(story["action_history"]))
        self.assertEqual("verified", story["action_history"][0]["receipt_status"])
        with self.store._connect() as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE coord_case_links SET summary='changed'")

    def test_case_with_missing_event_projects_unknown(self) -> None:
        case = self.cases.create(
            "finding-missing",
            title="Unverified imported finding",
            severity="medium",
            source_event_id="evt-finding-missing",
            now=moment(),
        )
        story = self.cases.timeline(case["case_id"])
        self.assertEqual("unknown", story["source_truth"])
        self.assertEqual("unknown_incomplete", story["lifecycle_truth"])
        self.assertEqual("unknown", story["aggregate_state"])

    def test_case_link_schema_migrates_without_losing_legacy_links(self) -> None:
        other = tempfile.TemporaryDirectory()
        try:
            store = EventStore(Path(other.name))
            with store._connect() as connection:
                connection.execute(
                    """CREATE TABLE coord_case_links(
                           link_id TEXT PRIMARY KEY, case_id TEXT NOT NULL,
                           kind TEXT NOT NULL, ref_id TEXT NOT NULL,
                           source_event_id TEXT NOT NULL, receipt_id TEXT NOT NULL,
                           summary TEXT NOT NULL, linked_at TEXT NOT NULL,
                           UNIQUE(case_id, kind, ref_id),
                           CHECK(kind IN ('scope','run','evidence','verification','repair','retest','regression','memory','xp','reward','receipt'))
                       )"""
                )
                connection.execute(
                    "INSERT INTO coord_case_links VALUES ('legacy-link','legacy-case','scope','legacy-scope','legacy-source','legacy-receipt','Legacy link',?)",
                    (moment().isoformat(),),
                )
            CaseStore(store)
            with store._connect() as connection:
                schema = connection.execute(
                    "SELECT sql FROM sqlite_master WHERE name='coord_case_links'"
                ).fetchone()[0]
                count = connection.execute(
                    "SELECT COUNT(*) FROM coord_case_links WHERE link_id='legacy-link'"
                ).fetchone()[0]
            self.assertIn("'decision'", schema)
            self.assertEqual(1, count)
        finally:
            other.cleanup()

    def test_case_missing_owner_receipt_is_unknown_even_when_source_exists(self) -> None:
        self.event("evt-finding-receipt", "finding-receipt", "finding.created")
        self.event("evt-evidence-source", "evidence-source", "evidence.recorded")
        case = self.cases.create(
            "finding-receipt",
            title="Receipt-gated evidence",
            severity="high",
            source_event_id="evt-finding-receipt",
            now=moment(),
        )
        self.cases.link(
            case["case_id"],
            "evidence",
            "evidence-source",
            source_event_id="evt-evidence-source",
            receipt_id="evt-owner-receipt-missing",
            summary="Evidence source exists but owner receipt is unavailable.",
            linked_at=moment(1),
        )
        story = self.cases.timeline(case["case_id"])
        self.assertEqual("verified", story["source_truth"])
        self.assertEqual("unknown", story["receipt_truth"])
        self.assertEqual("unknown", story["aggregate_state"])

    def test_today_snapshot_is_fast_and_missing_data_never_green(self) -> None:
        with self.store._connect() as connection:
            connection.execute(
                "CREATE TABLE ops_candidates(review_required INTEGER NOT NULL)"
            )
            connection.execute("INSERT INTO ops_candidates VALUES (0)")
            connection.execute(
                "CREATE TABLE ops_watch_plans(plan_id TEXT, next_due_at TEXT, enabled INTEGER)"
            )
            connection.execute(
                "INSERT INTO ops_watch_plans VALUES ('plan-one', ?, 1)",
                (moment(60).isoformat(),),
            )
        source = self.event("evt-watch-alert", "watch-one", "watch.stale")
        item = self.inbox.observe(
            "watcher",
            "watch-one",
            title="Watch needs attention",
            summary="A watcher is stale.",
            priority="high",
            source_event_id=source["event_id"],
            now=moment(),
        )
        center = CommandCenter(self.store, self.inbox)
        attention = center.snapshot(
            telemetry={
                "freshness": {"state": "fresh", "observed_at": moment().isoformat()},
                "source_event_ids": [source["event_id"]],
            },
            coverage={
                "counts": {"fresh": 1, "stale": 0, "never": 0},
                "source_event_ids": [source["event_id"]],
            },
            slo_results=[{
                "slo_id": "watch_schedule_timeliness",
                "status": "healthy",
                "source_event_ids": [source["event_id"]],
            }],
            since=moment(-1),
            now=moment(),
        )
        self.assertEqual("attention", attention["state"])
        self.assertEqual(item["item_id"], attention["top_risks"][0]["item_id"])
        self.assertTrue(attention["within_ten_second_budget"])
        self.assertEqual("changes_present", attention["heartbeat"]["state"])
        self.assertEqual("last_visit", attention["changes"]["window_source"])
        self.assertEqual("verified", attention["source_drill"]["telemetry"]["status"])
        unknown = center.snapshot(
            telemetry=None, coverage=None, slo_results=None, now=moment()
        )
        self.assertEqual("unknown", unknown["state"])
        self.assertEqual(
            {"telemetry", "coverage", "slo"},
            set(unknown["missing_sources"]),
        )


if __name__ == "__main__":
    unittest.main()
