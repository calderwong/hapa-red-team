from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hapa_red_team.delivery import ConnectorDisabled, DeliveryOutbox
from hapa_red_team.operations import IdempotencyConflict
from hapa_red_team.storage import EventStore


UTC = timezone.utc
BASE = datetime(2026, 7, 12, 12, 0, tzinfo=UTC)


def moment(seconds: float = 0) -> datetime:
    return BASE + timedelta(seconds=seconds)


class ReceiptBackedDeliveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.store = EventStore(Path(self.temporary.name))
        self.delivery = DeliveryOutbox(self.store)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def enable(self, connector_id: str = "overwind") -> None:
        self.delivery.configure_connector(
            connector_id,
            enabled=True,
            actor_id="operator-one",
            explicit_approval=True,
            now=moment(),
        )

    def receipt(self, delivery_id: str, *, at: datetime | None = None) -> dict:
        receipt = self.delivery.receipt_contract(delivery_id)
        receipt.update(
            {
                "receipt_id": f"owner-receipt-{delivery_id}",
                "acknowledged_at": (at or moment(1)).isoformat(),
            }
        )
        return receipt

    def test_exact_owner_receipt_is_required_and_tamper_is_quarantined(self) -> None:
        self.enable()
        item = self.delivery.enqueue(
            "overwind",
            "finding",
            "finding-one",
            {"summary": "sanitized finding"},
            idempotency_key="finding-one:overwind",
            available_at=moment(),
            now=moment(),
        )
        tampered = self.receipt(item["delivery_id"])
        tampered["record_id"] = "finding-two"
        result = self.delivery.deliver_once(
            "overwind",
            "worker-one",
            lambda _envelope, _item: tampered,
            lease_seconds=5,
            now=moment(),
        )
        self.assertEqual("quarantined", result["state"])
        self.assertIsNone(result["receipt_id"])
        self.assertFalse(
            any(
                event["event_type"] == "delivery.item.acknowledged"
                for event in self.store.events(limit=100)
            )
        )

        replay = self.delivery.replay_quarantined(
            item["delivery_id"],
            "operator-one",
            expected_envelope_hash=item["envelope_hash"],
            now=moment(2),
        )
        self.assertEqual("pending", replay["item"]["state"])
        acknowledged = self.delivery.deliver_once(
            "overwind",
            "worker-two",
            lambda _envelope, delivery_item: self.receipt(
                delivery_item["delivery_id"], at=moment(3)
            ),
            lease_seconds=5,
            now=moment(3),
        )
        self.assertEqual("acknowledged", acknowledged["state"])
        self.assertTrue(
            self.store.aggregate_events("delivery", item["delivery_id"])[-1]["payload"][
                "remote_truth"
            ]
        )

    def test_connectors_are_closed_opt_in_and_bank_is_read_only(self) -> None:
        contracts = {
            item["connector_id"]: item for item in self.delivery.connector_contracts()
        }
        self.assertEqual(
            {"hapa-telemetry", "overwatch", "open-tasks", "overwind", "second-brain"},
            set(contracts) - {"avatar-memory", "hapa-bank"},
        )
        self.assertTrue(contracts["hapa-bank"]["read_only"])
        with self.assertRaises(ConnectorDisabled):
            self.delivery.configure_connector(
                "hapa-bank",
                enabled=True,
                actor_id="operator-one",
                explicit_approval=True,
                now=moment(),
            )
        with self.assertRaises(ConnectorDisabled):
            self.delivery.configure_connector(
                "unreviewed-node",
                enabled=True,
                actor_id="operator-one",
                explicit_approval=True,
                now=moment(),
            )
        with self.assertRaises(ConnectorDisabled):
            self.delivery.configure_connector(
                "open-tasks",
                enabled=True,
                actor_id="operator-one",
                now=moment(),
            )

    def test_critical_bypasses_quiet_hours_while_routine_is_deferred(self) -> None:
        self.enable()
        quiet = [{"start": "11:00", "end": "13:00", "days": [6]}]
        routine = self.delivery.enqueue(
            "overwind",
            "briefing",
            "daily-one",
            {"summary": "routine success"},
            idempotency_key="daily-one:overwind",
            available_at=moment(),
            now=moment(),
            quiet_hours=quiet,
        )
        critical = self.delivery.enqueue(
            "overwind",
            "alert",
            "alert-one",
            {"summary": "critical finding"},
            idempotency_key="alert-one:overwind",
            available_at=moment(),
            now=moment(),
            delivery_class="immediate",
            immediate_reason="critical_finding",
            severity="critical",
            quiet_hours=quiet,
        )
        self.assertEqual("2026-07-12T13:00:00.000Z", routine["available_at"])
        leased = self.delivery.lease("overwind", "worker-one", now=moment())
        self.assertEqual(critical["delivery_id"], leased["delivery_id"])
        with self.assertRaises(ValueError):
            self.delivery.enqueue(
                "overwind",
                "alert",
                "alert-low",
                {"summary": "not critical"},
                idempotency_key="alert-low:overwind",
                available_at=moment(),
                now=moment(),
                delivery_class="immediate",
                immediate_reason="critical_finding",
                severity="high",
            )

    def test_operator_controls_are_receipted_without_claiming_remote_truth(self) -> None:
        item = self.delivery.enqueue(
            "second-brain",
            "memory",
            "memory-one",
            {"summary": "sanitized lesson"},
            idempotency_key="memory-one:second-brain",
            available_at=moment(),
            now=moment(),
        )
        acknowledged = self.delivery.operator_acknowledge(
            item["delivery_id"], "operator-one", now=moment()
        )
        self.assertFalse(acknowledged["action_receipt"]["remote_truth"])
        snoozed = self.delivery.snooze(
            item["delivery_id"],
            "operator-one",
            until=moment(3600),
            now=moment(),
        )
        self.assertEqual(moment(3600).isoformat(timespec="milliseconds").replace("+00:00", "Z"), snoozed["item"]["snoozed_until"])
        escalated = self.delivery.escalate(
            item["delivery_id"],
            "operator-one",
            to="security-lead",
            level=3,
            now=moment(1),
        )
        self.assertEqual(3, escalated["item"]["escalation_level"])
        send_now = self.delivery.send_now(
            item["delivery_id"], "operator-one", now=moment(2)
        )
        self.assertEqual("pending", send_now["item"]["state"])
        self.assertFalse(self.delivery.preview(item["delivery_id"])["remote_truth"])
        history = self.delivery.history(item["delivery_id"])
        self.assertEqual(
            ["acknowledge", "escalate", "send_now", "snooze"],
            sorted(action["action"] for action in history["operator_actions"]),
        )
        self.assertTrue(
            all(
                not event["payload"]["remote_truth"]
                for event in history["events"]
                if event["event_type"].startswith("delivery.operator.")
            )
        )

    def test_outage_opens_circuit_without_blocking_local_security_truth(self) -> None:
        self.enable()
        item = self.delivery.enqueue(
            "overwind",
            "report",
            "report-one",
            {"summary": "safe report"},
            idempotency_key="report-one:overwind",
            available_at=moment(),
            now=moment(),
            max_attempts=3,
        )
        leased = self.delivery.lease("overwind", "worker-one", now=moment())
        failed = self.delivery.fail(
            leased["delivery_id"],
            "worker-one",
            error_code="owner_unavailable",
            error_summary="connection refused",
            retryable=True,
            backoff_seconds=1,
            circuit_threshold=1,
            circuit_cooldown_seconds=60,
            now=moment(),
        )
        self.assertEqual("retry_wait", failed["state"])
        self.assertIsNone(self.delivery.lease("overwind", "worker-two", now=moment(2)))

        # Owner outage cannot roll back or block local scan/finding truth.
        event = self.store.append(
            "watch_cycle",
            "watch-one",
            "watch.completed",
            {"ok": True, "status": "completed"},
            occurred_at=moment(3).isoformat(),
        )
        self.assertEqual("watch.completed", event["event_type"])
        self.assertEqual(1, self.delivery.stats()["pending"])
        self.assertEqual(item["delivery_id"], failed["delivery_id"])

    def test_failed_and_quarantined_replay_require_exact_review_hash(self) -> None:
        self.enable()
        item = self.delivery.enqueue(
            "overwind",
            "task",
            "task-one",
            {"summary": "repair task"},
            idempotency_key="task-one:overwind",
            available_at=moment(),
            now=moment(),
        )
        self.delivery.lease("overwind", "worker-one", now=moment())
        failed = self.delivery.fail(
            item["delivery_id"],
            "worker-one",
            error_code="owner_rejected",
            error_summary="contract rejected",
            retryable=False,
            now=moment(1),
        )
        self.assertEqual("failed", failed["state"])
        with self.assertRaises(IdempotencyConflict):
            self.delivery.replay_quarantined(
                item["delivery_id"],
                "operator-one",
                expected_envelope_hash="sha256:stale",
                now=moment(2),
            )
        replayed = self.delivery.replay_quarantined(
            item["delivery_id"],
            "operator-one",
            expected_envelope_hash=item["envelope_hash"],
            now=moment(2),
        )
        self.assertEqual("pending", replayed["item"]["state"])
        self.assertEqual(item["idempotency_key"], replayed["item"]["idempotency_key"])
        with self.assertRaises(ValueError):
            self.delivery.enqueue(
                "overwind",
                "report",
                "unsafe-one",
                {"raw_evidence": "must remain in the vault"},
                idempotency_key="unsafe-one:overwind",
                available_at=moment(),
                now=moment(),
            )


if __name__ == "__main__":
    unittest.main()
