from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hapa_red_team.operations import CandidateInventory, CoveragePlanner
from hapa_red_team.storage import EventStore


UTC = timezone.utc
BASE = datetime(2026, 7, 12, 12, 0, tzinfo=UTC)


def moment(seconds: float = 0) -> datetime:
    return BASE + timedelta(seconds=seconds)


class TelemetryRegistryCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.store = EventStore(self.root)
        self.inventory = CandidateInventory(self.store)
        self.coverage = CoveragePlanner(self.store)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def candidate(
        node_id: str,
        port: int,
        *,
        owner: str,
        criticality: str = "high",
        relationship: str = "hapa-telemetry-node",
        policy_version: int = 1,
        maintenance_windows=None,
    ) -> dict:
        return {
            "node_id": node_id,
            "base_url": f"http://127.0.0.1:{port}/",
            "display_name": node_id.replace("-", " ").title(),
            "service_type": "api",
            "health": "healthy",
            "capabilities": {"api_version": str(policy_version), "watch": True},
            "supported_operations": ["health", "telemetry"],
            "ownership": {"owner_id": owner, "contact": f"{owner}@local.invalid"},
            "criticality": criticality,
            "data_class": "restricted",
            "maintenance_windows": maintenance_windows or [],
            "relationships": {"depends_on": [relationship]},
            "policy": {"version": policy_version, "continuous_safe_only": True},
            "provenance": {
                "source_node_id": "hapa-telemetry-node",
                "source_observation_id": f"telemetry-{node_id}-{policy_version}",
            },
        }

    def approve(self, candidate: dict, target_id: str, *, observed_at=None) -> dict:
        self.inventory.ingest(
            [candidate],
            source="hapa-telemetry-node",
            observed_at=observed_at or moment(),
        )
        return self.inventory.review(
            candidate["node_id"],
            decision="approved",
            actor_id="operator-coverage",
            approved_target_id=target_id,
            now=(observed_at or moment()) + timedelta(seconds=1),
        )

    def test_candidate_ownership_provenance_drift_and_draft_are_explicit(self) -> None:
        candidate = self.candidate("node-alpha", 9010, owner="team-blue")
        reviewed = self.approve(candidate, "target-alpha")
        self.assertEqual("team-blue", reviewed["owner_id"])
        self.assertEqual("restricted", reviewed["data_class"])
        self.assertEqual(
            "hapa.red-team.candidate-provenance.v1",
            reviewed["provenance"]["schema"],
        )
        self.assertFalse(reviewed["scope_draft"]["authorization_created"])
        self.assertFalse(reviewed["scope_draft"]["scope_grant_created"])
        self.assertEqual(["GET"], reviewed["scope_draft"]["allowed_methods"])
        self.assertEqual(["/health"], reviewed["scope_draft"]["allowed_paths"])
        self.assertEqual(1, reviewed["scope_draft"]["request_budget"])
        self.assertFalse(reviewed["scope_draft"]["scope_grant_draft"]["issued"])
        self.assertTrue(reviewed["scope_draft"]["target_draft"]["registration_required"])
        self.assertTrue(reviewed["draft_matches_current_fingerprint"])

        changed = self.candidate(
            "node-alpha",
            9011,
            owner="team-green",
            relationship="hapa-agent-registry-node",
            policy_version=2,
        )
        result = self.inventory.ingest(
            [changed], source="hapa-telemetry-node", observed_at=moment(10)
        )
        self.assertEqual(["node-alpha"], result["changed"])
        current = self.inventory.list_candidates()[0]
        self.assertTrue(current["review_required"])
        self.assertFalse(current["draft_matches_current_fingerprint"])
        self.assertEqual("target-alpha", current["approved_target_id"])
        drift = self.inventory.drift_events("node-alpha")
        self.assertEqual(
            {"endpoint", "capability", "relationship", "ownership", "policy"},
            set(drift[0]["categories"]),
        )
        events = self.store.events(limit=1000)
        self.assertTrue(
            any(
                event["event_type"] == "ops.candidate.drift_review_required"
                for event in events
            )
        )
        self.assertFalse(any(event["event_type"] == "scope_grant.issued" for event in events))
        self.assertFalse(any(event["event_type"] == "run.started" for event in events))

    def test_coverage_requires_approved_target_and_continuous_safe_card(self) -> None:
        with self.assertRaises(ValueError):
            self.coverage.set_expectation(
                "target-missing",
                "card-safe",
                cadence_seconds=3600,
                policy_digest="1" * 64,
            )
        self.approve(self.candidate("node-beta", 9020, owner="team-red"), "target-beta")
        with self.assertRaises(ValueError):
            self.coverage.set_expectation(
                "target-beta",
                "card-unsafe",
                cadence_seconds=3600,
                policy_digest="1" * 64,
                continuous_safe=False,
            )
        expectation = self.coverage.set_expectation(
            "target-beta",
            "card-safe",
            cadence_seconds=3600,
            policy_digest="1" * 64,
            estimated_requests=2,
            estimated_seconds=10,
            estimated_cost_units=0.5,
            now=moment(2),
        )
        self.assertTrue(expectation["continuous_safe"])
        first = self.coverage.record_observation(
            "target-beta",
            "card-safe",
            status="completed",
            attempted_at=moment(3),
            run_id="run-beta",
        )
        replay = self.coverage.record_observation(
            "target-beta",
            "card-safe",
            status="completed",
            attempted_at=moment(3),
            run_id="run-beta",
        )
        self.assertEqual(first["observation_count"], replay["observation_count"])
        matrix = self.coverage.matrix(now=moment(7203))
        item = matrix["items"][0]
        self.assertEqual("stale", item["freshness"])
        self.assertEqual(3600.0, item["blind_spot_seconds"])
        self.assertEqual("blind", item["ranges"][0]["status"])
        self.assertEqual("partial", item["ranges"][1]["status"])
        self.assertEqual(
            [3600.0, 86400.0, 604800.0, 2592000.0],
            [view["window_seconds"] for view in item["ranges"]],
        )
        self.assertFalse(matrix["authorization_created"])
        self.assertFalse(matrix["work_enqueued"])

    def test_scope_draft_rejects_mutating_or_wildcard_authority(self) -> None:
        candidate = self.candidate("node-draft", 9021, owner="team-draft")
        self.inventory.ingest(
            [candidate], source="hapa-telemetry-node", observed_at=moment()
        )
        for kwargs in (
            {"draft_methods": ["POST"]},
            {"draft_paths": ["/v1/*"]},
            {"draft_request_budget": 0},
        ):
            with self.assertRaises(ValueError):
                self.inventory.review(
                    "node-draft",
                    decision="approved",
                    actor_id="operator-coverage",
                    approved_target_id="target-draft",
                    **kwargs,
                )

    def test_risk_planner_respects_budget_and_blocks_drift_or_maintenance(self) -> None:
        one = self.candidate("node-one", 9030, owner="team-one", criticality="critical")
        two = self.candidate("node-two", 9031, owner="team-two", criticality="high")
        self.approve(one, "target-one")
        self.approve(two, "target-two")
        for target, card, digest in (
            ("target-one", "card-one", "1" * 64),
            ("target-two", "card-two", "2" * 64),
        ):
            self.coverage.set_expectation(
                target,
                card,
                cadence_seconds=60,
                policy_digest=digest,
                estimated_requests=1,
                estimated_seconds=4,
                estimated_cost_units=1,
                now=moment(2),
            )
        self.coverage.record_observation(
            "target-one", "card-one", status="completed", attempted_at=moment(3)
        )
        planned = self.coverage.prioritized_schedule(
            request_budget=1,
            time_budget_seconds=4,
            cost_budget_units=1,
            now=moment(123),
        )
        self.assertEqual(1, len(planned["planned"]))
        self.assertEqual("target-two", planned["planned"][0]["target_id"])
        self.assertEqual(
            {"requests": 1, "seconds": 4.0, "cost_units": 1.0},
            planned["budget"]["used"],
        )

        changed = self.candidate(
            "node-two", 9031, owner="team-two-new", criticality="high", policy_version=2
        )
        self.inventory.ingest(
            [changed], source="hapa-telemetry-node", observed_at=moment(124)
        )
        after_drift = self.coverage.prioritized_schedule(
            request_budget=2,
            time_budget_seconds=8,
            cost_budget_units=2,
            now=moment(125),
        )
        self.assertTrue(
            any(item["target_id"] == "target-two" for item in after_drift["review_items"])
        )
        self.assertFalse(
            any(item["target_id"] == "target-two" for item in after_drift["planned"])
        )
        self.assertFalse(after_drift["authorization_created"])
        self.assertFalse(after_drift["work_enqueued"])

    def test_risk_planner_proves_target_and_campaign_budget_bounds(self) -> None:
        self.approve(
            self.candidate("node-budget", 9040, owner="team-budget"),
            "target-budget",
        )
        for card in ("card-budget-a", "card-budget-b"):
            self.coverage.set_expectation(
                "target-budget",
                card,
                cadence_seconds=60,
                policy_digest=("a" if card.endswith("a") else "b") * 64,
                estimated_requests=1,
                estimated_seconds=2,
                estimated_cost_units=0.5,
                now=moment(2),
            )
        plan = self.coverage.prioritized_schedule(
            request_budget=2,
            time_budget_seconds=4,
            cost_budget_units=1,
            target_budgets={
                "target-budget": {"requests": 1, "seconds": 2, "cost_units": 0.5}
            },
            now=moment(100),
        )
        self.assertEqual(1, len(plan["planned"]))
        self.assertEqual("target_budget", plan["deferred"][0]["reason"])
        self.assertEqual(
            {"requests": 1, "seconds": 2.0, "cost_units": 0.5},
            plan["budget"]["targets"]["target-budget"]["used"],
        )


if __name__ == "__main__":
    unittest.main()
