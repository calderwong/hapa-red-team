from __future__ import annotations

import sqlite3
import tempfile
import threading
import time
import unittest
import multiprocessing
from pathlib import Path
from unittest import mock

from hapa_red_team.identity import LocalHMACSigner, Principal
from hapa_red_team.policy import PolicyDenied, validate_local_url
from hapa_red_team.security import sign_control_action
from hapa_red_team.scheduler import SafeScheduler
from hapa_red_team.scanners import ScanCancelled, ScanOperationalError
from hapa_red_team.service import Conflict, RedTeamService
from hapa_red_team.util import content_hash


def _hold_process_workflow_lock(state_root: str, ready_path: str) -> None:
    service = RedTeamService(state_root)
    with service._lifecycle_lock:
        Path(ready_path).write_text("ready", encoding="utf-8")
        time.sleep(0.6)


class CoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        # Legacy loopback grants are enabled only for regression coverage of
        # the pre-RT-14 compatibility path. Production defaults fail closed.
        self.service = RedTeamService(
            self.root,
            allow_legacy_loopback_scopes=True,
            allow_training_actor_compatibility=True,
        )
        self.native_actor_signers = {}
        actor_duties = (
            ("discoverer", "avatar-vigil"),
            ("discoverer", "avatar-scout-two"),
            ("verifier", "avatar-vera"),
            ("resolver", "avatar-patch"),
            ("retester", "avatar-steward"),
            ("reward_approver", "avatar-approver"),
        )
        for role, avatar_id in actor_duties:
            signer = type(
                "NativeActorSigner",
                (LocalHMACSigner,),
                {
                    "algorithm": "ed25519",
                    "assurance": "hapa-crypto-asymmetric-native-owner",
                },
            ).generate(f"key-{role}-{avatar_id}")
            principal = Principal(
                principal_id=f"principal-{role}-{avatar_id}",
                kind="human",
                roles=(role,),
                key_ids=(signer.key_id,),
                metadata={"avatar_id": avatar_id},
            )
            self.service.trust_registry.register(principal, [signer])
            self.native_actor_signers[(role, avatar_id)] = (principal, signer)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def register_loopback_scope(self, target_id: str = "target-local-test") -> None:
        self.service.register_target(
            {
                "id": target_id,
                "name": "Local Test",
                "url": "http://127.0.0.1:9781/",
                "auth_path": "/private",
                "enabled": True,
            }
        )
        self.service.issue_scope(
            {
                "id": f"scope-{target_id}",
                "target_id": target_id,
                "card_ids": ["card-header-hygiene-v1"],
                "modes": ["observation", "validation"],
                "methods": ["GET"],
                "max_impact": "passive",
                "issued_by": "test",
                "starts_at": "2025-01-01T00:00:00Z",
                "expires_at": "2099-12-31T23:59:59Z",
                "nonce": f"nonce-{target_id}-001",
                "status": "active",
            }
        )

    def actor_action(
        self, stage: str, resource_id: str, avatar_id: str | None = None
    ):
        duty = {
            "discover": ("discoverer", avatar_id or "avatar-vigil", "watch.run"),
            "verify": ("verifier", avatar_id or "avatar-vera", "evidence.write"),
            "resolve": ("resolver", avatar_id or "avatar-patch", "evidence.write"),
            "retest": ("retester", avatar_id or "avatar-steward", "evidence.write"),
            "approve": (
                "reward_approver",
                avatar_id or "avatar-approver",
                "reward.approve",
            ),
        }[stage]
        principal, signer = self.native_actor_signers[(duty[0], duty[1])]
        return sign_control_action(
            principal_id=principal.principal_id,
            avatar_id=duty[1],
            permission=duty[2],
            resource_id=resource_id,
            signer=signer,
        )

    def test_bootstrap_is_idempotent_and_event_chain_is_valid(self) -> None:
        first = self.service.bootstrap()
        second = self.service.bootstrap()
        self.assertEqual(9, first["created_events"])
        self.assertEqual(0, second["created_events"])
        self.assertEqual(5, len(self.service.avatars()))
        self.assertEqual(
            ["Vigil Scout", "Red Reaper", "Green Healer", "BLUE.NULL Warden", "Aegis Overwatch"],
            [item["name"] for item in self.service.avatars()],
        )
        self.assertTrue(self.service.store.verify_chain()["ok"])

    def test_ledger_rejects_update_and_delete(self) -> None:
        self.service.bootstrap()
        with sqlite3.connect(self.service.store.path) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE events SET event_type = 'changed' WHERE sequence = 1")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM events WHERE sequence = 1")

    def test_policy_rejects_public_lan_credentials_and_lookalikes(self) -> None:
        rejected = (
            "https://example.com/",
            "http://192.168.1.4/",
            "http://localhost.example.com/",
            "http://user:pass@localhost/",
            "fixture://different/range",
        )
        for url in rejected:
            with self.subTest(url=url), self.assertRaises(PolicyDenied):
                validate_local_url(url)
        self.assertEqual("http://127.0.0.1:8891/", validate_local_url("http://127.0.0.1:8891/"))
        self.assertEqual("fixture://training-range/vulnerable", validate_local_url("fixture://training-range/vulnerable"))

    def test_full_lifecycle_awards_xp_only_after_verification(self) -> None:
        self.service.bootstrap()
        run = self.service.run_card("card-header-hygiene-v1", "target-training-range")
        finding_id = run["finding_ids"][0]
        self.assertEqual([], self.service.xp_events())
        with self.assertRaises(PolicyDenied):
            self.service.verify_finding(finding_id, avatar_id="avatar-vigil")

        verification = self.service.verify_finding(finding_id, avatar_id="avatar-vera")
        self.assertTrue(verification["reproduced"])
        awarded_after_verification = len(self.service.xp_events())
        self.assertEqual(2, awarded_after_verification)
        self.assertEqual(verification, self.service.verify_finding(finding_id, avatar_id="avatar-vera"))
        self.assertEqual(awarded_after_verification, len(self.service.xp_events()))

        with self.assertRaises(PolicyDenied):
            self.service.resolve_finding(finding_id, "Wrong role.", avatar_id="avatar-vera")

        resolution = self.service.resolve_finding(
            finding_id,
            "Set policy; token=top-secret-value and password: hunter2 were removed.",
        )
        self.assertNotIn("top-secret-value", resolution["summary"])
        self.assertNotIn("hunter2", resolution["summary"])
        with self.assertRaises(PolicyDenied):
            self.service.retest_finding(finding_id, avatar_id="avatar-vera")
        retest = self.service.retest_finding(finding_id)
        self.assertTrue(retest["passed"])
        proposal = self.service.propose_reward(finding_id)
        self.assertEqual("unavailable", proposal["settlement_state"])
        self.assertIsNone(proposal["bank_receipt_id"])
        self.assertEqual(proposal, self.service.propose_reward(finding_id))
        self.assertEqual(1, len(self.service.rewards()))
        with self.assertRaises(PolicyDenied):
            self.service.approve_reward(proposal["id"], avatar_id="avatar-vigil")
        approval = self.service.approve_reward(proposal["id"], avatar_id="avatar-approver")
        self.assertEqual("settlement_unavailable", approval["state"])
        self.assertEqual(approval, self.service.approve_reward(proposal["id"]))

        xp = {item["track"]: item["amount"] for item in self.service.xp_events()}
        self.assertGreater(xp["repair"], xp["recon"])
        self.assertGreaterEqual(xp["repair"] + xp["stewardship"], xp["recon"])

        serialized_events = repr(self.service.events(limit=1000))
        self.assertNotIn("top-secret-value", serialized_events)
        self.assertNotIn("hunter2", serialized_events)
        self.assertTrue(all(not item["contains_raw_evidence"] for item in self.service.memories()))
        self.assertTrue(all(item["visibility"] == "private" for item in self.service.memories()))
        self.assertTrue(all(item["confidence"] in {"hard", "soft"} for item in self.service.memories()))
        self.assertTrue(all(item["status"] == "active" for item in self.service.memories()))
        self.assertTrue(all("journal" in item and "references" in item for item in self.service.memories()))
        required_memory_fields = {
            "journal_entry",
            "state_patch",
            "relationship_updates",
            "memory_ledger_append",
            "next_turn_context_capsule",
        }
        self.assertTrue(all(required_memory_fields <= set(item) for item in self.service.memories()))
        self.assertTrue(self.service.card_outbox())
        self.assertTrue(
            all(item["acknowledgement_state"] == "local_unacknowledged" for item in self.service.card_outbox())
        )

    def test_failed_training_retest_does_not_unlock_reward(self) -> None:
        self.service.bootstrap()
        run = self.service.run_card("card-auth-guard-v1", "target-training-range")
        finding_id = run["finding_ids"][0]
        self.service.verify_finding(finding_id)
        self.service.resolve_finding(finding_id, "Documented only.", simulated_effective=False)
        result = self.service.retest_finding(finding_id)
        self.assertFalse(result["passed"])
        with self.assertRaises(Conflict):
            self.service.propose_reward(finding_id)

    def test_watch_once_and_kill_switch(self) -> None:
        self.service.bootstrap()
        result = self.service.watch_once()
        self.assertTrue(result["ok"])
        self.assertEqual(2, len(result["runs"]))
        self.assertTrue(all(run["continuous"] for run in self.service.runs()))
        self.service.set_kill_state(True, reason="test")
        self.assertEqual("killed", self.service.watch_once()["status"])
        with self.assertRaises(Conflict):
            self.service.run_card("card-header-hygiene-v1", "target-training-range")

    def test_identical_observations_reuse_stable_findings(self) -> None:
        self.service.bootstrap()
        first = self.service.run_card("card-header-hygiene-v1", "target-training-range")
        finding_id = first["finding_ids"][0]
        self.service.verify_finding(finding_id)
        xp_count = len(self.service.xp_events())

        second = self.service.run_card("card-header-hygiene-v1", "target-training-range")
        self.assertEqual(first["finding_ids"], second["finding_ids"])
        self.assertEqual(0, second["new_finding_count"])
        self.assertEqual(3, second["deduplicated_finding_count"])
        self.assertEqual(3, len(self.service.findings()))
        self.assertEqual(xp_count, len(self.service.xp_events()))
        created = list(self.service.store.iter_events(event_type="finding.created"))
        self.assertEqual(3, len(created))
        self.assertEqual(2, self.service.finding(finding_id)["observation_count"])

        self.service.resolve_finding(finding_id, "Training repair.")
        self.service.retest_finding(finding_id)
        self.service.propose_reward(finding_id)
        self.service.run_card("card-header-hygiene-v1", "target-training-range")
        self.assertEqual(1, len(self.service.rewards()))
        unchanged_fixture = self.service.finding(finding_id)
        self.assertEqual("resolved", unchanged_fixture["status"])
        self.assertEqual([], unchanged_fixture["regressions"])

    def test_transport_error_is_operational_and_never_a_finding(self) -> None:
        self.service.bootstrap()
        self.register_loopback_scope()
        with mock.patch(
            "hapa_red_team.service.scan",
            side_effect=ScanOperationalError("transport_unreachable:URLError"),
        ):
            run = self.service.run_card(
                "card-header-hygiene-v1",
                "target-local-test",
                actor_action=self.actor_action(
                    "discover", "assessment:target-local-test:card-header-hygiene-v1"
                ),
            )
        self.assertEqual("operational_error", run["status"])
        self.assertEqual([], run["finding_ids"])
        self.assertEqual(0, run["finding_count"])
        self.assertEqual([], self.service.findings())
        self.assertEqual([], self.service.xp_events())

        training_run = self.service.run_card(
            "card-header-hygiene-v1", "target-training-range"
        )
        finding_id = training_run["finding_ids"][0]
        with mock.patch(
            "hapa_red_team.service.scan",
            side_effect=ScanOperationalError("transport_unreachable:TimeoutError"),
        ):
            with self.assertRaises(ScanOperationalError):
                self.service.verify_finding(finding_id)
        self.assertIsNone(self.service.finding(finding_id)["verification"])
        self.assertEqual([], self.service.xp_events())

    def test_live_repeat_after_resolution_opens_new_regression_epoch(self) -> None:
        self.service.bootstrap()
        self.register_loopback_scope("target-live-regression")
        self.service.register_avatar(
            {
                "id": "avatar-scout-two",
                "name": "Second Scout",
                "role": "reconnaissance",
                "description": "Regression epoch scout.",
            }
        )
        detection = {
            "check_id": "content-security-policy",
            "title": "Content Security Policy is missing",
            "severity": "medium",
            "summary": "The response does not declare a Content-Security-Policy header.",
            "remediation": "Declare a least-privilege Content-Security-Policy.",
            "evidence_summary": "Passive check observed status 200.",
            "evidence_hash": "sha256:" + "a" * 64,
        }
        with mock.patch(
            "hapa_red_team.service.scan",
            side_effect=[
                [detection],
                [detection],
                [],
                [detection],
                [detection],
                [],
            ],
        ):
            first = self.service.run_card(
                "card-header-hygiene-v1",
                "target-live-regression",
                actor_action=self.actor_action(
                    "discover", "assessment:target-live-regression:card-header-hygiene-v1"
                ),
            )
            finding_id = first["finding_ids"][0]
            self.service.verify_finding(
                finding_id,
                actor_action=self.actor_action("verify", f"verify:{finding_id}"),
            )
            first_resolution = self.service.resolve_finding(
                finding_id,
                "Applied live repair.",
                actor_action=self.actor_action("resolve", f"resolve:{finding_id}"),
            )
            self.service.retest_finding(
                finding_id,
                actor_action=self.actor_action("retest", f"retest:{finding_id}"),
            )
            old_reward = self.service.propose_reward(finding_id)

            regression_run = self.service.run_card(
                "card-header-hygiene-v1",
                "target-live-regression",
                avatar_id="avatar-scout-two",
                actor_action=self.actor_action(
                    "discover",
                    "assessment:target-live-regression:card-header-hygiene-v1",
                    "avatar-scout-two",
                ),
            )
            self.assertEqual([finding_id], regression_run["regressed_finding_ids"])
            reopened = self.service.finding(finding_id)
            self.assertEqual("reopened", reopened["status"])
            self.assertEqual(1, reopened["regression_epoch"])
            self.assertEqual(first["id"], reopened["original_run_id"])
            self.assertEqual("avatar-vigil", reopened["original_avatar_id"])
            self.assertEqual(regression_run["id"], reopened["run_id"])
            self.assertEqual(regression_run["id"], reopened["epoch_run_id"])
            self.assertEqual("avatar-scout-two", reopened["avatar_id"])
            self.assertEqual("avatar-scout-two", reopened["owner"])
            self.assertEqual(detection["evidence_hash"], reopened["evidence_hash"])
            self.assertIsNone(reopened["verification"])
            self.assertIsNone(reopened["resolution"])
            self.assertEqual([], reopened["retests"])
            self.assertEqual(first_resolution["id"], reopened["resolution_history"][0]["id"])
            with self.assertRaises(Conflict):
                self.service.propose_reward(finding_id)
            with self.assertRaises(Conflict):
                self.service.approve_reward(old_reward["id"])
            projected_old_reward = next(
                item for item in self.service.rewards() if item["id"] == old_reward["id"]
            )
            self.assertEqual("reversed", projected_old_reward["state"])

            new_verification = self.service.verify_finding(
                finding_id,
                actor_action=self.actor_action("verify", f"verify:{finding_id}"),
            )
            new_resolution = self.service.resolve_finding(
                finding_id,
                "Applied regression repair.",
                actor_action=self.actor_action("resolve", f"resolve:{finding_id}"),
            )
            new_retest = self.service.retest_finding(
                finding_id,
                actor_action=self.actor_action("retest", f"retest:{finding_id}"),
            )
            new_reward = self.service.propose_reward(finding_id)
        self.assertNotEqual(first_resolution["id"], new_resolution["id"])
        self.assertNotEqual(old_reward["id"], new_reward["id"])
        closed = self.service.finding(finding_id)
        self.assertEqual("resolved", closed["status"])
        self.assertEqual(2, len(closed["verification_history"]))
        self.assertEqual(2, len(closed["resolution_history"]))
        self.assertEqual(2, len(self.service.rewards()))
        self.assertEqual(regression_run["id"], new_verification["source_run_id"])
        self.assertEqual(detection["evidence_hash"], new_verification["source_evidence_hash"])
        self.assertEqual(regression_run["id"], new_resolution["source_run_id"])
        self.assertEqual(detection["evidence_hash"], new_resolution["source_evidence_hash"])
        self.assertEqual(regression_run["id"], new_retest["source_run_id"])
        reward_lineage = content_hash(
            {
                "run_id": regression_run["id"],
                "evidence_hash": detection["evidence_hash"],
                "avatar_id": "avatar-scout-two",
            }
        ).split(":", 1)[1]
        self.assertIn(f"lineage:{reward_lineage}", new_reward["idempotency_key"])
        self.assertEqual("avatar-scout-two", new_reward["avatar_id"])
        epoch_xp = [
            item
            for item in self.service.xp_events()
            if ":epoch:1:" in item["idempotency_key"]
        ]
        self.assertTrue(epoch_xp)
        self.assertTrue(all(item["run_id"] == regression_run["id"] for item in epoch_xp))
        epoch_card = next(
            item
            for item in self.service.card_outbox()
            if item["card_type"] == "Finding"
            and item["source_id"] == f"{finding_id}:epoch:1"
        )
        self.assertEqual(regression_run["id"], epoch_card["references"]["run_id"])
        epoch_memory = next(
            item
            for item in self.service.memories("avatar-vera")
            if item["idempotency_key"].endswith(f"{finding_id}:epoch:1")
        )
        self.assertEqual(regression_run["id"], epoch_memory["references"]["run_id"])

    def test_concurrent_verification_xp_cards_and_memory_have_one_winner(self) -> None:
        self.service.bootstrap()
        run = self.service.run_card("card-auth-guard-v1", "target-training-range")
        finding_id = run["finding_ids"][0]
        finding = self.service.finding(finding_id)
        detection = {
            "check_id": finding["check_id"],
            "title": finding["title"],
            "severity": finding["severity"],
            "summary": finding["summary"],
            "remediation": finding["remediation"],
            "evidence_summary": finding["evidence_summary"],
            "evidence_hash": finding["evidence_hash"],
        }
        def concurrent_scan(*_args, **_kwargs):
            time.sleep(0.05)
            return [detection]

        results = []
        errors = []

        def worker():
            try:
                results.append(self.service.verify_finding(finding_id))
            except Exception as exc:  # pragma: no cover - asserted below
                errors.append(exc)

        with mock.patch("hapa_red_team.service.scan", side_effect=concurrent_scan):
            threads = [threading.Thread(target=worker) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=3)
        self.assertEqual([], errors)
        self.assertEqual(2, len(results))
        self.assertEqual(1, len({item["id"] for item in results}))
        self.assertEqual(
            1, len(list(self.service.store.iter_events(event_type="finding.verified")))
        )
        self.assertEqual(2, len(self.service.xp_events()))
        finding_cards = [
            item for item in self.service.card_outbox() if item["card_type"] == "Finding"
        ]
        verification_memories = [
            item for item in self.service.memories() if item["kind"] == "verification"
        ]
        self.assertEqual(1, len(finding_cards))
        self.assertEqual(1, len(verification_memories))

    def test_verification_retry_recovers_receipts_after_injected_failure(self) -> None:
        self.service.bootstrap()
        run = self.service.run_card("card-auth-guard-v1", "target-training-range")
        finding_id = run["finding_ids"][0]
        with mock.patch.object(
            self.service, "_award_xp", side_effect=RuntimeError("injected receipt failure")
        ):
            with self.assertRaises(RuntimeError):
                self.service.verify_finding(finding_id)
        committed = self.service.finding(finding_id)
        self.assertTrue(committed["verification"]["reproduced"])
        self.assertEqual([], self.service.xp_events())

        recovered = self.service.verify_finding(finding_id)
        self.assertTrue(recovered["reproduced"])
        self.assertEqual(2, len(self.service.xp_events()))
        self.assertEqual(
            1, len(list(self.service.store.iter_events(event_type="finding.verified")))
        )
        self.assertEqual(
            1,
            len(
                [
                    item
                    for item in self.service.card_outbox()
                    if item["card_type"] == "Finding"
                ]
            ),
        )
        self.assertEqual(
            1,
            len(
                [
                    item
                    for item in self.service.memories()
                    if item["kind"] == "verification"
                ]
            ),
        )

    def test_existing_memory_reconciles_missing_chronicle_card(self) -> None:
        self.service.bootstrap()
        run = self.service.run_card("card-auth-guard-v1", "target-training-range")
        with mock.patch.object(
            self.service, "_queue_card", side_effect=RuntimeError("injected Card failure")
        ):
            with self.assertRaises(RuntimeError):
                self.service._record_memory(
                    "avatar-vera",
                    "recovery",
                    "Recovery memory.",
                    run["id"],
                    idempotency_scope="memory-card-recovery",
                )
        memory = next(
            item for item in self.service.memories() if item["kind"] == "recovery"
        )
        self.assertFalse(
            any(item["source_id"] == memory["id"] for item in self.service.card_outbox())
        )
        retried = self.service._record_memory(
            "avatar-vera",
            "recovery",
            "Recovery memory.",
            run["id"],
            idempotency_scope="memory-card-recovery",
        )
        self.assertEqual(memory["id"], retried["id"])
        cards = [
            item for item in self.service.card_outbox() if item["source_id"] == memory["id"]
        ]
        self.assertEqual(1, len(cards))

    def test_concurrent_resolution_and_retest_have_deterministic_winners(self) -> None:
        self.service.bootstrap()
        run = self.service.run_card("card-auth-guard-v1", "target-training-range")
        finding_id = run["finding_ids"][0]
        self.service.verify_finding(finding_id)
        start = threading.Barrier(2)
        resolutions = []
        errors = []

        def resolve_worker(summary):
            try:
                start.wait(timeout=2)
                resolutions.append(self.service.resolve_finding(finding_id, summary))
            except Exception as exc:  # pragma: no cover - asserted below
                errors.append(exc)

        threads = [
            threading.Thread(target=resolve_worker, args=(summary,))
            for summary in ("Repair A.", "Repair B.")
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3)
        self.assertEqual([], errors)
        self.assertEqual(1, len({item["id"] for item in resolutions}))
        self.assertEqual(
            1, len(list(self.service.store.iter_events(event_type="resolution.recorded")))
        )

        retest_start = threading.Barrier(2)
        retests = []

        def retest_worker():
            retest_start.wait(timeout=2)
            retests.append(self.service.retest_finding(finding_id))

        threads = [threading.Thread(target=retest_worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3)
        self.assertEqual(1, len({item["id"] for item in retests}))
        self.assertEqual(
            1, len(list(self.service.store.iter_events(event_type="finding.retested")))
        )

    def test_state_root_workflow_lock_is_cross_process_and_reentrant(self) -> None:
        ready = self.root / "child-lock-ready"
        # Spawn a clean interpreter: forking a process after SQLite has been
        # initialized is not reliable on macOS and can crash before the lock
        # helper runs.
        context = multiprocessing.get_context("spawn")
        process = context.Process(
            target=_hold_process_workflow_lock,
            args=(str(self.root), str(ready)),
        )
        process.start()
        deadline = time.monotonic() + 3
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(ready.exists())
        started = time.monotonic()
        with self.service._lifecycle_lock:
            with self.service._lifecycle_lock:
                pass
        elapsed = time.monotonic() - started
        process.join(timeout=3)
        self.assertFalse(process.is_alive())
        self.assertEqual(0, process.exitcode)
        self.assertGreater(elapsed, 0.25)

    def test_concurrent_reward_proposals_have_one_database_winner(self) -> None:
        self.service.bootstrap()
        run = self.service.run_card("card-auth-guard-v1", "target-training-range")
        finding_id = run["finding_ids"][0]
        self.service.verify_finding(finding_id)
        self.service.resolve_finding(finding_id, "Repair.")
        self.service.retest_finding(finding_id)
        start = threading.Barrier(2)

        results = []
        errors = []

        def worker():
            try:
                start.wait(timeout=2)
                results.append(self.service.propose_reward(finding_id))
            except Exception as exc:  # pragma: no cover - asserted below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3)
        self.assertEqual([], errors)
        self.assertEqual(1, len({item["id"] for item in results}))
        self.assertEqual(
            1, len(list(self.service.store.iter_events(event_type="reward.proposed")))
        )
        self.assertEqual(1, len(self.service.rewards()))
        proposal_id = results[0]["id"]
        approval_start = threading.Barrier(2)

        approvals = []
        approval_errors = []

        def approve_worker():
            try:
                approval_start.wait(timeout=2)
                approvals.append(self.service.approve_reward(proposal_id))
            except Exception as exc:  # pragma: no cover - asserted below
                approval_errors.append(exc)

        threads = [threading.Thread(target=approve_worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3)
        self.assertEqual([], approval_errors)
        self.assertEqual(1, len({item["approved_at"] for item in approvals}))
        self.assertEqual(
            1, len(list(self.service.store.iter_events(event_type="reward.approved")))
        )
        self.assertEqual(
            1,
            len(
                list(
                    self.service.store.iter_events(
                        event_type="reward.settlement_unavailable"
                    )
                )
            ),
        )

    def test_concurrent_regression_epoch_and_reward_supersession_are_atomic(self) -> None:
        self.service.bootstrap()
        self.register_loopback_scope("target-concurrent-regression")
        detection = {
            "check_id": "content-security-policy",
            "title": "Content Security Policy is missing",
            "severity": "medium",
            "summary": "Missing CSP.",
            "remediation": "Add CSP.",
            "evidence_summary": "Observed 200.",
            "evidence_hash": "sha256:" + "c" * 64,
        }
        with mock.patch(
            "hapa_red_team.service.scan",
            side_effect=[[detection], [detection], []],
        ):
            run = self.service.run_card(
                "card-header-hygiene-v1",
                "target-concurrent-regression",
                actor_action=self.actor_action(
                    "discover",
                    "assessment:target-concurrent-regression:card-header-hygiene-v1",
                ),
            )
            finding_id = run["finding_ids"][0]
            self.service.verify_finding(
                finding_id,
                actor_action=self.actor_action("verify", f"verify:{finding_id}"),
            )
            self.service.resolve_finding(
                finding_id,
                "Repair.",
                actor_action=self.actor_action("resolve", f"resolve:{finding_id}"),
            )
            self.service.retest_finding(
                finding_id,
                actor_action=self.actor_action("retest", f"retest:{finding_id}"),
            )
            reward = self.service.propose_reward(finding_id)
        target = self.service._one(
            self.service.targets(), "target-concurrent-regression", "target"
        )
        results = []
        start = threading.Barrier(2)

        # Capture the fingerprint before gating projection calls.
        fingerprint = self.service.finding(finding_id)["fingerprint"]

        def gated_worker(index):
            start.wait(timeout=2)
            results.append(
                self.service._record_repeat_observation(
                    finding_id,
                    run_id=f"run-concurrent-{index}",
                    avatar_id="avatar-vigil",
                    fingerprint=fingerprint,
                    evidence_hash=detection["evidence_hash"],
                    target=target,
                    actor_attribution=self.service.finding(finding_id)[
                        "actor_attribution"
                    ],
                )
            )

        threads = [threading.Thread(target=gated_worker, args=(index,)) for index in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3)
        self.assertEqual(1, len(list(self.service.store.iter_events(event_type="finding.regressed"))))
        self.assertEqual(1, len(list(self.service.store.iter_events(event_type="reward.superseded"))))
        self.assertEqual("reopened", self.service.finding(finding_id)["status"])
        projected_reward = next(item for item in self.service.rewards() if item["id"] == reward["id"])
        self.assertEqual("reversed", projected_reward["state"])

    def test_regression_and_reward_proposal_race_leave_no_active_reward(self) -> None:
        self.service.bootstrap()
        self.register_loopback_scope("target-regression-proposal-race")
        detection = {
            "check_id": "content-security-policy",
            "title": "Content Security Policy is missing",
            "severity": "medium",
            "summary": "Missing CSP.",
            "remediation": "Add CSP.",
            "evidence_summary": "Observed 200.",
            "evidence_hash": "sha256:" + "e" * 64,
        }
        with mock.patch(
            "hapa_red_team.service.scan",
            side_effect=[[detection], [detection], []],
        ):
            first = self.service.run_card(
                "card-header-hygiene-v1",
                "target-regression-proposal-race",
                actor_action=self.actor_action(
                    "discover",
                    "assessment:target-regression-proposal-race:card-header-hygiene-v1",
                ),
            )
            finding_id = first["finding_ids"][0]
            self.service.verify_finding(
                finding_id,
                actor_action=self.actor_action("verify", f"verify:{finding_id}"),
            )
            self.service.resolve_finding(
                finding_id,
                "Repair.",
                actor_action=self.actor_action("resolve", f"resolve:{finding_id}"),
            )
            self.service.retest_finding(
                finding_id,
                actor_action=self.actor_action("retest", f"retest:{finding_id}"),
            )

        start = threading.Barrier(2)
        proposals = []
        regression_runs = []
        errors = []

        def gated_scan(*args, **kwargs):
            start.wait(timeout=2)
            return [detection]

        def regression_worker():
            try:
                regression_runs.append(
                    self.service.run_card(
                        "card-header-hygiene-v1",
                        "target-regression-proposal-race",
                        actor_action=self.actor_action(
                            "discover",
                            "assessment:target-regression-proposal-race:card-header-hygiene-v1",
                        ),
                    )
                )
            except Exception as exc:  # pragma: no cover - asserted below
                errors.append(("regression", exc))

        def proposal_worker():
            try:
                start.wait(timeout=2)
                proposals.append(self.service.propose_reward(finding_id))
            except Exception as exc:  # pragma: no cover - asserted below
                errors.append(("proposal", exc))

        with mock.patch("hapa_red_team.service.scan", side_effect=gated_scan):
            threads = [
                threading.Thread(target=regression_worker),
                threading.Thread(target=proposal_worker),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=3)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(1, len(regression_runs))
        self.assertEqual([finding_id], regression_runs[0]["regressed_finding_ids"])
        self.assertTrue(
            all(role == "proposal" and isinstance(exc, Conflict) for role, exc in errors)
        )
        self.assertEqual("reopened", self.service.finding(finding_id)["status"])
        rewards = [
            item for item in self.service.rewards() if item["finding_id"] == finding_id
        ]
        self.assertLessEqual(len(rewards), 1)
        self.assertTrue(all(item["state"] == "reversed" for item in rewards))
        self.assertEqual(
            len(rewards),
            len(list(self.service.store.iter_events(event_type="reward.superseded"))),
        )

    def test_regression_and_reward_approval_race_always_reverse_reward(self) -> None:
        self.service.bootstrap()
        self.register_loopback_scope("target-regression-approval-race")
        detection = {
            "check_id": "content-security-policy",
            "title": "Content Security Policy is missing",
            "severity": "medium",
            "summary": "Missing CSP.",
            "remediation": "Add CSP.",
            "evidence_summary": "Observed 200.",
            "evidence_hash": "sha256:" + "f" * 64,
        }
        with mock.patch(
            "hapa_red_team.service.scan",
            side_effect=[[detection], [detection], []],
        ):
            first = self.service.run_card(
                "card-header-hygiene-v1",
                "target-regression-approval-race",
                actor_action=self.actor_action(
                    "discover",
                    "assessment:target-regression-approval-race:card-header-hygiene-v1",
                ),
            )
            finding_id = first["finding_ids"][0]
            self.service.verify_finding(
                finding_id,
                actor_action=self.actor_action("verify", f"verify:{finding_id}"),
            )
            self.service.resolve_finding(
                finding_id,
                "Repair.",
                actor_action=self.actor_action("resolve", f"resolve:{finding_id}"),
            )
            self.service.retest_finding(
                finding_id,
                actor_action=self.actor_action("retest", f"retest:{finding_id}"),
            )
            reward = self.service.propose_reward(finding_id)

        start = threading.Barrier(2)
        approvals = []
        regression_runs = []
        errors = []

        def gated_scan(*args, **kwargs):
            start.wait(timeout=2)
            return [detection]

        def regression_worker():
            try:
                regression_runs.append(
                    self.service.run_card(
                        "card-header-hygiene-v1",
                        "target-regression-approval-race",
                        actor_action=self.actor_action(
                            "discover",
                            "assessment:target-regression-approval-race:card-header-hygiene-v1",
                        ),
                    )
                )
            except Exception as exc:  # pragma: no cover - asserted below
                errors.append(("regression", exc))

        def approval_worker():
            try:
                start.wait(timeout=2)
                approvals.append(
                    self.service.approve_reward(
                        reward["id"],
                        actor_action=self.actor_action(
                            "approve", f"approve:{reward['id']}"
                        ),
                    )
                )
            except Exception as exc:  # pragma: no cover - asserted below
                errors.append(("approval", exc))

        with mock.patch("hapa_red_team.service.scan", side_effect=gated_scan):
            threads = [
                threading.Thread(target=regression_worker),
                threading.Thread(target=approval_worker),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=3)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(1, len(regression_runs))
        self.assertEqual([finding_id], regression_runs[0]["regressed_finding_ids"])
        self.assertTrue(
            all(role == "approval" and isinstance(exc, Conflict) for role, exc in errors)
        )
        self.assertLessEqual(len(approvals), 1)
        projected = next(
            item for item in self.service.rewards() if item["id"] == reward["id"]
        )
        self.assertEqual("reversed", projected["state"])
        invalidations = list(
            self.service.store.iter_events(event_type="reward.superseded")
        ) + list(self.service.store.iter_events(event_type="reward.reversed"))
        self.assertEqual(1, len(invalidations))

    def test_regression_reverses_approved_reward_before_cached_approval(self) -> None:
        self.service.bootstrap()
        self.register_loopback_scope("target-approved-regression")
        detection = {
            "check_id": "content-security-policy",
            "title": "Content Security Policy is missing",
            "severity": "medium",
            "summary": "Missing CSP.",
            "remediation": "Add CSP.",
            "evidence_summary": "Observed 200.",
            "evidence_hash": "sha256:" + "d" * 64,
        }
        with mock.patch(
            "hapa_red_team.service.scan",
            side_effect=[[detection], [detection], [], [detection]],
        ):
            run = self.service.run_card(
                "card-header-hygiene-v1",
                "target-approved-regression",
                actor_action=self.actor_action(
                    "discover",
                    "assessment:target-approved-regression:card-header-hygiene-v1",
                ),
            )
            finding_id = run["finding_ids"][0]
            self.service.verify_finding(
                finding_id,
                actor_action=self.actor_action("verify", f"verify:{finding_id}"),
            )
            self.service.resolve_finding(
                finding_id,
                "Repair.",
                actor_action=self.actor_action("resolve", f"resolve:{finding_id}"),
            )
            self.service.retest_finding(
                finding_id,
                actor_action=self.actor_action("retest", f"retest:{finding_id}"),
            )
            reward = self.service.propose_reward(finding_id)
            self.service.approve_reward(
                reward["id"],
                actor_action=self.actor_action("approve", f"approve:{reward['id']}"),
            )
            self.service.run_card(
                "card-header-hygiene-v1",
                "target-approved-regression",
                actor_action=self.actor_action(
                    "discover",
                    "assessment:target-approved-regression:card-header-hygiene-v1",
                ),
            )
        projected = next(
            item for item in self.service.rewards() if item["id"] == reward["id"]
        )
        self.assertEqual("reversed", projected["state"])
        self.assertEqual(
            1,
            len(list(self.service.store.iter_events(event_type="reward.reversed"))),
        )
        with self.assertRaises(Conflict):
            self.service.approve_reward(reward["id"])

    def test_watch_once_surfaces_operational_error_runs(self) -> None:
        self.service.bootstrap()
        with mock.patch(
            "hapa_red_team.service.scan",
            side_effect=[
                ScanOperationalError("transport_unreachable:URLError"),
                [],
            ],
        ):
            result = self.service.watch_once()
        self.assertFalse(result["ok"])
        self.assertEqual("partial_operational_error", result["status"])
        self.assertEqual(1, len(result["operational_error_runs"]))
        failed_run = self.service._run_identity(result["operational_error_runs"][0])
        self.assertEqual("operational_error", failed_run["status"])

    def test_failed_resolution_can_be_revised_append_only(self) -> None:
        self.service.bootstrap()
        run = self.service.run_card("card-auth-guard-v1", "target-training-range")
        finding_id = run["finding_ids"][0]
        self.service.verify_finding(finding_id)
        first = self.service.resolve_finding(
            finding_id, "First attempt.", simulated_effective=False
        )
        failed = self.service.retest_finding(finding_id)
        self.assertFalse(failed["passed"])

        revised = self.service.resolve_finding(
            finding_id, "Revised repair.", simulated_effective=True
        )
        self.assertNotEqual(first["id"], revised["id"])
        self.assertEqual(first["id"], revised["supersedes_resolution_id"])
        projected = self.service.finding(finding_id)
        self.assertEqual(2, len(projected["resolution_history"]))
        self.assertEqual(1, len(projected["retest_history"]))
        self.assertEqual([], projected["retests"])
        passed = self.service.retest_finding(finding_id)
        self.assertTrue(passed["passed"])
        reward = self.service.propose_reward(finding_id)
        self.assertEqual(revised["id"], reward["resolution_id"])
        resolution_events = list(
            self.service.store.iter_events(event_type="resolution.recorded")
        )
        self.assertEqual(2, len(resolution_events))

    def test_projections_continue_after_ten_thousand_events(self) -> None:
        self.service.bootstrap()
        records = (
            ("noise", f"noise-{index}", "noise.recorded", {"id": f"noise-{index}"})
            for index in range(10025)
        )
        self.assertEqual(10025, self.service.store.append_many(records))
        run = self.service.run_card("card-auth-guard-v1", "target-training-range")
        self.assertEqual("completed", run["status"])
        self.assertEqual(1, len(self.service.findings()))
        self.assertEqual(run["finding_ids"][0], self.service.findings()[0]["id"])
        self.assertTrue(self.service.store.verify_chain()["ok"])

    def test_run_budgets_roles_and_scope_are_enforced(self) -> None:
        self.service.bootstrap()
        with self.assertRaises(PolicyDenied):
            self.service.run_card(
                "card-header-hygiene-v1",
                "target-training-range",
                avatar_id="avatar-vera",
            )
        with self.assertRaises(PolicyDenied):
            self.service.run_card(
                "card-header-hygiene-v1", "target-training-range", request_budget=0
            )
        with self.assertRaises(PolicyDenied):
            self.service.run_card(
                "card-header-hygiene-v1",
                "target-training-range",
                time_budget_seconds=61,
            )
        with self.assertRaises(PolicyDenied):
            self.service.run_card(
                "card-header-hygiene-v1",
                "target-training-range",
                scope_grant_id="scope-wrong",
            )
        run = self.service.run_card(
            "card-header-hygiene-v1",
            "target-training-range",
            request_budget=8,
            time_budget_seconds=30,
            scope_grant_id="scope-training-range-v1",
        )
        self.assertEqual(8, run["request_budget"])
        self.assertEqual(30.0, run["time_budget_seconds"])
        self.assertEqual(1, run["request_count"])

    def test_kill_requests_cooperative_cancellation_without_false_stop_claim(self) -> None:
        self.service.bootstrap()
        entered = threading.Event()

        def blocking_scan(_card, _target, *, budget, cancel_check):
            entered.set()
            while not cancel_check():
                time.sleep(0.005)
            raise ScanCancelled("test checkpoint")

        result = {}
        with mock.patch("hapa_red_team.service.scan", side_effect=blocking_scan):
            thread = threading.Thread(
                target=lambda: result.update(
                    self.service.run_card(
                        "card-header-hygiene-v1", "target-training-range"
                    )
                )
            )
            thread.start()
            self.assertTrue(entered.wait(2))
            kill = self.service.set_kill_state(True, reason="test cancellation")
            thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        self.assertEqual("cancelled", result["status"])
        self.assertEqual(1, kill["cancellation_requested_count"])
        self.assertEqual(0, kill["stopped_count"])
        self.assertFalse(kill["stopped_count_final"])

    def test_watch_status_advertises_opt_in_service_without_claiming_install(self) -> None:
        self.service.bootstrap()
        status = self.service.watch_status()
        self.assertEqual("manual_ready", status["status"])
        self.assertTrue(status["background_scheduler_available"])
        self.assertFalse(status["background_process_installed"])
        self.assertFalse(status["persistent_service"]["auto_installed"])
        self.assertFalse(status["background_scheduler_running"])

    def test_scheduler_has_safe_minimum_and_prevents_overlap(self) -> None:
        self.service.bootstrap()
        with self.assertRaises(ValueError):
            SafeScheduler(self.service, interval_seconds=1)
        scheduler = SafeScheduler(self.service, interval_seconds=5)
        self.assertTrue(scheduler.run_once()["ok"])

    def test_smoke_contract_is_truthful(self) -> None:
        result = self.service.smoke()
        self.assertTrue(result["ok"])
        self.assertTrue(all(result["checks"].values()))
        self.assertFalse(result["safety"]["external_egress"])
        self.assertFalse(result["safety"]["arbitrary_shell"])
        self.assertEqual("unavailable", result["bank"]["settlement_state"])

    def test_assessment_offer_is_dry_run_and_replay_safe(self) -> None:
        self.service.bootstrap()
        offer = {
            "schema": "hapa.red-team.assessment-offer.v1",
            "offer_id": "offer-local-001",
            "issuer_node": "hapa-peer-node",
            "target_node": "hapa-red-team-node",
            "scope_hash": "a" * 64,
            "policy_hash": "b" * 64,
            "card_ids": ["card-header-hygiene-v1"],
            "nonce": "nonce-unique-0001",
            "sequence": 1,
            "expires_at": "2099-12-31T23:59:59Z",
            "signature": "unverified-local-placeholder",
        }
        result = self.service.validate_assessment_offer(offer)
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["execution_authorized"])
        self.assertNotIn(offer["signature"], repr(self.service.events(limit=1000)))
        with self.assertRaises(Conflict):
            self.service.validate_assessment_offer(offer)
        dangerous = {**offer, "offer_id": "offer-local-002", "nonce": "nonce-unique-0002", "arbitrary_command": "whoami"}
        with self.assertRaises(PolicyDenied):
            self.service.validate_assessment_offer(dangerous)


if __name__ == "__main__":
    unittest.main()
