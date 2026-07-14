from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest import mock

from hapa_red_team.api import create_server
from hapa_red_team.cli import _parser, dispatch
from hapa_red_team.service import RedTeamService


class SentinelIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.service = RedTeamService(
            self.root, allow_training_actor_compatibility=True
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_public_liveness_never_walks_the_event_chain(self) -> None:
        with mock.patch.object(
            self.service.store,
            "verify_chain",
            side_effect=AssertionError("liveness attempted a deep audit"),
        ):
            health = self.service.health()
        self.assertTrue(health["ok"])
        self.assertEqual("alive", health["status"])
        self.assertEqual("not_checked_by_liveness", health["event_store"])

    def test_deep_check_is_explicit_and_changes_readiness_truth(self) -> None:
        before = self.service.readiness()
        self.assertEqual("degraded", before["status"])
        self.assertIn("deep_check_stale", before["degraded_reasons"])
        result = self.service.run_deep_diagnostic()
        self.assertTrue(result["ok"])
        after = self.service.readiness()
        self.assertTrue(after["checks"]["deep_chain_ok"])
        self.assertTrue(after["checks"]["deep_check_fresh"])

    def test_telemetry_is_service_owned_bounded_and_cli_equivalent(self) -> None:
        service_value = self.service.telemetry(window_seconds=600)
        args = _parser().parse_args(["telemetry", "--window-seconds", "600"])
        cli_value = dispatch(args, self.service)
        self.assertEqual(service_value["schema"], cli_value["schema"])
        self.assertEqual(
            service_value["metrics"]["custom"]["ledger_sequence"],
            cli_value["metrics"]["custom"]["ledger_sequence"],
        )
        serialized = json.dumps(service_value, sort_keys=True)
        self.assertNotIn("cpu_percent", serialized)
        self.assertNotIn("memory_mb", serialized)

    def test_new_read_routes_are_protected_and_deep_check_requires_write_auth(self) -> None:
        server = create_server(self.service, port=0)
        port = int(server.server_address[1])
        token = Path(server.api_token_path).read_text(encoding="utf-8").strip()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for path in ("/v1/telemetry", "/v1/readiness", "/v1/diagnostics"):
                with self.subTest(path=path):
                    unauthenticated = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
                    with self.assertRaises(urllib.error.HTTPError) as denied:
                        urllib.request.urlopen(unauthenticated, timeout=2)
                    self.assertEqual(401, denied.exception.code)
                    authenticated = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    with urllib.request.urlopen(authenticated, timeout=2) as response:
                        self.assertEqual(200, response.status)

            denied_deep = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/diagnostics/deep",
                method="POST",
                data=b"{}",
                headers={"Content-Type": "application/json"},
            )
            with self.assertRaises(urllib.error.HTTPError) as denied:
                urllib.request.urlopen(denied_deep, timeout=2)
            self.assertEqual(401, denied.exception.code)
            allowed_deep = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/diagnostics/deep",
                method="POST",
                data=b"{}",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
            )
            with urllib.request.urlopen(allowed_deep, timeout=2) as response:
                self.assertEqual(200, response.status)
                self.assertTrue(json.load(response)["ok"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_telemetry_uses_a_distinct_read_only_bearer(self) -> None:
        server = create_server(self.service, port=0)
        port = int(server.server_address[1])
        telemetry_path = Path(server.telemetry_token_path)
        telemetry_token = telemetry_path.read_text(encoding="utf-8").strip()
        self.assertEqual(0o600, telemetry_path.stat().st_mode & 0o777)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            telemetry = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/telemetry",
                headers={"Authorization": f"Bearer {telemetry_token}"},
            )
            with urllib.request.urlopen(telemetry, timeout=2) as response:
                self.assertEqual("hapa.red-team.telemetry.v1", json.load(response)["schema"])
            readiness = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/readiness",
                headers={"Authorization": f"Bearer {telemetry_token}"},
            )
            with self.assertRaises(urllib.error.HTTPError) as denied:
                urllib.request.urlopen(readiness, timeout=2)
            self.assertEqual(401, denied.exception.code)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_cli_creates_one_time_scoped_ui_launch_url(self) -> None:
        server = create_server(self.service, port=0)
        port = int(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            args = _parser().parse_args(
                [
                    "ui-session",
                    "--url",
                    f"http://127.0.0.1:{port}",
                    "--permission",
                    "evidence.write",
                ]
            )
            launch = dispatch(args, self.service)
            self.assertTrue(launch["one_time"])
            self.assertIn("watch.read", launch["permissions"])
            self.assertIn("evidence.write", launch["permissions"])
            self.assertNotIn("control.kill", launch["permissions"])
            parsed = urlsplit(launch["operator_url"])
            bootstrap = parse_qs(parsed.fragment)["bootstrap"][0]
            exchange = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/session/exchange",
                data=json.dumps(
                    {"bootstrap_token": bootstrap, "ttl_seconds": 60}
                ).encode("utf-8"),
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Origin": f"http://127.0.0.1:{port}",
                },
            )
            with urllib.request.urlopen(exchange, timeout=2) as response:
                payload = json.load(response)
            self.assertIn("evidence.write", payload["permissions"])
            with self.assertRaises(urllib.error.HTTPError) as replayed:
                urllib.request.urlopen(exchange, timeout=2)
            self.assertEqual(401, replayed.exception.code)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_foreground_supervisor_drains_exact_safe_plan_and_records_recovery(self) -> None:
        self.service.bootstrap()
        plan = self.service.configure_watch_plan(
            {
                "plan_id": "plan-foreground-training",
                "actor_mode": "training-range-local-compatibility",
                "target_id": "target-training-range",
                "card_id": "card-header-hygiene-v1",
                "scope_grant_id": "scope-training-range-v1",
                "interval_seconds": 60,
                "request_budget": 1,
                "time_budget_seconds": 3,
                "enabled": True,
            }
        )
        self.assertTrue(plan["receipt_id"])
        self.service.control_supervisor("start", actor_id="operator-test")
        cycle = self.service.run_supervisor_cycle(max_jobs=2)
        self.assertTrue(cycle["ok"])
        self.assertEqual(1, len(cycle["processed"]))
        self.assertEqual("succeeded", cycle["processed"][0]["state"])
        self.assertFalse(cycle["background_scheduler_running"])
        self.assertEqual(1, len(self.service.runs()))
        self.assertEqual("scope-training-range-v1", self.service.runs()[0]["scope_grant_id"])
        self.assertTrue(self.service.runs()[0]["continuous"])

        with mock.patch.object(
            self.service.supervisor, "tick", side_effect=RuntimeError("tick failed")
        ):
            failed = self.service.run_supervisor_cycle()
        self.assertEqual("backoff", failed["status"])
        self.assertTrue(failed["failure_receipt_id"])
        with mock.patch.object(
            self.service.supervisor,
            "tick",
            return_value={"ok": True, "status": "drained", "enqueued": [], "recovered": {}},
        ):
            recovered = self.service.run_supervisor_cycle()
        self.assertTrue(recovered["recovery_receipt_id"])
        self.assertEqual(0, self.service.supervisor.status()["runtime"]["consecutive_failures"])


if __name__ == "__main__":
    unittest.main()
