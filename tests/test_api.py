from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from hapa_red_team.api import create_server
from hapa_red_team.service import RedTeamService


class ApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.service = RedTeamService(
            Path(self.temporary.name), allow_training_actor_compatibility=True
        )
        self.server = create_server(self.service, port=0)
        self.port = self.server.server_address[1]
        self.token = Path(self.server.api_token_path).read_text(encoding="utf-8").strip()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temporary.cleanup()

    def request(self, path: str, *, method: str = "GET", payload=None, authenticated: bool = False):
        data = None
        headers = {}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if authenticated:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, method=method, headers=headers
        )
        with urllib.request.urlopen(request, timeout=2) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def test_health_public_but_data_routes_protected(self) -> None:
        status, health = self.request("/health")
        self.assertEqual(200, status)
        self.assertTrue(health["ok"])
        with self.assertRaises(urllib.error.HTTPError) as denied:
            self.request("/capabilities")
        self.assertEqual(401, denied.exception.code)
        status, capabilities = self.request("/capabilities", authenticated=True)
        self.assertEqual(200, status)
        self.assertTrue(capabilities["safety"]["loopback_only"])

    def test_api_lifecycle_and_docs_allowlist(self) -> None:
        status, bootstrap = self.request("/v1/bootstrap", method="POST", payload={}, authenticated=True)
        self.assertEqual(200, status)
        self.assertTrue(bootstrap["ok"])
        _, run = self.request(
            "/v1/runs",
            method="POST",
            payload={
                "card_id": "card-auth-guard-v1",
                "target_id": "target-training-range",
                "avatar_id": "avatar-vigil",
                "actor_mode": "training-range-local-compatibility",
            },
            authenticated=True,
        )
        self.assertEqual("completed", run["status"])
        _, findings = self.request("/v1/findings", authenticated=True)
        self.assertEqual(1, len(findings["items"]))
        _, docs = self.request("/v1/docs", authenticated=True)
        self.assertTrue(all(item["slug"] != "../README" for item in docs["items"]))
        with self.assertRaises(urllib.error.HTTPError) as denied:
            self.request("/v1/docs/..%2FREADME", authenticated=True)
        self.assertEqual(404, denied.exception.code)

    def test_token_is_private_and_post_requires_authentication(self) -> None:
        mode = Path(self.server.api_token_path).stat().st_mode & 0o777
        self.assertEqual(0o600, mode)
        with self.assertRaises(urllib.error.HTTPError) as denied:
            self.request("/v1/bootstrap", method="POST", payload={})
        self.assertEqual(401, denied.exception.code)

    def test_host_header_and_same_origin_use_canonical_server_authority(self) -> None:
        bad_host = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/health", headers={"Host": "evil.example"}
        )
        with self.assertRaises(urllib.error.HTTPError) as denied:
            urllib.request.urlopen(bad_host, timeout=2)
        self.assertEqual(421, denied.exception.code)

        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/", timeout=2) as response:
            cookie = response.headers["Set-Cookie"].split(";", 1)[0]
        body = json.dumps({}).encode("utf-8")
        ambient_write = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/bootstrap",
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Cookie": cookie,
                "Origin": f"http://127.0.0.1:{self.port}",
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as denied_ambient_write:
            urllib.request.urlopen(ambient_write, timeout=2)
        self.assertEqual(401, denied_ambient_write.exception.code)

        session_status = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/session",
            headers={"Cookie": cookie},
        )
        with urllib.request.urlopen(session_status, timeout=2) as response:
            session_payload = json.loads(response.read().decode("utf-8"))
        self.assertFalse(session_payload["write_authority"])
        self.assertNotIn("watch.run", session_payload["permissions"])

        forged = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/bootstrap",
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Cookie": cookie,
                "Origin": "http://evil.example",
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as denied_origin:
            urllib.request.urlopen(forged, timeout=2)
        self.assertEqual(401, denied_origin.exception.code)

        bootstrap_request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/session/bootstrap",
            data=json.dumps({"permissions": ["watch.read", "watch.run"]}).encode("utf-8"),
            method="POST",
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(bootstrap_request, timeout=2) as response:
            bootstrap_payload = json.loads(response.read().decode("utf-8"))
        invalid_exchange = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/session/exchange",
            data=json.dumps(
                {"bootstrap_token": bootstrap_payload["bootstrap_token"], "ttl_seconds": 60}
            ).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Origin": "http://evil.example",
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as invalid_origin:
            urllib.request.urlopen(invalid_exchange, timeout=2)
        self.assertEqual(401, invalid_origin.exception.code)
        invalid_payload = json.loads(invalid_origin.exception.read().decode("utf-8"))
        self.assertEqual("origin_required", invalid_payload["error"])
        exchange_request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/session/exchange",
            data=json.dumps(
                {"bootstrap_token": bootstrap_payload["bootstrap_token"], "ttl_seconds": 60}
            ).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Origin": f"http://127.0.0.1:{self.port}",
            },
        )
        with urllib.request.urlopen(exchange_request, timeout=2) as response:
            operator_cookie = response.headers["Set-Cookie"].split(";", 1)[0]
            exchanged = json.loads(response.read().decode("utf-8"))
        self.assertTrue(exchanged["write_authority"])
        self.assertEqual(["watch.read", "watch.run"], exchanged["permissions"])

        watch = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/watch-once",
            data=b"{}",
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Cookie": operator_cookie,
                "Origin": f"http://127.0.0.1:{self.port}",
            },
        )
        with urllib.request.urlopen(watch, timeout=2) as response:
            self.assertEqual(200, response.status)

        unauthorized_kill = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/control/kill",
            data=json.dumps({"killed": True}).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Cookie": operator_cookie,
                "Origin": f"http://127.0.0.1:{self.port}",
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as denied_permission:
            urllib.request.urlopen(unauthorized_kill, timeout=2)
        self.assertEqual(401, denied_permission.exception.code)

    def test_safe_target_registration_budgets_and_watcher_truth(self) -> None:
        _, target = self.request(
            "/v1/targets",
            method="POST",
            payload={
                "id": "target-local-app",
                "name": "Local App",
                "url": "http://127.0.0.1:8999/",
                "auth_path": "/private",
                "enabled": True,
            },
            authenticated=True,
        )
        self.assertEqual("loopback_service", target["kind"])
        with self.assertRaises(urllib.error.HTTPError) as denied:
            self.request(
                "/v1/targets",
                method="POST",
                payload={
                    "id": "target-public-app",
                    "name": "Public App",
                    "url": "https://example.com/",
                    "enabled": True,
                },
                authenticated=True,
            )
        self.assertEqual(409, denied.exception.code)

        self.request("/v1/bootstrap", method="POST", payload={}, authenticated=True)
        _, run = self.request(
            "/v1/runs",
            method="POST",
            payload={
                "card_id": "card-header-hygiene-v1",
                "target_id": "target-training-range",
                "scope_grant_id": "scope-training-range-v1",
                "request_budget": 8,
                "time_budget_seconds": 30,
                "actor_mode": "training-range-local-compatibility",
            },
            authenticated=True,
        )
        self.assertEqual(8, run["request_budget"])
        with self.assertRaises(urllib.error.HTTPError) as denied_budget:
            self.request(
                "/v1/runs",
                method="POST",
                payload={
                    "card_id": "card-header-hygiene-v1",
                    "target_id": "target-training-range",
                    "request_budget": 0,
                    "actor_mode": "training-range-local-compatibility",
                },
                authenticated=True,
            )
        self.assertEqual(409, denied_budget.exception.code)

        _, watcher = self.request("/v1/watcher", authenticated=True)
        self.assertTrue(watcher["background_scheduler_available"])
        self.assertFalse(watcher["background_process_installed"])
        self.assertFalse(watcher["persistent_service"]["auto_installed"])
        self.assertFalse(watcher["background_scheduler_running"])
        with self.assertRaises(urllib.error.HTTPError) as denied_daemon:
            self.request(
                "/v1/watcher",
                method="POST",
                payload={"action": "start"},
                authenticated=True,
            )
        self.assertEqual(409, denied_daemon.exception.code)
        with self.assertRaises(urllib.error.HTTPError) as invalid_kill:
            self.request(
                "/v1/control/kill",
                method="POST",
                payload={"killed": "false"},
                authenticated=True,
            )
        self.assertEqual(400, invalid_kill.exception.code)
        _, kill = self.request(
            "/v1/control/kill",
            method="POST",
            payload={"killed": True, "reason": "test"},
            authenticated=True,
        )
        self.assertEqual(0, kill["stopped_count"])
        self.assertIn("cooperative", kill["cancellation_mode"])

    def test_watch_plans_and_supervisor_are_explicit_and_receipt_backed(self) -> None:
        self.request("/v1/bootstrap", method="POST", payload={}, authenticated=True)
        _, plan = self.request(
            "/v1/watch-plans",
            method="POST",
            payload={
                "plan_id": "plan-api-training",
                "target_id": "target-training-range",
                "card_id": "card-header-hygiene-v1",
                "scope_grant_id": "scope-training-range-v1",
                "interval_seconds": 60,
                "request_budget": 1,
                "time_budget_seconds": 3,
                "enabled": True,
                "quiet_hours": [{"start": "22:00", "end": "07:00", "days": [0, 1, 2, 3, 4, 5, 6]}],
                "actor_mode": "training-range-local-compatibility",
            },
            authenticated=True,
        )
        self.assertTrue(plan["enabled"])
        self.assertTrue(plan["receipt_id"])
        self.assertFalse(plan["background_started"])
        _, detail = self.request("/v1/watch-plans/plan-api-training", authenticated=True)
        self.assertEqual("scope-training-range-v1", detail["scope_grant_id"])
        _, drained = self.request(
            "/v1/watch-plans/plan-api-training/actions",
            method="POST",
            payload={"action": "drain"},
            authenticated=True,
        )
        self.assertEqual("finish_existing", drained["queued_work_policy"])
        self.assertTrue(drained["receipt_id"])
        _, resumed = self.request(
            "/v1/watch-plans/plan-api-training/actions",
            method="POST",
            payload={"action": "resume"},
            authenticated=True,
        )
        self.assertTrue(resumed["enabled"])
        _, started = self.request(
            "/v1/supervisor",
            method="POST",
            payload={"action": "start", "reason": "API test"},
            authenticated=True,
        )
        self.assertTrue(started["receipt_id"])
        self.assertFalse(started["background_started"])
        _, heartbeat = self.request(
            "/v1/supervisor",
            method="POST",
            payload={"action": "heartbeat"},
            authenticated=True,
        )
        self.assertEqual("rejected", heartbeat["status"])
        _, status = self.request("/v1/supervisor", authenticated=True)
        self.assertFalse(status["background_process_installed"])
        self.assertEqual("explicit_foreground_only", status["operation_mode"])
        _, receipts = self.request("/v1/supervisor/receipts", authenticated=True)
        self.assertGreaterEqual(len(receipts["items"]), 2)

    def test_canonical_aliases_and_static_assets(self) -> None:
        self.request("/v1/bootstrap", method="POST", payload={}, authenticated=True)
        for path in (
            "/v1/overview",
            "/v1/attack-cards",
            "/v1/scope-grants",
            "/v1/xp-events",
            "/v1/xp-reconciliation",
            "/v1/memory-previews",
            "/v1/reward-proposals",
            "/v1/reward-dossiers",
            "/v1/card-outbox",
            "/v1/bank-status",
        ):
            with self.subTest(path=path):
                status, _payload = self.request(path, authenticated=True)
                self.assertEqual(200, status)
        for path in ("/styles.css", "/app.js", "/static/styles.css", "/static/app.js"):
            with self.subTest(path=path):
                with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=2) as response:
                    self.assertEqual(200, response.status)

    def test_bank_probe_is_loopback_read_only_and_truthful(self) -> None:
        status = self.service.bank_probe(f"http://127.0.0.1:{self.port}")
        self.assertTrue(status["reachable"])
        self.assertEqual(200, status["health_status"])
        self.assertFalse(status["mutation_supported"])
        self.assertEqual("unavailable", status["settlement_state"])
        public = self.service.bank_probe("https://example.com")
        self.assertEqual("invalid_non_loopback_configuration", public["status"])
        self.assertFalse(public["reachable"])


if __name__ == "__main__":
    unittest.main()
