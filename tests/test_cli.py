from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from unittest import mock

from hapa_red_team.cli import _parser, dispatch, main
from hapa_red_team.service import RedTeamService


class CliTests(unittest.TestCase):
    def invoke(self, *arguments: str):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(arguments)
        output = stdout.getvalue() or stderr.getvalue()
        return code, json.loads(output)

    def test_cli_outputs_json_for_bootstrap_health_and_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            code, bootstrap = self.invoke("--state-root", root, "bootstrap")
            self.assertEqual(0, code)
            self.assertTrue(bootstrap["ok"])
            code, health = self.invoke("--state-root", root, "health")
            self.assertEqual(0, code)
            self.assertEqual("hapa-red-team-node", health["node_id"])
            code, smoke = self.invoke(
                "--state-root", root, "--training-range-compatibility", "smoke"
            )
            self.assertEqual(0, code)
            self.assertTrue(smoke["ok"])
            self.assertEqual("unavailable", smoke["bank"]["settlement_state"])

    def test_cli_failures_are_json_and_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            code, error = self.invoke(
                "--state-root",
                root,
                "run",
                "card-header-hygiene-v1",
                "target-training-range",
            )
            self.assertEqual(2, code)
            self.assertFalse(error["ok"])
            self.assertEqual("NotFound", error["error"])

            code, error = self.invoke("--state-root", root, "run")
            self.assertEqual(2, code)
            self.assertEqual("ValueError", error["error"])
            self.assertIn("argument error", error["message"])

    def test_cli_exposes_xp_memory_and_reward_trust_views(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            self.invoke("--state-root", root, "bootstrap")
            code, reconciliation = self.invoke(
                "--state-root", root, "xp-reconciliation"
            )
            self.assertEqual(0, code)
            self.assertTrue(reconciliation["balanced"])
            code, memories = self.invoke(
                "--state-root", root, "memory-previews"
            )
            self.assertEqual(0, code)
            self.assertEqual([], memories["items"])
            code, dossiers = self.invoke(
                "--state-root", root, "reward-dossiers"
            )
            self.assertEqual(0, code)
            self.assertEqual([], dossiers["items"])

    def test_cli_registers_only_loopback_targets_and_reports_manual_watcher(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            code, target = self.invoke(
                "--state-root",
                root,
                "register-target",
                "target-cli-local",
                "CLI Local",
                "http://127.0.0.1:9123/",
            )
            self.assertEqual(0, code)
            self.assertEqual("loopback_service", target["kind"])
            code, error = self.invoke(
                "--state-root",
                root,
                "register-target",
                "target-cli-public",
                "CLI Public",
                "https://example.com/",
            )
            self.assertEqual(2, code)
            self.assertEqual("PolicyDenied", error["error"])
            code, status = self.invoke("--state-root", root, "watch-status")
            self.assertEqual(0, code)
            self.assertTrue(status["background_scheduler_available"])
            self.assertFalse(status["background_process_installed"])
            self.assertFalse(status["persistent_service"]["auto_installed"])

    def test_cli_watch_plan_and_supervisor_commands_return_receipts(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            code, bootstrap = self.invoke("--state-root", root, "bootstrap")
            self.assertEqual(0, code)
            code, plan = self.invoke(
                "--state-root", root, "--training-range-compatibility", "watch-plan-set",
                "plan-cli-training", "target-training-range",
                "card-header-hygiene-v1", "scope-training-range-v1",
                "--interval", "60", "--enabled", "--training-range-local",
            )
            self.assertEqual(0, code)
            self.assertTrue(plan["receipt_id"])
            code, plans = self.invoke("--state-root", root, "watch-plans")
            self.assertEqual(1, len(plans["items"]))
            code, paused = self.invoke(
                "--state-root", root, "--training-range-compatibility",
                "watch-plan-pause", "plan-cli-training"
            )
            self.assertEqual(0, code)
            self.assertTrue(paused["receipt_id"])
            code, started = self.invoke(
                "--state-root", root, "--training-range-compatibility",
                "supervisor-start"
            )
            self.assertEqual(0, code)
            self.assertTrue(started["receipt_id"])
            self.assertFalse(started["background_started"])

    def test_watch_service_commands_are_cli_only_and_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            manager = mock.Mock()
            manager.install.return_value = {"state": "installed_disabled"}
            manager.enable.return_value = {"state": "running"}
            manager.status.return_value = {"state": "running"}
            manager.disable.return_value = {"state": "installed_disabled"}
            manager.uninstall.return_value = {"state": "not_installed"}
            manager.receipts.return_value = [{"receipt_id": "receipt-service"}]
            with mock.patch(
                "hapa_red_team.cli._watch_service_manager", return_value=manager
            ):
                code, installed = self.invoke(
                    "--state-root", root, "watch-service-install",
                    "--interval", "30", "--max-jobs", "4", "--consent",
                )
                self.assertEqual(0, code)
                self.assertEqual("installed_disabled", installed["state"])
                manager.install.assert_called_once_with(
                    interval_seconds=30.0,
                    max_jobs=4,
                    consent=True,
                    training_range_compatibility=False,
                )
                for command, method, expected in (
                    ("watch-service-enable", manager.enable, "running"),
                    ("watch-service-status", manager.status, "running"),
                    ("watch-service-disable", manager.disable, "installed_disabled"),
                    ("watch-service-uninstall", manager.uninstall, "not_installed"),
                ):
                    arguments = ["--state-root", root, command]
                    if command != "watch-service-status":
                        arguments.append("--consent")
                    code, result = self.invoke(*arguments)
                    self.assertEqual(0, code)
                    self.assertEqual(expected, result["state"])
                code, receipts = self.invoke(
                    "--state-root", root, "watch-service-receipts"
                )
                self.assertEqual(0, code)
                self.assertEqual("receipt-service", receipts["items"][0]["receipt_id"])

    def test_watch_process_releases_only_its_lease_and_persistent_attests(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            service = RedTeamService(root)
            foreground_args = _parser().parse_args(
                [
                    "--state-root", root, "watch", "--interval", "5",
                    "--cycles", "1", "--max-jobs", "1",
                ]
            )
            with mock.patch("hapa_red_team.cli._print"):
                released = dispatch(foreground_args, service)
            self.assertEqual("released", released["status"])
            self.assertEqual("running", service.supervisor.status()["desired_state"])
            self.assertIsNone(service.supervisor.status()["lease"])

            persistent = RedTeamService(root)
            manager = mock.Mock()
            owner_id = (
                "launchagent-0123456789abcdef0123456789abcdef-501-"
                "0123456789abcdef"
            )
            manager.attest_runtime.return_value = {
                "owner_id": owner_id,
                "installation_id": "install-0123456789abcdef0123456789abcdef",
            }
            persistent_args = _parser().parse_args(
                [
                    "--state-root", root, "watch", "--interval", "5",
                    "--cycles", "1", "--max-jobs", "1",
                    "--service-mode", "launchagent",
                ]
            )
            with mock.patch(
                "hapa_red_team.cli._watch_service_manager", return_value=manager
            ):
                self.assertIsNone(dispatch(persistent_args, persistent))
            manager.attest_runtime.assert_called_once_with(
                interval_seconds=5.0, max_jobs=1
            )
            self.assertEqual(owner_id, persistent.supervisor.owner_id)
            self.assertEqual("running", persistent.supervisor.status()["desired_state"])
            self.assertIsNone(persistent.supervisor.status()["lease"])


if __name__ == "__main__":
    unittest.main()
