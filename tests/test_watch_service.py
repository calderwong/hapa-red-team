from __future__ import annotations

import json
import os
import plistlib
import sqlite3
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from hapa_red_team.operations import DurableJobQueue
from hapa_red_team.service import RedTeamService
from hapa_red_team.storage import EventStore
from hapa_red_team.watch_service import (
    LaunchAgentManager,
    WatchServiceError,
    WatchServiceUnsupported,
    persistent_watch_owner_matches,
    verified_persistent_watch_runtime,
    watch_service_projection,
)


class FakeLaunchctl:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.loaded = False
        self.disabled = False
        self.pid = os.getpid()

    def __call__(self, arguments):  # noqa: ANN001
        args = list(arguments)
        self.calls.append(args)
        operation = args[1]
        if operation == "print":
            return SimpleNamespace(
                returncode=0 if self.loaded else 113,
                stdout=f"pid = {self.pid}\n" if self.loaded else "",
            )
        if operation == "disable":
            self.disabled = True
        elif operation == "enable":
            self.disabled = False
        elif operation == "bootstrap":
            if self.disabled:
                return SimpleNamespace(returncode=1)
            self.loaded = True
        elif operation == "kickstart":
            if not self.loaded:
                return SimpleNamespace(returncode=1)
        elif operation == "bootout":
            self.loaded = False
        return SimpleNamespace(returncode=0)


class WatchServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.state_root = self.root / "state"
        self.home = self.root / "home"
        self.store = EventStore(self.state_root)
        self.launchctl = FakeLaunchctl()
        self.controls: list[tuple[str, str]] = []

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def manager(self, *, platform_name: str = "darwin") -> LaunchAgentManager:
        def control(action: str, reason: str) -> dict:
            self.controls.append((action, reason))
            return {"receipt_id": f"supervisor-{len(self.controls)}"}

        return LaunchAgentManager(
            state_root=self.state_root,
            app_root=Path(__file__).resolve().parents[1],
            store=self.store,
            executable=Path(sys.executable).resolve(),
            home=self.home,
            platform_name=platform_name,
            uid=501,
            runner=self.launchctl,
            supervisor_control=control,
        )

    def test_install_requires_consent_and_supported_platform(self) -> None:
        manager = self.manager()
        with self.assertRaises(WatchServiceError):
            manager.install()
        self.assertFalse(manager.config_path.exists())
        self.assertFalse(manager.plist_path.exists())
        with self.assertRaises(WatchServiceUnsupported):
            self.manager(platform_name="linux").install(consent=True)
        self.assertEqual([], self.launchctl.calls)

    def test_api_and_browser_have_no_service_install_mutation_path(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        api = (repository / "hapa_red_team" / "api.py").read_text(encoding="utf-8")
        browser = (repository / "web" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("LaunchAgentManager", api)
        self.assertNotIn("watch-service-install", api)
        self.assertNotIn("watch-service-install", browser)
        self.assertNotIn("watch-service-enable", browser)

    def test_explicit_launchagent_lifecycle_is_private_exact_and_receipted(self) -> None:
        manager = self.manager()
        installed = manager.install(
            interval_seconds=30,
            max_jobs=4,
            consent=True,
        )
        self.assertEqual("installed_disabled", installed["state"])
        self.assertEqual("installed", installed["receipt"]["action"])
        self.assertFalse(installed["loaded"])
        self.assertFalse(installed["desired_enabled"])

        config = json.loads(manager.config_path.read_text(encoding="utf-8"))
        with manager.plist_path.open("rb") as handle:
            plist = plistlib.load(handle)
        expected_arguments = [
            str(Path(sys.executable).resolve()),
            "-m",
            "hapa_red_team",
            "--state-root",
            str(self.state_root.resolve()),
            "watch",
            "--interval",
            "30",
            "--max-jobs",
            "4",
            "--service-mode",
            "launchagent",
        ]
        self.assertEqual(expected_arguments, config["program_arguments"])
        self.assertEqual(expected_arguments, plist["ProgramArguments"])
        self.assertEqual(str(Path(__file__).resolve().parents[1]), plist["WorkingDirectory"])
        self.assertTrue(plist["RunAtLoad"])
        self.assertTrue(plist["KeepAlive"])
        self.assertEqual(0o077, plist["Umask"])
        self.assertNotIn("EnvironmentVariables", plist)
        self.assertNotIn("Authorization", json.dumps({"config": config, "plist": plist}))
        for path in (
            manager.config_path,
            manager.plist_path,
            manager.stdout_path,
            manager.stderr_path,
            self.store.path,
        ):
            self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode), path)
        for path in (self.state_root, manager.log_root):
            self.assertEqual(0o700, stat.S_IMODE(path.stat().st_mode), path)

        enabled = manager.enable(consent=True)
        self.assertEqual("running", enabled["state"])
        self.assertEqual("started", enabled["receipt"]["action"])
        self.assertTrue(enabled["desired_enabled"])
        self.assertTrue(enabled["loaded"])
        self.assertEqual("start", self.controls[-1][0])

        # A fresh process sees the same immutable contract and loaded service.
        restarted_manager = self.manager()
        restarted = restarted_manager.status()
        self.assertEqual("running", restarted["state"])
        self.assertEqual("run_at_login_and_keep_alive", restarted["restart_policy"])

        disabled = restarted_manager.disable(consent=True)
        self.assertEqual("installed_disabled", disabled["state"])
        self.assertEqual("stopped", disabled["receipt"]["action"])
        self.assertFalse(disabled["loaded"])
        self.assertEqual("stop", self.controls[-1][0])

        uninstalled = restarted_manager.uninstall(consent=True)
        self.assertEqual("not_installed", uninstalled["state"])
        self.assertEqual("uninstalled", uninstalled["receipt"]["action"])
        self.assertFalse(restarted_manager.config_path.exists())
        self.assertFalse(restarted_manager.plist_path.exists())
        self.assertTrue(restarted_manager.stdout_path.exists())
        self.assertTrue(restarted_manager.stderr_path.exists())
        actions = [item["payload"]["action"] for item in restarted_manager.receipts()]
        for action in ("installed", "started", "stopped", "uninstalled"):
            self.assertIn(action, actions)

    def test_tampered_launch_contract_fails_closed_before_enable(self) -> None:
        manager = self.manager()
        manager.install(consent=True)
        with manager.plist_path.open("rb") as handle:
            plist = plistlib.load(handle)
        plist["ProgramArguments"] = ["/bin/sh", "-c", "true"]
        manager.plist_path.write_bytes(plistlib.dumps(plist))
        manager.plist_path.chmod(0o600)
        prior_calls = len(self.launchctl.calls)
        with self.assertRaises(WatchServiceError):
            manager.enable(consent=True)
        self.assertEqual(prior_calls, len(self.launchctl.calls))
        self.assertEqual("invalid", manager.status()["state"])
        stopped = manager.disable(consent=True)
        self.assertEqual("invalid", stopped["state"])
        self.assertFalse(stopped["loaded"])
        self.assertFalse(stopped["receipt"]["payload"]["contract_valid"])
        removed = manager.uninstall(consent=True)
        self.assertEqual("not_installed", removed["state"])

    def test_runtime_attestation_binds_launchd_pid_and_installation_epoch(self) -> None:
        manager = self.manager()
        manager.install(interval_seconds=60, max_jobs=10, consent=True)
        manager.enable(consent=True)
        projection = watch_service_projection(self.state_root)
        self.assertTrue(projection["installation_id"].startswith("install-"))

        attested = manager.attest_runtime(
            interval_seconds=60,
            max_jobs=10,
            process_id=os.getpid(),
        )
        self.assertTrue(
            persistent_watch_owner_matches(
                attested["owner_id"], projection["installation_id"]
            )
        )
        self.assertEqual(os.getpid(), attested["process_id"])
        verified = verified_persistent_watch_runtime(
            self.store,
            owner_id=attested["owner_id"],
            installation_id=projection["installation_id"],
        )
        self.assertEqual(attested["receipt_id"], verified["receipt_id"])
        self.assertEqual(attested["binding_event_id"], verified["binding_event_id"])
        events = self.store.aggregate_events(
            "watch_service", "com.hapa.red-team.sentinel"
        )
        self.assertEqual("ops.watch_service.runtime_attested", events[-1]["event_type"])

        with self.assertRaises(WatchServiceError):
            manager.attest_runtime(
                interval_seconds=60,
                max_jobs=10,
                process_id=os.getpid() + 1,
            )

    def test_training_compatibility_is_explicit_in_config_and_exact_argv(self) -> None:
        manager = self.manager()
        manager.install(
            interval_seconds=60,
            max_jobs=10,
            consent=True,
            training_range_compatibility=True,
        )
        config = json.loads(manager.config_path.read_text(encoding="utf-8"))
        self.assertTrue(config["training_range_compatibility"])
        flag_index = config["program_arguments"].index(
            "--training-range-compatibility"
        )
        self.assertEqual("watch", config["program_arguments"][flag_index + 1])
        self.assertTrue(
            watch_service_projection(self.state_root)[
                "training_range_compatibility"
            ]
        )
        with self.assertRaises(WatchServiceError):
            manager.install(
                interval_seconds=60,
                max_jobs=10,
                consent=True,
                training_range_compatibility=False,
            )

    def test_status_distinguishes_attested_service_from_foreground_contender(self) -> None:
        manager = self.manager()
        manager.install(interval_seconds=60, max_jobs=10, consent=True)
        manager.enable(consent=True)
        attested = manager.attest_runtime(
            interval_seconds=60,
            max_jobs=10,
            process_id=os.getpid(),
        )
        persistent = RedTeamService(self.state_root)
        persistent.supervisor.bind_runtime_owner(attested["owner_id"])
        self.assertEqual("leader", persistent.supervisor.tick()["status"])

        observer = RedTeamService(self.state_root)
        status = observer.supervisor_status()
        self.assertTrue(status["background_scheduler_running"])
        self.assertFalse(status["foreground_supervisor_running"])
        self.assertTrue(status["scheduler_identity_verified"])
        self.assertEqual("persistent_launchagent", status["leader_kind"])
        self.assertEqual(
            attested["receipt_id"], status["runtime_attestation_receipt_id"]
        )
        self.assertEqual(os.getpid(), status["runtime_process_id"])
        overlap = observer.run_supervisor_cycle(max_jobs=1)
        self.assertEqual("standby", overlap["status"])
        self.assertTrue(overlap["background_scheduler_running"])

        persistent.supervisor.release()
        projection = watch_service_projection(self.state_root)
        forged = RedTeamService(self.state_root)
        forged_owner = (
            f"launchagent-{projection['installation_id'].removeprefix('install-')}-"
            "999-0123456789abcdef"
        )
        forged.supervisor.bind_runtime_owner(forged_owner)
        self.assertEqual("leader", forged.supervisor.tick()["status"])
        unverified = observer.supervisor_status()
        self.assertFalse(unverified["background_scheduler_running"])
        self.assertFalse(unverified["foreground_supervisor_running"])
        self.assertFalse(unverified["scheduler_identity_verified"])
        self.assertEqual("unverified_launchagent", unverified["leader_kind"])
        self.assertIsNone(unverified["runtime_attestation_receipt_id"])

        forged.supervisor.release()
        self.assertEqual("leader", observer.supervisor.tick()["status"])
        foreground = observer.supervisor_status()
        self.assertFalse(foreground["background_scheduler_running"])
        self.assertTrue(foreground["foreground_supervisor_running"])
        self.assertFalse(foreground["scheduler_identity_verified"])
        self.assertEqual("foreground", foreground["leader_kind"])

    def test_install_rejects_symlinked_private_log_path(self) -> None:
        manager = self.manager()
        manager.log_root.mkdir(parents=True, mode=0o700)
        outside = self.root / "outside.log"
        outside.write_text("preserve", encoding="utf-8")
        os.symlink(outside, manager.stdout_path)
        with self.assertRaises(WatchServiceError):
            manager.install(consent=True)
        self.assertEqual("preserve", outside.read_text(encoding="utf-8"))
        self.assertEqual([], self.launchctl.calls)

    def test_legacy_dead_letter_projection_migrates_to_quarantine(self) -> None:
        with self.store._connect() as connection:
            connection.execute(
                """CREATE TABLE ops_jobs (
                       job_id TEXT PRIMARY KEY, kind TEXT NOT NULL,
                       payload_json TEXT NOT NULL, payload_hash TEXT NOT NULL,
                       state TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 0,
                       attempt_count INTEGER NOT NULL DEFAULT 0,
                       max_attempts INTEGER NOT NULL, available_at TEXT NOT NULL,
                       deadline_at TEXT, lease_owner TEXT, lease_expires_at TEXT,
                       idempotency_key TEXT NOT NULL UNIQUE,
                       correlation_id TEXT NOT NULL, created_at TEXT NOT NULL,
                       updated_at TEXT NOT NULL, last_error_code TEXT,
                       last_error_summary TEXT, result_json TEXT,
                       CHECK(state IN ('queued','leased','running','retry_wait',
                           'succeeded','dead_letter','cancelled'))
                   )"""
            )
            connection.execute(
                """INSERT INTO ops_jobs(
                       job_id, kind, payload_json, payload_hash, state, priority,
                       attempt_count, max_attempts, available_at, idempotency_key,
                       correlation_id, created_at, updated_at
                   ) VALUES (
                       'job-legacy', 'watch_cycle', '{}', 'sha256:legacy',
                       'dead_letter', 0, 3, 3, '2026-01-01T00:00:00.000Z',
                       'legacy-key', 'corr-legacy',
                       '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'
                   )"""
            )
        queue = DurableJobQueue(self.store)
        self.assertEqual("quarantined", queue.get("job-legacy")["state"])
        self.assertEqual(
            "quarantined", queue.list_jobs(states=("dead_letter",))[0]["state"]
        )
        migrated = self.store.aggregate_events("ops_job", "job-legacy")
        self.assertEqual("ops.job.quarantine_state_migrated", migrated[-1]["event_type"])
        with self.store._connect() as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE ops_jobs SET state='dead_letter' WHERE job_id='job-legacy'"
                )


if __name__ == "__main__":
    unittest.main()
