from __future__ import annotations

import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hapa_red_team.operations import (
    DurableJobQueue,
    LeaseConflict,
    SentinelSupervisor,
    WatchPlanStore,
)
from hapa_red_team.storage import EventStore
from hapa_red_team.watch_runtime import SupervisorLeaseKeeper


class WatchRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.store = EventStore(Path(self.temporary.name))
        self.queue = DurableJobQueue(self.store)
        self.plans = WatchPlanStore(self.store)
        self.persistent = SentinelSupervisor(
            self.store,
            self.queue,
            self.plans,
            owner_id=(
                "launchagent-0123456789abcdef0123456789abcdef-501-"
                "0123456789abcdef"
            ),
        )
        self.contender = SentinelSupervisor(
            self.store,
            self.queue,
            self.plans,
            owner_id="service-foreground-contender",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_default_sixty_second_wait_keeps_one_leader_without_flicker(self) -> None:
        base = datetime.now(timezone.utc)
        self.persistent.control(
            "start", actor_id="operator-test", reason="runtime test", now=base
        )
        first = self.persistent.tick(now=base, lease_seconds=30)
        self.assertEqual("leader", first["status"])

        stop = threading.Event()
        wake = threading.Event()
        keeper = SupervisorLeaseKeeper(
            self.persistent,
            stop_event=stop,
            wake_event=wake,
            lease_seconds=30,
            heartbeat_seconds=10,
            control_poll_seconds=1,
        )
        # Without a heartbeat, a foreground process could take leadership at
        # second 31, well before the installed service's default 60-second poll.
        renewed = keeper.pulse(now=base + timedelta(seconds=20))
        self.assertTrue(renewed["owned_lease"])
        self.assertTrue(renewed["renewed"])
        overlap = self.contender.tick(
            now=base + timedelta(seconds=31), lease_seconds=30
        )
        self.assertEqual("standby", overlap["status"])
        lease = self.persistent.status(now=base + timedelta(seconds=31))["lease"]
        self.assertEqual(self.persistent.owner_id, lease["owner_id"])

        # If the installed process truly stops renewing, the lease expires and
        # a foreground contender is then reported as the real leader.
        takeover = self.contender.tick(
            now=base + timedelta(seconds=51), lease_seconds=30
        )
        self.assertEqual("leader", takeover["status"])
        lease = self.contender.status(now=base + timedelta(seconds=51))["lease"]
        self.assertEqual(self.contender.owner_id, lease["owner_id"])

    def test_runtime_owner_binds_once_before_leadership(self) -> None:
        supervisor = SentinelSupervisor(
            self.store,
            self.queue,
            self.plans,
            owner_id="service-before-attestation",
            lease_name="sentinel-runtime-binding",
        )
        attested = (
            "launchagent-abcdefabcdefabcdefabcdefabcdefab-501-"
            "abcdefabcdefabcd"
        )
        self.assertEqual(attested, supervisor.bind_runtime_owner(attested))
        supervisor.tick(lease_seconds=30)
        with self.assertRaises(LeaseConflict):
            supervisor.bind_runtime_owner("service-illegal-rebind")

    def test_control_poller_wakes_promptly_for_drain_and_stop(self) -> None:
        base = datetime.now(timezone.utc)
        self.persistent.control(
            "start", actor_id="operator-test", reason="runtime test", now=base
        )
        self.persistent.tick(now=base, lease_seconds=30)
        stop = threading.Event()
        wake = threading.Event()
        keeper = SupervisorLeaseKeeper(
            self.persistent,
            stop_event=stop,
            wake_event=wake,
            lease_seconds=30,
            heartbeat_seconds=0.2,
            control_poll_seconds=0.05,
        )
        thread = threading.Thread(target=keeper.run, daemon=True)
        thread.start()
        try:
            self.contender.control(
                "drain", actor_id="operator-test", reason="drain now"
            )
            self.assertTrue(wake.wait(0.5), "drain did not wake the Watch loop")
            wake.clear()
            self.contender.control(
                "stop", actor_id="operator-test", reason="stop now"
            )
            self.assertTrue(wake.wait(0.5), "stop did not wake the Watch loop")
            pulse = keeper.pulse()
            self.assertEqual("stopped", pulse["desired_state"])
            self.assertFalse(pulse["renewed"])
        finally:
            stop.set()
            thread.join(timeout=1)
        self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
