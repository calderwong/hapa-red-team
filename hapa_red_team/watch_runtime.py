"""Runtime lease maintenance for foreground and persistent Watch schedulers.

The schedule cadence and the leader-lease cadence are intentionally separate.
A Watch process may poll for due work only once a minute (or less often), while
its owner-specific leadership lease must be renewed frequently enough that a
second process cannot become leader between polls or during a long-running job.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime
from typing import Any


class WatchRuntimeError(RuntimeError):
    """The Watch runtime could not maintain its durable leadership contract."""


class SupervisorLeaseKeeper:
    """Renew one supervisor owner's lease and wake on control-generation changes.

    ``pulse`` is public so deterministic tests can advance the supervisor's
    logical clock without sleeping. ``run`` uses a monotonic clock only to
    decide when the next real heartbeat is due; all authority remains in the
    durable supervisor tables.
    """

    def __init__(
        self,
        supervisor: Any,
        *,
        stop_event: threading.Event,
        wake_event: threading.Event,
        lease_seconds: float = 30.0,
        heartbeat_seconds: float = 10.0,
        control_poll_seconds: float = 1.0,
    ) -> None:
        lease = float(lease_seconds)
        heartbeat = float(heartbeat_seconds)
        poll = float(control_poll_seconds)
        if not 5 <= lease <= 300:
            raise ValueError("Watch runtime lease must be between 5 and 300 seconds")
        if not 0.1 <= heartbeat < lease / 2:
            raise ValueError("Watch runtime heartbeat must be less than half the lease")
        if not 0.05 <= poll <= heartbeat:
            raise ValueError("Watch runtime control poll must not exceed the heartbeat")
        self.supervisor = supervisor
        self.stop_event = stop_event
        self.wake_event = wake_event
        self.lease_seconds = lease
        self.heartbeat_seconds = heartbeat
        self.control_poll_seconds = poll
        initial = supervisor.status()
        control = initial.get("control") or {}
        self._last_control_generation = int(control.get("generation", 0))
        self.last_error: str | None = None

    def pulse(
        self,
        *,
        now: datetime | str | None = None,
        renew: bool = True,
    ) -> dict[str, Any]:
        """Observe control state and, if still leader, renew this exact owner."""

        status = self.supervisor.status(now=now)
        control = status.get("control") or {}
        generation = int(control.get("generation", 0))
        control_changed = generation != self._last_control_generation
        if control_changed:
            self._last_control_generation = generation
            self.wake_event.set()

        desired = str(status.get("desired_state", "stopped"))
        lease = status.get("lease") or {}
        owns_lease = bool(
            lease.get("owner_id") == self.supervisor.owner_id
            and status.get("effective_state") in {"leader", "draining", "drained"}
        )
        renewed = False
        if renew and owns_lease and desired in {"running", "draining"}:
            renewed = bool(
                self.supervisor.heartbeat(
                    lease_seconds=self.lease_seconds,
                    now=now,
                )
            )
            if not renewed:
                # A lost lease is not silently represented as healthy. Wake the
                # main loop so it can reconcile or remain a visible standby.
                self.wake_event.set()

        return {
            "owner_id": self.supervisor.owner_id,
            "desired_state": desired,
            "control_generation": generation,
            "control_changed": control_changed,
            "owned_lease": owns_lease,
            "renewed": renewed,
        }

    def run(self) -> None:
        """Run until the process stop event is set, failing closed on errors."""

        next_heartbeat = time.monotonic() + self.heartbeat_seconds
        while not self.stop_event.wait(self.control_poll_seconds):
            current = time.monotonic()
            try:
                self.pulse(renew=current >= next_heartbeat)
                self.last_error = None
            except Exception as exc:  # lease expiry is the fail-closed fallback
                self.last_error = type(exc).__name__
                self.wake_event.set()
            if current >= next_heartbeat:
                next_heartbeat = current + self.heartbeat_seconds


__all__ = ["SupervisorLeaseKeeper", "WatchRuntimeError"]
