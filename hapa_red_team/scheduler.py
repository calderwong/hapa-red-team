"""Cooperative scheduler for safe continuous observation."""

from __future__ import annotations

import threading
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from .service import RedTeamService


class SafeScheduler:
    def __init__(self, service: "RedTeamService", *, interval_seconds: float = 60.0):
        if interval_seconds < 5:
            raise ValueError("continuous watch interval must be at least five seconds")
        self.service = service
        self.interval_seconds = interval_seconds
        self._running = threading.Lock()

    def run_once(self) -> dict:
        if not self._running.acquire(blocking=False):
            return {"ok": False, "status": "already_running", "runs": []}
        try:
            return self.service.watch_once()
        finally:
            self._running.release()

    def run_forever(
        self,
        stop_event: threading.Event,
        *,
        on_result: Callable[[dict], None] | None = None,
    ) -> None:
        while not stop_event.is_set():
            result = self.run_once()
            if on_result is not None:
                on_result(result)
            stop_event.wait(self.interval_seconds)
