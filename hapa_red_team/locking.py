"""Reentrant state-root workflow lock for lifecycle state transitions."""

from __future__ import annotations

import fcntl
import os
import threading
from functools import wraps
from pathlib import Path
from typing import Callable


class _ProcessState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.local = threading.local()


_REGISTRY_LOCK = threading.Lock()
_PROCESS_STATES: dict[str, _ProcessState] = {}


def _state_for(path: Path) -> _ProcessState:
    key = str(path)
    with _REGISTRY_LOCK:
        state = _PROCESS_STATES.get(key)
        if state is None:
            state = _ProcessState()
            _PROCESS_STATES[key] = state
        return state


class StateRootWorkflowLock:
    """Combine a shared in-process RLock with a cross-process `flock`.

    The file descriptor is held only at the outermost depth for the current
    thread, so nested lifecycle helpers remain reentrant.
    """

    def __init__(self, state_root: str | os.PathLike[str]):
        root = Path(state_root).expanduser().resolve()
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = root / "lifecycle.lock"
        self._state = _state_for(self.path)

    def __enter__(self) -> "StateRootWorkflowLock":
        self._state.lock.acquire()
        depth = int(getattr(self._state.local, "depth", 0))
        try:
            if depth == 0:
                descriptor = os.open(
                    self.path, os.O_RDWR | os.O_CREAT, 0o600
                )
                try:
                    os.fchmod(descriptor, 0o600)
                    fcntl.flock(descriptor, fcntl.LOCK_EX)
                except Exception:
                    os.close(descriptor)
                    raise
                self._state.local.descriptor = descriptor
            self._state.local.depth = depth + 1
            return self
        except Exception:
            self._state.lock.release()
            raise

    def __exit__(self, exc_type, exc, traceback) -> None:  # noqa: ANN001
        depth = int(getattr(self._state.local, "depth", 1)) - 1
        self._state.local.depth = depth
        try:
            if depth == 0:
                descriptor = self._state.local.descriptor
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                finally:
                    os.close(descriptor)
                    del self._state.local.descriptor
                    del self._state.local.depth
        finally:
            self._state.lock.release()


def lifecycle_locked(function: Callable):
    """Serialize a RedTeamService lifecycle method for its state root."""

    @wraps(function)
    def wrapped(self, *args, **kwargs):
        with self._lifecycle_lock:
            return function(self, *args, **kwargs)

    return wrapped
