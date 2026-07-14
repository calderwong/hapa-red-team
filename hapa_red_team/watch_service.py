"""Explicit, receipt-backed per-user Watchtower service management.

The API and browser never import the mutating manager in this module.  Only an
operator CLI command may install or control the macOS LaunchAgent, and every
state-changing command requires an explicit consent flag.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import stat
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .storage import EventStore
from .util import canonical_json, content_hash, utc_now


WATCH_SERVICE_SCHEMA = "hapa.red-team.watch-service.v1"
WATCH_SERVICE_LABEL = "com.hapa.red-team.sentinel"
WATCH_SERVICE_CONFIG = "watch-service.json"
LAUNCHCTL = "/bin/launchctl"
_INSTALLATION_ID = re.compile(r"^install-[a-f0-9]{32}$")
_LAUNCHD_PID = re.compile(r"(?m)^\s*pid\s*=\s*([1-9][0-9]*)\s*$")
_RUNTIME_OWNER = re.compile(
    r"^launchagent-(?P<installation>[a-f0-9]{32})-"
    r"(?P<pid>[1-9][0-9]*)-(?P<nonce>[a-f0-9]{16})$"
)


class WatchServiceError(RuntimeError):
    """A persistent Watchtower service contract could not be applied safely."""


class WatchServiceUnsupported(WatchServiceError):
    """The native per-user service adapter is unavailable on this platform."""


def _mode(path: Path) -> int | None:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None


def _private_regular(path: Path) -> bool:
    try:
        metadata = path.lstat()
    except OSError:
        return False
    return stat.S_ISREG(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o600


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise WatchServiceError("Watch service configuration is unreadable") from exc
    if not isinstance(value, dict):
        raise WatchServiceError("Watch service configuration must be an object")
    return value


def watch_service_projection(state_root: str | os.PathLike[str]) -> dict[str, Any]:
    """Return a bounded, read-only install projection for API/UI truth."""

    root = Path(state_root).expanduser().resolve()
    config_path = root / WATCH_SERVICE_CONFIG
    base = {
        "installed": False,
        "desired_enabled": False,
        "service_type": "macos_user_launchagent",
        "auto_installed": False,
        "mutation_interface": "explicit_cli_only",
        "config_valid": False,
        "installation_id": None,
        "training_range_compatibility": False,
    }
    if not config_path.is_file():
        return base
    try:
        config = _read_json(config_path)
        plist_path = Path(str(config["plist_path"])).expanduser()
        valid = (
            config.get("schema") == WATCH_SERVICE_SCHEMA
            and config.get("label") == WATCH_SERVICE_LABEL
            and Path(str(config.get("state_root", ""))).expanduser().resolve() == root
            and plist_path.is_absolute()
            and config.get("no_embedded_credentials") is True
            and isinstance(config.get("installation_id"), str)
            and _INSTALLATION_ID.fullmatch(config["installation_id"]) is not None
            and isinstance(config.get("training_range_compatibility"), bool)
            and _private_regular(config_path)
        )
    except (KeyError, OSError, ValueError, WatchServiceError):
        return base
    return {
        **base,
        "installed": bool(valid and _private_regular(plist_path)),
        "desired_enabled": bool(config.get("desired_enabled")) if valid else False,
        "config_valid": bool(valid),
        "installed_at": config.get("installed_at") if valid else None,
        "updated_at": config.get("updated_at") if valid else None,
        "installation_id": config.get("installation_id") if valid else None,
        "training_range_compatibility": (
            bool(config.get("training_range_compatibility")) if valid else False
        ),
    }


def persistent_watch_owner_prefix(installation_id: object) -> str | None:
    """Return the only supervisor-owner prefix valid for one installation."""

    value = str(installation_id or "")
    if _INSTALLATION_ID.fullmatch(value) is None:
        return None
    return f"launchagent-{value.removeprefix('install-')}-"


def persistent_watch_owner_matches(owner_id: object, installation_id: object) -> bool:
    prefix = persistent_watch_owner_prefix(installation_id)
    match = _RUNTIME_OWNER.fullmatch(str(owner_id or ""))
    return bool(
        prefix
        and match
        and str(owner_id).startswith(prefix)
        and f"install-{match.group('installation')}" == str(installation_id)
    )


def verified_persistent_watch_runtime(
    store: EventStore,
    *,
    owner_id: object,
    installation_id: object,
) -> dict[str, Any] | None:
    """Resolve one exact runtime owner through its append-only attestation.

    An installation-shaped owner string is public metadata, not proof.  The
    persistent status path therefore requires both the exact owner grammar and
    the atomic owner-indexed binding written after launchd PID verification.
    Unknown, duplicate, or partially written bindings fail closed.
    """

    owner = str(owner_id or "")
    installation = str(installation_id or "")
    match = _RUNTIME_OWNER.fullmatch(owner)
    if match is None or not persistent_watch_owner_matches(owner, installation):
        return None
    bindings = store.aggregate_events("watch_runtime", owner)
    if len(bindings) != 1:
        return None
    binding = bindings[0]
    payload = binding.get("payload") or {}
    expected = {
        "schema": WATCH_SERVICE_SCHEMA,
        "label": WATCH_SERVICE_LABEL,
        "action": "runtime_attested",
        "status": "running",
        "installation_id": installation,
        "owner_id": owner,
        "process_id": int(match.group("pid")),
        "launchd_pid_verified": True,
    }
    if (
        binding.get("event_type")
        != "ops.watch_service.runtime_attestation_bound"
        or any(payload.get(key) != value for key, value in expected.items())
    ):
        return None
    receipt_id = payload.get("receipt_id")
    if not isinstance(receipt_id, str) or not receipt_id:
        return None
    receipt = store.get_event(receipt_id)
    if receipt is None:
        return None
    receipt_payload = receipt.get("payload") or {}
    if (
        receipt.get("aggregate_type") != "watch_service"
        or receipt.get("aggregate_id") != WATCH_SERVICE_LABEL
        or receipt.get("event_type") != "ops.watch_service.runtime_attested"
        or any(receipt_payload.get(key) != value for key, value in expected.items())
    ):
        return None
    return {
        "owner_id": owner,
        "installation_id": installation,
        "process_id": int(match.group("pid")),
        "receipt_id": receipt_id,
        "binding_event_id": binding["event_id"],
        "config_digest": payload.get("config_digest"),
    }


class LaunchAgentManager:
    """Install and control one exact, per-user macOS LaunchAgent contract."""

    def __init__(
        self,
        *,
        state_root: str | os.PathLike[str],
        app_root: str | os.PathLike[str],
        store: EventStore,
        executable: str | os.PathLike[str] | None = None,
        home: str | os.PathLike[str] | None = None,
        platform_name: str | None = None,
        uid: int | None = None,
        runner: Callable[[Sequence[str]], Any] | None = None,
        supervisor_control: Callable[[str, str], Mapping[str, Any]] | None = None,
    ):
        self.state_root = Path(state_root).expanduser().resolve()
        self.app_root = Path(app_root).expanduser().resolve()
        self.store = store
        self.executable = Path(executable or sys.executable).expanduser().resolve()
        self.home = Path(home or Path.home()).expanduser().resolve()
        self.platform_name = platform_name or sys.platform
        self.uid = int(os.getuid() if uid is None else uid)
        self._runner = runner or self._default_runner
        self._supervisor_control = supervisor_control
        self.launch_agents_root = self.home / "Library" / "LaunchAgents"
        self.plist_path = self.launch_agents_root / f"{WATCH_SERVICE_LABEL}.plist"
        self.config_path = self.state_root / WATCH_SERVICE_CONFIG
        self.log_root = self.state_root / "logs"
        self.stdout_path = self.log_root / "sentinel.stdout.log"
        self.stderr_path = self.log_root / "sentinel.stderr.log"
        self.domain = f"gui/{self.uid}"
        self.service_target = f"{self.domain}/{WATCH_SERVICE_LABEL}"

    @staticmethod
    def _default_runner(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            list(arguments),
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
            cwd="/",
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
        )

    def _require_supported(self) -> None:
        if self.platform_name != "darwin":
            raise WatchServiceUnsupported(
                "The persistent Watchtower adapter is a macOS per-user LaunchAgent"
            )

    @staticmethod
    def _require_consent(consent: bool) -> None:
        if consent is not True:
            raise WatchServiceError(
                "Explicit operator consent is required; review the command and pass --consent"
            )

    @staticmethod
    def _bounded_settings(interval_seconds: float, max_jobs: int) -> tuple[float, int]:
        interval = float(interval_seconds)
        jobs = int(max_jobs)
        if not 5 <= interval <= 86_400:
            raise WatchServiceError("Watch service interval must be between 5 and 86400 seconds")
        if not 1 <= jobs <= 100:
            raise WatchServiceError("Watch service max jobs must be between 1 and 100")
        return interval, jobs

    def _validate_local_paths(self) -> None:
        if not self.executable.is_file() or not os.access(self.executable, os.X_OK):
            raise WatchServiceError("The exact Python executable is unavailable")
        if (_mode(self.executable) or 0) & 0o022:
            raise WatchServiceError("The exact Python executable is group/world writable")
        if not self.app_root.is_dir():
            raise WatchServiceError("The exact application working directory is unavailable")
        if (_mode(self.app_root) or 0) & 0o022:
            raise WatchServiceError("The application working directory is group/world writable")
        if not self.state_root.is_absolute() or not self.app_root.is_absolute():
            raise WatchServiceError("Watch service paths must be absolute")

    @staticmethod
    def _atomic_write(path: Path, data: bytes) -> None:
        temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
            path.chmod(0o600)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    @staticmethod
    def _ensure_private_file(path: Path) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags, 0o600)
        except OSError as exc:
            raise WatchServiceError("Watch service private file cannot be opened safely") from exc
        os.close(descriptor)
        path.chmod(0o600)
        if not _private_regular(path):
            raise WatchServiceError("Watch service private file contract is invalid")

    @staticmethod
    def _ensure_private_directory(path: Path) -> None:
        if path.exists():
            metadata = path.lstat()
            if not stat.S_ISDIR(metadata.st_mode):
                raise WatchServiceError("Watch service private directory is invalid")
        else:
            path.mkdir(parents=True, mode=0o700)
        path.chmod(0o700)

    def _program_arguments(
        self,
        interval: float,
        max_jobs: int,
        *,
        executable: str | os.PathLike[str] | None = None,
        training_range_compatibility: bool = False,
    ) -> list[str]:
        arguments = [
            str(executable or self.executable),
            "-m",
            "hapa_red_team",
            "--state-root",
            str(self.state_root),
        ]
        if training_range_compatibility:
            arguments.append("--training-range-compatibility")
        return [
            *arguments,
            "watch",
            "--interval",
            format(interval, ".15g"),
            "--max-jobs",
            str(max_jobs),
            "--service-mode",
            "launchagent",
        ]

    def _plist(
        self,
        program_arguments: Sequence[str],
        *,
        working_directory: str | os.PathLike[str] | None = None,
    ) -> dict[str, Any]:
        return {
            "Label": WATCH_SERVICE_LABEL,
            "ProgramArguments": list(program_arguments),
            "WorkingDirectory": str(working_directory or self.app_root),
            "RunAtLoad": True,
            "KeepAlive": True,
            "ProcessType": "Background",
            "ThrottleInterval": 10,
            "Umask": 0o077,
            "StandardOutPath": str(self.stdout_path),
            "StandardErrorPath": str(self.stderr_path),
        }

    def _config(
        self,
        *,
        interval: float,
        max_jobs: int,
        desired_enabled: bool,
        installed_at: str,
        installation_id: str,
        training_range_compatibility: bool,
    ) -> dict[str, Any]:
        arguments = self._program_arguments(
            interval,
            max_jobs,
            training_range_compatibility=training_range_compatibility,
        )
        return {
            "schema": WATCH_SERVICE_SCHEMA,
            "label": WATCH_SERVICE_LABEL,
            "installation_id": installation_id,
            "platform": "darwin",
            "state_root": str(self.state_root),
            "working_directory": str(self.app_root),
            "executable": str(self.executable),
            "program_arguments": arguments,
            "plist_path": str(self.plist_path),
            "stdout_path": str(self.stdout_path),
            "stderr_path": str(self.stderr_path),
            "interval_seconds": interval,
            "max_jobs_per_cycle": max_jobs,
            "training_range_compatibility": bool(training_range_compatibility),
            "desired_enabled": bool(desired_enabled),
            "installed_at": installed_at,
            "updated_at": utc_now(),
            "consent": "explicit_cli",
            "no_embedded_credentials": True,
        }

    def _write_config(self, config: Mapping[str, Any]) -> None:
        self._atomic_write(
            self.config_path,
            (canonical_json(dict(config)) + "\n").encode("utf-8"),
        )

    def _load_contract(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if not self.config_path.is_file() or not self.plist_path.is_file():
            raise WatchServiceError("The Watchtower service is not installed")
        if not _private_regular(self.config_path) or not _private_regular(self.plist_path):
            raise WatchServiceError("Watch service configuration permissions are not private")
        config = _read_json(self.config_path)
        try:
            interval, jobs = self._bounded_settings(
                float(config["interval_seconds"]), int(config["max_jobs_per_cycle"])
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise WatchServiceError("Watch service configuration is incomplete") from exc
        fixed_contract = {
            "schema": WATCH_SERVICE_SCHEMA,
            "label": WATCH_SERVICE_LABEL,
            "platform": "darwin",
            "state_root": str(self.state_root),
            "plist_path": str(self.plist_path),
            "stdout_path": str(self.stdout_path),
            "stderr_path": str(self.stderr_path),
            "consent": "explicit_cli",
            "no_embedded_credentials": True,
        }
        if any(config.get(key) != value for key, value in fixed_contract.items()):
            raise WatchServiceError("Watch service immutable execution contract changed")
        if _INSTALLATION_ID.fullmatch(str(config.get("installation_id", ""))) is None:
            raise WatchServiceError("Watch service installation identity is invalid")
        if not isinstance(config.get("training_range_compatibility"), bool):
            raise WatchServiceError("Watch service Training Range mode is invalid")
        executable = Path(str(config.get("executable", ""))).expanduser()
        working_directory = Path(str(config.get("working_directory", ""))).expanduser()
        if not executable.is_absolute() or not working_directory.is_absolute():
            raise WatchServiceError("Watch service execution paths are not absolute")
        expected_arguments = self._program_arguments(
            interval,
            jobs,
            executable=str(executable),
            training_range_compatibility=config["training_range_compatibility"],
        )
        if config.get("program_arguments") != expected_arguments:
            raise WatchServiceError("Watch service immutable argument vector changed")
        if not executable.is_file() or not os.access(executable, os.X_OK):
            raise WatchServiceError("The installed Python executable is unavailable")
        if (_mode(executable) or 0) & 0o022:
            raise WatchServiceError("The installed Python executable is group/world writable")
        if not working_directory.is_dir() or (_mode(working_directory) or 0) & 0o022:
            raise WatchServiceError("The installed working directory is unavailable or writable")
        try:
            with self.plist_path.open("rb") as handle:
                plist = plistlib.load(handle)
        except (OSError, plistlib.InvalidFileException) as exc:
            raise WatchServiceError("Watch service LaunchAgent is unreadable") from exc
        expected_plist = self._plist(
            config["program_arguments"],
            working_directory=str(working_directory),
        )
        if plist != expected_plist or "EnvironmentVariables" in plist:
            raise WatchServiceError("Watch service LaunchAgent contract changed")
        for path in (self.stdout_path, self.stderr_path):
            if not _private_regular(path):
                raise WatchServiceError("Watch service log permissions are not private")
        return config, plist

    def _config_for_safe_removal(self) -> dict[str, Any] | None:
        """Read only the fixed local config needed to persist disabled intent."""

        if not _private_regular(self.config_path):
            return None
        try:
            config = _read_json(self.config_path)
        except WatchServiceError:
            return None
        if (
            config.get("schema") != WATCH_SERVICE_SCHEMA
            or config.get("label") != WATCH_SERVICE_LABEL
            or config.get("state_root") != str(self.state_root)
            or config.get("plist_path") != str(self.plist_path)
        ):
            return None
        return config

    def _launchctl(self, *arguments: str, required: bool = True) -> Any:
        result = self._runner([LAUNCHCTL, *arguments])
        if required and int(getattr(result, "returncode", 1)) != 0:
            raise WatchServiceError(
                f"launchctl {arguments[0] if arguments else 'operation'} failed"
            )
        return result

    def _loaded(self) -> bool:
        return int(
            getattr(self._launchctl("print", self.service_target, required=False), "returncode", 1)
        ) == 0

    def attest_runtime(
        self,
        *,
        interval_seconds: float,
        max_jobs: int,
        process_id: int | None = None,
    ) -> dict[str, Any]:
        """Prove this process is the PID launchd owns for the installed contract.

        The returned owner id is public runtime metadata, not a credential. It
        binds supervisor telemetry to one installation epoch and one process,
        preventing an unrelated foreground leader from being reported as the
        persistent LaunchAgent.
        """

        self._require_supported()
        config, _plist = self._load_contract()
        interval, jobs = self._bounded_settings(interval_seconds, max_jobs)
        if (
            not config.get("desired_enabled")
            or float(config["interval_seconds"]) != interval
            or int(config["max_jobs_per_cycle"]) != jobs
        ):
            raise WatchServiceError(
                "Watch service runtime does not match the enabled installation contract"
            )
        result = self._launchctl("print", self.service_target)
        output = str(getattr(result, "stdout", "") or "")
        matches = _LAUNCHD_PID.findall(output)
        expected_pid = int(os.getpid() if process_id is None else process_id)
        if len(matches) != 1 or int(matches[0]) != expected_pid:
            raise WatchServiceError(
                "Watch service runtime PID is not the process owned by launchd"
            )
        installation_id = str(config["installation_id"])
        prefix = persistent_watch_owner_prefix(installation_id)
        if prefix is None:
            raise WatchServiceError("Watch service installation identity is invalid")
        owner_id = f"{prefix}{expected_pid}-{uuid.uuid4().hex[:16]}"
        config_digest = content_hash(config)
        receipt_id = f"evt-watch-service-{uuid.uuid4().hex}"
        binding_event_id = f"evt-watch-runtime-{uuid.uuid4().hex}"
        receipt_payload = {
            "schema": WATCH_SERVICE_SCHEMA,
            "label": WATCH_SERVICE_LABEL,
            "action": "runtime_attested",
            "status": "running",
            "actor_id": owner_id,
            "consent": "installed_launchd_contract",
            "installation_id": installation_id,
            "owner_id": owner_id,
            "process_id": expected_pid,
            "config_digest": config_digest,
            "launchd_pid_verified": True,
        }
        binding_payload = {
            **receipt_payload,
            "receipt_id": receipt_id,
        }
        receipt_event, _binding_event = self.store.append_transaction(
            (
                (
                    "watch_service",
                    WATCH_SERVICE_LABEL,
                    "ops.watch_service.runtime_attested",
                    receipt_payload,
                    receipt_id,
                ),
                (
                    "watch_runtime",
                    owner_id,
                    "ops.watch_service.runtime_attestation_bound",
                    binding_payload,
                    binding_event_id,
                ),
            )
        )
        receipt = {
            "receipt_id": receipt_event["event_id"],
            "action": "runtime_attested",
            "status": "running",
            "recorded_at": receipt_event["occurred_at"],
            "payload": receipt_event["payload"],
        }
        return {
            "owner_id": owner_id,
            "installation_id": installation_id,
            "process_id": expected_pid,
            "config_digest": config_digest,
            "receipt_id": receipt["receipt_id"],
            "binding_event_id": binding_event_id,
        }

    def _receipt(
        self,
        action: str,
        status: str,
        payload: Mapping[str, Any],
        *,
        actor_id: str = "operator-cli",
        consent: str = "explicit_cli",
    ) -> dict[str, Any]:
        event = self.store.append(
            "watch_service",
            WATCH_SERVICE_LABEL,
            f"ops.watch_service.{action}",
            {
                "schema": WATCH_SERVICE_SCHEMA,
                "label": WATCH_SERVICE_LABEL,
                "action": action,
                "status": status,
                "actor_id": actor_id,
                "consent": consent,
                **dict(payload),
            },
            event_id=f"evt-watch-service-{uuid.uuid4().hex}",
        )
        return {
            "receipt_id": event["event_id"],
            "action": action,
            "status": status,
            "recorded_at": event["occurred_at"],
            "payload": event["payload"],
        }

    def receipts(self, *, limit: int = 200) -> list[dict[str, Any]]:
        events = self.store.aggregate_events("watch_service", WATCH_SERVICE_LABEL)
        return [
            {
                "receipt_id": event["event_id"],
                "event_type": event["event_type"],
                "recorded_at": event["occurred_at"],
                "payload": event["payload"],
            }
            for event in events[-max(1, min(int(limit), 1000)):]
        ][::-1]

    def install(
        self,
        *,
        interval_seconds: float = 60.0,
        max_jobs: int = 10,
        consent: bool = False,
        training_range_compatibility: bool = False,
    ) -> dict[str, Any]:
        self._require_supported()
        self._require_consent(consent)
        interval, jobs = self._bounded_settings(interval_seconds, max_jobs)
        if not isinstance(training_range_compatibility, bool):
            raise WatchServiceError("Training Range compatibility must be a boolean")
        self._validate_local_paths()
        if self.config_path.exists() or self.plist_path.exists():
            config, _plist = self._load_contract()
            if config.get("desired_enabled"):
                raise WatchServiceError("Watch service is already installed and enabled")
            if (
                float(config["interval_seconds"]) != interval
                or int(config["max_jobs_per_cycle"]) != jobs
                or bool(config["training_range_compatibility"])
                != training_range_compatibility
            ):
                raise WatchServiceError(
                    "Watch service settings differ; uninstall before reconfiguration"
                )
            receipt = self._receipt(
                "installed",
                "reconciled",
                {
                    "config_digest": content_hash(config),
                    "plist_path": str(self.plist_path),
                    "desired_enabled": False,
                },
            )
            return {**self.status(), "receipt": receipt}
        self._ensure_private_directory(self.state_root)
        self._ensure_private_directory(self.log_root)
        self._ensure_private_directory(self.launch_agents_root)
        self._ensure_private_file(self.stdout_path)
        self._ensure_private_file(self.stderr_path)
        installed_at = utc_now()
        config = self._config(
            interval=interval,
            max_jobs=jobs,
            desired_enabled=False,
            installed_at=installed_at,
            installation_id=f"install-{uuid.uuid4().hex}",
            training_range_compatibility=training_range_compatibility,
        )
        plist = self._plist(config["program_arguments"])
        self._atomic_write(
            self.plist_path,
            plistlib.dumps(plist, fmt=plistlib.FMT_XML, sort_keys=True),
        )
        self._write_config(config)
        try:
            # Merely installing never authorizes launch on this or a later login.
            self._launchctl("disable", self.service_target)
        except Exception:
            self.plist_path.unlink(missing_ok=True)
            self.config_path.unlink(missing_ok=True)
            self._receipt(
                "install_failed",
                "failed_closed",
                {"reason_code": "launchctl_disable_failed"},
            )
            raise
        receipt = self._receipt(
            "installed",
            "installed_disabled",
            {
                "config_digest": content_hash(config),
                "plist_digest": content_hash(plist),
                "plist_path": str(self.plist_path),
                "state_root": str(self.state_root),
                "stdout_path": str(self.stdout_path),
                "stderr_path": str(self.stderr_path),
                "desired_enabled": False,
                "auto_started": False,
                "training_range_compatibility": training_range_compatibility,
            },
        )
        return {**self.status(), "receipt": receipt}

    def enable(self, *, consent: bool = False) -> dict[str, Any]:
        self._require_supported()
        self._require_consent(consent)
        config, _plist = self._load_contract()
        supervisor_receipt: Mapping[str, Any] | None = None
        if self._supervisor_control is not None:
            supervisor_receipt = self._supervisor_control(
                "start", "persistent Watchtower service enabled by operator"
            )
        # Publish enabled intent before launchd starts the child. The child
        # attests this exact config and otherwise refuses to claim leadership.
        # Any activation failure below atomically restores disabled intent.
        config["desired_enabled"] = True
        config["updated_at"] = utc_now()
        self._write_config(config)
        try:
            self._launchctl("enable", self.service_target)
            was_loaded = self._loaded()
            if not was_loaded:
                self._launchctl("bootstrap", self.domain, str(self.plist_path))
            else:
                self._launchctl("kickstart", "-k", self.service_target)
            if not self._loaded():
                raise WatchServiceError("Watch service did not become loaded")
        except Exception:
            self._launchctl("disable", self.service_target, required=False)
            if self._loaded():
                self._launchctl("bootout", self.service_target, required=False)
            if self._supervisor_control is not None:
                self._supervisor_control(
                    "stop", "persistent Watchtower service activation failed closed"
                )
            config["desired_enabled"] = False
            config["updated_at"] = utc_now()
            self._write_config(config)
            self._receipt(
                "enable_failed",
                "failed_closed",
                {"reason_code": "launchctl_activation_failed"},
            )
            raise
        receipt = self._receipt(
            "started",
            "loaded",
            {
                "requested_action": "enable",
                "config_digest": content_hash(config),
                "survives_browser_close": True,
                "restart_policy": "run_at_login_and_keep_alive",
                "supervisor_receipt_id": (
                    supervisor_receipt.get("receipt_id") if supervisor_receipt else None
                ),
            },
        )
        return {**self.status(), "receipt": receipt}

    def disable(self, *, consent: bool = False) -> dict[str, Any]:
        self._require_supported()
        self._require_consent(consent)
        contract_valid = True
        try:
            config, _plist = self._load_contract()
        except WatchServiceError:
            contract_valid = False
            config = self._config_for_safe_removal()
            if config is None and not self.plist_path.exists():
                raise WatchServiceError("The Watchtower service is not installed")
        supervisor_receipt: Mapping[str, Any] | None = None
        # Persist the disabled override before unloading, so a crash cannot turn
        # into an unintended start at the next login.
        disabled = self._launchctl("disable", self.service_target, required=False)
        control_error = None
        if self._supervisor_control is not None:
            try:
                supervisor_receipt = self._supervisor_control(
                    "stop", "persistent Watchtower service disabled by operator"
                )
            except Exception as exc:  # the native unload still must proceed
                control_error = type(exc).__name__
        was_loaded = self._loaded()
        if was_loaded:
            self._launchctl("bootout", self.service_target)
        disable_persisted = int(getattr(disabled, "returncode", 1)) == 0
        if not disable_persisted:
            # Removing the launch-discoverable plist is the fail-closed fallback
            # when launchctl cannot persist its disabled override.
            self.plist_path.unlink(missing_ok=True)
        if config is not None:
            config["desired_enabled"] = False
            config["updated_at"] = utc_now()
            self._write_config(config)
        receipt = self._receipt(
            "stopped",
            "unloaded" if disable_persisted else "unloaded_failed_closed",
            {
                "requested_action": "disable",
                "was_loaded": was_loaded,
                "contract_valid": contract_valid,
                "disabled_override_persisted": disable_persisted,
                "supervisor_control_error": control_error,
                "supervisor_receipt_id": (
                    supervisor_receipt.get("receipt_id") if supervisor_receipt else None
                ),
            },
        )
        return {**self.status(), "receipt": receipt}

    def uninstall(self, *, consent: bool = False) -> dict[str, Any]:
        self._require_supported()
        self._require_consent(consent)
        existed = self.config_path.exists() or self.plist_path.exists()
        if existed:
            self.disable(consent=True)
        self.plist_path.unlink(missing_ok=True)
        self.config_path.unlink(missing_ok=True)
        receipt = self._receipt(
            "uninstalled",
            "artifacts_removed",
            {
                "plist_removed": True,
                "config_removed": True,
                "state_preserved": True,
                "private_logs_preserved": True,
                "state_root": str(self.state_root),
                "prior_install_found": existed,
            },
        )
        return {**self.status(), "receipt": receipt}

    def status(self) -> dict[str, Any]:
        self._require_supported()
        projection = watch_service_projection(self.state_root)
        loaded = self._loaded() if projection["installed"] else False
        contract_valid = False
        reason_code = None
        if projection["installed"]:
            try:
                self._load_contract()
                contract_valid = True
            except WatchServiceError:
                reason_code = "execution_contract_invalid"
        desired = bool(projection.get("desired_enabled"))
        if not projection["installed"]:
            state = "not_installed"
        elif not contract_valid:
            state = "invalid"
        elif desired and loaded:
            state = "running"
        elif desired:
            state = "enabled_not_loaded"
            reason_code = "launchagent_not_loaded"
        elif loaded:
            state = "loaded_while_disabled"
            reason_code = "desired_effective_mismatch"
        else:
            state = "installed_disabled"
        return {
            "schema": WATCH_SERVICE_SCHEMA,
            "label": WATCH_SERVICE_LABEL,
            "state": state,
            "installed": bool(projection["installed"]),
            "desired_enabled": desired,
            "loaded": loaded,
            "contract_valid": contract_valid,
            "reason_code": reason_code,
            "service_type": "macos_user_launchagent",
            "domain": self.domain,
            "auto_installed": False,
            "mutation_interface": "explicit_cli_only",
            "state_root": str(self.state_root),
            "plist_path": str(self.plist_path),
            "config_path": str(self.config_path),
            "logs": {
                "stdout": str(self.stdout_path),
                "stderr": str(self.stderr_path),
            },
            "restart_policy": "run_at_login_and_keep_alive" if projection["installed"] else None,
            "observed_at": utc_now(),
        }
