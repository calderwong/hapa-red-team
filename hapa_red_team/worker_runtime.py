"""Signed artifact admission and fail-closed worker isolation contracts.

The compatibility runner intentionally executes only explicitly registered,
reviewed Python callables.  It is not an untrusted-code security boundary.  The
separate Docker backend is the only untrusted execution lane: it requires a
locally present digest-pinned image with a deterministic canary contract and
applies externally enforced isolation without passing a socket or host mount to
the container.  If the backend or exact image cannot be verified, untrusted
execution stays disabled.
"""

from __future__ import annotations

import hashlib
import json
import math
import multiprocessing
import os
import re
import resource
import signal
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from .identity import (
    AuthorizationError,
    SignatureEnvelope,
    Signer,
    TrustRegistry,
    canonical_bytes,
    sha256_hex,
    sign_payload,
)
from .policy import PolicyDenied
from .util import canonical_json, utc_now


ARTIFACT_SCHEMA = "hapa.red-team.worker-artifact-manifest.v1"
ARTIFACT_SIGNATURE_PURPOSE = "hapa.red-team.worker-artifact.v1"
WORKER_REQUEST_SCHEMA = "hapa.red-team.worker-request.v1"
WORKER_RESULT_SCHEMA = "hapa.red-team.worker-result.v1"
SANDBOX_IMAGE_CONTRACT = "hapa.red-team.sandbox-image.v1"
SANDBOX_CANARY_REQUEST_SCHEMA = "hapa.red-team.sandbox-canary-request.v1"
SANDBOX_CANARY_RESULT_SCHEMA = "hapa.red-team.sandbox-canary-result.v1"
SANDBOX_DETECTOR_REQUEST_SCHEMA = "hapa.red-team.sandbox-passive-detector-request.v1"
SANDBOX_DETECTOR_RESULT_SCHEMA = "hapa.red-team.sandbox-passive-detector-result.v1"
SANITIZED_OBSERVATION_SCHEMA = "hapa.red-team.sanitized-observation.v1"
SANDBOX_ASSURANCE = "external-docker-digest-pinned-v1"
SANDBOX_IMAGE_ENTRYPOINT = "/opt/hapa-red-team/bin/sandbox-canary"
SANDBOX_IMAGE_USER = "65532:65532"
SANDBOX_IMAGE_LABEL = "org.hapa.red-team.sandbox.contract"
SANDBOX_ACTIONS_LABEL = "org.hapa.red-team.sandbox.actions"
SANDBOX_REVISION_LABEL = "org.opencontainers.image.revision"
SANDBOX_IMAGE_ACTIONS = "passive_detector,sentinel_canary"
_ACTION_ID = re.compile(r"^[a-z][a-z0-9_.-]{1,95}$")
_DIGEST = re.compile(r"^[a-f0-9]{64}$")
_IMAGE_ID = re.compile(r"^sha256:[a-f0-9]{64}$")
_IMAGE_REPOSITORY = re.compile(r"^[a-z0-9][a-z0-9._:/-]{0,254}$")
_REQUEST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_CONTAINER_ID = re.compile(r"^[a-f0-9]{64}$")
_FIXTURE_URI = re.compile(r"^fixture://training-range/[A-Za-z0-9._~/-]{1,1024}$")
_SANDBOX_CHECKS = frozenset(
    {
        "capabilities_empty",
        "home_absent",
        "network_denied",
        "no_new_privileges",
        "non_root",
        "rootfs_read_only",
    }
)
_SANDBOX_IMAGE_ENV = frozenset(
    {
        "HOME=/nonexistent",
        "LANG=C.UTF-8",
        "LC_ALL=C.UTF-8",
        "PATH=/usr/bin:/bin",
        "TMPDIR=/tmp",
    }
)
_HEADER_FACT_KEYS = frozenset(
    {
        "content_security_policy_present",
        "referrer_policy_present",
        "x_content_type_options_nosniff",
    }
)
_DETECTOR_SCANNERS = frozenset({"auth_guard", "security_headers"})
_DETECTION_FIELDS = frozenset(
    {
        "check_id",
        "evidence_hash",
        "evidence_summary",
        "remediation",
        "severity",
        "summary",
        "title",
    }
)
_DETECTION_TEMPLATES: dict[str, dict[str, str]] = {
    "content-security-policy": {
        "title": "Content Security Policy is missing",
        "severity": "medium",
        "summary": "The response does not declare a Content-Security-Policy header.",
        "remediation": "Declare a least-privilege Content-Security-Policy for this surface.",
    },
    "x-content-type-options": {
        "title": "MIME sniffing protection is missing",
        "severity": "low",
        "summary": "The response does not declare X-Content-Type-Options: nosniff.",
        "remediation": "Return X-Content-Type-Options: nosniff.",
    },
    "referrer-policy": {
        "title": "Referrer policy is missing",
        "severity": "low",
        "summary": "The response does not declare a Referrer-Policy header.",
        "remediation": "Declare a restrictive Referrer-Policy appropriate to the app.",
    },
    "anonymous-access-denied": {
        "title": "Protected path accepted an anonymous request",
        "severity": "high",
        "summary": "The registered protected path did not return an authentication denial.",
        "remediation": "Require authentication and authorization before returning protected content.",
    },
}
_FORBIDDEN_PAYLOAD_KEYS = {
    "argv",
    "authorization",
    "cmd",
    "command",
    "credential",
    "executable",
    "password",
    "private_key",
    "secret",
    "shell",
    "token",
}


class ArtifactRejected(PolicyDenied):
    """A worker artifact does not satisfy the admission contract."""


class WorkerRejected(PolicyDenied):
    """A worker request violates the bounded execution contract."""


@dataclass(frozen=True)
class SignedArtifactManifest:
    manifest: Mapping[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"manifest": dict(self.manifest), "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedArtifactManifest":
        if set(value) != {"manifest", "signature"} or not isinstance(value["manifest"], dict):
            raise ArtifactRejected("signed artifact envelope is invalid")
        return cls(
            manifest=dict(value["manifest"]),
            signature=SignatureEnvelope.from_dict(value["signature"]),
        )


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                return digest.hexdigest()
            digest.update(chunk)


def build_artifact_manifest(
    path: str | os.PathLike[str],
    *,
    artifact_id: str,
    signer_principal_id: str,
    action_id: str,
    source_commit: str,
    sbom_sha256: str,
    provenance_sha256: str,
    capabilities: tuple[str, ...] = ("training_canary",),
) -> dict[str, Any]:
    candidate = Path(path)
    if candidate.is_symlink() or not candidate.is_file():
        raise ArtifactRejected("artifact must be a regular non-symlink file")
    if not _ACTION_ID.fullmatch(action_id):
        raise ArtifactRejected("artifact action id is invalid")
    for label, digest in (
        ("SBOM", sbom_sha256),
        ("provenance", provenance_sha256),
    ):
        if not _DIGEST.fullmatch(digest):
            raise ArtifactRejected(f"{label} digest is invalid")
    allowed_capabilities = {"passive_observation", "training_canary"}
    if not capabilities or not set(capabilities) <= allowed_capabilities:
        raise ArtifactRejected("artifact capabilities exceed the safe admission set")
    return {
        "schema": ARTIFACT_SCHEMA,
        "artifact_id": str(artifact_id),
        "artifact_kind": "reviewed-worker-bundle",
        "file_name": candidate.name,
        "sha256": _file_sha256(candidate),
        "size_bytes": candidate.stat().st_size,
        "signer_principal_id": str(signer_principal_id),
        "action_id": action_id,
        "source_commit": str(source_commit),
        "sbom_sha256": sbom_sha256,
        "provenance_sha256": provenance_sha256,
        "capabilities": sorted(capabilities),
        "network_policy": "deny",
        "shell": False,
        "created_at": utc_now(),
    }


def validate_artifact_manifest(manifest: Mapping[str, Any]) -> None:
    required = {
        "schema",
        "artifact_id",
        "artifact_kind",
        "file_name",
        "sha256",
        "size_bytes",
        "signer_principal_id",
        "action_id",
        "source_commit",
        "sbom_sha256",
        "provenance_sha256",
        "capabilities",
        "network_policy",
        "shell",
        "created_at",
    }
    if set(manifest) != required or manifest.get("schema") != ARTIFACT_SCHEMA:
        raise ArtifactRejected("artifact manifest fields are invalid")
    if manifest.get("artifact_kind") != "reviewed-worker-bundle":
        raise ArtifactRejected("artifact kind is unsupported")
    if not _ACTION_ID.fullmatch(str(manifest.get("action_id", ""))):
        raise ArtifactRejected("artifact action id is invalid")
    for field in ("sha256", "sbom_sha256", "provenance_sha256"):
        if not _DIGEST.fullmatch(str(manifest.get(field, ""))):
            raise ArtifactRejected(f"artifact {field} is invalid")
    if not isinstance(manifest.get("size_bytes"), int) or isinstance(
        manifest["size_bytes"], bool
    ) or not (0 < manifest["size_bytes"] <= 256 * 1024 * 1024):
        raise ArtifactRejected("artifact size is invalid")
    if manifest.get("network_policy") != "deny" or manifest.get("shell") is not False:
        raise ArtifactRejected("artifact requests forbidden network or shell capability")
    capabilities = manifest.get("capabilities")
    if not isinstance(capabilities, list) or not capabilities or not set(capabilities) <= {
        "passive_observation",
        "training_canary",
    }:
        raise ArtifactRejected("artifact capabilities are invalid")
    try:
        timestamp = datetime.fromisoformat(str(manifest["created_at"]).replace("Z", "+00:00"))
    except ValueError as exc:
        raise ArtifactRejected("artifact timestamp is invalid") from exc
    if timestamp.tzinfo is None:
        raise ArtifactRejected("artifact timestamp must include a timezone")


def sign_artifact_manifest(
    manifest: Mapping[str, Any], *, signer: Signer
) -> SignedArtifactManifest:
    validate_artifact_manifest(manifest)
    return SignedArtifactManifest(
        manifest=dict(manifest),
        signature=sign_payload(
            manifest,
            purpose=ARTIFACT_SIGNATURE_PURPOSE,
            signer=signer,
        ),
    )


@dataclass(frozen=True)
class ArtifactAdmission:
    artifact_id: str
    path: str
    sha256: str
    action_id: str
    signer_principal_id: str
    admitted: bool
    admission_state: str
    ready_for_untrusted_execution: bool
    limitations: tuple[str, ...]


def admit_artifact(
    path: str | os.PathLike[str],
    signed: SignedArtifactManifest | Mapping[str, Any],
    *,
    registry: TrustRegistry,
    approved_root: str | os.PathLike[str],
    allowed_signer_principals: frozenset[str],
) -> ArtifactAdmission:
    signed = signed if isinstance(signed, SignedArtifactManifest) else SignedArtifactManifest.from_dict(signed)
    validate_artifact_manifest(signed.manifest)
    root = Path(approved_root).expanduser().resolve()
    raw_path = Path(path).expanduser()
    if raw_path.is_symlink():
        raise ArtifactRejected("artifact symlinks are forbidden")
    candidate = raw_path.resolve()
    if root != candidate.parent and root not in candidate.parents:
        raise ArtifactRejected("artifact is outside the approved admission root")
    if not candidate.is_file() or not stat.S_ISREG(candidate.stat().st_mode):
        raise ArtifactRejected("artifact is not a regular file")
    mode = candidate.stat().st_mode
    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ArtifactRejected("artifact is group/world writable")
    principal = registry.verify_payload(
        signed.manifest,
        signed.signature,
        purpose=ARTIFACT_SIGNATURE_PURPOSE,
    )
    if principal.principal_id != signed.manifest["signer_principal_id"]:
        raise ArtifactRejected("artifact signer identity does not match its signature")
    if principal.principal_id not in allowed_signer_principals:
        raise AuthorizationError("artifact signer is not on the admission allowlist")
    if candidate.name != signed.manifest["file_name"]:
        raise ArtifactRejected("artifact filename does not match its manifest")
    if candidate.stat().st_size != signed.manifest["size_bytes"]:
        raise ArtifactRejected("artifact size does not match its manifest")
    digest = _file_sha256(candidate)
    if digest != signed.manifest["sha256"]:
        raise ArtifactRejected("artifact digest does not match its manifest")
    return ArtifactAdmission(
        artifact_id=str(signed.manifest["artifact_id"]),
        path=str(candidate),
        sha256=digest,
        action_id=str(signed.manifest["action_id"]),
        signer_principal_id=principal.principal_id,
        admitted=True,
        admission_state="signature-and-provenance-verified",
        ready_for_untrusted_execution=False,
        limitations=(
            "artifact admission is not execution authorization",
            "a separately ready digest-pinned sandbox is required for execution",
        ),
    )


@dataclass(frozen=True)
class WorkerPolicy:
    timeout_seconds: float = 3.0
    cpu_seconds: int = 2
    cpu_cores: float = 1.0
    memory_bytes: int = 512 * 1024 * 1024
    result_bytes: int = 64 * 1024
    file_bytes: int = 1024 * 1024
    open_files: int = 64
    process_count: int = 8

    def __post_init__(self) -> None:
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or not math.isfinite(float(self.timeout_seconds))
            or not (0.1 <= float(self.timeout_seconds) <= 30)
        ):
            raise WorkerRejected("worker timeout is outside policy")
        if (
            not isinstance(self.cpu_seconds, int)
            or isinstance(self.cpu_seconds, bool)
            or not (1 <= self.cpu_seconds <= 30)
        ):
            raise WorkerRejected("worker CPU limit is outside policy")
        if (
            isinstance(self.cpu_cores, bool)
            or not isinstance(self.cpu_cores, (int, float))
            or not math.isfinite(float(self.cpu_cores))
            or not (0.1 <= float(self.cpu_cores) <= 2.0)
        ):
            raise WorkerRejected("worker CPU core limit is outside policy")
        if (
            not isinstance(self.memory_bytes, int)
            or isinstance(self.memory_bytes, bool)
            or not (128 * 1024 * 1024 <= self.memory_bytes <= 4 * 1024 * 1024 * 1024)
        ):
            raise WorkerRejected("worker memory limit is outside policy")
        if (
            not isinstance(self.result_bytes, int)
            or isinstance(self.result_bytes, bool)
            or not (1024 <= self.result_bytes <= 1024 * 1024)
        ):
            raise WorkerRejected("worker result limit is outside policy")
        if (
            not isinstance(self.file_bytes, int)
            or isinstance(self.file_bytes, bool)
            or not (64 * 1024 <= self.file_bytes <= 64 * 1024 * 1024)
        ):
            raise WorkerRejected("worker file limit is outside policy")
        if (
            not isinstance(self.open_files, int)
            or isinstance(self.open_files, bool)
            or not (16 <= self.open_files <= 256)
        ):
            raise WorkerRejected("worker open-file limit is outside policy")
        if (
            not isinstance(self.process_count, int)
            or isinstance(self.process_count, bool)
            or not (1 <= self.process_count <= 64)
        ):
            raise WorkerRejected("worker process limit is outside policy")


@dataclass(frozen=True)
class WorkerResult:
    schema: str
    request_id: str
    action_id: str
    status: str
    output: Mapping[str, Any]
    duration_ms: int
    process_exit_code: int | None
    network_policy: str
    shell: bool
    sandbox_assurance: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "request_id": self.request_id,
            "action_id": self.action_id,
            "status": self.status,
            "output": dict(self.output),
            "duration_ms": self.duration_ms,
            "process_exit_code": self.process_exit_code,
            "network_policy": self.network_policy,
            "shell": self.shell,
            "sandbox_assurance": self.sandbox_assurance,
        }


@dataclass(frozen=True)
class DockerSandboxConfig:
    """Explicit local Docker trust root for the untrusted worker lane.

    ``image_ref`` must be an immutable repository digest or exact local image
    ID, never a tag.  The daemon endpoint is limited to an absolute local Unix
    socket so activation cannot silently switch to a remote Docker host or
    inherited context.
    """

    image_ref: str
    docker_path: str | None = None
    daemon_socket: str = "/var/run/docker.sock"
    probe_timeout_seconds: float = 3.0

    def __post_init__(self) -> None:
        _parse_pinned_image_ref(self.image_ref)
        if (
            not isinstance(self.daemon_socket, str)
            or not 1 <= len(self.daemon_socket) <= 512
            or any(ord(character) < 32 for character in self.daemon_socket)
        ):
            raise WorkerRejected("Docker daemon socket must be an absolute local path")
        socket_path = Path(self.daemon_socket)
        if not socket_path.is_absolute():
            raise WorkerRejected("Docker daemon socket must be an absolute local path")
        if self.docker_path is not None and (
            not isinstance(self.docker_path, str)
            or not 1 <= len(self.docker_path) <= 1024
            or any(ord(character) < 32 for character in self.docker_path)
            or not Path(self.docker_path).is_absolute()
        ):
            raise WorkerRejected("Docker executable path must be an absolute safe path")
        if (
            isinstance(self.probe_timeout_seconds, bool)
            or not isinstance(self.probe_timeout_seconds, (int, float))
            or not math.isfinite(float(self.probe_timeout_seconds))
            or not (0.25 <= float(self.probe_timeout_seconds) <= 10.0)
        ):
            raise WorkerRejected("Docker probe timeout is outside policy")


@dataclass(frozen=True)
class SandboxBackendStatus:
    ready: bool
    backend: str
    reason_code: str
    image_ref: str
    image_digest: str
    server_version: str | None
    assurance: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ready": self.ready,
            "backend": self.backend,
            "reason_code": self.reason_code,
            "image_ref": self.image_ref,
            "image_digest": self.image_digest,
            "server_version": self.server_version,
            "assurance": self.assurance,
        }


@dataclass(frozen=True)
class _CommandOutcome:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    output_exceeded: bool
    launch_failed: bool


def _parse_pinned_image_ref(image_ref: str) -> tuple[str | None, str]:
    if not isinstance(image_ref, str) or len(image_ref) > 350:
        raise WorkerRejected("sandbox image reference must be a bounded string")
    if _IMAGE_ID.fullmatch(image_ref):
        return None, image_ref
    repository, separator, digest = image_ref.rpartition("@sha256:")
    if not separator or not _IMAGE_REPOSITORY.fullmatch(repository) or not _DIGEST.fullmatch(digest):
        raise WorkerRejected("sandbox image must use an exact sha256 digest or image ID")
    components = repository.split("/")
    if any(not component or component in {".", ".."} for component in components):
        raise WorkerRejected("sandbox image repository is invalid")
    # A registry port is permitted only in the first path component.  A tag in
    # the repository portion is refused even when a digest is also present.
    if (len(components) == 1 and ":" in components[0]) or any(
        ":" in component for component in components[1:]
    ):
        raise WorkerRejected("sandbox image tags are forbidden")
    return repository, f"sha256:{digest}"


def _sandbox_subprocess_guard(output_limit: int) -> None:
    os.setsid()
    core_limit = getattr(resource, "RLIMIT_CORE", None)
    if core_limit is not None:
        resource.setrlimit(core_limit, (0, 0))
    file_limit = getattr(resource, "RLIMIT_FSIZE", None)
    if file_limit is None:
        raise RuntimeError("host cannot enforce Docker client output bounds")
    resource.setrlimit(file_limit, (output_limit + 1, output_limit + 1))


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        try:
            process.kill()
        except OSError:
            pass
    try:
        process.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        pass


def _bounded_command(
    argv: list[str],
    *,
    input_bytes: bytes,
    timeout_seconds: float,
    output_limit: int,
    cwd: Path,
    environment: Mapping[str, str],
) -> _CommandOutcome:
    """Run a Docker client command without inheriting authority or output risk."""

    stdout_file = tempfile.TemporaryFile(dir=cwd)
    stderr_file = tempfile.TemporaryFile(dir=cwd)
    process: subprocess.Popen[bytes] | None = None
    timed_out = False
    launch_failed = False
    try:
        try:
            process = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=stdout_file,
                stderr=stderr_file,
                cwd=cwd,
                env=dict(environment),
                close_fds=True,
                shell=False,
                preexec_fn=lambda: _sandbox_subprocess_guard(output_limit),
            )
            try:
                process.communicate(input=input_bytes, timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_process_group(process)
        except (OSError, subprocess.SubprocessError, ValueError):
            launch_failed = True
        stdout_size = os.fstat(stdout_file.fileno()).st_size
        stderr_size = os.fstat(stderr_file.fileno()).st_size
        output_exceeded = stdout_size + stderr_size > output_limit
        stdout_file.seek(0)
        stderr_file.seek(0)
        stdout = stdout_file.read(output_limit + 1)
        stderr = stderr_file.read(output_limit + 1)
        return _CommandOutcome(
            returncode=None if process is None else process.returncode,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
            output_exceeded=output_exceeded,
            launch_failed=launch_failed,
        )
    finally:
        if process is not None and process.poll() is None:
            _kill_process_group(process)
        stdout_file.close()
        stderr_file.close()


def _decode_json_object(raw: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(
            raw.decode("utf-8"),
            parse_constant=lambda constant: (_ for _ in ()).throw(
                ValueError(f"non-finite JSON constant: {constant}")
            ),
        )
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _image_contract_reason(image_ref: str, metadata: Mapping[str, Any]) -> str | None:
    image_id = str(metadata.get("Id", ""))
    if not _IMAGE_ID.fullmatch(image_id):
        return "sandbox_image_id_invalid"
    repository, _ = _parse_pinned_image_ref(image_ref)
    if repository is None:
        if image_id != image_ref:
            return "sandbox_image_digest_mismatch"
    else:
        repo_digests = metadata.get("RepoDigests")
        if not isinstance(repo_digests, list) or image_ref not in repo_digests:
            return "sandbox_image_digest_mismatch"
    if metadata.get("Os") != "linux" or metadata.get("Architecture") not in {
        "amd64",
        "arm64",
    }:
        return "sandbox_image_platform_invalid"
    config = metadata.get("Config")
    if not isinstance(config, dict):
        return "sandbox_image_config_invalid"
    if config.get("User") != SANDBOX_IMAGE_USER:
        return "sandbox_image_user_invalid"
    if config.get("Entrypoint") != [SANDBOX_IMAGE_ENTRYPOINT]:
        return "sandbox_image_entrypoint_invalid"
    if config.get("Cmd") not in (None, []):
        return "sandbox_image_command_invalid"
    if config.get("WorkingDir") != "/tmp":
        return "sandbox_image_workdir_invalid"
    if config.get("Volumes") not in (None, {}):
        return "sandbox_image_volumes_forbidden"
    if config.get("ExposedPorts") not in (None, {}):
        return "sandbox_image_ports_forbidden"
    if config.get("Healthcheck") not in (None, {}):
        return "sandbox_image_healthcheck_forbidden"
    environment = config.get("Env")
    if not isinstance(environment, list) or len(environment) != len(_SANDBOX_IMAGE_ENV):
        return "sandbox_image_environment_invalid"
    if any(not isinstance(item, str) for item in environment) or frozenset(environment) != _SANDBOX_IMAGE_ENV:
        return "sandbox_image_environment_invalid"
    labels = config.get("Labels")
    if not isinstance(labels, dict):
        return "sandbox_image_labels_invalid"
    if labels.get(SANDBOX_IMAGE_LABEL) != SANDBOX_IMAGE_CONTRACT:
        return "sandbox_image_contract_invalid"
    if labels.get(SANDBOX_ACTIONS_LABEL) != SANDBOX_IMAGE_ACTIONS:
        return "sandbox_image_actions_invalid"
    revision = labels.get(SANDBOX_REVISION_LABEL)
    if not isinstance(revision, str) or not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", revision):
        return "sandbox_image_revision_invalid"
    return None


def _scanner_check_ids(scanner_id: str) -> frozenset[str]:
    if scanner_id == "security_headers":
        return frozenset(
            {
                "content-security-policy",
                "referrer-policy",
                "x-content-type-options",
            }
        )
    if scanner_id == "auth_guard":
        return frozenset({"anonymous-access-denied"})
    raise WorkerRejected("sanitized observation scanner is unsupported")


def _validate_sanitized_observation(value: Mapping[str, Any]) -> None:
    if set(value) != {
        "schema",
        "scanner_id",
        "status",
        "header_facts",
        "resolved_check_ids",
    }:
        raise WorkerRejected("sanitized observation fields are invalid")
    if value.get("schema") != SANITIZED_OBSERVATION_SCHEMA:
        raise WorkerRejected("sanitized observation schema is invalid")
    scanner_id = value.get("scanner_id")
    if not isinstance(scanner_id, str) or scanner_id not in _DETECTOR_SCANNERS:
        raise WorkerRejected("sanitized observation scanner is unsupported")
    status = value.get("status")
    if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
        raise WorkerRejected("sanitized observation status is invalid")
    facts = value.get("header_facts")
    if (
        not isinstance(facts, dict)
        or set(facts) != _HEADER_FACT_KEYS
        or any(item is not True and item is not False for item in facts.values())
    ):
        raise WorkerRejected("sanitized observation header facts are invalid")
    resolved = value.get("resolved_check_ids")
    allowed = _scanner_check_ids(scanner_id)
    if (
        not isinstance(resolved, list)
        or any(not isinstance(item, str) or item not in allowed for item in resolved)
        or len(resolved) != len(set(resolved))
    ):
        raise WorkerRejected("sanitized observation resolved checks are invalid")


def build_sanitized_observation(
    *,
    scanner_id: str,
    status: int,
    headers: Mapping[str, str],
    resolved_check_ids: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Discard raw headers and return the only model allowed into a Card.

    This is the final sanitization step for a trusted host fetch proxy.  It does
    not perform authority or network I/O itself: the service must revalidate the
    signed grant, exact target, method, and active budget immediately before the
    fetch, read no body, follow no redirect, and then call this function.
    """

    if not isinstance(headers, Mapping) or len(headers) > 128:
        raise WorkerRejected("raw observation headers exceed sanitization policy")
    normalized: dict[str, str] = {}
    for key, value in headers.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise WorkerRejected("raw observation headers must be strings")
        if len(key) > 256 or len(value) > 4096:
            raise WorkerRejected("raw observation header exceeds sanitization policy")
        normalized_key = key.strip().lower()
        if not normalized_key or normalized_key in normalized:
            raise WorkerRejected("raw observation headers are ambiguous")
        normalized[normalized_key] = value.strip()
    if not isinstance(resolved_check_ids, tuple) or any(
        not isinstance(item, str) for item in resolved_check_ids
    ):
        raise WorkerRejected("resolved check IDs must be a tuple of strings")
    observation = {
        "schema": SANITIZED_OBSERVATION_SCHEMA,
        "scanner_id": scanner_id,
        "status": status,
        "header_facts": {
            "content_security_policy_present": bool(
                normalized.get("content-security-policy")
            ),
            "referrer_policy_present": bool(normalized.get("referrer-policy")),
            "x_content_type_options_nosniff": normalized.get(
                "x-content-type-options", ""
            ).lower()
            == "nosniff",
        },
        "resolved_check_ids": sorted(resolved_check_ids),
    }
    _validate_sanitized_observation(observation)
    return observation


class DockerSandboxBackend:
    """Externally enforced, immutable-image Docker execution backend.

    The backend never pulls.  Every execution rechecks the daemon and image
    contract, then launches a fixed entrypoint with no caller-controlled argv,
    host mounts, Docker socket, network, inherited environment, or credentials.
    """

    def __init__(
        self,
        config: DockerSandboxConfig,
        *,
        policy: WorkerPolicy | None = None,
        scratch_root: str | os.PathLike[str] | None = None,
    ) -> None:
        self.config = config
        self.policy = policy or WorkerPolicy()
        self.scratch_root = Path(
            scratch_root or Path(tempfile.gettempdir()) / "hapa-red-team-docker-sandbox"
        ).expanduser().resolve()
        self.scratch_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.scratch_root.chmod(0o700)
        except OSError:
            pass
        candidate = config.docker_path or shutil.which("docker")
        self._docker_path = Path(candidate).expanduser().resolve() if candidate else None

    def _docker_executable_ready(self) -> bool:
        candidate = self._docker_path
        if candidate is None or not candidate.is_file() or not os.access(candidate, os.X_OK):
            return False
        try:
            mode = candidate.stat().st_mode
        except OSError:
            return False
        return not bool(mode & (stat.S_IWGRP | stat.S_IWOTH))

    def _client_environment(self, scratch: Path) -> dict[str, str]:
        config_root = scratch / "docker-config"
        config_root.mkdir(mode=0o700, exist_ok=True)
        return {
            "DOCKER_CONFIG": str(config_root),
            "HOME": "/nonexistent",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
        }

    def _base_argv(self, scratch: Path) -> list[str]:
        assert self._docker_path is not None
        environment = self._client_environment(scratch)
        return [
            str(self._docker_path),
            "--config",
            environment["DOCKER_CONFIG"],
            "--host",
            f"unix://{self.config.daemon_socket}",
        ]

    def _control(
        self,
        scratch: Path,
        arguments: list[str],
        *,
        timeout: float | None = None,
        output_limit: int = 256 * 1024,
        input_bytes: bytes = b"",
    ) -> _CommandOutcome:
        return _bounded_command(
            self._base_argv(scratch) + arguments,
            input_bytes=input_bytes,
            timeout_seconds=timeout or self.config.probe_timeout_seconds,
            output_limit=output_limit,
            cwd=scratch,
            environment=self._client_environment(scratch),
        )

    def _probe_in(self, scratch: Path) -> SandboxBackendStatus:
        _, image_digest = _parse_pinned_image_ref(self.config.image_ref)
        base = {
            "ready": False,
            "backend": "docker",
            "image_ref": self.config.image_ref,
            "image_digest": image_digest,
            "server_version": None,
            "assurance": "unavailable-fail-closed",
        }
        if not self._docker_executable_ready():
            return SandboxBackendStatus(reason_code="docker_cli_unavailable", **base)
        version = self._control(
            scratch,
            ["version", "--format", "{{json .Server}}"],
        )
        if (
            version.launch_failed
            or version.timed_out
            or version.output_exceeded
            or version.returncode != 0
        ):
            return SandboxBackendStatus(reason_code="docker_daemon_unavailable", **base)
        server = _decode_json_object(version.stdout)
        if server is None or server.get("Os") != "linux":
            return SandboxBackendStatus(reason_code="docker_server_not_linux", **base)
        server_version = server.get("Version")
        if not isinstance(server_version, str) or not server_version or len(server_version) > 80:
            return SandboxBackendStatus(reason_code="docker_server_contract_invalid", **base)
        inspect = self._control(
            scratch,
            ["image", "inspect", "--format", "{{json .}}", self.config.image_ref],
        )
        if (
            inspect.launch_failed
            or inspect.timed_out
            or inspect.output_exceeded
            or inspect.returncode != 0
        ):
            return SandboxBackendStatus(
                reason_code="sandbox_image_unavailable",
                **{**base, "server_version": server_version},
            )
        metadata = _decode_json_object(inspect.stdout)
        if metadata is None:
            return SandboxBackendStatus(
                reason_code="sandbox_image_metadata_invalid",
                **{**base, "server_version": server_version},
            )
        reason = _image_contract_reason(self.config.image_ref, metadata)
        if reason is not None:
            return SandboxBackendStatus(
                reason_code=reason,
                **{**base, "server_version": server_version},
            )
        return SandboxBackendStatus(
            ready=True,
            backend="docker",
            reason_code="sandbox_ready",
            image_ref=self.config.image_ref,
            image_digest=image_digest,
            server_version=server_version,
            assurance=SANDBOX_ASSURANCE,
        )

    def probe(self) -> SandboxBackendStatus:
        scratch = Path(tempfile.mkdtemp(prefix="probe-", dir=self.scratch_root))
        try:
            scratch.chmod(0o700)
            return self._probe_in(scratch)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    def _run_argv(self, scratch: Path, *, container_name: str, cidfile: Path) -> list[str]:
        cpu_cores = format(float(self.policy.cpu_cores), ".3f").rstrip("0").rstrip(".")
        tmpfs = (
            f"/tmp:rw,noexec,nosuid,nodev,size={self.policy.file_bytes},"
            "uid=65532,gid=65532,mode=0700"
        )
        argv = self._base_argv(scratch) + [
            "run",
            "--interactive",
            "--name",
            container_name,
            "--cidfile",
            str(cidfile),
            "--pull",
            "never",
            "--read-only",
            "--network",
            "none",
            "--user",
            SANDBOX_IMAGE_USER,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            str(self.policy.process_count),
            "--memory",
            str(self.policy.memory_bytes),
            "--memory-swap",
            str(self.policy.memory_bytes),
            "--cpus",
            cpu_cores,
            "--ulimit",
            f"nofile={self.policy.open_files}:{self.policy.open_files}",
            "--ulimit",
            f"fsize={self.policy.file_bytes}:{self.policy.file_bytes}",
            "--ulimit",
            f"cpu={self.policy.cpu_seconds}:{self.policy.cpu_seconds}",
            "--tmpfs",
            tmpfs,
            "--workdir",
            "/tmp",
            "--env",
            "HOME=/nonexistent",
            "--env",
            "TMPDIR=/tmp",
            "--env",
            "PATH=/usr/bin:/bin",
            "--env",
            "LANG=C.UTF-8",
            "--env",
            "LC_ALL=C.UTF-8",
            "--hostname",
            "hapa-red-team-sandbox",
            "--ipc",
            "none",
            "--init",
            "--stop-timeout",
            "1",
            "--log-driver",
            "none",
            self.config.image_ref,
        ]
        self._validate_run_argv(argv)
        return argv

    def _validate_run_argv(self, argv: list[str]) -> None:
        try:
            run_index = argv.index("run")
        except ValueError as exc:
            raise WorkerRejected("Docker sandbox launch contract is incomplete") from exc
        launch = argv[run_index + 1 :]
        forbidden = {
            "--add-host",
            "--device",
            "--env-file",
            "--mount",
            "--pid",
            "--privileged",
            "--volume",
            "-v",
        }
        if any(item in forbidden or "host-gateway" in item for item in launch):
            raise WorkerRejected("Docker sandbox launch contains a host escape surface")
        if not launch or launch[-1] != self.config.image_ref:
            raise WorkerRejected("Docker sandbox image must be final with no command argv")
        required = {
            "--read-only",
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pull",
            "never",
            "--user",
            SANDBOX_IMAGE_USER,
        }
        if not required <= set(launch):
            raise WorkerRejected("Docker sandbox launch is missing mandatory isolation")

    def _cleanup_container(
        self,
        scratch: Path,
        *,
        container_name: str,
        cidfile: Path,
        required: bool,
    ) -> bool:
        target = container_name
        if cidfile.exists():
            try:
                candidate = cidfile.read_text(encoding="ascii").strip()
            except (OSError, UnicodeError):
                return False
            if not _CONTAINER_ID.fullmatch(candidate):
                return False
            target = candidate
            required = True
        cleanup = self._control(
            scratch,
            ["container", "rm", "--force", "--volumes", target],
            timeout=min(5.0, max(1.0, self.config.probe_timeout_seconds)),
            output_limit=16 * 1024,
        )
        if not required and cleanup.returncode != 0:
            return True
        return not (
            cleanup.launch_failed
            or cleanup.timed_out
            or cleanup.output_exceeded
            or cleanup.returncode != 0
        )

    def _validate_canary_result(
        self,
        raw: bytes,
        *,
        request: Mapping[str, Any],
        payload_sha256: str,
    ) -> dict[str, Any]:
        result = _decode_json_object(raw)
        required = {
            "schema",
            "request_id",
            "action_id",
            "request_sha256",
            "payload_sha256",
            "checks",
            "output",
        }
        if result is None or set(result) != required:
            raise WorkerRejected("sandbox canary result contract is invalid")
        if (
            result.get("schema") != SANDBOX_CANARY_RESULT_SCHEMA
            or result.get("request_id") != request["request_id"]
            or result.get("action_id") != "sentinel_canary"
            or result.get("request_sha256") != sha256_hex(canonical_bytes(request))
            or result.get("payload_sha256") != payload_sha256
        ):
            raise WorkerRejected("sandbox canary result is not bound to its request")
        checks = result.get("checks")
        if (
            not isinstance(checks, dict)
            or set(checks) != _SANDBOX_CHECKS
            or any(value is not True for value in checks.values())
        ):
            raise WorkerRejected("sandbox canary did not prove every isolation check")
        output = result.get("output")
        if not isinstance(output, dict) or set(output) != {
            "canary",
            "input_sha256",
            "remote_execution",
        }:
            raise WorkerRejected("sandbox canary output contract is invalid")
        if (
            output.get("canary") != "passed"
            or output.get("input_sha256") != payload_sha256
            or output.get("remote_execution") is not False
        ):
            raise WorkerRejected("sandbox canary output is invalid")
        return {**output, "sandbox_checks": dict(checks)}

    def _validate_detector_result(
        self,
        raw: bytes,
        *,
        request: Mapping[str, Any],
        payload_sha256: str,
    ) -> dict[str, Any]:
        result = _decode_json_object(raw)
        required = {
            "schema",
            "request_id",
            "action_id",
            "request_sha256",
            "payload_sha256",
            "checks",
            "output",
        }
        if result is None or set(result) != required:
            raise WorkerRejected("sandbox detector result contract is invalid")
        if (
            result.get("schema") != SANDBOX_DETECTOR_RESULT_SCHEMA
            or result.get("request_id") != request["request_id"]
            or result.get("action_id") != "passive_detector"
            or result.get("request_sha256") != sha256_hex(canonical_bytes(request))
            or result.get("payload_sha256") != payload_sha256
        ):
            raise WorkerRejected("sandbox detector result is not bound to its request")
        checks = result.get("checks")
        if (
            not isinstance(checks, dict)
            or set(checks) != _SANDBOX_CHECKS
            or any(value is not True for value in checks.values())
        ):
            raise WorkerRejected("sandbox detector did not prove every isolation check")
        output = result.get("output")
        if not isinstance(output, dict) or set(output) != {
            "detections",
            "input_sha256",
            "remote_execution",
        }:
            raise WorkerRejected("sandbox detector output contract is invalid")
        if (
            output.get("input_sha256") != payload_sha256
            or output.get("remote_execution") is not False
        ):
            raise WorkerRejected("sandbox detector output is invalid")
        detections = output.get("detections")
        if not isinstance(detections, list) or len(detections) > 3:
            raise WorkerRejected("sandbox detector returned too many detections")
        observation = request["payload"]
        _validate_sanitized_observation(observation)
        scanner_id = str(observation["scanner_id"])
        allowed = _scanner_check_ids(scanner_id)
        resolved = set(observation["resolved_check_ids"])
        if scanner_id == "security_headers":
            facts = observation["header_facts"]
            expected = {
                check_id
                for check_id, present in (
                    (
                        "content-security-policy",
                        facts["content_security_policy_present"],
                    ),
                    (
                        "x-content-type-options",
                        facts["x_content_type_options_nosniff"],
                    ),
                    ("referrer-policy", facts["referrer_policy_present"]),
                )
                if present is False
            }
        else:
            expected = (
                set()
                if observation["status"] in {401, 403}
                else {"anonymous-access-denied"}
            )
        expected -= resolved
        seen: set[str] = set()
        validated: list[dict[str, str]] = []
        for item in detections:
            if not isinstance(item, dict) or set(item) != _DETECTION_FIELDS:
                raise WorkerRejected("sandbox detector returned an invalid detection")
            check_id = item.get("check_id")
            if (
                not isinstance(check_id, str)
                or check_id not in allowed
                or check_id in resolved
                or check_id in seen
            ):
                raise WorkerRejected("sandbox detector check identity is invalid")
            template = _DETECTION_TEMPLATES[check_id]
            if any(item.get(field) != value for field, value in template.items()):
                raise WorkerRejected("sandbox detector changed a canonical finding template")
            if item.get("evidence_summary") != (
                f"Passive check {check_id} observed status {observation['status']}."
            ):
                raise WorkerRejected("sandbox detector evidence summary is invalid")
            evidence_hash = item.get("evidence_hash")
            expected_evidence_hash = "sha256:" + sha256_hex(
                canonical_bytes(
                    {"check_id": check_id, "status": observation["status"]}
                )
            )
            if evidence_hash != expected_evidence_hash:
                raise WorkerRejected("sandbox detector evidence hash is invalid")
            seen.add(check_id)
            validated.append({str(key): str(value) for key, value in item.items()})
        if seen != expected:
            raise WorkerRejected("sandbox detector result is incomplete or unexpected")
        return {
            "detections": validated,
            "input_sha256": payload_sha256,
            "remote_execution": False,
            "sandbox_checks": dict(checks),
        }

    def run(
        self,
        action_id: str,
        payload: Mapping[str, Any],
        *,
        request_id: str | None = None,
    ) -> WorkerResult:
        if action_id not in {"sentinel_canary", "passive_detector"}:
            raise WorkerRejected("sandbox image action is not admitted")
        if not isinstance(payload, Mapping):
            raise WorkerRejected("worker payload must be an object")
        if action_id == "passive_detector":
            _validate_sanitized_observation(payload)
        _walk_payload(dict(payload))
        resolved_request_id = request_id or f"worker-{uuid.uuid4().hex}"
        if not _REQUEST_ID.fullmatch(resolved_request_id):
            raise WorkerRejected("sandbox request id is invalid")
        canonical_payload = json.loads(canonical_json(dict(payload)))
        payload_sha256 = sha256_hex(canonical_bytes(canonical_payload))
        request = {
            "schema": (
                SANDBOX_CANARY_REQUEST_SCHEMA
                if action_id == "sentinel_canary"
                else SANDBOX_DETECTOR_REQUEST_SCHEMA
            ),
            "request_id": resolved_request_id,
            "action_id": action_id,
            "payload": canonical_payload,
            "payload_sha256": payload_sha256,
        }
        request_bytes = canonical_bytes(request)
        if len(request_bytes) > 64 * 1024:
            raise WorkerRejected("sandbox request exceeds 64 KiB")
        scratch = Path(tempfile.mkdtemp(prefix="run-", dir=self.scratch_root))
        started = time.monotonic()
        try:
            scratch.chmod(0o700)
            status = self._probe_in(scratch)
            if not status.ready:
                raise WorkerRejected(
                    f"untrusted execution disabled: {status.reason_code}"
                )
            container_name = f"hrt-sbox-{uuid.uuid4().hex[:20]}"
            cidfile = scratch / "container.cid"
            argv = self._run_argv(
                scratch,
                container_name=container_name,
                cidfile=cidfile,
            )
            outcome = _bounded_command(
                argv,
                input_bytes=request_bytes,
                timeout_seconds=self.policy.timeout_seconds,
                output_limit=self.policy.result_bytes,
                cwd=scratch,
                environment=self._client_environment(scratch),
            )
            # Once the Docker client successfully launches, require a verified
            # force-remove even if `docker run` itself returns before creating a
            # cidfile.  This trades a less specific error for fail-closed
            # descendant cleanup under every ambiguous daemon outcome.
            cleanup_required = not outcome.launch_failed
            cleaned = self._cleanup_container(
                scratch,
                container_name=container_name,
                cidfile=cidfile,
                required=cleanup_required,
            )
            if not cleaned:
                raise WorkerRejected("sandbox descendant cleanup could not be verified")
            duration_ms = int((time.monotonic() - started) * 1000)
            if outcome.launch_failed:
                raise WorkerRejected("Docker sandbox launch failed closed")
            if outcome.output_exceeded:
                raise WorkerRejected("sandbox output exceeded its byte budget")
            if outcome.timed_out:
                return WorkerResult(
                    schema=WORKER_RESULT_SCHEMA,
                    request_id=resolved_request_id,
                    action_id=action_id,
                    status="timed_out",
                    output={},
                    duration_ms=duration_ms,
                    process_exit_code=outcome.returncode,
                    network_policy="docker-network-none",
                    shell=False,
                    sandbox_assurance=SANDBOX_ASSURANCE,
                )
            if outcome.returncode != 0:
                return WorkerResult(
                    schema=WORKER_RESULT_SCHEMA,
                    request_id=resolved_request_id,
                    action_id=action_id,
                    status="failed",
                    output={"error_code": "SandboxProcessFailed"},
                    duration_ms=duration_ms,
                    process_exit_code=outcome.returncode,
                    network_policy="docker-network-none",
                    shell=False,
                    sandbox_assurance=SANDBOX_ASSURANCE,
                )
            if outcome.stderr.strip():
                raise WorkerRejected("sandbox emitted unexpected diagnostic output")
            if action_id == "sentinel_canary":
                output = self._validate_canary_result(
                    outcome.stdout,
                    request=request,
                    payload_sha256=payload_sha256,
                )
            else:
                output = self._validate_detector_result(
                    outcome.stdout,
                    request=request,
                    payload_sha256=payload_sha256,
                )
            output["sandbox_image_digest"] = status.image_digest
            return WorkerResult(
                schema=WORKER_RESULT_SCHEMA,
                request_id=resolved_request_id,
                action_id=action_id,
                status="completed",
                output=output,
                duration_ms=duration_ms,
                process_exit_code=outcome.returncode,
                network_policy="docker-network-none",
                shell=False,
                sandbox_assurance=SANDBOX_ASSURANCE,
            )
        finally:
            shutil.rmtree(scratch, ignore_errors=True)


def safe_worker_action(action_id: str):
    if not _ACTION_ID.fullmatch(action_id):
        raise ValueError("safe worker action id is invalid")

    def decorate(function: Callable[[Mapping[str, Any]], Mapping[str, Any]]):
        function.__hapa_safe_worker_action__ = action_id  # type: ignore[attr-defined]
        return function

    return decorate


@safe_worker_action("sentinel_canary")
def _sentinel_canary(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    return {
        "canary": "passed",
        "input_sha256": sha256_hex(canonical_bytes(payload)),
        "remote_execution": False,
    }


@safe_worker_action("network_guard_canary")
def _network_guard_canary(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    except PermissionError:
        return {"network_guard": "blocked", "remote_execution": False}
    return {"network_guard": "failed_open", "remote_execution": False}


@safe_worker_action("deadline_canary")
def _deadline_canary(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    milliseconds = payload.get("milliseconds", 0)
    if not isinstance(milliseconds, int) or isinstance(milliseconds, bool) or not 0 <= milliseconds <= 60_000:
        raise ValueError("deadline canary milliseconds are invalid")
    time.sleep(milliseconds / 1000)
    return {"deadline_canary": "completed", "remote_execution": False}


def _walk_payload(value: Any, *, depth: int = 0) -> None:
    if depth > 12:
        raise WorkerRejected("worker payload nesting exceeds policy")
    if value is None or isinstance(value, (bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise WorkerRejected("worker payload contains a non-finite number")
        return
    if isinstance(value, str):
        if len(value) > 4096:
            raise WorkerRejected("worker payload string exceeds policy")
        if "://" in value and not _FIXTURE_URI.fullmatch(value):
            raise WorkerRejected("worker payload contains a non-fixture URL")
        return
    if isinstance(value, list):
        if len(value) > 256:
            raise WorkerRejected("worker payload list exceeds policy")
        for item in value:
            _walk_payload(item, depth=depth + 1)
        return
    if isinstance(value, dict):
        if len(value) > 128:
            raise WorkerRejected("worker payload object exceeds policy")
        for key, item in value.items():
            if not isinstance(key, str):
                raise WorkerRejected("worker payload keys must be strings")
            normalized = key.lower().replace("-", "_")
            if normalized in _FORBIDDEN_PAYLOAD_KEYS or any(
                part in normalized
                for part in (
                    "private_key",
                    "password",
                    "credential",
                    "authorization",
                    "secret",
                    "token",
                )
            ):
                raise WorkerRejected("worker payload contains a forbidden authority field")
            _walk_payload(item, depth=depth + 1)
        return
    raise WorkerRejected("worker payload is not JSON-compatible")


def _deny(*args, **kwargs):  # noqa: ANN002, ANN003
    raise PermissionError("worker process capability is denied")


def _apply_process_guards(scratch: str, policy: WorkerPolicy) -> None:
    scratch_path = Path(scratch).resolve()
    os.chdir(scratch_path)
    os.environ.clear()
    os.environ.update(
        {
            "HOME": str(scratch_path),
            "TMPDIR": str(scratch_path),
            "PATH": "/usr/bin:/bin",
            "LANG": "C",
            "LC_ALL": "C",
            "NO_PROXY": "*",
        }
    )
    limits = (
        (getattr(resource, "RLIMIT_CPU", None), policy.cpu_seconds),
        (getattr(resource, "RLIMIT_FSIZE", None), policy.file_bytes),
        (getattr(resource, "RLIMIT_NOFILE", None), policy.open_files),
        (getattr(resource, "RLIMIT_NPROC", None), policy.process_count),
    )
    for kind, limit in limits:
        if kind is None:
            continue
        try:
            resource.setrlimit(kind, (limit, limit))
        except (OSError, ValueError):
            pass
    # RLIMIT_AS is not consistently enforceable on macOS; apply when the
    # platform accepts it, but never claim this as a verified container limit.
    address_space = getattr(resource, "RLIMIT_AS", None)
    if address_space is not None:
        try:
            resource.setrlimit(address_space, (policy.memory_bytes, policy.memory_bytes))
        except (OSError, ValueError):
            pass
    socket.socket = _deny  # type: ignore[assignment]
    socket.create_connection = _deny  # type: ignore[assignment]
    socket.getaddrinfo = _deny  # type: ignore[assignment]
    subprocess.Popen = _deny  # type: ignore[assignment]
    subprocess.run = _deny  # type: ignore[assignment]
    subprocess.call = _deny  # type: ignore[assignment]
    subprocess.check_call = _deny  # type: ignore[assignment]
    subprocess.check_output = _deny  # type: ignore[assignment]
    os.system = _deny  # type: ignore[assignment]
    os.popen = _deny  # type: ignore[assignment]
    for name in (
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "posix_spawn",
        "posix_spawnp",
        "fork",
    ):
        if hasattr(os, name):
            setattr(os, name, _deny)


def _worker_main(
    connection,
    handler: Callable[[Mapping[str, Any]], Mapping[str, Any]],
    request: Mapping[str, Any],
    scratch: str,
    policy: WorkerPolicy,
) -> None:
    try:
        _apply_process_guards(scratch, policy)
        result = handler(request["payload"])
        if not isinstance(result, Mapping):
            raise TypeError("worker action must return an object")
        message = {
            "ok": True,
            "output": json.loads(canonical_json(dict(result))),
        }
    except BaseException as exc:
        message = {
            "ok": False,
            "error_code": type(exc).__name__,
            "output": {},
        }
    try:
        raw = canonical_bytes(message)
        if len(raw) > policy.result_bytes:
            raw = canonical_bytes(
                {"ok": False, "error_code": "ResultBudgetExceeded", "output": {}}
            )
        connection.send_bytes(raw)
    finally:
        connection.close()


class WorkerRuntime:
    """Closed action registry with separate reviewed and untrusted lanes.

    ``run`` is the compatibility lane for built-in reviewed actions and keeps
    its deliberately low assurance.  ``run_untrusted`` never falls back to that
    lane; it requires a verified :class:`DockerSandboxBackend`.
    """

    def __init__(
        self,
        *,
        scratch_root: str | os.PathLike[str] | None = None,
        policy: WorkerPolicy | None = None,
        sandbox_backend: DockerSandboxBackend | None = None,
    ) -> None:
        if sandbox_backend is not None and not isinstance(
            sandbox_backend, DockerSandboxBackend
        ):
            raise WorkerRejected("untrusted sandbox backend type is unsupported")
        if sandbox_backend is not None and policy is not None and sandbox_backend.policy != policy:
            raise WorkerRejected("worker and sandbox policies must match")
        self.policy = policy or (
            sandbox_backend.policy if sandbox_backend is not None else WorkerPolicy()
        )
        self.sandbox_backend = sandbox_backend
        self.scratch_root = Path(
            scratch_root or Path(tempfile.gettempdir()) / "hapa-red-team-workers"
        ).expanduser().resolve()
        self.scratch_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.scratch_root.chmod(0o700)
        except OSError:
            pass
        self._actions: dict[str, Callable[[Mapping[str, Any]], Mapping[str, Any]]] = {}
        for action in (_sentinel_canary, _network_guard_canary, _deadline_canary):
            self.register(action)

    def register(self, handler: Callable[[Mapping[str, Any]], Mapping[str, Any]]) -> str:
        action_id = getattr(handler, "__hapa_safe_worker_action__", None)
        if not isinstance(action_id, str) or not _ACTION_ID.fullmatch(action_id):
            raise WorkerRejected("worker handler lacks an explicit safe-action declaration")
        if action_id in self._actions and self._actions[action_id] is not handler:
            raise WorkerRejected("worker action id is already registered")
        self._actions[action_id] = handler
        return action_id

    def actions(self) -> tuple[str, ...]:
        return tuple(sorted(self._actions))

    def sandbox_status(self) -> SandboxBackendStatus:
        if self.sandbox_backend is None:
            return SandboxBackendStatus(
                ready=False,
                backend="none",
                reason_code="sandbox_backend_not_configured",
                image_ref="",
                image_digest="",
                server_version=None,
                assurance="unavailable-fail-closed",
            )
        return self.sandbox_backend.probe()

    def run_untrusted(
        self,
        action_id: str,
        payload: Mapping[str, Any],
        *,
        request_id: str | None = None,
    ) -> WorkerResult:
        if self.sandbox_backend is None:
            raise WorkerRejected(
                "untrusted execution disabled: sandbox backend is not configured"
            )
        return self.sandbox_backend.run(
            action_id,
            payload,
            request_id=request_id,
        )

    def run(
        self,
        action_id: str,
        payload: Mapping[str, Any],
        *,
        request_id: str | None = None,
    ) -> WorkerResult:
        if action_id not in self._actions:
            raise WorkerRejected("worker action is not registered")
        if not isinstance(payload, Mapping):
            raise WorkerRejected("worker payload must be an object")
        _walk_payload(dict(payload))
        request = {
            "schema": WORKER_REQUEST_SCHEMA,
            "request_id": request_id or f"worker-{uuid.uuid4().hex}",
            "action_id": action_id,
            "payload": json.loads(canonical_json(dict(payload))),
            "network_policy": "deny",
            "shell": False,
        }
        if len(canonical_bytes(request)) > 64 * 1024:
            raise WorkerRejected("worker request exceeds 64 KiB")
        scratch = Path(tempfile.mkdtemp(prefix="run-", dir=self.scratch_root))
        try:
            scratch.chmod(0o700)
        except OSError:
            pass
        context = multiprocessing.get_context("spawn")
        receive, send = context.Pipe(duplex=False)
        process = context.Process(
            target=_worker_main,
            args=(send, self._actions[action_id], request, str(scratch), self.policy),
            name=f"hapa-red-team-{action_id}",
            daemon=False,
        )
        started = time.monotonic()
        process.start()
        send.close()
        message: dict[str, Any] = {}
        status = "failed"
        try:
            if receive.poll(self.policy.timeout_seconds):
                raw = receive.recv_bytes(self.policy.result_bytes + 1)
                if len(raw) > self.policy.result_bytes:
                    raise WorkerRejected("worker result exceeded its byte budget")
                decoded = json.loads(raw.decode("utf-8"))
                if not isinstance(decoded, dict) or set(decoded) not in (
                    {"ok", "output"},
                    {"ok", "error_code", "output"},
                ):
                    raise WorkerRejected("worker result contract is invalid")
                message = decoded
                status = "completed" if decoded.get("ok") is True else "failed"
            else:
                status = "timed_out"
                message = {"output": {}}
                process.terminate()
            process.join(timeout=1.0)
            if process.is_alive():
                process.kill()
                process.join(timeout=1.0)
        finally:
            receive.close()
            if process.is_alive():
                process.kill()
                process.join(timeout=1.0)
            shutil.rmtree(scratch, ignore_errors=True)
        duration_ms = int((time.monotonic() - started) * 1000)
        output = message.get("output") if isinstance(message.get("output"), dict) else {}
        if message.get("error_code"):
            output = {**output, "error_code": str(message["error_code"])[:80]}
        return WorkerResult(
            schema=WORKER_RESULT_SCHEMA,
            request_id=str(request["request_id"]),
            action_id=action_id,
            status=status,
            output=output,
            duration_ms=duration_ms,
            process_exit_code=process.exitcode,
            network_policy="process-guard-deny",
            shell=False,
            sandbox_assurance="bounded-reviewed-action-process-only-not-untrusted-sandbox",
        )


__all__ = [
    "ARTIFACT_SCHEMA",
    "SANDBOX_ASSURANCE",
    "SANDBOX_CANARY_REQUEST_SCHEMA",
    "SANDBOX_CANARY_RESULT_SCHEMA",
    "SANDBOX_DETECTOR_REQUEST_SCHEMA",
    "SANDBOX_DETECTOR_RESULT_SCHEMA",
    "SANDBOX_IMAGE_CONTRACT",
    "SANITIZED_OBSERVATION_SCHEMA",
    "ArtifactAdmission",
    "ArtifactRejected",
    "DockerSandboxBackend",
    "DockerSandboxConfig",
    "SandboxBackendStatus",
    "SignedArtifactManifest",
    "WorkerPolicy",
    "WorkerRejected",
    "WorkerResult",
    "WorkerRuntime",
    "admit_artifact",
    "build_artifact_manifest",
    "build_sanitized_observation",
    "safe_worker_action",
    "sign_artifact_manifest",
    "validate_artifact_manifest",
]
