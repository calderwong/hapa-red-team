"""Application service shared by the Hapa Red Team UI, API, and CLI."""

from __future__ import annotations

import os
import re
import json
import math
import hashlib
import base64
import socket
import sqlite3
import stat
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urljoin, urlsplit

from .constants import (
    ATTACK_CARDS,
    AVATARS,
    DEFAULT_PORT,
    DOC_ALLOWLIST,
    NODE_ID,
    SCHEMA_VERSION,
    SEVERITY_REWARD_MINOR,
    SEVERITY_XP,
    TRAINING_SCOPE,
    TRAINING_TARGET,
)
from .locking import StateRootWorkflowLock, lifecycle_locked
from .learning import ExperienceLedger, MemoryTrustCenter, RewardTrustCenter
from .observability import (
    AlertStore,
    LayeredHealth,
    SLOEngine,
    ServiceTelemetry,
    TraceRecorder,
    telemetry_capabilities,
)
from .operations import (
    CancelledJobError,
    CandidateInventory,
    CoveragePlanner,
    DurableJobQueue,
    PermanentJobError,
    SentinelSupervisor,
    WatchPlanStore,
)
from .policy import (
    PolicyDenied,
    RunBudget,
    authorize,
    scope_integrity_hash,
    target_origin,
    validate_target,
)
from .identity import (
    AuthenticationError,
    AuthorizationError,
    IdentityError,
    LocalHMACSigner,
    Principal,
    SignatureEnvelope,
    TrustRegistry,
    canonical_bytes,
    permissions_for,
    sha256_hex,
)
from .security import (
    BudgetRequest,
    CampaignBudgetStore,
    SignedControlAction,
    SignedScopeGrant,
    SignedWatchDelegation,
    SecurityStateError,
    sign_control_action,
    verify_control_action,
    verify_signed_scope_grant,
    verify_watch_delegation,
)
from .scanners import ScanCancelled, ScanOperationalError, scan
from .storage import EventStore
from .util import content_hash, public_copy, sanitize_text, utc_now
from .watch_service import (
    persistent_watch_owner_matches,
    verified_persistent_watch_runtime,
    watch_service_projection,
)

_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{1,127}$")
_MODE_ALIASES = {
    "observe": "observation",
    "observation": "observation",
    "simulate": "simulation",
    "simulation": "simulation",
    "validate": "validation",
    "validation": "validation",
}
_MODE_SHORT = {"observation": "observe", "simulation": "simulate", "validation": "validate"}


def default_state_root() -> Path:
    configured = os.environ.get("HAPA_RED_TEAM_STATE_ROOT")
    if configured:
        return Path(configured).expanduser()
    return Path.home() / "Library" / "Application Support" / "HapaRedTeam"


class NotFound(KeyError):
    pass


class Conflict(ValueError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class RedTeamService:
    def __init__(
        self,
        state_root: str | os.PathLike[str] | None = None,
        *,
        app_root: str | os.PathLike[str] | None = None,
        trust_registry: TrustRegistry | None = None,
        allow_legacy_loopback_scopes: bool = False,
        allow_training_actor_compatibility: bool = False,
    ):
        self.state_root = Path(state_root or default_state_root()).expanduser().resolve()
        self.app_root = Path(app_root or Path(__file__).resolve().parents[1]).resolve()
        self.store = EventStore(self.state_root)
        self.experience_ledger = ExperienceLedger(self.store)
        self.memory_trust = MemoryTrustCenter(self.store)
        self.reward_trust = RewardTrustCenter(self.store)
        # Trusted public verifiers are injected by the native Hapa Keys/Crypto
        # owner boundary. Red Team never creates or persists issuer private
        # material. An empty registry leaves signed execution unavailable.
        self.trust_registry = trust_registry or TrustRegistry()
        self.allow_legacy_loopback_scopes = bool(allow_legacy_loopback_scopes)
        # This switch is a deliberately explicit test/demo lane. It creates one
        # narrowly scoped local workload principal for durable Training Watch
        # jobs, but never claims native-owner assurance and is rejected for
        # every target except the built-in deterministic Training Range.
        self.allow_training_actor_compatibility = bool(
            allow_training_actor_compatibility
        )
        self._training_watch_signer: LocalHMACSigner | None = None
        if self.allow_training_actor_compatibility:
            self._training_watch_signer = self._load_training_watch_signer()
        self.campaign_budgets = CampaignBudgetStore(
            self.state_root / "campaign-authority.sqlite3",
            registry=self.trust_registry,
        )
        self.reconcile_authority_events()
        # Sentinel Mesh projections share the canonical event database. Material
        # transitions append receipts in the same SQLite transaction; these
        # mutable tables are never promoted above the append-only event chain.
        self.jobs = DurableJobQueue(self.store)
        self.watch_plans = WatchPlanStore(self.store)
        self.supervisor = SentinelSupervisor(
            self.store,
            self.jobs,
            self.watch_plans,
            owner_id=f"service-{os.getpid()}-{uuid.uuid4().hex[:8]}",
            prevention_check=self.is_killed,
        )
        self.candidate_inventory = CandidateInventory(self.store)
        self.coverage_planner = CoveragePlanner(self.store)
        self.layered_health = LayeredHealth(self.store)
        self.alert_store = AlertStore(self.store)
        self.slo_engine = SLOEngine(self.store)
        self.trace_recorder = TraceRecorder(self.store)
        self.service_telemetry = ServiceTelemetry(
            self.store,
            queue=self.jobs,
            health=self.layered_health,
            alerts=self.alert_store,
        )
        self._lifecycle_lock = StateRootWorkflowLock(self.state_root)
        self._active_runs: set[str] = set()
        self._active_runs_lock = threading.Lock()

    @staticmethod
    def _check_id(value: object, label: str = "id") -> str:
        value = str(value)
        if not _ID.fullmatch(value):
            raise ValueError(f"{label} must be a lowercase stable identifier")
        return value

    @staticmethod
    def _deterministic_event_id(prefix: str, idempotency_key: str) -> str:
        digest = content_hash(idempotency_key).split(":", 1)[1]
        return f"evt-{prefix}-{digest}"

    def _registered(self, event_type: str) -> list[dict[str, Any]]:
        return [event["payload"] for event in self.store.iter_events(event_type=event_type)]

    @staticmethod
    def _latest_by_id(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        latest: dict[str, dict[str, Any]] = {}
        for item in items:
            if "id" in item:
                latest[item["id"]] = item
        return list(latest.values())

    @staticmethod
    def _one(items: list[dict[str, Any]], identity: str, label: str) -> dict[str, Any]:
        for item in items:
            if item.get("id") == identity:
                return item
        raise NotFound(f"{label} not found: {identity}")

    def _require_avatar_role(self, avatar_id: str, role: str) -> dict[str, Any]:
        avatar = self._one(self.avatars(), avatar_id, "avatar")
        if avatar.get("role") != role:
            raise PolicyDenied(f"Avatar role {role} is required for this action")
        return avatar

    def _load_training_watch_signer(self) -> LocalHMACSigner:
        """Load the explicit local-only Watch workload identity with mode 0600."""

        path = self.state_root / "training-watch-workload.key"
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        if path.exists():
            if path.is_symlink():
                raise SecurityStateError("Training Watch workload key may not be a symlink")
            descriptor = os.open(path, flags)
            with os.fdopen(descriptor, "rb") as stream:
                metadata = os.fstat(stream.fileno())
                if not stat.S_ISREG(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o600:
                    raise SecurityStateError(
                        "Training Watch workload key must be a regular mode-0600 file"
                    )
                encoded = stream.read(256)
        else:
            secret = os.urandom(32)
            encoded = base64.b64encode(secret) + b"\n"
            descriptor = os.open(
                path,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
        try:
            normalized = encoded.strip()
            secret = base64.b64decode(normalized, validate=True)
        except (ValueError, TypeError) as exc:
            raise SecurityStateError("Training Watch workload key is malformed") from exc
        if len(secret) != 32 or base64.b64encode(secret) != normalized:
            raise SecurityStateError("Training Watch workload key is malformed")
        signer = LocalHMACSigner("key-training-watch-workload-local", secret)
        principal = Principal(
            principal_id="training-watch-workload",
            kind="service",
            roles=("discoverer",),
            key_ids=(signer.key_id,),
            metadata={
                "avatar_id": "avatar-vigil",
                "environment": "training-range-local-only",
            },
        )
        try:
            existing = self.trust_registry.principal(principal.principal_id)
        except AuthenticationError:
            try:
                self.trust_registry.register(principal, [signer])
            except IdentityError as exc:
                raise SecurityStateError(
                    "Training Watch workload identity conflicts with the trust registry"
                ) from exc
        else:
            if existing != principal:
                raise SecurityStateError(
                    "Training Watch workload identity conflicts with the trust registry"
                )
            try:
                verifier = self.trust_registry.verifier(signer.key_id, signer.algorithm)
                challenge = canonical_bytes(
                    {
                        "schema": "hapa.red-team.training-watch-key-challenge.v1",
                        "key_id": signer.key_id,
                        "principal_id": principal.principal_id,
                    }
                )
                if not verifier.verify_bytes(challenge, signer.sign_bytes(challenge)):
                    raise AuthenticationError(
                        "persisted Training Watch key does not match the trusted verifier"
                    )
            except (AuthenticationError, IdentityError) as exc:
                raise SecurityStateError(
                    "Training Watch workload identity conflicts with the trust registry"
                ) from exc
        return signer

    @staticmethod
    def actor_resource(stage: str, resource_id: str, card_id: str | None = None) -> str:
        """Return the exact resource identifier a control action must sign."""

        parts = [str(stage), str(resource_id)]
        if card_id is not None:
            parts.append(str(card_id))
        value = ":".join(parts)
        if not re.fullmatch(r"[a-z0-9][a-z0-9._:-]{1,159}", value):
            raise ValueError("actor control resource is invalid")
        return value

    def _training_watch_child_action(
        self,
        *,
        payload: Mapping[str, Any],
        job: Mapping[str, Any],
        contract: Mapping[str, Any],
    ) -> tuple[SignedControlAction, str, str]:
        """Issue once, then reuse one exact local-only child proof per logical job."""

        if not self.allow_training_actor_compatibility or self._training_watch_signer is None:
            raise AuthorizationError(
                "Training Watch workload signing was not explicitly enabled"
            )
        target = self._one(self.targets(), str(payload.get("target_id", "")), "target")
        if (
            target.get("id") != TRAINING_TARGET["id"]
            or target.get("kind") != "training_fixture"
        ):
            raise AuthorizationError(
                "the local Training Watch workload identity cannot authorize this target"
            )
        snapshot = contract.get("scope_snapshot")
        if not isinstance(snapshot, Mapping):
            raise SecurityStateError("Watch job scope snapshot is missing")
        binding = {
            "schema": "hapa.red-team.training-watch-job-binding.v1",
            "plan_id": str(payload.get("plan_id", "")),
            "plan_generation": snapshot.get("plan_generation"),
            "scheduled_for": str(payload.get("scheduled_for", "")),
            "job_id": str(job.get("job_id", "")),
            "job_idempotency_key": str(job.get("idempotency_key", "")),
            "job_payload_hash": str(job.get("payload_hash", "")),
            "job_scope_snapshot_hash": str(contract.get("scope_snapshot_hash", "")),
            "target_id": str(payload.get("target_id", "")),
            "card_id": str(payload.get("card_id", "")),
            "card_digest": str(snapshot.get("card_digest", "")),
            "scope_grant_id": str(payload.get("scope_grant_id", "")),
            "authority_hash": str(snapshot.get("authority_hash", "")),
        }
        if (
            not isinstance(binding["plan_generation"], int)
            or binding["plan_generation"] < 1
            or not all(str(value) for value in binding.values())
        ):
            raise SecurityStateError("Training Watch job binding is incomplete")
        binding_hash = sha256_hex(canonical_bytes(binding))
        operation_id = f"training-watch-job:{binding_hash}"
        resource_id = self.actor_resource("watchjob", binding_hash)
        aggregate_id = f"watch-child-{binding_hash[:32]}"
        issuances = [
            event
            for event in self.store.aggregate_events("watch_actor_child", aggregate_id)
            if event.get("event_type") == "watch.training_actor_child_issued"
            and (event.get("payload") or {}).get("operation_id") == operation_id
        ]
        consumed = next(
            (
                payload
                for payload in reversed(self._registered("actor.control_action_consumed"))
                if payload.get("actor_operation_id") == operation_id
            ),
            None,
        )
        if consumed is not None:
            for event in reversed(issuances):
                candidate = SignedControlAction.from_dict(
                    (event.get("payload") or {}).get("actor_action") or {}
                )
                if candidate.action.get("action_id") == consumed.get("action_id"):
                    return candidate, resource_id, operation_id
            raise SecurityStateError(
                "consumed Training Watch operation has no matching child proof"
            )
        if issuances:
            latest = issuances[-1]
            stored = latest.get("payload") or {}
            if stored.get("binding") != binding:
                raise SecurityStateError(
                    "Training Watch child proof conflicts with the logical job binding"
                )
            candidate = SignedControlAction.from_dict(stored.get("actor_action") or {})
            expires_at = datetime.fromisoformat(
                str(candidate.action.get("expires_at", "")).replace("Z", "+00:00")
            )
            if expires_at > datetime.now(timezone.utc):
                return candidate, resource_id, operation_id
        signed = sign_control_action(
            principal_id="training-watch-workload",
            avatar_id="avatar-vigil",
            permission="watch.run",
            resource_id=resource_id,
            signer=self._training_watch_signer,
            ttl_seconds=600,
        )
        issued = {
            "schema": "hapa.red-team.training-watch-child-proof.v1",
            "operation_id": operation_id,
            "issuance_attempt": len(issuances) + 1,
            "binding": binding,
            "binding_sha256": binding_hash,
            "actor_action": signed.to_dict(),
            "assurance": "local-symmetric-integrity-only",
            "native_owner_verified": False,
            "production_eligible": False,
            "federation_eligible": False,
            "reward_funding_eligible": False,
            "issued_at": utc_now(),
        }
        event_id = self._deterministic_event_id(
            "training-watch-child", f"{operation_id}:{issued['issuance_attempt']}"
        )
        try:
            self.store.append(
                "watch_actor_child",
                aggregate_id,
                "watch.training_actor_child_issued",
                issued,
                event_id=event_id,
            )
        except sqlite3.IntegrityError:
            winner = self.store.get_event(event_id)
            if winner is None or winner.get("payload", {}).get("binding") != binding:
                raise
            signed = SignedControlAction.from_dict(winner["payload"]["actor_action"])
        return signed, resource_id, operation_id

    def _authorize_watch_job_delegation(
        self,
        *,
        payload: Mapping[str, Any],
        job: Mapping[str, Any],
        contract: Mapping[str, Any],
        target: Mapping[str, Any],
        avatar_id: str,
    ) -> dict[str, Any]:
        """Derive one idempotent child attribution from a native delegation."""

        snapshot = contract.get("scope_snapshot")
        if not isinstance(snapshot, Mapping):
            raise SecurityStateError("Watch job scope snapshot is missing")
        if snapshot.get("actor_mode") != "native-watch-delegation":
            raise AuthorizationError("Watch job has no native actor delegation")
        event_id = str(snapshot.get("delegation_event_id", ""))
        stored = self.store.get_event(event_id)
        if stored is None or stored.get("event_type") != "watch.delegation.registered":
            raise AuthenticationError(
                "native Watch verifier/delegation state was not rehydrated"
            )
        signed = SignedWatchDelegation.from_dict(stored.get("payload") or {})
        delegation_digest = sha256_hex(canonical_bytes(signed.to_dict()))
        if delegation_digest != snapshot.get("delegation_sha256"):
            raise AuthenticationError("Watch delegation digest does not match its plan")
        principal = verify_watch_delegation(signed, registry=self.trust_registry)
        delegation = signed.delegation
        expected = {
            "plan_id": payload.get("plan_id"),
            "plan_generation": snapshot.get("plan_generation"),
            "target_id": payload.get("target_id"),
            "card_id": payload.get("card_id"),
            "card_digest": snapshot.get("card_digest"),
            "scope_grant_id": payload.get("scope_grant_id"),
            "scope_authority_hash": snapshot.get("authority_hash"),
            "plan_contract_hash": snapshot.get("plan_contract_hash"),
        }
        if any(delegation.get(key) != value for key, value in expected.items()):
            raise AuthorizationError(
                "Watch delegation no longer matches the immutable job contract"
            )
        if (
            principal.principal_id != snapshot.get("actor_principal_id")
            or delegation.get("avatar_id") != snapshot.get("actor_avatar_id")
            or avatar_id != delegation.get("avatar_id")
            or target.get("id") != delegation.get("target_id")
        ):
            raise AuthorizationError("Watch delegated actor or Avatar binding changed")
        binding = {
            "schema": "hapa.red-team.delegated-watch-job-binding.v1",
            "delegation_sha256": delegation_digest,
            "delegation_id": delegation["delegation_id"],
            "plan_id": str(payload.get("plan_id", "")),
            "plan_generation": snapshot.get("plan_generation"),
            "plan_contract_hash": snapshot.get("plan_contract_hash"),
            "scheduled_for": str(payload.get("scheduled_for", "")),
            "job_id": str(job.get("job_id", "")),
            "job_idempotency_key": str(job.get("idempotency_key", "")),
            "job_payload_hash": str(job.get("payload_hash", "")),
            "job_scope_snapshot_hash": str(contract.get("scope_snapshot_hash", "")),
            "target_id": str(payload.get("target_id", "")),
            "card_id": str(payload.get("card_id", "")),
            "scope_grant_id": str(payload.get("scope_grant_id", "")),
        }
        if (
            not isinstance(binding["plan_generation"], int)
            or binding["plan_generation"] < 1
            or not all(str(value) for value in binding.values())
        ):
            raise SecurityStateError("delegated Watch job binding is incomplete")
        binding_hash = sha256_hex(canonical_bytes(binding))
        operation_id = f"delegated-watch-job:{binding_hash}"
        resource_id = self.actor_resource("watchjob", binding_hash)
        attribution_id = f"actor-delegated-{binding_hash}"
        receipt = {
            "schema": "hapa.red-team.actor-attribution.v1",
            "attribution_id": attribution_id,
            "receipt_id": f"receipt-{attribution_id}",
            "stage": "discover",
            "avatar_id": avatar_id,
            "principal_id": principal.principal_id,
            "principal_kind": principal.kind,
            "principal_verified": True,
            "transport_principal_id": None,
            "action_id": f"delegated-{binding_hash}",
            "key_id": signed.signature.key_id,
            "signature_algorithm": signed.signature.algorithm,
            "signature_assurance": signed.signature.assurance,
            "signature_payload_sha256": signed.signature.payload_sha256,
            "permission": "watch.run",
            "resource_id": resource_id,
            "verification_mode": "native-watch-delegation-child",
            "actor_operation_id": operation_id,
            "delegation_id": delegation["delegation_id"],
            "delegation_sha256": delegation_digest,
            "job_binding_sha256": binding_hash,
            "native_owner_verified": True,
            "production_eligible": True,
            "federation_eligible": True,
            "reward_funding_eligible": True,
            "recorded_at": utc_now(),
        }
        receipt_event_id = self._deterministic_event_id(
            "watch-delegated-actor", operation_id
        )
        existing = self.store.get_event(receipt_event_id)
        if existing is not None:
            prior = existing.get("payload") or {}
            if all(
                prior.get(key) == receipt.get(key)
                for key in (
                    "principal_id", "avatar_id", "permission", "resource_id",
                    "actor_operation_id", "delegation_sha256", "job_binding_sha256",
                )
            ):
                return dict(prior)
            raise SecurityStateError("delegated Watch attribution conflicts with its job")
        try:
            self.store.append(
                "actor_attribution",
                attribution_id,
                "actor.watch_delegation_child_recorded",
                receipt,
                event_id=receipt_event_id,
            )
        except sqlite3.IntegrityError:
            winner = self.store.get_event(receipt_event_id)
            if winner is None:
                raise
            return dict(winner["payload"])
        return receipt

    def _authorize_lifecycle_actor(
        self,
        *,
        stage: str,
        avatar_id: str,
        target: Mapping[str, Any],
        permission: str,
        required_role: str,
        resource_id: str,
        actor_action: SignedControlAction | Mapping[str, Any] | None,
        authenticated_principal_id: str | None,
        training_range_compatibility: bool | None,
        actor_operation_id: str | None = None,
    ) -> dict[str, Any]:
        """Consume one actor action or record an explicit local training exception."""

        if training_range_compatibility is not None and not isinstance(
            training_range_compatibility, bool
        ):
            raise ValueError("training_range_compatibility must be a boolean")
        compatibility_requested = (
            False
            if actor_action is not None and training_range_compatibility is None
            else (
                self.allow_training_actor_compatibility
                if training_range_compatibility is None
                else training_range_compatibility
            )
        )
        if compatibility_requested and not self.allow_training_actor_compatibility:
            raise AuthorizationError(
                "Training Range actor compatibility was not enabled for this service"
            )
        if actor_action is not None and compatibility_requested:
            raise PolicyDenied(
                "choose a signed actor action or Training Range compatibility, never both"
            )

        recorded_at = utc_now()
        if actor_action is None:
            if not compatibility_requested:
                raise AuthenticationError(
                    "a signed, Avatar-bound control action is required for this lifecycle step"
                )
            if (
                target.get("id") != TRAINING_TARGET["id"]
                or target.get("kind") != "training_fixture"
                or target_origin(str(target.get("url", ""))) != "fixture://training-range"
            ):
                raise PolicyDenied(
                    "Training Range actor compatibility is local-only and cannot authorize this target"
                )
            attribution_id = f"actor-compat-{uuid.uuid4().hex}"
            receipt = {
                "schema": "hapa.red-team.actor-attribution.v1",
                "attribution_id": attribution_id,
                "receipt_id": f"receipt-{attribution_id}",
                "stage": stage,
                "avatar_id": avatar_id,
                "principal_id": None,
                "principal_kind": None,
                "principal_verified": False,
                "transport_principal_id": authenticated_principal_id,
                "action_id": None,
                "key_id": None,
                "signature_algorithm": None,
                "signature_assurance": "training-range-local-unverified",
                "permission": permission,
                "resource_id": resource_id,
                "verification_mode": "training-range-local-compatibility",
                "native_owner_verified": False,
                "production_eligible": False,
                "federation_eligible": False,
                "reward_funding_eligible": False,
                "recorded_at": recorded_at,
            }
            self.store.append(
                "actor_attribution",
                attribution_id,
                "actor.training_compatibility_recorded",
                receipt,
                event_id=self._deterministic_event_id("actor-compat", attribution_id),
            )
            return receipt

        signed = (
            actor_action
            if isinstance(actor_action, SignedControlAction)
            else SignedControlAction.from_dict(actor_action)
        )
        action_id = str(signed.action["action_id"])
        signed_envelope_sha256 = sha256_hex(canonical_bytes(signed.to_dict()))
        event_id = self._deterministic_event_id("actor-action", action_id)
        existing = self.store.get_event(event_id)
        if existing is not None and actor_operation_id is not None:
            prior = existing.get("payload") or {}
            if (
                prior.get("actor_operation_id") == actor_operation_id
                and prior.get("action_id") == action_id
                and prior.get("principal_id") == signed.action.get("principal_id")
                and prior.get("avatar_id") == avatar_id == signed.action.get("avatar_id")
                and prior.get("permission") == permission == signed.action.get("permission")
                and prior.get("resource_id") == resource_id == signed.action.get("resource_id")
                and prior.get("signature_payload_sha256")
                == signed.signature.payload_sha256
                and prior.get("signature_envelope_sha256")
                == signed_envelope_sha256
                and prior.get("key_id") == signed.signature.key_id
                and prior.get("signature_algorithm") == signed.signature.algorithm
                and prior.get("signature_assurance") == signed.signature.assurance
            ):
                principal = self.trust_registry.principal(str(prior["principal_id"]))
                self.trust_registry.verifier(
                    signed.signature.key_id, signed.signature.algorithm
                )
                expected_avatar = (
                    principal.principal_id
                    if principal.kind == "avatar"
                    else principal.metadata.get("avatar_id")
                )
                if (
                    expected_avatar != avatar_id
                    or (
                        required_role not in principal.roles
                        and "admin" not in principal.roles
                    )
                    or permission not in permissions_for(principal)
                ):
                    raise AuthorizationError(
                        "consumed actor operation no longer has its principal duty or Avatar binding"
                    )
                if (
                    authenticated_principal_id is not None
                    and principal.principal_id != authenticated_principal_id
                ):
                    raise AuthorizationError(
                        "authenticated session principal does not match the consumed actor"
                    )
                if (
                    prior.get("native_owner_verified") is not True
                    and target.get("id") != TRAINING_TARGET["id"]
                ):
                    raise AuthorizationError(
                        "non-Training actor recovery requires native owner assurance"
                    )
                return dict(prior)
        if existing is not None:
            raise AuthenticationError("signed control action was already consumed")
        principal = verify_control_action(
            signed,
            registry=self.trust_registry,
            required_permission=permission,
            resource_id=resource_id,
            require_avatar_binding=True,
            required_role=required_role,
        )
        if signed.action.get("avatar_id") != avatar_id:
            raise AuthorizationError(
                "requested Avatar does not match the verified control action"
            )
        if (
            authenticated_principal_id is not None
            and principal.principal_id != authenticated_principal_id
        ):
            raise AuthorizationError(
                "authenticated session principal does not match the signed actor"
            )
        native_owner = (
            signed.signature.algorithm == "ed25519"
            and signed.signature.assurance == "hapa-crypto-asymmetric-native-owner"
        )
        if not native_owner and target.get("id") != TRAINING_TARGET["id"]:
            raise AuthorizationError(
                "non-Training lifecycle actions require native Hapa Keys/Crypto assurance"
            )
        receipt = {
            "schema": "hapa.red-team.actor-attribution.v1",
            "attribution_id": f"actor-attribution-{action_id.removeprefix('action-')}",
            "receipt_id": f"actor-receipt-{action_id.removeprefix('action-')}",
            "stage": stage,
            "avatar_id": avatar_id,
            "principal_id": principal.principal_id,
            "principal_kind": principal.kind,
            "principal_verified": True,
            "transport_principal_id": authenticated_principal_id,
            "action_id": action_id,
            "key_id": signed.signature.key_id,
            "signature_algorithm": signed.signature.algorithm,
            "signature_assurance": signed.signature.assurance,
            "signature_payload_sha256": signed.signature.payload_sha256,
            "signature_envelope_sha256": signed_envelope_sha256,
            "permission": permission,
            "resource_id": resource_id,
            "verification_mode": (
                "signed-control-action-native-owner"
                if native_owner
                else "signed-control-action-local-integrity"
            ),
            "actor_operation_id": actor_operation_id,
            "native_owner_verified": native_owner,
            "production_eligible": native_owner,
            "federation_eligible": native_owner,
            "reward_funding_eligible": native_owner,
            "recorded_at": recorded_at,
        }
        try:
            self.store.append(
                "actor_attribution",
                receipt["attribution_id"],
                "actor.control_action_consumed",
                receipt,
                event_id=event_id,
            )
        except sqlite3.IntegrityError as exc:
            raise AuthenticationError("signed control action was already consumed") from exc
        return receipt

    def avatars(self) -> list[dict[str, Any]]:
        avatars = self._latest_by_id(self._registered("avatar.registered"))
        totals = {entry["avatar_id"]: entry for entry in self.xp_totals()}
        memories = defaultdict(int)
        for memory in self.memories():
            memories[memory["avatar_id"]] += 1
        for avatar in avatars:
            xp = totals.get(avatar["id"], {"total": 0, "tracks": {}})
            avatar["xp"] = xp["total"]
            avatar["xp_tracks"] = xp["tracks"]
            avatar["level"] = 1 + xp["total"] // 100
            avatar["next_level_xp"] = (avatar["level"] + 1) * 100
            avatar["sigil"] = avatar.get("name", "?")[:1].upper()
            avatar["state"] = "ready"
            avatar["memory_count"] = memories[avatar["id"]]
        return avatars

    def attack_cards(self) -> list[dict[str, Any]]:
        return self._latest_by_id(self._registered("attack_card.registered"))

    def targets(self) -> list[dict[str, Any]]:
        return self._latest_by_id(self._registered("target.registered"))

    def scopes(self) -> list[dict[str, Any]]:
        legacy = self._latest_by_id(self._registered("scope_grant.issued"))
        return legacy + self.signed_scopes()

    def _legacy_scopes(self) -> list[dict[str, Any]]:
        return self._latest_by_id(self._registered("scope_grant.issued"))

    @staticmethod
    def _card_digest(card: dict[str, Any]) -> str:
        return sha256_hex(canonical_bytes(card))

    def signed_scopes(self) -> list[dict[str, Any]]:
        """Return safe signed-grant projections with effective local status."""
        envelopes = self._registered("scope_grant.signed_registered")
        latest: dict[str, dict[str, Any]] = {}
        now_epoch = int(datetime.now(timezone.utc).timestamp())
        for envelope in envelopes:
            grant = dict(envelope.get("grant") or {})
            grant_id = str(grant.get("grant_id", ""))
            if not grant_id:
                continue
            try:
                ledger = self.campaign_budgets.status(grant_id)
                status = str(ledger["status"])
                if status == "active" and int(ledger["expires_at_epoch"]) <= now_epoch:
                    status = "expired"
                usage = self.campaign_budgets.usage(grant_id)
            except Exception:
                status = "unavailable"
                usage = None
                ledger = None
            latest[grant_id] = {
                "id": grant_id,
                "grant_id": grant_id,
                "schema": grant.get("schema"),
                "issuer_principal_id": grant.get("issuer_principal_id"),
                "target_ids": list(grant.get("target_ids") or []),
                "target_id": (grant.get("target_ids") or [None])[0],
                "card_ids": sorted((grant.get("card_digests") or {}).keys()),
                "card_digests": dict(grant.get("card_digests") or {}),
                "modes": list(grant.get("modes") or []),
                "methods": list(grant.get("methods") or []),
                "max_impact": grant.get("impact_ceiling"),
                "permitted_destinations": list(grant.get("permitted_destinations") or []),
                "explicit_exclusions": list(grant.get("exclusions") or []),
                "budgets": dict(grant.get("budgets") or {}),
                "evidence_policy": dict(grant.get("evidence_policy") or {}),
                "starts_at": grant.get("starts_at"),
                "expires_at": grant.get("expires_at"),
                "policy_version": grant.get("policy_version"),
                "status": status,
                "signature_status": "verified-at-registration",
                "signature": dict(envelope.get("signature") or {}),
                "usage": usage,
                "status_receipt": (
                    (ledger or {}).get("revocation_receipt")
                    or (ledger or {}).get("latest_status_receipt")
                ),
            }
        return list(latest.values())

    def signed_scope_status(self, grant_id: str) -> dict[str, Any]:
        grant_id = self._check_id(grant_id, "Scope Grant id")
        self._one(self.signed_scopes(), grant_id, "signed Scope Grant")
        status = self.campaign_budgets.status(grant_id)
        if (
            status["status"] == "active"
            and int(status["expires_at_epoch"]) <= int(datetime.now(timezone.utc).timestamp())
        ):
            status = {**status, "status": "expired"}
        return {
            **status,
            "usage": self.campaign_budgets.usage(grant_id),
            "receipts": self.campaign_budgets.status_receipts(grant_id),
        }

    def reconcile_authority_events(
        self,
        *,
        limit: int = 500,
        _remaining_batches: int = 20,
    ) -> dict[str, Any]:
        """Project committed authority facts into the event chain, then acknowledge.

        Authority transitions and budget reservations commit to their own
        durable SQLite outbox in the same transaction. This reconciler makes
        event-ledger publication retryable across a crash between databases.
        """
        published = 0
        replayed = 0
        for item in self.campaign_budgets.pending_authority_events(limit=limit):
            envelope = item.get("event")
            if not isinstance(envelope, dict) or envelope.get("schema") != (
                "hapa.red-team.authority-outbox-event.v1"
            ):
                raise SecurityStateError("authority outbox envelope is malformed")
            if (
                envelope.get("event_type") != item.get("event_type")
                or envelope.get("aggregate_id") != item.get("aggregate_id")
                or not isinstance(envelope.get("payload"), dict)
            ):
                raise SecurityStateError("authority outbox identity does not match")
            outbox_id = self._check_id(item["outbox_id"], "authority outbox id")
            event_id = self._deterministic_event_id("authority-outbox", outbox_id)
            payload = {
                **dict(envelope["payload"]),
                "authority_outbox_id": outbox_id,
                "authority_sequence": int(item["sequence"]),
                "authority_committed_at": item["created_at"],
            }
            aggregate_type = (
                "scope_grant"
                if str(item["event_type"]).startswith("scope_grant.")
                else "campaign_budget"
            )
            try:
                self.store.append(
                    aggregate_type,
                    str(item["aggregate_id"]),
                    str(item["event_type"]),
                    payload,
                    event_id=event_id,
                )
                published += 1
            except sqlite3.IntegrityError:
                existing = self.store.get_event(event_id)
                if (
                    existing is None
                    or existing["aggregate_type"] != aggregate_type
                    or existing["aggregate_id"] != str(item["aggregate_id"])
                    or existing["event_type"] != str(item["event_type"])
                    or existing["payload"] != payload
                ):
                    raise SecurityStateError(
                        "authority outbox event id conflicts with a different ledger fact"
                    )
                replayed += 1
            self.campaign_budgets.acknowledge_authority_event(
                outbox_id,
                receipt_id=event_id,
            )
        remaining = len(self.campaign_budgets.pending_authority_events(limit=1))
        if remaining:
            if _remaining_batches <= 1:
                raise SecurityStateError(
                    "authority outbox exceeds the bounded startup reconciliation window"
                )
            followup = self.reconcile_authority_events(
                limit=limit,
                _remaining_batches=_remaining_batches - 1,
            )
            published += int(followup["published"])
            replayed += int(followup["replayed"])
            remaining = int(followup["pending"])
        return {
            "published": published,
            "replayed": replayed,
            "pending": remaining,
        }

    @staticmethod
    def _owned_target_ids(principal: Principal) -> set[str]:
        raw = str(principal.metadata.get("owned_target_ids", ""))
        return {item.strip() for item in raw.split(",") if item.strip()}

    def register_signed_scope(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Register externally signed, target-owned authority without key custody."""
        signed = SignedScopeGrant.from_dict(envelope)
        principal = verify_signed_scope_grant(signed, registry=self.trust_registry)
        targets = [self._one(self.targets(), str(item), "target") for item in signed.grant["target_ids"]]
        owned = self._owned_target_ids(principal)
        if not owned or not set(signed.grant["target_ids"]) <= owned:
            raise AuthorizationError(
                "Scope Grant issuer is not registered as owner of every target"
            )
        expected_destinations = {target_origin(str(target["url"])) for target in targets}
        if set(signed.grant["permitted_destinations"]) != expected_destinations:
            raise PolicyDenied("signed Scope Grant destinations must exactly match its targets")
        for card_id, digest in signed.grant["card_digests"].items():
            card = self._one(self.attack_cards(), str(card_id), "Card")
            if self._card_digest(card) != digest:
                raise PolicyDenied("signed Scope Grant Card digest does not match the registered Card")
            if card.get("impact") != "passive":
                raise PolicyDenied("signed Scope Grant may name passive Cards only")
        registered = self.campaign_budgets.register_grant(signed)
        self.reconcile_authority_events()
        grant_id = str(signed.grant["grant_id"])
        existing = self.store.aggregate_events("scope_grant", grant_id)
        if not any(event["event_type"] == "scope_grant.signed_registered" for event in existing):
            self.store.append(
                "scope_grant",
                grant_id,
                "scope_grant.signed_registered",
                signed.to_dict(),
            )
        projection = self._one(self.signed_scopes(), grant_id, "signed Scope Grant")
        return {**projection, "registered": bool(registered["registered"])}

    def apply_signed_scope_action(
        self,
        grant_id: str,
        envelope: dict[str, Any],
    ) -> dict[str, Any]:
        """Apply an issuer-signed suspend/resume/revoke action and append its receipt."""
        grant_id = self._check_id(grant_id, "Scope Grant id")
        if set(envelope) != {"action", "signature"} or not isinstance(envelope["action"], dict):
            raise PolicyDenied("signed Scope Grant action envelope is invalid")
        signed = SignedControlAction(
            action=dict(envelope["action"]),
            signature=SignatureEnvelope.from_dict(envelope["signature"]),
        )
        if signed.action.get("grant_id") != grant_id:
            raise PolicyDenied("signed Scope Grant action targets a different grant")
        schema = signed.action.get("schema")
        if schema == "hapa.red-team.scope-revocation.v1":
            result = self.campaign_budgets.revoke(signed)
            receipt = result["receipt"]
        elif schema == "hapa.red-team.scope-status-action.v1":
            receipt = self.campaign_budgets.apply_status_action(signed)
            result = receipt
        else:
            raise PolicyDenied("signed Scope Grant action schema is unsupported")
        self.reconcile_authority_events()
        event_id = self._deterministic_event_id(
            "scope-status",
            str(receipt["status_action_id"]),
        )
        try:
            self.store.append(
                "scope_grant",
                grant_id,
                "scope_grant.status_changed",
                dict(receipt),
                event_id=event_id,
            )
        except sqlite3.IntegrityError:
            pass
        return result

    def register_avatar(self, avatar: dict[str, Any]) -> dict[str, Any]:
        item = public_copy(
            {key: avatar[key] for key in ("id", "name", "role", "description") if key in avatar}
        )
        item["id"] = self._check_id(item.get("id"), "avatar id")
        item["name"] = sanitize_text(item.get("name", ""), limit=80)
        item["role"] = sanitize_text(item.get("role", ""), limit=80)
        if not item["name"] or not item["role"]:
            raise ValueError("avatar name and role are required")
        existing = self.store.aggregate_events("avatar", item["id"])
        if existing:
            return existing[0]["payload"]
        self.store.append("avatar", item["id"], "avatar.registered", item)
        return item

    def register_attack_card(self, card: dict[str, Any]) -> dict[str, Any]:
        allowed = {
            "id",
            "name",
            "version",
            "scanner",
            "mode",
            "continuous_safe",
            "impact",
            "methods",
            "summary",
            "description",
            "checks",
            "type",
            "requests",
        }
        item = public_copy({key: card[key] for key in allowed if key in card})
        item["id"] = self._check_id(item.get("id"), "Card id")
        if item.get("scanner") not in {"security_headers", "auth_guard"}:
            raise PolicyDenied("only built-in passive scanners may be registered")
        if item.get("impact") != "passive" or item.get("methods") != ["GET"]:
            raise PolicyDenied("Cards must be passive GET-only Cards")
        if item.get("mode") != "observation":
            raise PolicyDenied("the local release registers observation Cards only")
        if not isinstance(item.get("continuous_safe"), bool):
            raise PolicyDenied("Card must explicitly declare continuous safety")
        existing = self.store.aggregate_events("attack_card", item["id"])
        if existing:
            return existing[0]["payload"]
        self.store.append("attack_card", item["id"], "attack_card.registered", item)
        return item

    def register_target(self, target: dict[str, Any]) -> dict[str, Any]:
        allowed = {
            "id",
            "name",
            "url",
            "kind",
            "enabled",
            "fixture_profile",
            "auth_path",
            "summary",
            "status",
            "scope_grant_id",
        }
        item = public_copy({key: target[key] for key in allowed if key in target})
        item["id"] = self._check_id(item.get("id"), "target id")
        item["name"] = sanitize_text(item.get("name", ""), limit=120)
        if not item["name"]:
            raise ValueError("target name is required")
        item["enabled"] = item.get("enabled", True)
        url = str(item.get("url", ""))
        scheme = urlsplit(url).scheme
        if scheme == "fixture":
            if (
                item["id"] != TRAINING_TARGET["id"]
                or url != TRAINING_TARGET["url"]
                or item.get("fixture_profile") != TRAINING_TARGET["fixture_profile"]
            ):
                raise PolicyDenied("only the canonical Training Range fixture may be registered")
            item["kind"] = "training_fixture"
        else:
            if item.get("fixture_profile") is not None:
                raise PolicyDenied("loopback services may not declare a fixture profile")
            item["kind"] = "loopback_service"
            item["status"] = str(item.get("status", "registered"))
            auth_path = str(item.get("auth_path", "/private"))
            if not auth_path.startswith("/") or auth_path.startswith("//"):
                raise PolicyDenied("target auth_path must be an absolute local path")
            item["auth_path"] = auth_path
        validate_target(item)
        existing = self.store.aggregate_events("target", item["id"])
        if existing:
            if existing[0]["payload"] != item:
                raise Conflict("target id is already registered with different immutable fields")
            return existing[0]["payload"]
        self.store.append("target", item["id"], "target.registered", item)
        return item

    def issue_scope(self, grant: dict[str, Any]) -> dict[str, Any]:
        allowed = {
            "id",
            "grant_id",
            "target_id",
            "target_ids",
            "card_ids",
            "allowed_card_ids",
            "modes",
            "mode",
            "methods",
            "max_impact",
            "issuer",
            "issued_by",
            "starts_at",
            "expires_at",
            "nonce",
            "policy_version",
            "status",
        }
        item = public_copy({key: grant[key] for key in allowed if key in grant})
        item["id"] = self._check_id(item.get("id") or item.get("grant_id"), "Scope Grant id")
        item["grant_id"] = item["id"]
        target_ids = item.get("target_ids") or [item.get("target_id")]
        if not isinstance(target_ids, list) or len(target_ids) != 1:
            raise PolicyDenied("the local release requires exactly one target per Scope Grant")
        item["target_id"] = str(target_ids[0])
        item["target_ids"] = [item["target_id"]]
        target = self._one(self.targets(), item["target_id"], "target")
        card_ids = item.get("card_ids") or item.get("allowed_card_ids")
        if not isinstance(card_ids, list):
            raise PolicyDenied("Scope Grant Card IDs are required")
        item["card_ids"] = [str(value) for value in card_ids]
        item["allowed_card_ids"] = list(item["card_ids"])
        raw_modes = item.get("modes") or [item.get("mode")]
        if not isinstance(raw_modes, list):
            raise PolicyDenied("Scope Grant modes are invalid")
        try:
            item["modes"] = [_MODE_ALIASES[str(value)] for value in raw_modes]
        except KeyError as exc:
            raise PolicyDenied("Scope Grant modes are invalid") from exc
        item["mode"] = _MODE_SHORT[item["modes"][0]]
        item["methods"] = [str(value).upper() for value in item.get("methods", ["GET"])]
        item["max_impact"] = str(item.get("max_impact", "passive"))
        item["status"] = str(item.get("status", "active"))
        item["issuer"] = sanitize_text(item.get("issuer") or item.get("issued_by", ""), limit=120)
        item["issued_by"] = item["issuer"]
        item["schema"] = "hapa.red-team.scope-grant.v1"
        item["starts_at"] = str(item.get("starts_at", ""))
        item["nonce"] = sanitize_text(item.get("nonce", ""), limit=120)
        if len(item["nonce"]) < 12:
            raise PolicyDenied("Scope Grant nonce must contain at least 12 characters")
        item["policy_version"] = sanitize_text(
            item.get("policy_version", "hapa.red-team.scope-policy.v1"), limit=120
        )
        item["signature_status"] = "local-integrity-only"
        item["permitted_destinations"] = [target_origin(str(target["url"]))]
        item["explicit_exclusions"] = [
            "public targets",
            "LAN targets",
            "arbitrary commands",
            "credentials",
            "destructive writes",
        ]
        item["budgets"] = {
            "requests": 25,
            "time_seconds": 60,
            "concurrency": 1,
            "cost_minor": 0,
        }
        item["evidence_policy"] = {"visibility": "local", "raw_body": False, "retention_days": 30}
        item["integrity_hash"] = scope_integrity_hash(item)
        if item.get("status") != "active" or item.get("max_impact") != "passive":
            raise PolicyDenied("Scope Grant must be active and passive")
        if item.get("methods") != ["GET"]:
            raise PolicyDenied("Scope Grant may authorize GET only")
        modes = item.get("modes")
        if not isinstance(modes, list) or not modes or not set(modes) <= {
            "observation",
            "simulation",
            "validation",
        }:
            raise PolicyDenied("Scope Grant modes are invalid")
        cards = [self._one(self.attack_cards(), str(card_id), "Card") for card_id in item.get("card_ids", [])]
        if not cards:
            raise PolicyDenied("Scope Grant must name at least one Card")
        # Exercise the same fail-closed evaluator used at runtime before persisting authority.
        for card in cards:
            authorize(target, card, [item], mode=modes[0], method="GET")
        existing = self.store.aggregate_events("scope_grant", item["id"])
        if existing:
            return existing[0]["payload"]
        self.store.append("scope_grant", item["id"], "scope_grant.issued", item)
        return item

    def bootstrap(self) -> dict[str, Any]:
        before = self.store.count()
        for avatar in AVATARS:
            self.register_avatar(dict(avatar))
        for card in ATTACK_CARDS:
            self.register_attack_card(dict(card))
        self.register_target(dict(TRAINING_TARGET))
        self.issue_scope(dict(TRAINING_SCOPE))
        after = self.store.count()
        return {
            "ok": True,
            "created_events": after - before,
            "counts": {
                "avatars": len(self.avatars()),
                "attack_cards": len(self.attack_cards()),
                "targets": len(self.targets()),
                "scope_grants": len(self.scopes()),
            },
        }

    def _run_identity(self, run_id: str) -> dict[str, Any]:
        return self._one(self.runs(), run_id, "run")

    @lifecycle_locked
    def _record_repeat_observation(
        self,
        finding_id: str,
        *,
        run_id: str,
        avatar_id: str,
        fingerprint: str,
        evidence_hash: str,
        target: dict[str, Any],
        actor_attribution: dict[str, Any],
    ) -> bool:
        current = self.finding(finding_id)
        # A durable Watch Plan retry reuses the same deterministic run id.  If
        # this exact run already contributed the original or repeat observation,
        # replay is reconciliation rather than a new security observation.
        occurrence_run_ids = {
            str(item)
            for item in current.get("occurrence_run_ids", [])
            if item is not None
        }
        if current.get("run_id") == run_id or run_id in occurrence_run_ids:
            return any(
                item.get("run_id") == run_id
                for item in current.get("regressions", [])
            )
        training_overlay = (
            current.get("status") == "resolved"
            and target.get("kind") == "training_fixture"
        )
        observed = {
            "finding_id": finding_id,
            "run_id": run_id,
            "avatar_id": avatar_id,
            "actor_attribution": actor_attribution,
            "fingerprint": fingerprint,
            "evidence_hash": evidence_hash,
            "observed_at": utc_now(),
            # Training repairs are simulated overlays. The intentionally vulnerable base
            # fixture does not constitute a regression unless its result fingerprint changes.
            "regression_suppressed_reason": (
                "unchanged_training_fixture_after_simulated_repair"
                if training_overlay
                else None
            ),
        }
        observation_event_id = self._deterministic_event_id(
            "finding-observation", f"{finding_id}:{run_id}:{fingerprint}"
        )
        try:
            self.store.append(
                "finding",
                finding_id,
                "finding.observed_again",
                observed,
                event_id=observation_event_id,
            )
        except sqlite3.IntegrityError:
            winner = self.store.get_event(observation_event_id)
            if (
                winner is None
                or winner["aggregate_type"] != "finding"
                or winner["aggregate_id"] != finding_id
                or winner["event_type"] != "finding.observed_again"
                or winner["payload"].get("run_id") != run_id
                or winner["payload"].get("fingerprint") != fingerprint
            ):
                raise
            projected = self.finding(finding_id)
            return any(
                item.get("run_id") == run_id
                for item in projected.get("regressions", [])
            )
        if current.get("status") != "resolved" or training_overlay:
            return False
        regression_epoch = int(current.get("regression_epoch", 0)) + 1
        regression_key = f"regression:{finding_id}:epoch:{regression_epoch}"
        regression_event_id = self._deterministic_event_id(
            "regression", regression_key
        )
        regression_id = f"regression-{content_hash(regression_key).split(':', 1)[1]}"
        regression = {
            "id": regression_id,
            "finding_id": finding_id,
            "run_id": run_id,
            "avatar_id": avatar_id,
            "actor_attribution": actor_attribution,
            "regression_epoch": regression_epoch,
            "fingerprint": fingerprint,
            "evidence_hash": evidence_hash,
            "prior_resolution_id": (current.get("resolution") or {}).get("id"),
            "prior_retest_id": (
                current.get("retests", [])[-1].get("id")
                if current.get("retests")
                else None
            ),
            "status": "reopened",
            "reopened_at": utc_now(),
        }
        records = [
            (
                "finding",
                finding_id,
                "finding.regressed",
                regression,
                regression_event_id,
            )
        ]
        for proposal in self.rewards():
            if proposal.get("finding_id") != finding_id or proposal.get("state") in {
                "superseded",
                "reversed",
                "settled",
            }:
                continue
            was_approved = proposal.get("state") in {
                "approved",
                "settlement_unavailable",
            }
            state = "reversed" if was_approved else "superseded"
            event_type = "reward.reversed" if was_approved else "reward.superseded"
            reward_key = f"{event_type}:{proposal['id']}:{regression_id}"
            reward_event = {
                "proposal_id": proposal["id"],
                "finding_id": finding_id,
                "status": state,
                "state": state,
                "prior_state": proposal.get("state"),
                "superseded_by_regression_id": regression_id,
                "regression_epoch": regression_epoch,
                "recorded_at": utc_now(),
            }
            records.append(
                (
                    "finding",
                    finding_id,
                    event_type,
                    reward_event,
                    self._deterministic_event_id("reward-state", reward_key),
                )
            )
        try:
            self.store.append_transaction(records)
            return True
        except sqlite3.IntegrityError:
            # Another observer committed this epoch and all reward invalidations atomically.
            return self.store.get_event(regression_event_id) is not None

    def _signed_scope_envelopes(self) -> list[SignedScopeGrant]:
        envelopes: list[SignedScopeGrant] = []
        for payload in self._registered("scope_grant.signed_registered"):
            try:
                envelopes.append(SignedScopeGrant.from_dict(payload))
            except Exception:
                # A malformed projection can never become authority.
                continue
        return envelopes

    def _authorize_signed_scope(
        self,
        signed: SignedScopeGrant,
        *,
        target: dict[str, Any],
        card: dict[str, Any],
        mode: str,
        continuous: bool,
    ) -> tuple[dict[str, Any], Principal]:
        validate_target(target)
        principal = verify_signed_scope_grant(signed, registry=self.trust_registry)
        grant = dict(signed.grant)
        grant_id = str(grant["grant_id"])
        status = self.campaign_budgets.status(grant_id)
        if status["status"] != "active":
            raise PolicyDenied(f"signed Scope Grant is {status['status']}")
        if target["id"] not in grant["target_ids"]:
            raise PolicyDenied("signed Scope Grant does not authorize this target")
        if set(grant["permitted_destinations"]) != {target_origin(str(target["url"]))}:
            raise PolicyDenied("signed Scope Grant destination does not exactly match the target")
        digest = grant["card_digests"].get(card["id"])
        if digest is None or digest != self._card_digest(card):
            raise PolicyDenied("signed Scope Grant does not authorize this exact Card digest")
        if mode not in grant["modes"] or "GET" not in grant["methods"]:
            raise PolicyDenied("signed Scope Grant does not authorize this mode and method")
        if grant["impact_ceiling"] != "passive" or card.get("impact") != "passive":
            raise PolicyDenied("signed Scope Grant effect ceiling blocks this Card")
        if continuous and (mode != "observation" or card.get("continuous_safe") is not True):
            raise PolicyDenied("continuous watch accepts continuous-safe observation Cards only")
        owned = self._owned_target_ids(principal)
        if target["id"] not in owned:
            raise AuthorizationError("signed Scope Grant issuer no longer owns the target")
        return grant, principal

    def _record_scope_decision(
        self,
        *,
        decision_id: str,
        run_id: str,
        outcome: str,
        reason_code: str,
        target_id: str,
        card_id: str,
        mode: str,
        grant_id: str | None,
        assurance: str,
        principal_id: str | None = None,
        reservation_id: str | None = None,
        reserved_budget: dict[str, Any] | None = None,
        card_digest: str | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        receipt = {
            "schema": "hapa.red-team.scope-decision-receipt.v1",
            "decision_id": decision_id,
            "run_id": run_id,
            "outcome": outcome,
            "reason_code": sanitize_text(reason_code, limit=160),
            "target_id": target_id,
            "card_id": card_id,
            "card_digest": card_digest,
            "mode": mode,
            "method": "GET",
            "effect": "passive-observation",
            "grant_id": grant_id,
            "issuer_principal_id": principal_id,
            "signature_assurance": assurance,
            "reservation_id": reservation_id,
            "reserved_budget": reserved_budget,
            "recorded_at": utc_now(),
        }
        if persist:
            event_id = self._deterministic_event_id("scope-decision", decision_id)
            try:
                self.store.append(
                    "scope_decision",
                    decision_id,
                    "scope.decision_recorded",
                    receipt,
                    event_id=event_id,
                )
            except sqlite3.IntegrityError:
                winner = self.store.get_event(event_id)
                if (
                    winner is None
                    or winner["aggregate_type"] != "scope_decision"
                    or winner["aggregate_id"] != decision_id
                    or winner["event_type"] != "scope.decision_recorded"
                    or winner["payload"].get("run_id") != run_id
                    or winner["payload"].get("outcome") != outcome
                    or winner["payload"].get("grant_id") != grant_id
                ):
                    raise
                return winner["payload"]
        return receipt

    def run_card(
        self,
        card_id: str,
        target_id: str,
        *,
        mode: str = "observation",
        avatar_id: str = "avatar-vigil",
        continuous: bool = False,
        request_budget: int = 1,
        time_budget_seconds: float = 3.0,
        scope_grant_id: str | None = None,
        mission_name: str | None = None,
        actor_action: SignedControlAction | Mapping[str, Any] | None = None,
        authenticated_principal_id: str | None = None,
        training_range_compatibility: bool | None = None,
        _execution_idempotency_key: str | None = None,
        _actor_resource_id: str | None = None,
        _actor_operation_id: str | None = None,
        _watch_job_actor_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self.is_killed():
            raise Conflict("watchtower kill state is active")
        try:
            mode = _MODE_ALIASES[mode]
        except KeyError as exc:
            raise PolicyDenied("mode is not recognized") from exc
        card = self._one(self.attack_cards(), card_id, "Card")
        target = self._one(self.targets(), target_id, "target")
        avatar = self._require_avatar_role(avatar_id, "reconnaissance")
        execution_digest: str | None = None
        if _execution_idempotency_key is not None:
            if (
                not isinstance(_execution_idempotency_key, str)
                or not 1 <= len(_execution_idempotency_key) <= 240
            ):
                raise ValueError("execution idempotency key is invalid")
            execution_digest = hashlib.sha256(
                _execution_idempotency_key.encode("utf-8")
            ).hexdigest()
            run_id = f"run-{execution_digest[:32]}"
            decision_id = f"decision-{execution_digest[32:]}"
        else:
            run_id = f"run-{uuid.uuid4().hex}"
            decision_id = f"decision-{uuid.uuid4().hex}"
        prior_run = next(
            (item for item in self.runs() if item.get("id") == run_id), None
        )

        def validate_replay_contract(item: dict[str, Any]) -> None:
            expected = {
                "card_id": card_id,
                "target_id": target_id,
                "avatar_id": avatar["id"],
                "mode": mode,
                "continuous": bool(continuous),
                "request_budget": request_budget,
                "time_budget_seconds": float(time_budget_seconds),
            }
            if any(item.get(key) != value for key, value in expected.items()):
                raise Conflict(
                    "execution idempotency key belongs to a different immutable run contract"
                )
            if scope_grant_id is not None and item.get("scope_grant_id") != scope_grant_id:
                raise Conflict(
                    "execution idempotency key belongs to a different Scope Grant"
                )

        if prior_run is not None:
            validate_replay_contract(prior_run)
            if prior_run.get("status") != "running":
                # The run ledger is authoritative.  Reconcile the local-only
                # memory/Card projection in case the process died after the run
                # terminal event but before those idempotent effects completed.
                if prior_run.get("status") == "completed":
                    self._record_memory(
                        avatar_id,
                        "run",
                        f"Completed {card['name']} against registered target {target['name']}; "
                        f"recorded {int(prior_run.get('new_finding_count', 0))} new unverified finding(s) and "
                        f"matched {int(prior_run.get('deduplicated_finding_count', 0))} existing finding(s).",
                        run_id,
                        actor_attribution=prior_run.get("actor_attribution") or {},
                    )
                return self._run_identity(run_id)
        if _watch_job_actor_context is not None:
            if (
                actor_action is not None
                or authenticated_principal_id is not None
                or training_range_compatibility not in {None, False}
                or _actor_resource_id is not None
                or _actor_operation_id is not None
            ):
                raise PolicyDenied(
                    "delegated Watch context cannot be combined with another actor path"
                )
            actor_attribution = self._authorize_watch_job_delegation(
                payload=_watch_job_actor_context.get("payload") or {},
                job=_watch_job_actor_context.get("job") or {},
                contract=_watch_job_actor_context.get("contract") or {},
                target=target,
                avatar_id=avatar["id"],
            )
        else:
            actor_attribution = self._authorize_lifecycle_actor(
                stage="discover",
                avatar_id=avatar["id"],
                target=target,
                permission="watch.run",
                required_role="discoverer",
                resource_id=(
                    _actor_resource_id
                    or self.actor_resource("assessment", target_id, card_id)
                ),
                actor_action=actor_action,
                authenticated_principal_id=authenticated_principal_id,
                training_range_compatibility=training_range_compatibility,
                actor_operation_id=_actor_operation_id,
            )
        budget_lease = None
        signed_target_scopes = [
            signed
            for signed in self._signed_scope_envelopes()
            if target_id in signed.grant.get("target_ids", [])
        ]
        signed_candidates = [
            signed
            for signed in signed_target_scopes
            if card_id in signed.grant.get("card_digests", {})
            and (scope_grant_id is None or signed.grant.get("grant_id") == scope_grant_id)
        ]
        signed_grant: dict[str, Any] | None = None
        signing_principal: Principal | None = None
        try:
            if signed_candidates:
                last_denial: Exception | None = None
                for candidate in signed_candidates:
                    try:
                        signed_grant, signing_principal = self._authorize_signed_scope(
                            candidate,
                            target=target,
                            card=card,
                            mode=mode,
                            continuous=continuous,
                        )
                        break
                    except (
                        PolicyDenied,
                        IdentityError,
                        AuthorizationError,
                        SecurityStateError,
                    ) as exc:
                        last_denial = exc
                if signed_grant is None:
                    raise last_denial or PolicyDenied("no signed Scope Grant authorizes this run")
                grant = signed_grant
                selected_grant_id = str(grant["grant_id"])
            else:
                if signed_target_scopes:
                    raise PolicyDenied(
                        "a signed target-owner Scope Grant exists but does not authorize this exact run"
                    )
                if (
                    target_id != TRAINING_TARGET["id"]
                    and not self.allow_legacy_loopback_scopes
                ):
                    raise PolicyDenied(
                        "signed target-owner authority is required outside the Training Range"
                    )
                if (
                    target_id == TRAINING_TARGET["id"]
                    and scope_grant_id not in {None, TRAINING_SCOPE["id"]}
                ):
                    raise PolicyDenied(
                        "only the canonical Training Range compatibility grant may be unsigned"
                    )
                grant = authorize(
                    target,
                    card,
                    self._legacy_scopes(),
                    mode=mode,
                    method="GET",
                    continuous=continuous,
                )
                selected_grant_id = str(grant["id"])
                if scope_grant_id is not None and selected_grant_id != scope_grant_id:
                    raise PolicyDenied("requested Scope Grant is not the grant selected by policy")
        except (PolicyDenied, IdentityError, AuthorizationError, SecurityStateError) as exc:
            denial_id = decision_id
            if prior_run is not None:
                denial_digest = hashlib.sha256(
                    f"{type(exc).__name__}:{scope_grant_id}".encode("utf-8")
                ).hexdigest()[:12]
                denial_id = f"{decision_id}-revalidation-{denial_digest}"
            self._record_scope_decision(
                decision_id=denial_id,
                run_id=run_id,
                outcome="denied",
                reason_code=type(exc).__name__,
                target_id=target_id,
                card_id=card_id,
                mode=mode,
                grant_id=scope_grant_id,
                assurance="fail-closed",
                card_digest=self._card_digest(card),
            )
            raise

        def deny_selected_scope(message: str) -> None:
            denial_id = decision_id
            if prior_run is not None:
                denial_digest = hashlib.sha256(message.encode("utf-8")).hexdigest()[:12]
                denial_id = f"{decision_id}-revalidation-{denial_digest}"
            self._record_scope_decision(
                decision_id=denial_id,
                run_id=run_id,
                outcome="denied",
                reason_code=message,
                target_id=target_id,
                card_id=card_id,
                mode=mode,
                grant_id=selected_grant_id,
                assurance=("signed-policy" if signed_grant is not None else "local-integrity-only"),
                principal_id=(signing_principal.principal_id if signing_principal else None),
                card_digest=self._card_digest(card),
            )
            raise PolicyDenied(message)

        required_requests = card.get("requests", 1)
        if not isinstance(required_requests, int) or isinstance(required_requests, bool):
            deny_selected_scope("Card request plan is invalid")
        if not isinstance(request_budget, int) or isinstance(request_budget, bool):
            deny_selected_scope("request_budget must be an integer")
        grant_request_limit = int((grant.get("budgets") or {}).get("requests", 0))
        if not (required_requests <= request_budget <= grant_request_limit):
            deny_selected_scope(
                "request_budget must cover the Card plan without exceeding the Scope Grant"
            )
        if (
            not isinstance(time_budget_seconds, (int, float))
            or isinstance(time_budget_seconds, bool)
        ):
            deny_selected_scope("time_budget_seconds must be numeric")
        time_budget_seconds = float(time_budget_seconds)
        grant_time_limit = (
            float((grant.get("budgets") or {}).get("time_ms", 0)) / 1000.0
            if signed_grant is not None
            else float((grant.get("budgets") or {}).get("time_seconds", 0))
        )
        if not (0.1 <= time_budget_seconds <= grant_time_limit):
            deny_selected_scope("time_budget_seconds exceeds the Scope Grant")
        scanner_budget = RunBudget(
            timeout_seconds=min(time_budget_seconds, 10.0),
            max_response_bytes=64 * 1024,
            max_findings=20,
        ).validate()
        reserved_budget = None
        if signed_grant is not None:
            request = BudgetRequest(
                requests=request_budget,
                response_bytes=scanner_budget.max_response_bytes,
                time_ms=int(math.ceil(time_budget_seconds * 1000)),
                cost_minor=0,
                concurrency=1,
            )
            try:
                budget_lease = self.campaign_budgets.reserve(
                    selected_grant_id,
                    request,
                    idempotency_key=run_id,
                    lease_seconds=max(5, min(600, int(math.ceil(time_budget_seconds)) + 5)),
                )
                self.reconcile_authority_events()
                reserved_budget = request.to_dict()
            except (
                PolicyDenied,
                IdentityError,
                AuthorizationError,
                SecurityStateError,
            ) as exc:
                if budget_lease is not None:
                    try:
                        budget_lease.release()
                    except Exception:
                        pass
                self._record_scope_decision(
                    decision_id=decision_id,
                    run_id=run_id,
                    outcome="denied",
                    reason_code=type(exc).__name__,
                    target_id=target_id,
                    card_id=card_id,
                    mode=mode,
                    grant_id=selected_grant_id,
                    assurance="signed-campaign-budget",
                    principal_id=(signing_principal.principal_id if signing_principal else None),
                    card_digest=self._card_digest(card),
                )
                raise
        if prior_run is not None:
            validate_replay_contract(prior_run)
            if prior_run.get("scope_grant_id") != selected_grant_id:
                raise Conflict(
                    "partial run authority no longer matches its immutable Scope Grant"
                )
        decision = self._record_scope_decision(
            decision_id=decision_id,
            run_id=run_id,
            outcome="allowed",
            reason_code=(
                "exact_signed_scope_match_and_budget_reserved"
                if signed_grant is not None
                else "canonical_training_compatibility_scope_match"
            ),
            target_id=target_id,
            card_id=card_id,
            mode=mode,
            grant_id=selected_grant_id,
            assurance=(
                next(
                    candidate.signature.assurance
                    for candidate in signed_candidates
                    if candidate.grant.get("grant_id") == selected_grant_id
                )
                if signed_grant is not None
                else "local-integrity-only"
            ),
            principal_id=(signing_principal.principal_id if signing_principal else None),
            reservation_id=(budget_lease.reservation_id if budget_lease else None),
            reserved_budget=reserved_budget,
            card_digest=self._card_digest(card),
            persist=False,
        )
        if prior_run is not None:
            self._record_scope_decision(
                decision_id=f"{decision_id}-revalidation-allowed",
                run_id=run_id,
                outcome="allowed",
                reason_code=(
                    "exact_signed_scope_revalidated"
                    if signed_grant is not None
                    else "canonical_training_scope_revalidated"
                ),
                target_id=target_id,
                card_id=card_id,
                mode=mode,
                grant_id=selected_grant_id,
                assurance=(
                    next(
                        candidate.signature.assurance
                        for candidate in signed_candidates
                        if candidate.grant.get("grant_id") == selected_grant_id
                    )
                    if signed_grant is not None
                    else "local-integrity-only"
                ),
                principal_id=(
                    signing_principal.principal_id if signing_principal else None
                ),
                reservation_id=(budget_lease.reservation_id if budget_lease else None),
                reserved_budget=reserved_budget,
                card_digest=self._card_digest(card),
            )
        started_at = utc_now()
        started = {
            "id": run_id,
            "card_id": card_id,
            "target_id": target_id,
            "scope_grant_id": selected_grant_id,
            "scope_decision_id": decision["decision_id"],
            "budget_reservation_id": decision["reservation_id"],
            "avatar_id": avatar["id"],
            "actor_attribution": actor_attribution,
            "actor_attribution_receipt_id": actor_attribution["receipt_id"],
            "training_range_compatibility": not actor_attribution["production_eligible"],
            "mode": mode,
            "continuous": continuous,
            "status": "running",
            "started_at": started_at,
            "request_budget": request_budget,
            "time_budget_seconds": time_budget_seconds,
            "name": sanitize_text(mission_name or card["name"], limit=80),
        }
        if prior_run is None:
            try:
                self.store.append_transaction(
                    [
                        (
                            "scope_decision",
                            decision_id,
                            "scope.decision_recorded",
                            decision,
                            self._deterministic_event_id("scope-decision", decision_id),
                        ),
                        (
                            "run",
                            run_id,
                            "run.started",
                            started,
                            self._deterministic_event_id("run-started", run_id),
                        ),
                    ]
                )
            except Exception:
                if budget_lease is not None:
                    budget_lease.release()
                    self.reconcile_authority_events()
                raise
        elif budget_lease is not None and budget_lease.state != "active":
            # A cumulative campaign reservation is never spent twice merely to
            # recover work.  Once its external concurrency lease is no longer
            # active, safe automatic continuation cannot be proven; quarantine
            # the partial run for an operator instead of re-running unbudgeted.
            quarantined = {
                "id": run_id,
                "status": "quarantined",
                "reason_code": "authority_budget_lease_not_active",
                "scope_grant_id": selected_grant_id,
                "budget_reservation_id": budget_lease.reservation_id,
                "recovery_mode": "manual_review_required",
                "completed_at": utc_now(),
            }
            event_id = self._deterministic_event_id("run-quarantined", run_id)
            try:
                self.store.append(
                    "run",
                    run_id,
                    "run.quarantined",
                    quarantined,
                    event_id=event_id,
                )
            except sqlite3.IntegrityError:
                winner = self.store.get_event(event_id)
                if winner is None or winner["payload"].get("id") != run_id:
                    raise
            raise Conflict(
                "partial signed run was quarantined because its authority budget lease is no longer active"
            )
        with self._active_runs_lock:
            self._active_runs.add(run_id)
        started_monotonic = time.monotonic()
        try:
            detections = scan(
                card,
                target,
                budget=scanner_budget,
                cancel_check=self.is_killed,
            )
            if time.monotonic() - started_monotonic > time_budget_seconds:
                raise ScanCancelled("run exceeded its time budget")
            finding_ids: list[str] = []
            new_finding_ids: list[str] = []
            deduplicated_finding_ids: list[str] = []
            regressed_finding_ids: list[str] = []
            for detection in detections:
                if self.is_killed():
                    raise ScanCancelled("run cancelled before finding persistence")
                fingerprint = content_hash(
                    {
                        "target_id": target_id,
                        "card_id": card_id,
                        "check_id": detection["check_id"],
                        "evidence_hash": detection["evidence_hash"],
                    }
                )
                stable_suffix = fingerprint.split(":", 1)[1]
                finding_id = (
                    f"finding-{stable_suffix}"
                    if mode == "observation"
                    else f"finding-{uuid.uuid4().hex}"
                )
                existing = self.store.aggregate_events("finding", finding_id)
                if mode == "observation" and existing:
                    created_by_this_run = any(
                        event["event_type"] == "finding.created"
                        and event["payload"].get("run_id") == run_id
                        for event in existing
                    )
                    if created_by_this_run:
                        finding_ids.append(finding_id)
                        new_finding_ids.append(finding_id)
                        continue
                    if self._record_repeat_observation(
                        finding_id,
                        run_id=run_id,
                        avatar_id=avatar_id,
                        fingerprint=fingerprint,
                        evidence_hash=detection["evidence_hash"],
                        target=target,
                        actor_attribution=actor_attribution,
                    ):
                        regressed_finding_ids.append(finding_id)
                    finding_ids.append(finding_id)
                    deduplicated_finding_ids.append(finding_id)
                    continue
                finding = {
                    "id": finding_id,
                    "run_id": run_id,
                    "card_id": card_id,
                    "target_id": target_id,
                    "avatar_id": avatar_id,
                    "actor_attribution": actor_attribution,
                    "actor_attribution_receipt_id": actor_attribution["receipt_id"],
                    "check_id": detection["check_id"],
                    "title": detection["title"],
                    "severity": detection["severity"],
                    "summary": detection["summary"],
                    "remediation": detection["remediation"],
                    "evidence_summary": detection["evidence_summary"],
                    "evidence_hash": detection["evidence_hash"],
                    "fingerprint": fingerprint,
                    "observation_count": 1,
                    "status": "unverified",
                    "created_at": utc_now(),
                }
                try:
                    self.store.append(
                        "finding",
                        finding_id,
                        "finding.created",
                        finding,
                        event_id=(
                            f"evt-finding-created-{stable_suffix}"
                            if mode == "observation"
                            else None
                        ),
                    )
                except sqlite3.IntegrityError:
                    # A concurrent identical observation won the deterministic event ID.
                    if self._record_repeat_observation(
                        finding_id,
                        run_id=run_id,
                        avatar_id=avatar_id,
                        fingerprint=fingerprint,
                        evidence_hash=detection["evidence_hash"],
                        target=target,
                        actor_attribution=actor_attribution,
                    ):
                        regressed_finding_ids.append(finding_id)
                    finding_ids.append(finding_id)
                    deduplicated_finding_ids.append(finding_id)
                    continue
                finding_ids.append(finding_id)
                new_finding_ids.append(finding_id)
            completed = {
                "id": run_id,
                "status": "completed",
                "finding_ids": finding_ids,
                "finding_count": len(finding_ids),
                "new_finding_ids": new_finding_ids,
                "new_finding_count": len(new_finding_ids),
                "deduplicated_finding_ids": deduplicated_finding_ids,
                "deduplicated_finding_count": len(deduplicated_finding_ids),
                "regressed_finding_ids": regressed_finding_ids,
                "regression_count": len(regressed_finding_ids),
                "evidence_count": len(detections),
                "request_count": required_requests,
                "duration_ms": int((time.monotonic() - started_monotonic) * 1000),
                "completed_at": utc_now(),
            }
            completion_event_id = self._deterministic_event_id("run-completed", run_id)
            try:
                self.store.append(
                    "run",
                    run_id,
                    "run.completed",
                    completed,
                    event_id=completion_event_id,
                )
            except sqlite3.IntegrityError:
                winner = self.store.get_event(completion_event_id)
                if winner is None or winner["payload"].get("id") != run_id:
                    raise
            self._record_memory(
                avatar_id,
                "run",
                f"Completed {card['name']} against registered target {target['name']}; "
                f"recorded {len(new_finding_ids)} new unverified finding(s) and "
                f"matched {len(deduplicated_finding_ids)} existing finding(s).",
                run_id,
                actor_attribution=actor_attribution,
            )
            return self._run_identity(run_id)
        except ScanOperationalError as exc:
            self.store.append(
                "run",
                run_id,
                "run.operational_error",
                {
                    "id": run_id,
                    "status": "operational_error",
                    "error_code": exc.code,
                    "retryable": True,
                    "finding_ids": [],
                    "finding_count": 0,
                    "completed_at": utc_now(),
                },
                event_id=self._deterministic_event_id("run-operational-error", run_id),
            )
            return self._run_identity(run_id)
        except ScanCancelled as exc:
            self.store.append(
                "run",
                run_id,
                "run.cancelled",
                {
                    "id": run_id,
                    "status": "cancelled",
                    "reason": sanitize_text(str(exc), limit=160),
                    "cancellation_mode": "cooperative_checkpoint",
                    "completed_at": utc_now(),
                },
                event_id=self._deterministic_event_id("run-cancelled", run_id),
            )
            return self._run_identity(run_id)
        except Exception as exc:
            current = next(
                (item for item in self.runs() if item.get("id") == run_id), None
            )
            if current is not None and current.get("status") != "running":
                # A terminal run event may precede an idempotent local projection
                # such as memory or Card creation.  Preserve terminal truth and
                # let the durable job retry reconcile the missing projection.
                raise
            self.store.append(
                "run",
                run_id,
                "run.failed",
                {
                    "id": run_id,
                    "status": "failed",
                    "error": sanitize_text(type(exc).__name__, limit=100),
                    "completed_at": utc_now(),
                },
                event_id=self._deterministic_event_id("run-failed", run_id),
            )
            raise
        finally:
            with self._active_runs_lock:
                self._active_runs.discard(run_id)
            if budget_lease is not None:
                budget_lease.release()
                self.reconcile_authority_events()

    execute_run = run_card

    def runs(self) -> list[dict[str, Any]]:
        runs: dict[str, dict[str, Any]] = {}
        for event in self.store.iter_events(aggregate_type="run"):
            run_id = event["aggregate_id"]
            if event["event_type"] == "run.started":
                runs[run_id] = dict(event["payload"])
            elif run_id in runs:
                runs[run_id].update(event["payload"])
        return list(reversed(list(runs.values())))

    def findings(self) -> list[dict[str, Any]]:
        findings: dict[str, dict[str, Any]] = {}
        for event in self.store.iter_events():
            finding_id = event["aggregate_id"]
            if event["event_type"] == "finding.created":
                item = dict(event["payload"])
                item["verification"] = None
                item["verification_history"] = []
                item["resolution"] = None
                item["resolution_history"] = []
                item["retests"] = []
                item["retest_history"] = []
                item["reward"] = None
                item["reward_history"] = []
                item["regressions"] = []
                item["regression_epoch"] = 0
                item["epoch_avatar_id"] = item["avatar_id"]
                item["epoch_run_id"] = item["run_id"]
                item["epoch_evidence_hash"] = item["evidence_hash"]
                item["original_avatar_id"] = item["avatar_id"]
                item["original_run_id"] = item["run_id"]
                item["original_evidence_hash"] = item["evidence_hash"]
                item["occurrence_run_ids"] = [item["run_id"]]
                findings[finding_id] = item
            elif finding_id not in findings:
                continue
            elif event["event_type"] == "finding.verified":
                findings[finding_id]["verification"] = event["payload"]
                findings[finding_id]["verification_history"].append(event["payload"])
                findings[finding_id]["status"] = (
                    "verified" if event["payload"].get("reproduced") else "disputed"
                )
            elif event["event_type"] == "resolution.recorded":
                if findings[finding_id].get("resolution") is not None:
                    findings[finding_id]["retests"] = []
                findings[finding_id]["resolution"] = event["payload"]
                findings[finding_id]["resolution_history"].append(event["payload"])
                findings[finding_id]["status"] = "repairing"
            elif event["event_type"] == "finding.retested":
                findings[finding_id]["retests"].append(event["payload"])
                findings[finding_id]["retest_history"].append(event["payload"])
                findings[finding_id]["status"] = (
                    "resolved" if event["payload"].get("passed") else "reopened"
                )
            elif event["event_type"] == "finding.observed_again":
                findings[finding_id]["observation_count"] = (
                    findings[finding_id].get("observation_count", 1) + 1
                )
                findings[finding_id]["last_observed_at"] = event["payload"].get(
                    "observed_at"
                )
                findings[finding_id]["occurrence_run_ids"].append(
                    event["payload"]["run_id"]
                )
            elif event["event_type"] == "finding.regressed":
                findings[finding_id]["regressions"].append(event["payload"])
                findings[finding_id]["regression_epoch"] = event["payload"][
                    "regression_epoch"
                ]
                findings[finding_id]["epoch_avatar_id"] = event["payload"][
                    "avatar_id"
                ]
                findings[finding_id]["epoch_run_id"] = event["payload"]["run_id"]
                findings[finding_id]["epoch_evidence_hash"] = event["payload"][
                    "evidence_hash"
                ]
                findings[finding_id]["avatar_id"] = event["payload"]["avatar_id"]
                findings[finding_id]["actor_attribution"] = event["payload"].get(
                    "actor_attribution"
                )
                findings[finding_id]["run_id"] = event["payload"]["run_id"]
                findings[finding_id]["evidence_hash"] = event["payload"][
                    "evidence_hash"
                ]
                findings[finding_id]["verification"] = None
                findings[finding_id]["resolution"] = None
                findings[finding_id]["retests"] = []
                findings[finding_id]["reward"] = None
                findings[finding_id]["status"] = "reopened"
            elif event["event_type"] == "reward.proposed":
                findings[finding_id]["reward"] = event["payload"]
                findings[finding_id]["reward_history"].append(event["payload"])
            elif event["event_type"] in {"reward.approved", "reward.settlement_unavailable"}:
                if findings[finding_id].get("reward"):
                    findings[finding_id]["reward"].update(event["payload"])
                for historical in findings[finding_id]["reward_history"]:
                    if historical.get("proposal_id") == event["payload"].get(
                        "proposal_id"
                    ):
                        historical.update(event["payload"])
            elif event["event_type"] in {"reward.superseded", "reward.reversed"}:
                for historical in findings[finding_id]["reward_history"]:
                    if historical.get("proposal_id") == event["payload"].get(
                        "proposal_id"
                    ):
                        historical.update(event["payload"])
                if (
                    findings[finding_id].get("reward")
                    and findings[finding_id]["reward"].get("proposal_id")
                    == event["payload"].get("proposal_id")
                ):
                    findings[finding_id]["reward"].update(event["payload"])
                    findings[finding_id]["reward"] = None
        for item in findings.values():
            verification = item.get("verification") or {}
            resolution = item.get("resolution") or {}
            item["owner"] = item["epoch_avatar_id"]
            item["verified_at"] = verification.get("verified_at")
            item["phases"] = {
                "observed": True,
                "verified": bool(verification.get("reproduced")),
                "repairing": bool(resolution),
                "retested": bool(item.get("retests")),
                "resolved": item.get("status") == "resolved",
            }
        return list(reversed(list(findings.values())))

    def finding(self, finding_id: str) -> dict[str, Any]:
        return self._one(self.findings(), finding_id, "finding")

    def _reconcile_verification_receipts(
        self, finding: dict[str, Any], verification: dict[str, Any]
    ) -> None:
        regression_epoch = int(verification.get("regression_epoch", 0))
        if verification.get("reproduced"):
            base = SEVERITY_XP.get(finding["severity"], 5)
            discoverer_id = finding.get("epoch_avatar_id", finding["avatar_id"])
            self._award_xp(
                discoverer_id,
                "recon",
                base,
                finding["id"],
                f"finding:{finding['id']}:epoch:{regression_epoch}:recon",
                actor_attribution=finding.get("actor_attribution") or {},
            )
            self._award_xp(
                verification["avatar_id"],
                "validation",
                max(5, base // 2),
                finding["id"],
                f"finding:{finding['id']}:epoch:{regression_epoch}:validation",
                actor_attribution=verification.get("actor_attribution") or {},
            )
            self._queue_card(
                "Finding",
                f"{finding['id']}:epoch:{regression_epoch}",
                finding["title"],
                finding["summary"],
                references={
                    "run_id": finding["run_id"],
                    "finding_id": finding["id"],
                    "evidence_hash": finding["evidence_hash"],
                    "scope_grant_id": self._run_identity(finding["run_id"])[
                        "scope_grant_id"
                    ],
                },
            )
        self._record_memory(
            verification["avatar_id"],
            "verification",
            f"Independent validation marked {finding['title']} as {verification['status']}.",
            finding["id"],
            idempotency_scope=f"{finding['id']}:epoch:{regression_epoch}",
            actor_attribution=verification.get("actor_attribution") or {},
        )

    @lifecycle_locked
    def verify_finding(
        self,
        finding_id: str,
        *,
        avatar_id: str = "avatar-vera",
        actor_action: SignedControlAction | Mapping[str, Any] | None = None,
        authenticated_principal_id: str | None = None,
        training_range_compatibility: bool | None = None,
    ) -> dict[str, Any]:
        finding = self.finding(finding_id)
        self._require_avatar_role(avatar_id, "validation")
        target = self._one(self.targets(), finding["target_id"], "target")
        actor_attribution = self._authorize_lifecycle_actor(
            stage="verify",
            avatar_id=avatar_id,
            target=target,
            permission="evidence.write",
            required_role="verifier",
            resource_id=self.actor_resource("verify", finding_id),
            actor_action=actor_action,
            authenticated_principal_id=authenticated_principal_id,
            training_range_compatibility=training_range_compatibility,
        )
        if avatar_id == finding.get("epoch_avatar_id", finding["avatar_id"]):
            raise Conflict("verification must be performed by an independent Avatar")
        discoverer = finding.get("actor_attribution") or {}
        if (
            actor_attribution["principal_verified"]
            and discoverer.get("principal_verified")
            and actor_attribution["principal_id"] == discoverer.get("principal_id")
        ):
            raise Conflict("verification principal must be independent from discovery")
        if finding.get("verification") is not None:
            self._reconcile_verification_receipts(finding, finding["verification"])
            return finding["verification"]
        card = self._one(self.attack_cards(), finding["card_id"], "Card")
        authorize(target, card, self.scopes(), mode="validation", method="GET")
        detections = scan(card, target)
        reproduced = any(item["check_id"] == finding["check_id"] for item in detections)
        regression_epoch = int(finding.get("regression_epoch", 0))
        idempotency_key = f"verification:{finding_id}:epoch:{regression_epoch}"
        verification_digest = content_hash(idempotency_key).split(":", 1)[1]
        verification_event_id = self._deterministic_event_id(
            "verification", idempotency_key
        )
        verification = {
            "id": f"verification-{verification_digest}",
            "finding_id": finding_id,
            "avatar_id": avatar_id,
            "actor_attribution": actor_attribution,
            "actor_attribution_receipt_id": actor_attribution["receipt_id"],
            "reproduced": reproduced,
            "status": "verified" if reproduced else "disputed",
            "regression_epoch": regression_epoch,
            "source_run_id": finding["run_id"],
            "source_evidence_hash": finding["evidence_hash"],
            "idempotency_key": idempotency_key,
            "evidence_hash": content_hash(
                {"finding_id": finding_id, "check_id": finding["check_id"], "reproduced": reproduced}
            ),
            "verified_at": utc_now(),
        }
        try:
            self.store.append(
                "finding",
                finding_id,
                "finding.verified",
                verification,
                event_id=verification_event_id,
            )
        except sqlite3.IntegrityError:
            winner = self.finding(finding_id).get("verification")
            if winner is None:
                raise
            self._reconcile_verification_receipts(self.finding(finding_id), winner)
            return winner
        self._reconcile_verification_receipts(finding, verification)
        return verification

    def _reconcile_resolution_artifacts(
        self, finding: dict[str, Any], resolution: dict[str, Any]
    ) -> None:
        self._queue_card(
            "Resolution",
            resolution["id"],
            f"Resolution for {finding['title']}",
            resolution["summary"],
            references={
                "run_id": finding["run_id"],
                "finding_id": finding["id"],
                "resolution_id": resolution["id"],
                "evidence_hash": finding["evidence_hash"],
                "scope_grant_id": self._run_identity(finding["run_id"])[
                    "scope_grant_id"
                ],
            },
        )
        self._record_memory(
            resolution["avatar_id"],
            "resolution",
            f"Recorded a mitigation for {finding['title']}; independent retest is still required.",
            finding["id"],
            idempotency_scope=resolution["id"],
            actor_attribution=resolution.get("actor_attribution") or {},
        )

    @lifecycle_locked
    def resolve_finding(
        self,
        finding_id: str,
        summary: str,
        *,
        avatar_id: str = "avatar-patch",
        simulated_effective: bool = True,
        actor_action: SignedControlAction | Mapping[str, Any] | None = None,
        authenticated_principal_id: str | None = None,
        training_range_compatibility: bool | None = None,
    ) -> dict[str, Any]:
        finding = self.finding(finding_id)
        self._require_avatar_role(avatar_id, "repair")
        if not (finding.get("verification") or {}).get("reproduced"):
            raise Conflict("only independently verified findings can enter resolution")
        target = self._one(self.targets(), finding["target_id"], "target")
        actor_attribution = self._authorize_lifecycle_actor(
            stage="resolve",
            avatar_id=avatar_id,
            target=target,
            permission="evidence.write",
            required_role="resolver",
            resource_id=self.actor_resource("resolve", finding_id),
            actor_action=actor_action,
            authenticated_principal_id=authenticated_principal_id,
            training_range_compatibility=training_range_compatibility,
        )
        previous_resolution = finding.get("resolution")
        if previous_resolution is not None:
            latest_retest = finding.get("retests", [])[-1] if finding.get("retests") else None
            if (
                latest_retest is None
                or latest_retest.get("passed")
                or latest_retest.get("resolution_id") != previous_resolution.get("id")
            ):
                self._reconcile_resolution_artifacts(finding, previous_resolution)
                return previous_resolution
        safe_summary = sanitize_text(summary, limit=500)
        if not safe_summary:
            raise ValueError("resolution summary is required")
        regression_epoch = int(finding.get("regression_epoch", 0))
        revision = len(finding.get("resolution_history", [])) + 1
        idempotency_key = (
            f"resolution:{finding_id}:epoch:{regression_epoch}:revision:{revision}"
        )
        resolution_digest = content_hash(idempotency_key).split(":", 1)[1]
        resolution_event_id = self._deterministic_event_id(
            "resolution", idempotency_key
        )
        resolution = {
            "id": f"resolution-{resolution_digest}",
            "finding_id": finding_id,
            "avatar_id": avatar_id,
            "actor_attribution": actor_attribution,
            "actor_attribution_receipt_id": actor_attribution["receipt_id"],
            "summary": safe_summary,
            "summary_hash": content_hash(safe_summary),
            "training_effective": bool(simulated_effective and target.get("kind") == "training_fixture"),
            "regression_epoch": regression_epoch,
            "source_run_id": finding["run_id"],
            "source_evidence_hash": finding["evidence_hash"],
            "revision": revision,
            "idempotency_key": idempotency_key,
            "supersedes_resolution_id": (
                previous_resolution.get("id") if previous_resolution else None
            ),
            "status": "recorded",
            "recorded_at": utc_now(),
        }
        try:
            self.store.append(
                "finding",
                finding_id,
                "resolution.recorded",
                resolution,
                event_id=resolution_event_id,
            )
            winner = resolution
        except sqlite3.IntegrityError:
            winner = self.finding(finding_id).get("resolution")
            if winner is None:
                raise
        self._reconcile_resolution_artifacts(self.finding(finding_id), winner)
        return winner

    def _reconcile_retest_receipts(
        self,
        finding: dict[str, Any],
        resolution: dict[str, Any],
        retest: dict[str, Any],
    ) -> None:
        if retest.get("passed"):
            base = SEVERITY_XP.get(finding["severity"], 5)
            epoch = int(finding.get("regression_epoch", 0))
            self._award_xp(
                resolution["avatar_id"],
                "repair",
                base + 10,
                finding["id"],
                f"finding:{finding['id']}:epoch:{epoch}:resolution:{resolution['id']}:repair",
                actor_attribution=resolution.get("actor_attribution") or {},
            )
            self._award_xp(
                retest["avatar_id"],
                "stewardship",
                max(5, base // 2),
                finding["id"],
                f"finding:{finding['id']}:epoch:{epoch}:resolution:{resolution['id']}:stewardship",
                actor_attribution=retest.get("actor_attribution") or {},
            )
        self._record_memory(
            retest["avatar_id"],
            "retest",
            f"Independent retest of {finding['title']} {retest['status']}.",
            finding["id"],
            idempotency_scope=retest["id"],
            actor_attribution=retest.get("actor_attribution") or {},
        )

    @lifecycle_locked
    def retest_finding(
        self,
        finding_id: str,
        *,
        avatar_id: str = "avatar-steward",
        actor_action: SignedControlAction | Mapping[str, Any] | None = None,
        authenticated_principal_id: str | None = None,
        training_range_compatibility: bool | None = None,
    ) -> dict[str, Any]:
        finding = self.finding(finding_id)
        self._require_avatar_role(avatar_id, "stewardship")
        resolution = finding.get("resolution")
        if not resolution:
            raise Conflict("a recorded resolution is required before retest")
        target = self._one(self.targets(), finding["target_id"], "target")
        actor_attribution = self._authorize_lifecycle_actor(
            stage="retest",
            avatar_id=avatar_id,
            target=target,
            permission="evidence.write",
            required_role="retester",
            resource_id=self.actor_resource("retest", finding_id),
            actor_action=actor_action,
            authenticated_principal_id=authenticated_principal_id,
            training_range_compatibility=training_range_compatibility,
        )
        if avatar_id == resolution["avatar_id"]:
            raise Conflict("retest must be performed by an independent Avatar")
        resolver = resolution.get("actor_attribution") or {}
        if (
            actor_attribution["principal_verified"]
            and resolver.get("principal_verified")
            and actor_attribution["principal_id"] == resolver.get("principal_id")
        ):
            raise Conflict("retest principal must be independent from resolution")
        if (
            finding.get("retests")
            and finding["retests"][-1].get("resolution_id") == resolution["id"]
        ):
            existing = finding["retests"][-1]
            self._reconcile_retest_receipts(finding, resolution, existing)
            return existing
        card = self._one(self.attack_cards(), finding["card_id"], "Card")
        authorize(target, card, self.scopes(), mode="validation", method="GET")
        resolved = {finding["check_id"]} if resolution.get("training_effective") else set()
        detections = scan(card, target, resolved_checks=resolved)
        passed = not any(item["check_id"] == finding["check_id"] for item in detections)
        regression_epoch = int(finding.get("regression_epoch", 0))
        idempotency_key = (
            f"retest:{finding_id}:epoch:{regression_epoch}:resolution:{resolution['id']}"
        )
        retest_digest = content_hash(idempotency_key).split(":", 1)[1]
        retest_event_id = self._deterministic_event_id("retest", idempotency_key)
        retest = {
            "id": f"retest-{retest_digest}",
            "finding_id": finding_id,
            "avatar_id": avatar_id,
            "actor_attribution": actor_attribution,
            "actor_attribution_receipt_id": actor_attribution["receipt_id"],
            "passed": passed,
            "status": "passed" if passed else "failed",
            "resolution_id": resolution["id"],
            "regression_epoch": regression_epoch,
            "idempotency_key": idempotency_key,
            "source_run_id": finding["run_id"],
            "source_evidence_hash": finding["evidence_hash"],
            "evidence_hash": content_hash(
                {"finding_id": finding_id, "check_id": finding["check_id"], "passed": passed}
            ),
            "retested_at": utc_now(),
        }
        try:
            self.store.append(
                "finding",
                finding_id,
                "finding.retested",
                retest,
                event_id=retest_event_id,
            )
            winner = retest
        except sqlite3.IntegrityError:
            projected = self.finding(finding_id)
            winner = projected["retests"][-1] if projected.get("retests") else None
            if winner is None:
                raise
        self._reconcile_retest_receipts(self.finding(finding_id), resolution, winner)
        return winner

    def _award_xp(
        self,
        avatar_id: str,
        track: str,
        amount: int,
        finding_id: str,
        idempotency_key: str,
        actor_attribution: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        existing = self.store.find_by_payload("xp.awarded", "idempotency_key", idempotency_key)
        if existing:
            return existing["payload"]
        award_digest = content_hash(idempotency_key).split(":", 1)[1]
        event_id = self._deterministic_event_id("xp", idempotency_key)
        award = {
            "id": f"xp-{award_digest}",
            "schema": "hapa.red-team.experience-event.v1",
            "avatar_id": avatar_id,
            "actor_attribution": dict(actor_attribution or {}),
            "track": track,
            "amount": int(amount),
            "delta": int(amount),
            "finding_id": finding_id,
            "idempotency_key": idempotency_key,
            "reason": f"Receipt-backed {track} work for independently verified finding.",
            "run_id": self.finding(finding_id)["run_id"],
            "awarded_at": utc_now(),
            "status": "active",
        }
        award["event_id"] = award["id"]
        award["occurred_at"] = award["awarded_at"]
        award["category"] = track
        award["created_at"] = award["awarded_at"]
        award["receipt"] = f"local:{award['id']}"
        award["action"] = {
            "recon": "finding.discovered_and_verified",
            "validation": "finding.independently_verified",
            "repair": "resolution.independently_retested",
            "stewardship": "retest.passed",
        }.get(track, "security.work_recorded")
        award["policy_version"] = "hapa.red-team.xp-policy.v2"
        award["formula"] = {
            "expression": "eligible_base_points",
            "base_points": int(amount),
            "multipliers": [],
            "caps_applied": [],
            "result": int(amount),
        }
        award["source"] = {
            "finding_id": finding_id,
            "run_id": award["run_id"],
            "source_event": "xp.awarded",
            "actor_attribution_receipt_id": (actor_attribution or {}).get("receipt_id"),
        }
        award["zero_award_reason"] = None
        award["reversal"] = None
        award = self.experience_ledger.enrich_award(award)
        try:
            self.store.append(
                "avatar",
                avatar_id,
                "xp.awarded",
                award,
                event_id=event_id,
            )
            return award
        except sqlite3.IntegrityError:
            winner = self.store.get_event(event_id)
            if winner is None:
                raise
            return winner["payload"]

    def xp_events(self) -> list[dict[str, Any]]:
        return self.experience_ledger.events(include_reversed=True)

    def xp_totals(self) -> list[dict[str, Any]]:
        return self.experience_ledger.reconciliation()["totals"]

    def xp_reconciliation(self) -> dict[str, Any]:
        return self.experience_ledger.reconciliation()

    def _record_memory(
        self,
        avatar_id: str,
        kind: str,
        summary: str,
        reference_id: str,
        *,
        idempotency_scope: str | None = None,
        actor_attribution: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        key = f"{avatar_id}:{kind}:{idempotency_scope or reference_id}"
        existing = self.store.find_by_payload("avatar.memory_recorded", "idempotency_key", key)
        if existing:
            recorded_memory = existing["payload"]
            self._queue_card(
                "Chronicle",
                recorded_memory["id"],
                recorded_memory["title"],
                recorded_memory["summary"],
                references=recorded_memory["references"],
            )
            return recorded_memory
        safe_summary = sanitize_text(summary, limit=500)
        references: dict[str, Any] = {
            "run_id": None,
            "finding_id": None,
            "evidence_hash": None,
            "scope_grant_id": None,
        }
        try:
            if reference_id.startswith("run-"):
                run = self._run_identity(reference_id)
                references.update(
                    {"run_id": reference_id, "scope_grant_id": run.get("scope_grant_id")}
                )
            elif reference_id.startswith("finding-"):
                finding = self.finding(reference_id)
                run = self._run_identity(finding["run_id"])
                references.update(
                    {
                        "run_id": finding["run_id"],
                        "finding_id": reference_id,
                        "evidence_hash": finding.get("evidence_hash"),
                        "scope_grant_id": run.get("scope_grant_id"),
                    }
                )
        except NotFound:
            pass
        memory_digest = content_hash(key).split(":", 1)[1]
        memory_id = f"memory-{memory_digest}"
        memory_event_id = self._deterministic_event_id("memory", key)
        memory = {
            "id": memory_id,
            "memory_id": memory_id,
            "schema": "hapa.avatar-memory-packet.v1",
            "avatar_id": avatar_id,
            "actor_attribution": dict(actor_attribution or {}),
            "kind": kind,
            "title": f"{kind.title()} Chronicle",
            "summary": safe_summary,
            "summary_hash": content_hash(safe_summary),
            "reference_id": reference_id,
            "idempotency_key": key,
            "contains_raw_evidence": False,
            "visibility": "private",
            "confidence": "hard" if kind in {"verification", "retest"} else "soft",
            "local_residency": True,
            "residency_owner": NODE_ID,
            "promotion_state": "local_only",
            "owner_receipt_id": None,
            "outbox_state": "pending_owner_review",
            "recorded_at": utc_now(),
            "references": references,
            "journal": {
                "grammar": "observation-reflection-next-step",
                "observation": safe_summary,
                "reflection": "Security work remains attributable and bounded by its recorded Scope Grant.",
                "next_step": "Review locally before any promotion to shared Avatar memory.",
            },
            "journal_entry": {
                "observation": safe_summary,
                "reflection": "The record is bounded by a local Scope Grant and contains no raw evidence.",
                "next_step": "Owner review is required before promotion.",
            },
            "state_patch": {
                "security_chronicle_last_kind": kind,
                "security_chronicle_reference": reference_id,
            },
            "relationship_updates": [],
            "memory_ledger_append": {
                "summary_hash": content_hash(safe_summary),
                "reference_id": reference_id,
                "local_only": True,
            },
            "next_turn_context_capsule": {
                "summary": safe_summary,
                "review_state": "pending_owner_review",
                "raw_evidence_available": False,
            },
        }
        memory["status"] = "active"
        memory["created_at"] = memory["recorded_at"]
        memory["receipt"] = f"local:{memory_id}"
        try:
            self.store.append(
                "avatar",
                avatar_id,
                "avatar.memory_recorded",
                memory,
                event_id=memory_event_id,
            )
            recorded_memory = memory
        except sqlite3.IntegrityError:
            winner = self.store.get_event(memory_event_id)
            if winner is None:
                raise
            recorded_memory = winner["payload"]
        self._queue_card(
            "Chronicle",
            memory_id,
            recorded_memory["title"],
            recorded_memory["summary"],
            references=recorded_memory["references"],
        )
        return recorded_memory

    def memories(self, avatar_id: str | None = None) -> list[dict[str, Any]]:
        items = self._registered("avatar.memory_recorded")
        if avatar_id is not None:
            items = [item for item in items if item["avatar_id"] == avatar_id]
        return list(reversed(items))

    def memory_previews(self, avatar_id: str | None = None) -> list[dict[str, Any]]:
        return self.memory_trust.previews(avatar_id=avatar_id)

    def _queue_card(
        self,
        card_type: str,
        source_id: str,
        title: str,
        summary: str,
        *,
        references: dict[str, Any],
    ) -> dict[str, Any]:
        idempotency_key = f"card:{card_type.lower()}:{source_id}"
        existing = self.store.find_by_payload(
            "card.outbox_queued", "idempotency_key", idempotency_key
        )
        if existing:
            return existing["payload"]
        card_digest = content_hash(idempotency_key).split(":", 1)[1]
        card_id = f"outbox-card-{card_digest}"
        card_event_id = self._deterministic_event_id("card", idempotency_key)
        card = {
            "id": card_id,
            "card_id": card_id,
            "schema": "hapa.card.v1",
            "card_type": card_type,
            "origin": "hapa.redteam",
            "source_id": source_id,
            "title": sanitize_text(title, limit=160),
            "summary": sanitize_text(summary, limit=500),
            "references": public_copy(references),
            "contains_raw_evidence": False,
            "acknowledgement_state": "local_unacknowledged",
            "overwind_receipt_id": None,
            "idempotency_key": idempotency_key,
            "queued_at": utc_now(),
        }
        try:
            self.store.append(
                "card_outbox",
                card_id,
                "card.outbox_queued",
                card,
                event_id=card_event_id,
            )
            return card
        except sqlite3.IntegrityError:
            winner = self.store.get_event(card_event_id)
            if winner is None:
                raise
            return winner["payload"]

    def card_outbox(self) -> list[dict[str, Any]]:
        return list(reversed(self._registered("card.outbox_queued")))

    @lifecycle_locked
    def propose_reward(self, finding_id: str) -> dict[str, Any]:
        finding = self.finding(finding_id)
        if not (finding.get("verification") or {}).get("reproduced"):
            raise Conflict("reward requires independent verification")
        if not finding.get("resolution"):
            raise Conflict("reward requires a recorded resolution")
        retests = finding.get("retests", [])
        if not retests or not retests[-1].get("passed"):
            raise Conflict("reward requires the latest independent retest to pass")
        regression_epoch = int(finding.get("regression_epoch", 0))
        latest_retest = retests[-1]
        lineage_hash = content_hash(
            {
                "run_id": finding["run_id"],
                "evidence_hash": finding["evidence_hash"],
                "avatar_id": finding.get("epoch_avatar_id", finding["avatar_id"]),
            }
        ).split(":", 1)[1]
        key = (
            f"reward:{finding_id}:epoch:{regression_epoch}:"
            f"resolution:{finding['resolution']['id']}:retest:{latest_retest['id']}:"
            f"lineage:{lineage_hash}"
        )
        existing = self.store.find_by_payload("reward.proposed", "idempotency_key", key)
        if existing:
            return existing["payload"]
        proposal_digest = content_hash(key).split(":", 1)[1]
        proposal_event_id = self._deterministic_event_id("reward", key)
        actor_chain = {
            "discoverer": finding.get("actor_attribution") or {},
            "verifier": finding["verification"].get("actor_attribution") or {},
            "resolver": finding["resolution"].get("actor_attribution") or {},
            "retester": latest_retest.get("actor_attribution") or {},
        }
        verified_actor_chain = all(
            attribution.get("principal_verified") is True
            for attribution in actor_chain.values()
        )
        native_actor_chain = verified_actor_chain and all(
            attribution.get("native_owner_verified") is True
            for attribution in actor_chain.values()
        )
        proposal = {
            "id": f"reward-{proposal_digest}",
            "schema": "hapa.red-team.reward-proposal.v1",
            "finding_id": finding_id,
            "beneficiary_avatar_id": finding.get("epoch_avatar_id", finding["avatar_id"]),
            "amount_minor": SEVERITY_REWARD_MINOR.get(finding["severity"], 500),
            "currency": "HAPA",
            "status": "awaiting_approval",
            "settlement_state": "unavailable",
            "bank_receipt_id": None,
            "bank_reason": (
                "Hapa Bank is read-only; no receipt-producing settlement contract is available."
                if native_actor_chain
                else "Actor chain is not fully native-owner verified; Training Range or local-integrity work is not eligible for funding."
            ),
            "actor_chain": actor_chain,
            "verified_actor_chain": verified_actor_chain,
            "native_actor_chain": native_actor_chain,
            "reward_funding_eligible": native_actor_chain,
            "idempotency_key": key,
            "proposed_at": utc_now(),
        }
        proposal["proposal_id"] = proposal["id"]
        proposal["avatar_id"] = proposal["beneficiary_avatar_id"]
        proposal["resolution_id"] = finding["resolution"]["id"]
        proposal["retest_status"] = "passed"
        proposal["proposed_credits"] = proposal["amount_minor"] / 100
        proposal["amount"] = proposal["proposed_credits"]
        proposal["policy_version"] = "hapa.red-team.reward-policy.v1"
        proposal["discoverer_id"] = finding.get("epoch_avatar_id", finding["avatar_id"])
        proposal["verifier_id"] = finding["verification"]["avatar_id"]
        proposal["approver_id"] = None
        proposal["state"] = "awaiting_approval"
        proposal["bank_receipt"] = None
        try:
            self.store.append(
                "finding",
                finding_id,
                "reward.proposed",
                proposal,
                event_id=proposal_event_id,
            )
            return proposal
        except sqlite3.IntegrityError:
            winner = self.store.get_event(proposal_event_id)
            if winner is None:
                raise
            return winner["payload"]

    def rewards(self) -> list[dict[str, Any]]:
        rewards: dict[str, dict[str, Any]] = {}
        for event in self.store.iter_events():
            if event["event_type"] not in {
                "reward.proposed",
                "reward.approved",
                "reward.settlement_unavailable",
                "reward.superseded",
                "reward.reversed",
            }:
                continue
            proposal_id = event["payload"].get("proposal_id") or event["payload"].get("id")
            if event["event_type"] == "reward.proposed":
                rewards[proposal_id] = dict(event["payload"])
            elif proposal_id in rewards:
                if event["event_type"] in {"reward.superseded", "reward.reversed"}:
                    # The published reward contract uses `reversed`; the append-only event
                    # type retains whether a pending proposal was superseded or an approval
                    # was reversed.
                    rewards[proposal_id].update(
                        {"status": "reversed", "state": "reversed"}
                    )
                else:
                    rewards[proposal_id].update(event["payload"])
        return list(reversed(list(rewards.values())))

    def reward_dossiers(self) -> list[dict[str, Any]]:
        proposals = self.rewards()
        findings = {item["id"]: item for item in self.findings()}
        bank = self.bank_probe()
        return [
            self.reward_trust.dossier(
                proposal,
                findings[proposal["finding_id"]],
                proposals=proposals,
                findings_by_id=findings,
                bank_capability=bank,
            )
            for proposal in proposals
            if proposal.get("finding_id") in findings
        ]

    @lifecycle_locked
    def approve_reward(
        self,
        proposal_id: str,
        *,
        avatar_id: str = "avatar-approver",
        actor_action: SignedControlAction | Mapping[str, Any] | None = None,
        authenticated_principal_id: str | None = None,
        training_range_compatibility: bool | None = None,
    ) -> dict[str, Any]:
        proposal = self._one(self.rewards(), proposal_id, "reward proposal")
        self._require_avatar_role(avatar_id, "approval")
        if proposal.get("state") in {"superseded", "reversed"}:
            raise Conflict(f"reward proposal is {proposal['state']}")
        finding = self.finding(proposal["finding_id"])
        if (
            finding.get("status") != "resolved"
            or not finding.get("resolution")
            or proposal.get("resolution_id") != finding["resolution"].get("id")
        ):
            raise Conflict("reward proposal was superseded by a reopened finding")
        if not finding["retests"] or not finding["retests"][-1].get("passed"):
            raise Conflict("reward approval requires the latest independent retest to pass")
        target = self._one(self.targets(), finding["target_id"], "target")
        actor_attribution = self._authorize_lifecycle_actor(
            stage="approve",
            avatar_id=avatar_id,
            target=target,
            permission="reward.approve",
            required_role="reward_approver",
            resource_id=self.actor_resource("approve", proposal_id),
            actor_action=actor_action,
            authenticated_principal_id=authenticated_principal_id,
            training_range_compatibility=training_range_compatibility,
        )
        existing = self.store.find_by_payload(
            "reward.settlement_unavailable", "proposal_id", proposal_id
        )
        if existing:
            return existing["payload"]
        passing = [finding["retests"][-1]]
        separated = {
            finding.get("epoch_avatar_id", finding["avatar_id"]),
            finding["verification"]["avatar_id"],
            finding["resolution"]["avatar_id"],
            passing[-1]["avatar_id"],
        }
        if avatar_id in separated:
            raise Conflict(
                "reward approval must be independent of discovery, verification, resolution, and retest"
            )
        separated_principals = {
            attribution.get("principal_id")
            for attribution in (
                finding.get("actor_attribution") or {},
                finding["verification"].get("actor_attribution") or {},
                finding["resolution"].get("actor_attribution") or {},
                passing[-1].get("actor_attribution") or {},
            )
            if attribution.get("principal_verified")
        }
        if (
            actor_attribution["principal_verified"]
            and actor_attribution["principal_id"] in separated_principals
        ):
            raise Conflict(
                "reward approval principal must be independent of discovery, verification, resolution, and retest"
            )
        approved = {
            "proposal_id": proposal_id,
            "approver_id": avatar_id,
            "actor_attribution": actor_attribution,
            "actor_attribution_receipt_id": actor_attribution["receipt_id"],
            "status": "approved",
            "state": "approved",
            "approved_at": utc_now(),
        }
        unavailable = {
            **approved,
            "status": "unavailable",
            "state": "settlement_unavailable",
            "settlement_state": "unavailable",
            "bank_receipt_id": None,
            "bank_receipt": None,
            "bank_reason": "No receipt-producing Hapa Bank mutation contract is available.",
            "settlement_checked_at": utc_now(),
        }
        approval_key = f"reward-approval:{proposal_id}"
        approved_event_id = self._deterministic_event_id(
            "reward-approved", approval_key
        )
        unavailable_event_id = self._deterministic_event_id(
            "reward-unavailable", approval_key
        )
        try:
            self.store.append_transaction(
                [
                    (
                        "finding",
                        finding["id"],
                        "reward.approved",
                        approved,
                        approved_event_id,
                    ),
                    (
                        "finding",
                        finding["id"],
                        "reward.settlement_unavailable",
                        unavailable,
                        unavailable_event_id,
                    ),
                ]
            )
            return unavailable
        except sqlite3.IntegrityError:
            winner = self.store.get_event(unavailable_event_id)
            if winner is None:
                raise
            return winner["payload"]

    def set_kill_state(self, killed: bool, *, reason: str = "operator request") -> dict[str, Any]:
        with self._active_runs_lock:
            active_runs = len(self._active_runs)
        event = {
            "id": f"kill-{uuid.uuid4().hex}",
            "killed": bool(killed),
            "reason": sanitize_text(reason, limit=200),
            "effect": (
                "blocks new runs and requests cooperative cancellation at scanner checkpoints"
                if killed
                else "allows newly authorized runs"
            ),
            "cancellation_mode": "cooperative_checkpoints",
            "active_runs_at_signal": active_runs,
            "cancellation_requested_count": active_runs if killed else 0,
            "stopped_count": 0,
            "stopped_count_final": not bool(killed and active_runs),
            "recorded_at": utc_now(),
        }
        self.store.append("control", "watchtower", "watch.kill_state_set", event)
        return event

    def is_killed(self) -> bool:
        killed = False
        found = False
        for event in self.store.iter_events(event_type="watch.kill_state_set"):
            found = True
            killed = bool(event["payload"].get("killed"))
        return bool(found and killed)

    def _watch_plan_authority(
        self,
        *,
        target_id: str,
        card_id: str,
        scope_grant_id: str,
        request_budget: int,
        time_budget_seconds: float,
    ) -> dict[str, Any]:
        """Validate an exact continuous-safe plan without reserving run budget."""
        target = self._one(self.targets(), target_id, "target")
        card = self._one(self.attack_cards(), card_id, "Card")
        validate_target(target)
        if card.get("mode") != "observation" or card.get("continuous_safe") is not True:
            raise PolicyDenied(
                "Watch Plans accept continuous-safe observation Cards only"
            )
        if card.get("impact") != "passive" or "GET" not in card.get("methods", []):
            raise PolicyDenied("Watch Plan Card is outside the passive GET boundary")
        signed = next(
            (
                envelope
                for envelope in reversed(self._signed_scope_envelopes())
                if envelope.grant.get("grant_id") == scope_grant_id
            ),
            None,
        )
        principal_id = None
        if signed is not None:
            grant, principal = self._authorize_signed_scope(
                signed,
                target=target,
                card=card,
                mode="observation",
                continuous=True,
            )
            assurance = signed.signature.assurance
            principal_id = principal.principal_id
            max_requests = int((grant.get("budgets") or {}).get("requests", 0))
            max_time = float((grant.get("budgets") or {}).get("time_ms", 0)) / 1000.0
            expires_at = grant.get("expires_at")
            authority_hash = content_hash(signed.to_dict())
        else:
            grant = self._one(self._legacy_scopes(), scope_grant_id, "Scope Grant")
            authorize(
                target,
                card,
                [grant],
                mode="observation",
                method="GET",
                continuous=True,
            )
            assurance = "local-integrity-only"
            max_requests = int((grant.get("budgets") or {}).get("requests", 0))
            max_time = float((grant.get("budgets") or {}).get("time_seconds", 0))
            expires_at = grant.get("expires_at")
            authority_hash = str(grant.get("integrity_hash") or content_hash(grant))
        required_requests = card.get("requests", 1)
        if not isinstance(required_requests, int) or isinstance(required_requests, bool):
            raise PolicyDenied("Card request plan is invalid")
        if not isinstance(request_budget, int) or isinstance(request_budget, bool):
            raise PolicyDenied("request_budget must be an integer")
        if not required_requests <= request_budget <= max_requests:
            raise PolicyDenied(
                "request_budget must cover the Card plan without exceeding the Scope Grant"
            )
        if (
            not isinstance(time_budget_seconds, (int, float))
            or isinstance(time_budget_seconds, bool)
            or not 0.1 <= float(time_budget_seconds) <= max_time
        ):
            raise PolicyDenied("time_budget_seconds exceeds the Scope Grant")
        return {
            "scope_grant_id": scope_grant_id,
            "target_id": target_id,
            "card_id": card_id,
            "card_digest": self._card_digest(card),
            "mode": "observation",
            "method": "GET",
            "effect": "passive-observation",
            "assurance": assurance,
            "issuer_principal_id": principal_id,
            "authority_hash": authority_hash,
            "expires_at": expires_at,
        }

    def watch_plan_items(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for row in self.watch_plans.list_plans():
            item = {
                **row,
                "id": row["plan_id"],
                "status": "enabled" if row["enabled"] else "paused",
                "contract": self.watch_plans.contract(
                    row["plan_id"], int(row["generation"])
                ),
            }
            events = self.store.aggregate_events("watch_plan", row["plan_id"])
            item["latest_receipt_id"] = events[-1]["event_id"] if events else None
            items.append(item)
        return items

    def watch_plan(self, plan_id: str) -> dict[str, Any]:
        plan_id = self._check_id(plan_id, "Watch Plan id")
        return self._one(self.watch_plan_items(), plan_id, "Watch Plan")

    @staticmethod
    def _watch_timestamp(value: object) -> str:
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except (TypeError, ValueError) as exc:
            raise ValueError("Watch Plan timestamps must be ISO-8601") from exc
        if parsed.tzinfo is None:
            raise ValueError("Watch Plan timestamps must be timezone-aware")
        return parsed.astimezone(timezone.utc).isoformat(
            timespec="milliseconds"
        ).replace("+00:00", "Z")

    def _prepare_watch_plan(
        self, specification: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Normalize and authorize a plan without persisting it."""

        plan_id = self._check_id(
            specification.get("plan_id") or specification.get("id"),
            "Watch Plan id",
        )
        existing = next(
            (
                item
                for item in self.watch_plans.list_plans()
                if item["plan_id"] == plan_id
            ),
            None,
        )

        def value(name: str, default: Any = None) -> Any:
            if name in specification:
                return specification[name]
            if existing is not None and name in existing:
                return existing[name]
            return default

        target_id = self._check_id(value("target_id"), "target id")
        card_id = self._check_id(value("card_id"), "Card id")
        scope_grant_id = self._check_id(value("scope_grant_id"), "Scope Grant id")
        interval_seconds = float(value("interval_seconds", 300.0))
        jitter_seconds = float(value("jitter_seconds", 0.0))
        missed_policy = str(value("missed_policy", "coalesce"))
        request_budget = value("request_budget", 1)
        time_budget_seconds = value("time_budget_seconds", 3.0)
        priority = int(value("priority", 0))
        enabled = value("enabled", False)
        timezone_name = str(value("timezone_name", "UTC"))
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean")
        if not 5 <= interval_seconds <= 86400 * 30:
            raise ValueError("watch interval is outside the bounded range")
        if not 0 <= jitter_seconds <= min(interval_seconds / 2, 3600):
            raise ValueError("watch jitter is outside the bounded range")
        if missed_policy not in {"coalesce", "catch_up_one"}:
            raise ValueError("unknown missed-run policy")
        if not isinstance(request_budget, int) or isinstance(request_budget, bool):
            raise ValueError("request_budget must be an integer")
        if not -1000 <= priority <= 1000:
            raise ValueError("priority is outside the bounded range")
        if timezone_name != "UTC":
            raise ValueError("Watch Plan windows currently require UTC")
        quiet_hours = self.watch_plans._normalize_quiet_hours(  # noqa: SLF001
            value("quiet_hours", [])
        )
        maintenance_windows = self.watch_plans._normalize_maintenance_windows(  # noqa: SLF001
            value("maintenance_windows", [])
        )
        raw_due = value("next_due_at")
        next_due_at = self._watch_timestamp(raw_due or utc_now())
        authority = self._watch_plan_authority(
            target_id=target_id,
            card_id=card_id,
            scope_grant_id=scope_grant_id,
            request_budget=request_budget,
            time_budget_seconds=time_budget_seconds,
        )
        effective = {
            "plan_id": plan_id,
            "target_id": target_id,
            "card_id": card_id,
            "scope_grant_id": scope_grant_id,
            "interval_seconds": interval_seconds,
            "jitter_seconds": jitter_seconds,
            "next_due_at": next_due_at,
            "missed_policy": missed_policy,
            "request_budget": int(request_budget),
            "time_budget_seconds": float(time_budget_seconds),
            "priority": priority,
            "enabled": enabled,
            "quiet_hours": quiet_hours,
            "maintenance_windows": maintenance_windows,
            "timezone_name": timezone_name,
        }
        comparable = dict(effective)
        existing_comparable = None
        if existing is not None:
            existing_comparable = {
                key: existing.get(key)
                for key in comparable
            }
        return {
            "effective": effective,
            "existing": existing,
            "authority": authority,
            "non_actor_spec_unchanged": existing_comparable == comparable,
        }

    @staticmethod
    def _watch_plan_contract_material(
        effective: Mapping[str, Any],
        authority: Mapping[str, Any],
        generation: int,
    ) -> dict[str, Any]:
        """Exact immutable authority surface a native delegation signs."""

        return {
            "schema": "hapa.red-team.watch-plan-contract.v1",
            "plan_id": effective["plan_id"],
            "plan_generation": int(generation),
            "target_id": effective["target_id"],
            "card_id": effective["card_id"],
            "card_digest": authority["card_digest"],
            "scope_grant_id": effective["scope_grant_id"],
            "scope_authority_hash": authority["authority_hash"],
            "cadence": {
                "interval_seconds": float(effective["interval_seconds"]),
                "jitter_seconds": float(effective["jitter_seconds"]),
                "timezone_name": effective["timezone_name"],
            },
            "missed_policy": effective["missed_policy"],
            "budget": {
                "request_budget": int(effective["request_budget"]),
                "time_budget_seconds": float(effective["time_budget_seconds"]),
            },
            "priority": int(effective["priority"]),
            "quiet_hours": effective["quiet_hours"],
            "maintenance_windows": effective["maintenance_windows"],
        }

    def watch_plan_delegation_challenge(
        self, specification: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Return the deterministic payload bindings for a new native delegation."""

        allowed = {
            "id", "plan_id", "target_id", "card_id", "scope_grant_id",
            "interval_seconds", "jitter_seconds", "next_due_at", "missed_policy",
            "request_budget", "time_budget_seconds", "priority", "enabled",
            "quiet_hours", "maintenance_windows", "timezone_name",
        }
        unknown = set(specification) - allowed
        if unknown:
            raise ValueError("Watch Plan challenge contains unsupported fields")
        prepared = self._prepare_watch_plan(specification)
        existing = prepared["existing"]
        generation = int(existing["generation"]) + 1 if existing else 1
        material = self._watch_plan_contract_material(
            prepared["effective"], prepared["authority"], generation
        )
        return {
            "schema": "hapa.red-team.watch-delegation-challenge.v1",
            "plan_id": material["plan_id"],
            "plan_generation": generation,
            "target_id": material["target_id"],
            "card_id": material["card_id"],
            "card_digest": material["card_digest"],
            "scope_grant_id": material["scope_grant_id"],
            "scope_authority_hash": material["scope_authority_hash"],
            "plan_contract": material,
            "plan_contract_hash": sha256_hex(canonical_bytes(material)),
            "signature_purpose": "hapa.red-team.watch-delegation.v1",
            "required_assurance": "hapa-crypto-asymmetric-native-owner",
            "mutated": False,
        }

    def configure_watch_plan(self, specification: dict[str, Any]) -> dict[str, Any]:
        """Create or edit one exact, disabled-by-default Watch Plan."""
        allowed = {
            "id", "plan_id", "target_id", "card_id", "scope_grant_id",
            "interval_seconds", "jitter_seconds", "next_due_at", "missed_policy",
            "request_budget", "time_budget_seconds", "priority", "enabled",
            "quiet_hours", "maintenance_windows", "timezone_name",
            "actor_mode", "actor_delegation",
        }
        unknown = set(specification) - allowed
        if unknown:
            raise ValueError("Watch Plan contains unsupported fields")
        prepared = self._prepare_watch_plan(specification)
        effective = prepared["effective"]
        existing = prepared["existing"]
        authority = prepared["authority"]
        existing_snapshot = (
            existing.get("scope_snapshot")
            if isinstance(existing, Mapping)
            and isinstance(existing.get("scope_snapshot"), Mapping)
            else {}
        )
        explicit_mode = specification.get("actor_mode")
        supplied_delegation = specification.get("actor_delegation")
        if supplied_delegation is not None and not isinstance(supplied_delegation, Mapping):
            raise ValueError("actor_delegation must be a signed Watch delegation object")
        if explicit_mode not in {None, "training-range-local-compatibility"}:
            raise ValueError("actor_mode is unsupported")
        if explicit_mode is not None and supplied_delegation is not None:
            raise PolicyDenied(
                "choose a native Watch delegation or Training Range compatibility, never both"
            )
        requested_mode = (
            None
            if supplied_delegation is not None
            else (
                explicit_mode
                if explicit_mode is not None
                else (
                    "training-range-local-compatibility"
                    if existing_snapshot.get("actor_mode")
                    == "training-range-local-compatibility"
                    else None
                )
            )
        )

        signed_delegation: SignedWatchDelegation | None = None
        delegation_digest: str | None = None
        delegation_event_id: str | None = None
        if supplied_delegation is not None:
            signed_delegation = SignedWatchDelegation.from_dict(supplied_delegation)
            delegation_digest = sha256_hex(canonical_bytes(signed_delegation.to_dict()))
            delegation_event_id = f"evt-watch-delegation-{delegation_digest}"
        elif requested_mode is None and existing_snapshot.get("delegation_event_id"):
            delegation_event_id = str(existing_snapshot["delegation_event_id"])
            stored = self.store.get_event(delegation_event_id)
            if stored is None or stored.get("event_type") != "watch.delegation.registered":
                raise SecurityStateError("persisted Watch delegation is unavailable")
            signed_delegation = SignedWatchDelegation.from_dict(stored.get("payload") or {})
            delegation_digest = sha256_hex(canonical_bytes(signed_delegation.to_dict()))
            if delegation_digest != existing_snapshot.get("delegation_sha256"):
                raise SecurityStateError("persisted Watch delegation digest does not match")

        authority_keys = {
            "scope_grant_id", "target_id", "card_id", "card_digest", "mode",
            "method", "effect", "assurance", "issuer_principal_id",
            "authority_hash", "expires_at",
        }
        authority_unchanged = bool(existing) and all(
            existing_snapshot.get(key) == authority.get(key) for key in authority_keys
        )
        effective_actor_mode = (
            requested_mode
            if requested_mode is not None
            else "native-watch-delegation"
        )
        actor_unchanged = bool(existing) and (
            existing_snapshot.get("actor_mode") == effective_actor_mode
            and existing_snapshot.get("delegation_sha256") == delegation_digest
        )
        unchanged = (
            bool(existing)
            and prepared["non_actor_spec_unchanged"]
            and authority_unchanged
            and actor_unchanged
        )
        generation = (
            int(existing["generation"])
            if unchanged
            else int((existing or {}).get("generation", 0)) + 1
        )
        material = self._watch_plan_contract_material(effective, authority, generation)
        plan_contract_hash = sha256_hex(canonical_bytes(material))

        actor_snapshot: dict[str, Any]
        if requested_mode == "training-range-local-compatibility":
            target = self._one(self.targets(), effective["target_id"], "target")
            if (
                not self.allow_training_actor_compatibility
                or target.get("id") != TRAINING_TARGET["id"]
                or target.get("kind") != "training_fixture"
            ):
                raise AuthorizationError(
                    "Training Range Watch compatibility was not explicitly enabled"
                )
            actor_snapshot = {
                "actor_mode": requested_mode,
                "actor_principal_id": None,
                "actor_avatar_id": "avatar-vigil",
                "native_owner_verified": False,
                "production_eligible": False,
            }
        else:
            if signed_delegation is None or delegation_digest is None or delegation_event_id is None:
                raise AuthenticationError(
                    "a native, Avatar-bound Watch delegation is required"
                )
            principal = verify_watch_delegation(
                signed_delegation, registry=self.trust_registry
            )
            delegation = signed_delegation.delegation
            expected = {
                "plan_id": effective["plan_id"],
                "plan_generation": generation,
                "target_id": effective["target_id"],
                "card_id": effective["card_id"],
                "card_digest": authority["card_digest"],
                "scope_grant_id": effective["scope_grant_id"],
                "scope_authority_hash": authority["authority_hash"],
                "plan_contract_hash": plan_contract_hash,
            }
            if any(delegation.get(key) != value for key, value in expected.items()):
                raise AuthorizationError(
                    "Watch delegation does not match the exact plan contract"
                )
            actor_snapshot = {
                "actor_mode": "native-watch-delegation",
                "actor_principal_id": principal.principal_id,
                "actor_avatar_id": delegation["avatar_id"],
                "delegation_id": delegation["delegation_id"],
                "delegation_event_id": delegation_event_id,
                "delegation_sha256": delegation_digest,
                "signature_key_id": signed_delegation.signature.key_id,
                "signature_algorithm": signed_delegation.signature.algorithm,
                "signature_assurance": signed_delegation.signature.assurance,
                "native_owner_verified": True,
                "production_eligible": True,
            }
            existing_delegation = self.store.get_event(delegation_event_id)
            if existing_delegation is None:
                self.store.append(
                    "watch_delegation",
                    str(delegation["delegation_id"]),
                    "watch.delegation.registered",
                    signed_delegation.to_dict(),
                    event_id=delegation_event_id,
                )
            elif existing_delegation.get("payload") != signed_delegation.to_dict():
                raise SecurityStateError("Watch delegation event id collision")

        scope_snapshot = {
            **authority,
            "plan_id": effective["plan_id"],
            "plan_generation": generation,
            "plan_contract_hash": plan_contract_hash,
            **actor_snapshot,
        }
        plan = self.watch_plans.put_plan(
            effective["plan_id"],
            target_id=effective["target_id"],
            card_id=effective["card_id"],
            scope_grant_id=effective["scope_grant_id"],
            interval_seconds=effective["interval_seconds"],
            next_due_at=effective["next_due_at"],
            jitter_seconds=effective["jitter_seconds"],
            missed_policy=effective["missed_policy"],
            request_budget=effective["request_budget"],
            time_budget_seconds=effective["time_budget_seconds"],
            priority=effective["priority"],
            enabled=effective["enabled"],
            scope_snapshot=scope_snapshot,
            quiet_hours=effective["quiet_hours"],
            maintenance_windows=effective["maintenance_windows"],
            timezone_name=effective["timezone_name"],
        )
        if int(plan["generation"]) != generation:
            raise SecurityStateError("Watch Plan generation diverged from its delegation")
        plan_id = effective["plan_id"]
        events = self.store.aggregate_events("watch_plan", plan_id)
        receipt = next(
            (
                event for event in reversed(events)
                if event["event_type"] == "ops.watch_plan.configured"
                and int(event["payload"].get("generation", 0)) == int(plan["generation"])
            ),
            None,
        )
        return {
            **plan,
            "id": plan_id,
            "status": "enabled" if plan["enabled"] else "paused",
            "receipt_id": receipt["event_id"] if receipt else None,
            "background_started": False,
            "execution_mode": "explicit_foreground_supervisor",
            "actor_attribution": actor_snapshot,
            "plan_contract_hash": plan_contract_hash,
        }

    def _validate_watch_plan_actor_authority(
        self, plan: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Revalidate a plan's actor lane without trusting operator labels."""

        snapshot = plan.get("scope_snapshot")
        if not isinstance(snapshot, Mapping):
            raise SecurityStateError("Watch Plan actor snapshot is missing")
        authority = self._watch_plan_authority(
            target_id=str(plan["target_id"]),
            card_id=str(plan["card_id"]),
            scope_grant_id=str(plan["scope_grant_id"]),
            request_budget=int(plan["request_budget"]),
            time_budget_seconds=float(plan["time_budget_seconds"]),
        )
        if snapshot.get("actor_mode") == "training-range-local-compatibility":
            target = self._one(self.targets(), str(plan["target_id"]), "target")
            if (
                not self.allow_training_actor_compatibility
                or target.get("id") != TRAINING_TARGET["id"]
                or target.get("kind") != "training_fixture"
            ):
                raise AuthorizationError(
                    "Training Range Watch compatibility is not available"
                )
            return {
                "principal_id": None,
                "avatar_id": snapshot.get("actor_avatar_id"),
                "principal_verified": False,
                "native_owner_verified": False,
                "verification_mode": "training-range-local-compatibility",
            }
        if snapshot.get("actor_mode") != "native-watch-delegation":
            raise AuthenticationError("Watch Plan has no accepted actor authority")
        stored = self.store.get_event(str(snapshot.get("delegation_event_id", "")))
        if stored is None or stored.get("event_type") != "watch.delegation.registered":
            raise AuthenticationError("persisted Watch delegation is unavailable")
        signed = SignedWatchDelegation.from_dict(stored.get("payload") or {})
        digest = sha256_hex(canonical_bytes(signed.to_dict()))
        if digest != snapshot.get("delegation_sha256"):
            raise AuthenticationError("persisted Watch delegation digest changed")
        principal = verify_watch_delegation(signed, registry=self.trust_registry)
        material = self._watch_plan_contract_material(
            plan, authority, int(plan["generation"])
        )
        plan_contract_hash = sha256_hex(canonical_bytes(material))
        delegation = signed.delegation
        expected = {
            "plan_id": plan["plan_id"],
            "plan_generation": int(plan["generation"]),
            "target_id": plan["target_id"],
            "card_id": plan["card_id"],
            "card_digest": authority["card_digest"],
            "scope_grant_id": plan["scope_grant_id"],
            "scope_authority_hash": authority["authority_hash"],
            "plan_contract_hash": plan_contract_hash,
        }
        if any(delegation.get(key) != value for key, value in expected.items()):
            raise AuthorizationError("Watch delegation no longer matches its plan")
        if principal.principal_id != snapshot.get("actor_principal_id"):
            raise AuthorizationError("Watch delegation principal binding changed")
        return {
            "principal_id": principal.principal_id,
            "avatar_id": delegation["avatar_id"],
            "principal_verified": True,
            "native_owner_verified": True,
            "verification_mode": "native-watch-delegation",
            "delegation_id": delegation["delegation_id"],
        }

    def control_watch_plan(
        self,
        plan_id: str,
        *,
        action: str,
        actor_id: str = "operator-local",
    ) -> dict[str, Any]:
        plan = self.watch_plan(plan_id)
        action = str(action).strip().lower()
        if action not in {"pause", "resume", "drain", "stop"}:
            raise ValueError("Watch Plan action must be pause, resume, drain, or stop")
        if action == "resume":
            actor_authority = self._validate_watch_plan_actor_authority(plan)
        else:
            actor_authority = {
                "principal_id": None,
                "principal_verified": False,
                "verification_mode": "unverified-transport-emergency-control",
            }
        updated = self.watch_plans.set_enabled(
            plan_id, action == "resume", actor_id="transport-unverified"
        )
        cancelled: list[str] = []
        if action == "stop":
            for job in self.jobs.list_jobs(states=("queued", "retry_wait"), limit=1000):
                if (job.get("payload") or {}).get("plan_id") == plan_id:
                    self.jobs.cancel(job["job_id"], reason="Watch Plan stopped by operator")
                    cancelled.append(job["job_id"])
        receipt_id = f"watch-plan-receipt-{uuid.uuid4().hex}"
        receipt = {
            "receipt_id": receipt_id,
            "plan_id": plan_id,
            "action": action,
            "actor_id": None,
            "actor_hint": sanitize_text(actor_id, limit=120),
            "actor_attribution": actor_authority,
            "actor_attribution_verified": bool(
                actor_authority.get("principal_verified")
            ),
            "enabled": bool(updated["enabled"]),
            "cancelled_job_ids": cancelled,
            "queued_work_policy": (
                "cancel_pending" if action == "stop"
                else "finish_existing" if action == "drain"
                else "unchanged"
            ),
            "background_started": False,
            "recorded_at": utc_now(),
        }
        self.store.append(
            "watch_plan",
            plan_id,
            "watch_plan.action_recorded",
            receipt,
            event_id=self._deterministic_event_id("watch-plan-action", receipt_id),
        )
        return receipt

    def watch_plan_receipts(
        self, plan_id: str | None = None, *, limit: int = 200
    ) -> list[dict[str, Any]]:
        events = (
            self.store.aggregate_events("watch_plan", self._check_id(plan_id, "Watch Plan id"))
            if plan_id is not None
            else list(self.store.iter_events())
        )
        receipts = [
            {
                "receipt_id": event["event_id"],
                "event_type": event["event_type"],
                "plan_id": event["aggregate_id"],
                "recorded_at": event["occurred_at"],
                "payload": event["payload"],
            }
            for event in events
            if event["aggregate_type"] == "watch_plan"
            and event["event_type"] in {
                "ops.watch_plan.configured", "ops.watch_plan.enabled",
                "ops.watch_plan.paused", "ops.watch_plan.enqueued",
                "ops.watch_plan.suppressed", "watch_plan.action_recorded",
            }
        ]
        return receipts[-max(1, min(int(limit), 1000)):][::-1]

    def jobs_status(self, *, states: list[str] | None = None) -> dict[str, Any]:
        return {"items": self.jobs.list_jobs(states=states), "stats": self.jobs.stats()}

    def _watch_runtime_presence(self) -> dict[str, Any]:
        """Classify the live leader from its attested installation-bound owner."""

        status = self.supervisor.status()
        persistent = watch_service_projection(self.state_root)
        lease = status.get("lease") or {}
        try:
            lease_active = bool(
                lease.get("expires_at")
                and datetime.fromisoformat(
                    str(lease["expires_at"]).replace("Z", "+00:00")
                )
                > datetime.now(timezone.utc)
            )
        except (TypeError, ValueError):
            lease_active = False
        owner_id = str(lease.get("owner_id") or "") if lease_active else ""
        owner_claims_launchagent = owner_id.startswith("launchagent-")
        runtime_attestation = (
            verified_persistent_watch_runtime(
                self.store,
                owner_id=owner_id,
                installation_id=persistent.get("installation_id"),
            )
            if lease_active and persistent["installed"]
            else None
        )
        persistent_leader_attested = bool(
            lease_active
            and persistent["installed"]
            and persistent_watch_owner_matches(
                owner_id, persistent.get("installation_id")
            )
            and runtime_attestation is not None
        )
        if persistent_leader_attested:
            leader_kind = "persistent_launchagent"
        elif lease_active and owner_claims_launchagent:
            leader_kind = "unverified_launchagent"
        elif lease_active:
            leader_kind = "foreground"
        else:
            leader_kind = "none"
        background_running = bool(
            persistent_leader_attested and persistent["desired_enabled"]
        )
        foreground_running = leader_kind == "foreground"
        if background_running:
            operation_mode = "explicit_persistent_launchagent"
        elif foreground_running:
            operation_mode = "explicit_foreground_only"
        elif persistent["installed"] and persistent["desired_enabled"]:
            operation_mode = "explicit_persistent_launchagent_not_observed"
        else:
            operation_mode = "explicit_foreground_only"
        return {
            "status": status,
            "persistent": persistent,
            "lease_active": lease_active,
            "leader_owner_id": owner_id or None,
            "leader_kind": leader_kind,
            "persistent_leader_attested": persistent_leader_attested,
            "runtime_attestation": runtime_attestation,
            "background_scheduler_running": background_running,
            "foreground_supervisor_running": foreground_running,
            "operation_mode": operation_mode,
        }

    def supervisor_status(self, *, receipt_limit: int = 50) -> dict[str, Any]:
        presence = self._watch_runtime_presence()
        status = presence["status"]
        persistent = presence["persistent"]
        lease_active = presence["lease_active"]
        local_effective_state = status["effective_state"]
        if lease_active and status["desired_state"] == "running":
            status["effective_state"] = {
                "persistent_launchagent": "persistent_leader",
                "foreground": "foreground_leader",
                "unverified_launchagent": "unverified_leader",
            }.get(presence["leader_kind"], status["effective_state"])
        return {
            **status,
            "local_effective_state": local_effective_state,
            "leader_active": lease_active,
            "leader_owner_id": presence["leader_owner_id"],
            "leader_kind": presence["leader_kind"],
            "scheduler_identity_verified": presence["persistent_leader_attested"],
            "runtime_attestation_receipt_id": (
                (presence["runtime_attestation"] or {}).get("receipt_id")
            ),
            "runtime_process_id": (
                (presence["runtime_attestation"] or {}).get("process_id")
            ),
            "foreground_supervisor_running": presence[
                "foreground_supervisor_running"
            ],
            "background_process_installed": persistent["installed"],
            "background_scheduler_running": presence[
                "background_scheduler_running"
            ],
            "persistent_service": persistent,
            "operation_mode": presence["operation_mode"],
            "continuous_safe_only": True,
            "receipts": self.supervisor.receipts(limit=receipt_limit),
        }

    def control_supervisor(
        self,
        action: str,
        *,
        actor_id: str = "operator-local",
        reason: str = "operator request",
    ) -> dict[str, Any]:
        action = str(action).strip().lower()
        if action == "resume":
            action = "start"
        if action == "start":
            for plan in self.watch_plans.list_plans(enabled=True):
                self._validate_watch_plan_actor_authority(plan)
        if action == "heartbeat":
            receipt = self.supervisor.heartbeat_receipt()
        elif action in {"start", "drain", "stop"}:
            receipt = self.supervisor.control(
                action, actor_id="transport-unverified", reason=reason
            )
        else:
            raise ValueError("supervisor action must be start, drain, stop, or heartbeat")
        return {
            **receipt,
            "actor_id": None,
            "actor_hint": sanitize_text(actor_id, limit=120),
            "actor_attribution_verified": False,
            "background_started": False,
            "foreground_process_required": True,
            "supervisor": self.supervisor_status(receipt_limit=10),
        }

    def _execute_watch_job(
        self, payload: dict[str, Any], job: dict[str, Any]
    ) -> dict[str, Any]:
        if self.is_killed():
            raise CancelledJobError("watchtower run prevention is engaged")
        try:
            contract_check = self.jobs.verify_contract(str(job["job_id"]))
            contract = self.jobs.contract(str(job["job_id"]))
            if not contract_check.get("ok") or contract is None:
                raise PermanentJobError(
                    "job_contract_invalid",
                    "The immutable Watch Plan job contract failed verification.",
                )
            authority = self._watch_plan_authority(
                target_id=str(payload["target_id"]),
                card_id=str(payload["card_id"]),
                scope_grant_id=str(payload["scope_grant_id"]),
                request_budget=int(payload["request_budget"]),
                time_budget_seconds=float(payload["time_budget_seconds"]),
            )
            snapshot = contract.get("scope_snapshot") or {}
            current_plan = next(
                (
                    item
                    for item in self.watch_plans.list_plans()
                    if item.get("plan_id") == payload.get("plan_id")
                ),
                None,
            )
            if (
                current_plan is None
                or int(current_plan.get("generation", 0))
                != int(snapshot.get("plan_generation", 0))
            ):
                raise PermanentJobError(
                    "watch_plan_generation_superseded",
                    "The queued job belongs to a superseded Watch Plan generation.",
                )
            expected_snapshot = {
                key: authority.get(key)
                for key in (
                    "scope_grant_id",
                    "target_id",
                    "card_id",
                    "card_digest",
                    "mode",
                    "method",
                    "effect",
                    "authority_hash",
                )
            }
            if any(snapshot.get(key) != value for key, value in expected_snapshot.items()):
                raise PermanentJobError(
                    "scope_snapshot_changed",
                    "Current authority no longer matches the immutable Watch Plan scope snapshot.",
                )
            expected_budget = {
                "request_budget": int(payload["request_budget"]),
                "time_budget_seconds": float(payload["time_budget_seconds"]),
            }
            if contract.get("budget") != expected_budget:
                raise PermanentJobError(
                    "job_budget_changed",
                    "The Watch Plan job budget no longer matches its immutable contract.",
                )
            actor_kwargs: dict[str, Any]
            if snapshot.get("actor_mode") == "training-range-local-compatibility":
                actor_action, actor_resource_id, actor_operation_id = (
                    self._training_watch_child_action(
                        payload=payload,
                        job=job,
                        contract=contract,
                    )
                )
                actor_kwargs = {
                    "actor_action": actor_action,
                    "training_range_compatibility": False,
                    "_actor_resource_id": actor_resource_id,
                    "_actor_operation_id": actor_operation_id,
                }
            elif snapshot.get("actor_mode") == "native-watch-delegation":
                actor_kwargs = {
                    "_watch_job_actor_context": {
                        "payload": payload,
                        "job": job,
                        "contract": contract,
                    }
                }
            else:
                raise PermanentJobError(
                    "actor_authority_missing",
                    "The Watch Plan job has no accepted actor authority lane.",
                )
            return self.run_card(
                str(payload["card_id"]),
                str(payload["target_id"]),
                mode="observation",
                avatar_id="avatar-vigil",
                continuous=True,
                request_budget=int(payload["request_budget"]),
                time_budget_seconds=float(payload["time_budget_seconds"]),
                scope_grant_id=str(payload["scope_grant_id"]),
                mission_name=f"Watch Plan {payload['plan_id']}",
                _execution_idempotency_key=f"watch-job:{job['idempotency_key']}",
                **actor_kwargs,
            )
        except Conflict as exc:
            if self.is_killed():
                raise CancelledJobError(str(exc)) from exc
            raise PermanentJobError("watch_conflict", type(exc).__name__) from exc
        except (
            PolicyDenied,
            AuthenticationError,
            AuthorizationError,
            IdentityError,
            SecurityStateError,
            NotFound,
        ) as exc:
            raise PermanentJobError("scope_denied", type(exc).__name__) from exc

    def _record_supervised_watch(self, job: dict[str, Any]) -> dict[str, Any] | None:
        if job.get("state") != "succeeded" or not isinstance(job.get("result"), dict):
            return None
        event_id = self._deterministic_event_id("watch-job-cycle", job["job_id"])
        existing = self.store.get_event(event_id)
        if existing is not None:
            return existing["payload"]
        run = job["result"]
        presence = self._watch_runtime_presence()
        persistent_running = presence["background_scheduler_running"]
        cycle_id = f"watch-{job['job_id']}"
        status = str(run.get("status", "unknown"))
        cycle = {
            "id": cycle_id,
            "ok": status == "completed",
            "status": status,
            "scheduler_mode": (
                "persistent_launchagent"
                if persistent_running
                else "foreground_supervisor"
            ),
            "background_scheduler_running": persistent_running,
            "leader_kind": presence["leader_kind"],
            "scheduler_identity_verified": presence[
                "persistent_leader_attested"
            ],
            "job_id": job["job_id"],
            "runs": [run["id"]] if run.get("id") else [],
            "operational_error_runs": (
                [run["id"]] if status == "operational_error" and run.get("id") else []
            ),
            "skipped": [],
            "completed_at": utc_now(),
        }
        self.store.append(
            "watch_cycle", cycle_id, "watch.completed", cycle, event_id=event_id
        )
        output_payload = (self.jobs.output(job["job_id"]) or {}).get("result") or {}
        plan_id = (self.jobs.get(job["job_id"]) or {}).get("payload", {}).get("plan_id")
        if plan_id and output_payload.get("target_id") and output_payload.get("card_id"):
            self.coverage_planner.record_observation(
                str(output_payload["target_id"]),
                str(output_payload["card_id"]),
                status=status,
                run_id=output_payload.get("id"),
            )
        return cycle

    def run_supervisor_cycle(self, *, max_jobs: int = 10) -> dict[str, Any]:
        """Run one visible foreground tick and bounded continuous-safe work drain."""
        max_jobs = max(1, min(int(max_jobs), 100))
        presence = self._watch_runtime_presence()
        if self.is_killed():
            return {
                "ok": False,
                "status": "killed",
                "background_scheduler_running": False,
                "operation_mode": presence["operation_mode"],
                "leader_kind": presence["leader_kind"],
                "processed": [],
            }
        before = self.supervisor.status()
        try:
            tick = self.supervisor.tick()
            processed: list[dict[str, Any]] = []
            if tick.get("ok") and tick.get("status") not in {"stopped", "drained"}:
                for index in range(max_jobs):
                    job = self.supervisor.run_worker_once(
                        f"worker-{os.getpid()}-{index}",
                        {"watch_cycle": self._execute_watch_job},
                    )
                    if job is None:
                        break
                    cycle = self._record_supervised_watch(job)
                    processed.append(
                        {
                            "job_id": job["job_id"],
                            "state": job["state"],
                            "watch_cycle_id": cycle.get("id") if cycle else None,
                        }
                    )
            recovery_receipt_id = None
            runtime = before.get("runtime") or {}
            if tick.get("ok") and int(runtime.get("consecutive_failures", 0)):
                recovery_receipt_id = self.supervisor.record_supervisor_success()[
                    "receipt_id"
                ]
            final_presence = self._watch_runtime_presence()
            return {
                "ok": bool(tick.get("ok")),
                "status": tick.get("status"),
                "tick": tick,
                "processed": processed,
                "recovery_receipt_id": recovery_receipt_id,
                "background_scheduler_running": final_presence[
                    "background_scheduler_running"
                ],
                "operation_mode": final_presence["operation_mode"],
                "leader_kind": final_presence["leader_kind"],
                "scheduler_identity_verified": final_presence[
                    "persistent_leader_attested"
                ],
            }
        except Exception as exc:
            receipt = self.supervisor.record_supervisor_failure(
                error_code="foreground_cycle_failed",
                error_summary=type(exc).__name__,
            )
            failed_presence = self._watch_runtime_presence()
            return {
                "ok": False,
                "status": receipt["status"],
                "error": type(exc).__name__,
                "failure_receipt_id": receipt["receipt_id"],
                "processed": [],
                "background_scheduler_running": False,
                "operation_mode": failed_presence["operation_mode"],
                "leader_kind": failed_presence["leader_kind"],
            }

    def watch_once(
        self,
        *,
        avatar_id: str = "avatar-vigil",
        training_range_compatibility: bool | None = None,
    ) -> dict[str, Any]:
        if self.is_killed():
            return {
                "ok": False,
                "status": "killed",
                "scheduler_mode": "manual_once",
                "runs": [],
            }
        cycle_id = f"watch-{uuid.uuid4().hex}"
        run_ids: list[str] = []
        operational_error_runs: list[str] = []
        skipped: list[dict[str, str]] = []
        for target in self.targets():
            if self.is_killed():
                break
            if not target.get("enabled"):
                continue
            for card in self.attack_cards():
                if self.is_killed():
                    break
                if card.get("continuous_safe") is not True or card.get("mode") != "observation":
                    continue
                try:
                    run = self.run_card(
                        card["id"],
                        target["id"],
                        mode="observation",
                        avatar_id=avatar_id,
                        continuous=True,
                        training_range_compatibility=training_range_compatibility,
                    )
                    run_ids.append(run["id"])
                    if run.get("status") == "operational_error":
                        operational_error_runs.append(run["id"])
                except (PolicyDenied, NotFound, Conflict) as exc:
                    skipped.append(
                        {
                            "target_id": target["id"],
                            "card_id": card["id"],
                            "reason": sanitize_text(type(exc).__name__, limit=80),
                        }
                    )
        killed = self.is_killed()
        if killed:
            cycle_status = "cancelled"
        elif operational_error_runs and len(operational_error_runs) == len(run_ids):
            cycle_status = "operational_error"
        elif operational_error_runs:
            cycle_status = "partial_operational_error"
        else:
            cycle_status = "completed"
        result = {
            "id": cycle_id,
            "ok": not killed and not operational_error_runs,
            "status": cycle_status,
            "scheduler_mode": "manual_once",
            "background_scheduler_running": False,
            "runs": run_ids,
            "operational_error_runs": operational_error_runs,
            "skipped": skipped,
            "completed_at": utc_now(),
        }
        self.store.append("watch_cycle", cycle_id, "watch.completed", result)
        return result

    def watch_status(self) -> dict[str, Any]:
        last_cycle = None
        for event in self.store.iter_events(event_type="watch.completed"):
            last_cycle = event["payload"]
        supervisor = self.supervisor_status(receipt_limit=10)
        persistent = supervisor["persistent_service"]
        if self.is_killed():
            status = "killed"
        elif supervisor["desired_state"] in {"draining", "stopped"}:
            status = supervisor["effective_state"]
        elif supervisor["background_scheduler_running"]:
            status = "persistent_running"
        elif supervisor["foreground_supervisor_running"]:
            status = "foreground_running"
        else:
            status = "manual_ready"
        return {
            "status": status,
            "watch_once_available": True,
            "background_scheduler_available": True,
            "background_process_installed": persistent["installed"],
            "background_scheduler_running": supervisor["background_scheduler_running"],
            "persistent_service": persistent,
            "foreground_cli_scheduler_available": True,
            "foreground_supervisor_available": True,
            "foreground_supervisor_running": supervisor["foreground_supervisor_running"],
            "continuous_safe_only": True,
            "control": (
                "POST /v1/watch-once, explicit foreground `watch`, or consented "
                "CLI-only watch-service commands"
            ),
            "watch_plans": self.watch_plan_items(),
            "queue": self.jobs.stats(),
            "supervisor": supervisor,
            "last_cycle": last_cycle,
        }

    def dashboard(self) -> dict[str, Any]:
        findings = self.findings()
        counts = {
            "avatars": len(self.avatars()),
            "cards": len(self.attack_cards()),
            "targets": len(self.targets()),
            "runs": len(self.runs()),
            "findings": len(findings),
            "verified": sum(bool((item.get("verification") or {}).get("reproduced")) for item in findings),
            "resolved": sum(item.get("status") == "resolved" for item in findings),
            "xp": sum(item["amount"] for item in self.xp_events()),
            "reward_proposals": len(self.rewards()),
        }
        targets = self.targets()
        runs = self.runs()
        return {
            "node_id": NODE_ID,
            "watch_state": "killed" if self.is_killed() else "manual_ready",
            "posture": "stopped" if self.is_killed() else "idle_manual_watch",
            "safe_runs": counts["runs"],
            "open_findings": sum(item.get("status") != "resolved" for item in findings),
            "verified_findings": counts["verified"],
            "validated_repairs": counts["resolved"],
            "avatar_xp": counts["xp"],
            "healthy_targets": sum(item.get("status") == "healthy" for item in targets),
            "review_targets": sum(item.get("status") != "healthy" for item in targets),
            "last_run": runs[0]["completed_at"] if runs else None,
            "counts": counts,
            "recent_runs": runs[:10],
            "recent_findings": findings[:10],
            "bank": {"settlement_state": "unavailable", "paid_claims": 0},
        }

    def health(self) -> dict[str, Any]:
        """Constant-time public liveness.

        Integrity and dependency claims belong to protected readiness and
        diagnostics responses. In particular, this method never walks the
        event chain and can therefore remain safe for frequent local probes.
        """
        result = self.layered_health.liveness()
        return {
            **result,
            "schema_version": SCHEMA_VERSION,
            "event_store": "not_checked_by_liveness",
            "kill_state": self.is_killed(),
        }

    def readiness(self) -> dict[str, Any]:
        """Return bounded, protected readiness without running a deep audit."""
        result = self.layered_health.readiness(queue=self.jobs)
        return {
            **result,
            "schema_version": SCHEMA_VERSION,
            "kill_state": self.is_killed(),
            "watch": self.watch_status(),
        }

    def diagnostics(self) -> dict[str, Any]:
        """Return protected bounded diagnostics from already-recorded state."""
        readiness = self.readiness()
        return {
            "ok": bool(readiness["ok"]),
            "status": readiness["status"],
            "node_id": NODE_ID,
            "observed_at": readiness["observed_at"],
            "readiness": readiness,
            "sqlite_quick_check": self.store.quick_check(),
            "deep_check": {
                "runs_inline": False,
                "last_checked_at": readiness["ledger"]["deep_checked_at"],
                "age_seconds": readiness["ledger"]["deep_check_age_seconds"],
                "trigger": "POST /v1/diagnostics/deep",
            },
        }

    def run_deep_diagnostic(self) -> dict[str, Any]:
        """Explicitly walk and record the complete append-only event chain."""
        return self.layered_health.run_deep_check()

    def telemetry(self, *, window_seconds: float = 3600) -> dict[str, Any]:
        return self.service_telemetry.snapshot(window_seconds=window_seconds)

    def capabilities(self) -> dict[str, Any]:
        return {
            "node_id": NODE_ID,
            "schema_version": SCHEMA_VERSION,
            "telemetry_contract": telemetry_capabilities(),
            "default_port": DEFAULT_PORT,
            "interfaces": ["ui", "api", "cli"],
            "modes": ["observation", "simulation", "validation"],
            "scanners": ["security_headers", "auth_guard", "training_range"],
            "safety": {
                "local_only": True,
                "loopback_only": True,
                "external_egress": False,
                "arbitrary_shell": False,
                "redirect_following": False,
                "response_body_capture": False,
                "continuous_requires_safe_card": True,
                "watch_once_available": True,
                "background_scheduler_available": True,
                "background_scheduler_auto_install": False,
                "background_scheduler_control": "explicit_cli_only",
                "foreground_supervisor_available": True,
                "watch_plan_persistence": True,
                "kill_cancellation": "cooperative_checkpoints",
                "node_to_node_execution": False,
            },
            "bank": {
                "reward_proposals": True,
                "settlement": False,
                "settlement_state": "unavailable",
                "capability_probe": "/v1/bank-status",
            },
            "federation": {
                "assessment_offer_validation": "dry_run_only",
                "signature_verification": "unavailable",
                "remote_execution": False,
            },
        }

    def bank_probe(self, url: str | None = None, *, timeout: float = 0.75) -> dict[str, Any]:
        """Probe a configured loopback Bank without credentials, mutation, or data retention."""
        configured = url or os.environ.get("HAPA_BANK_URL")
        base = {
            "configured": bool(configured),
            "reachable": False,
            "health_status": None,
            "capabilities_status": None,
            "reported_mutation_capability": False,
            "mutation_supported": False,
            "settlement_state": "unavailable",
            "bank_receipt_contract": False,
        }
        if not configured:
            return {**base, "status": "not_configured"}
        try:
            configured = str(configured).rstrip("/") + "/"
            expected_origin = target_origin(configured)
        except PolicyDenied:
            return {**base, "status": "invalid_non_loopback_configuration"}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        parsed_capabilities: dict[str, Any] = {}
        statuses: dict[str, int | None] = {"health": None, "capabilities": None}
        for name in ("health", "capabilities"):
            endpoint = urljoin(configured, name)
            try:
                if target_origin(endpoint) != expected_origin:
                    raise PolicyDenied("Bank probe origin changed")
                request = urllib.request.Request(
                    endpoint,
                    method="GET",
                    headers={"Accept": "application/json", "User-Agent": "Hapa-Red-Team/0.1 bank-probe"},
                )
                with opener.open(request, timeout=max(0.1, min(timeout, 2.0))) as response:
                    statuses[name] = int(response.status)
                    if name == "capabilities":
                        raw = response.read(16 * 1024 + 1)
                        if len(raw) <= 16 * 1024:
                            candidate = json.loads(raw.decode("utf-8"))
                            if isinstance(candidate, dict):
                                parsed_capabilities = candidate
            except urllib.error.HTTPError as exc:
                statuses[name] = int(exc.code)
            except (urllib.error.URLError, socket.timeout, TimeoutError, OSError, ValueError, json.JSONDecodeError, PolicyDenied):
                statuses[name] = None
        reported = bool(
            parsed_capabilities.get("reward_settlement")
            or parsed_capabilities.get("write_rewards")
            or parsed_capabilities.get("mutation_supported")
        )
        reachable = any(value is not None for value in statuses.values())
        return {
            **base,
            "reachable": reachable,
            "health_status": statuses["health"],
            "capabilities_status": statuses["capabilities"],
            "reported_mutation_capability": reported,
            # A remote claim never activates mutation. A reviewed receipt contract is required.
            "mutation_supported": False,
            "bank_receipt_contract": False,
            "status": "reachable_read_only" if reachable else "unreachable",
        }

    def validate_assessment_offer(self, offer: dict[str, Any]) -> dict[str, Any]:
        """Validate and consume a node offer nonce, producing a dry-run plan only."""
        required = {
            "schema",
            "offer_id",
            "issuer_node",
            "target_node",
            "scope_hash",
            "policy_hash",
            "card_ids",
            "nonce",
            "sequence",
            "expires_at",
            "signature",
        }
        allowed = required | {"arbitrary_command"}
        if set(offer) - allowed or not required <= set(offer):
            raise PolicyDenied("assessment offer fields do not match the v1 contract")
        if offer.get("schema") != "hapa.red-team.assessment-offer.v1":
            raise PolicyDenied("assessment offer schema is unsupported")
        if offer.get("arbitrary_command") is not None:
            raise PolicyDenied("assessment offers may never contain arbitrary commands")
        offer_id = self._check_id(offer.get("offer_id"), "offer id")
        issuer = self._check_id(offer.get("issuer_node"), "issuer node")
        if offer.get("target_node") != NODE_ID:
            raise PolicyDenied("assessment offer is addressed to a different target node")
        if not re.fullmatch(r"[a-f0-9]{64}", str(offer.get("scope_hash", ""))):
            raise PolicyDenied("scope hash is invalid")
        if not re.fullmatch(r"[a-f0-9]{64}", str(offer.get("policy_hash", ""))):
            raise PolicyDenied("policy hash is invalid")
        if not isinstance(offer.get("sequence"), int) or isinstance(offer["sequence"], bool) or offer["sequence"] < 1:
            raise PolicyDenied("offer sequence is invalid")
        if not isinstance(offer.get("nonce"), str) or len(offer["nonce"]) < 12:
            raise PolicyDenied("offer nonce is invalid")
        if not isinstance(offer.get("signature"), str) or not offer["signature"]:
            raise PolicyDenied("offer signature field is required")
        card_ids = offer.get("card_ids")
        if not isinstance(card_ids, list) or not card_ids:
            raise PolicyDenied("offer must name at least one Card")
        for card_id in card_ids:
            self._one(self.attack_cards(), str(card_id), "Card")
        expires = str(offer.get("expires_at", ""))
        try:
            parsed = datetime.fromisoformat(expires.replace("Z", "+00:00"))
            if parsed.tzinfo is None or parsed.astimezone(timezone.utc) <= datetime.now(timezone.utc):
                raise ValueError
        except ValueError as exc:
            raise PolicyDenied("assessment offer is expired or has an invalid expiry") from exc
        replay_key = f"{issuer}:{offer['nonce']}:{offer['sequence']}"
        if self.store.find_by_payload("federation.offer_validated", "replay_key", replay_key):
            raise Conflict("assessment offer replay detected")
        plan = {
            "id": f"offer-validation-{uuid.uuid4().hex}",
            "offer_id": offer_id,
            "issuer_node": issuer,
            "target_node": NODE_ID,
            "card_ids": [str(value) for value in card_ids],
            "scope_hash": offer["scope_hash"],
            "policy_hash": offer["policy_hash"],
            "replay_key": replay_key,
            "signature_hash": content_hash(offer["signature"]),
            "signature_status": "unavailable",
            "dry_run": True,
            "structure_valid": True,
            "execution_authorized": False,
            "target_side_policy_required": True,
            "validated_at": utc_now(),
        }
        self.store.append(
            "federation_offer", offer_id, "federation.offer_validated", plan
        )
        return plan

    def docs(self) -> list[dict[str, str]]:
        docs_root = self.app_root / "docs"
        return [
            {"slug": slug, "file": filename, "available": (docs_root / filename).is_file()}
            for slug, filename in DOC_ALLOWLIST.items()
        ]

    def doc(self, slug: str) -> dict[str, str]:
        if slug not in DOC_ALLOWLIST:
            raise NotFound("document is not allowlisted")
        path = self.app_root / "docs" / DOC_ALLOWLIST[slug]
        if not path.is_file():
            raise NotFound("document is not available")
        return {"slug": slug, "content": path.read_text(encoding="utf-8")}

    def events(self, *, after: int = 0, limit: int = 200) -> list[dict[str, Any]]:
        return self.store.events(after=after, limit=min(limit, 1000))

    def smoke_status(self) -> dict[str, Any]:
        """Read-only release status for the UI; the CLI smoke command executes the full fixture."""
        chain = self.store.verify_chain()
        required = {
            "avatars": len(self.avatars()) >= len(AVATARS),
            "attack_cards": len(self.attack_cards()) >= len(ATTACK_CARDS),
            "training_target": any(item["id"] == TRAINING_TARGET["id"] for item in self.targets()),
            "scope_grant": any(item["id"] == TRAINING_SCOPE["id"] for item in self.scopes()),
            "append_only_chain": chain["ok"],
        }
        return {
            "ok": all(required.values()),
            "checks": required,
            "failed": sum(not value for value in required.values()),
            "mode": "read_only_status",
        }

    def smoke(self) -> dict[str, Any]:
        bootstrap = self.bootstrap()
        run = self.run_card(
            "card-header-hygiene-v1",
            "target-training-range",
            avatar_id="avatar-vigil",
            training_range_compatibility=True,
        )
        findings = [self.finding(identity) for identity in run["finding_ids"]]
        if not findings:
            raise RuntimeError("Training Range did not emit its deterministic finding")
        finding = findings[0]
        verification = self.verify_finding(
            finding["id"],
            avatar_id="avatar-vera",
            training_range_compatibility=True,
        )
        self.resolve_finding(
            finding["id"],
            "Training Range control applied; no production system was changed.",
            avatar_id="avatar-patch",
            training_range_compatibility=True,
        )
        retest = self.retest_finding(
            finding["id"],
            avatar_id="avatar-steward",
            training_range_compatibility=True,
        )
        reward = self.propose_reward(finding["id"])
        reward_idempotent = reward == self.propose_reward(finding["id"])
        settlement = self.approve_reward(
            reward["id"],
            avatar_id="avatar-approver",
            training_range_compatibility=True,
        )
        chain = self.store.verify_chain()
        return {
            "ok": bool(
                bootstrap["ok"]
                and run["status"] == "completed"
                and verification["reproduced"]
                and retest["passed"]
                and chain["ok"]
            ),
            "node_id": NODE_ID,
            "schema_version": SCHEMA_VERSION,
            "checks": {
                "bootstrap": bootstrap["ok"],
                "training_range": run["status"] == "completed",
                "independent_verification": verification["reproduced"],
                "resolution_retest": retest["passed"],
                "append_only_chain": chain["ok"],
                "avatar_memory": len(self.memories()) >= 4,
                "xp_after_verification": len(self.xp_events()) >= 4,
                "reward_idempotency": reward_idempotent,
                "independent_reward_approval": settlement["approver_id"] == "avatar-approver",
            },
            "safety": self.capabilities()["safety"],
            "bank": {
                "proposal_status": settlement["status"],
                "settlement_state": settlement["settlement_state"],
                "receipt": settlement["bank_receipt_id"],
            },
            "counts": self.dashboard()["counts"],
        }
