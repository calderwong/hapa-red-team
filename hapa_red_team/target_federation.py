"""Target-owned federation domain for one defensive canary.

This module is intentionally isolated from the application service and all
network adapters.  It accepts no command, executable, URL, credential, or tool
selection from a coordinator.  The only executable work it can emit is the
fixed ``sentinel_canary`` action, addressed to a target-local resource id.

Activation is fail closed.  A fresh authenticated-transport attestation, a
mutual pinned enrollment, target-signed capability/scope/delegation artifacts,
and a target-local authority snapshot are all required before work can be
claimed.  The target-local authority provider is an in-process trust boundary;
its result must never be populated from federation wire data.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .identity import (
    Principal,
    SignatureEnvelope,
    Signer,
    TrustRegistry,
    canonical_bytes,
    federation_signer_ready,
    sha256_hex,
    sign_payload,
)
from .util import canonical_json


PROTOCOL_VERSION = "1.0"
ENROLLMENT_PROPOSAL_SCHEMA = "hapa.red-team.target-peer-enrollment.v1"
ENROLLMENT_ACCEPTANCE_SCHEMA = "hapa.red-team.target-peer-enrollment-acceptance.v1"
CAPABILITY_SCHEMA = "hapa.red-team.target-canary-capability.v1"
SCOPE_SCHEMA = "hapa.red-team.target-canary-scope.v1"
DELEGATION_SCHEMA = "hapa.red-team.target-canary-delegation.v1"
OFFER_SCHEMA = "hapa.red-team.target-canary-offer.v1"
CONTROL_SCHEMA = "hapa.red-team.target-federation-control.v1"
RECEIPT_SCHEMA = "hapa.red-team.target-federation-receipt.v1"
WORK_SCHEMA = "hapa.red-team.target-canary-work.v1"
EVIDENCE_REFERENCE_SCHEMA = "hapa.red-team.encrypted-evidence-reference.v1"

NATIVE_ASSURANCE = "hapa-crypto-asymmetric-native-owner"
NATIVE_ALGORITHM = "ed25519"
NATIVE_EVIDENCE_ASSURANCE = "hapa-evidence-aead-native-owner"
FIXED_ACTION = "sentinel_canary"

STAGES = (
    "heartbeat",
    "dry_run",
    "training_observation",
    "continuous_safe_canary",
)
EXECUTION_STAGES = frozenset({"training_observation", "continuous_safe_canary"})
CONTROL_ACTIONS = frozenset(
    {"cancel_offer", "revoke_delegation", "revoke_enrollment"}
)

_IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,159}$")
_NONCE = re.compile(r"^[A-Za-z0-9_-]{24,200}$")
_DIGEST = re.compile(r"^[a-f0-9]{64}$")
_CONTENT_ID = re.compile(r"^sha256:[a-f0-9]{64}$")
_KEY_HANDLE = re.compile(r"^hapa-key:[a-f0-9]{32}$")


class TargetFederationError(ValueError):
    """Federation input or local state is invalid."""


class TargetFederationAuthentication(TargetFederationError):
    """A federation signature, identity, or transport binding is untrusted."""


class TargetFederationReplay(TargetFederationError):
    """A nonce, identifier, sequence, or immutable input was replayed badly."""


class TargetFederationGateClosed(TargetFederationError):
    """Target-local activation or lifecycle state does not permit progress."""


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def _parse_time(value: object, label: str = "timestamp") -> datetime:
    if not isinstance(value, str):
        raise TargetFederationError(f"{label} must be a string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise TargetFederationError(f"{label} is invalid") from exc
    if parsed.tzinfo is None:
        raise TargetFederationError(f"{label} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _require_exact(value: Mapping[str, Any], expected: set[str], label: str) -> None:
    if not isinstance(value, Mapping) or set(value) != expected:
        raise TargetFederationError(f"{label} fields do not match the contract")


def _identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise TargetFederationError(f"{label} is not a stable identifier")
    return value


def _nonce(value: object, label: str = "nonce") -> str:
    if not isinstance(value, str) or not _NONCE.fullmatch(value):
        raise TargetFederationError(f"{label} is invalid")
    return value


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise TargetFederationError(f"{label} is not a SHA-256 digest")
    return value


def _key_handle(value: object, label: str = "key handle") -> str:
    if not isinstance(value, str) or not _KEY_HANDLE.fullmatch(value):
        raise TargetFederationError(f"{label} is not a canonical Hapa key handle")
    return value


def _bounded_text(value: object, label: str, *, maximum: int = 160) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(ord(char) < 0x20 for char in value)
    ):
        raise TargetFederationError(f"{label} is invalid")
    return value


def _stage_index(stage: object) -> int:
    if not isinstance(stage, str):
        raise TargetFederationError("federation stage must be a string")
    try:
        return STAGES.index(stage)
    except ValueError as exc:
        raise TargetFederationError("federation stage is unsupported") from exc


def _validate_window(
    document: Mapping[str, Any],
    *,
    now: datetime,
    maximum_seconds: int,
    skew_seconds: int,
) -> None:
    issued = _parse_time(document["issued_at"], "issued_at")
    starts = _parse_time(document["not_before"], "not_before")
    expires = _parse_time(document["expires_at"], "expires_at")
    if not issued <= starts < expires:
        raise TargetFederationError("authority validity window is malformed")
    if (expires - issued).total_seconds() > maximum_seconds:
        raise TargetFederationError("authority validity window exceeds policy")
    skew = timedelta(seconds=skew_seconds)
    if now + skew < starts or now - skew >= expires:
        raise TargetFederationGateClosed("authority is outside its validity window")


def _validate_budget(value: object, *, label: str = "budget") -> dict[str, int]:
    if not isinstance(value, dict) or set(value) != {
        "requests",
        "time_ms",
        "concurrency",
        "cost_minor",
    }:
        raise TargetFederationError(f"{label} fields do not match the canary contract")
    for field in value:
        if not isinstance(value[field], int) or isinstance(value[field], bool):
            raise TargetFederationError(f"{label} values must be integers")
    if (
        value["requests"] != 1
        or not 100 <= value["time_ms"] <= 5000
        or value["concurrency"] != 1
        or value["cost_minor"] != 0
    ):
        raise TargetFederationError(f"{label} exceeds the one-canary ceiling")
    return {field: int(value[field]) for field in sorted(value)}


def _artifact_digest(value: "SignedFederationDocument") -> str:
    return sha256_hex(canonical_bytes(value.to_dict()))


@dataclass(frozen=True)
class SignedFederationDocument:
    """Strict signed-document wrapper shared by RT-25 contracts."""

    document: Mapping[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"document": dict(self.document), "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedFederationDocument":
        _require_exact(value, {"document", "signature"}, "signed federation document")
        if not isinstance(value["document"], dict) or not isinstance(value["signature"], Mapping):
            raise TargetFederationError("signed federation document is malformed")
        try:
            signature = SignatureEnvelope.from_dict(value["signature"])
        except Exception as exc:
            raise TargetFederationAuthentication("signature envelope is malformed") from exc
        return cls(document=dict(value["document"]), signature=signature)


def sign_federation_document(
    document: Mapping[str, Any],
    *,
    signer: Signer,
    signed_at: datetime | str | None = None,
) -> SignedFederationDocument:
    """Sign one exact document using the reviewed native-owner assurance."""

    if (
        not federation_signer_ready(signer)
        or not isinstance(signer.key_id, str)
        or not _KEY_HANDLE.fullmatch(signer.key_id)
    ):
        raise TargetFederationAuthentication(
            "federation documents require a canonical native-owner Ed25519 handle"
        )
    schema = document.get("schema")
    if not isinstance(schema, str) or schema not in {
        ENROLLMENT_PROPOSAL_SCHEMA,
        ENROLLMENT_ACCEPTANCE_SCHEMA,
        CAPABILITY_SCHEMA,
        SCOPE_SCHEMA,
        DELEGATION_SCHEMA,
        OFFER_SCHEMA,
        CONTROL_SCHEMA,
        RECEIPT_SCHEMA,
    }:
        raise TargetFederationError("signed federation document schema is unsupported")
    if isinstance(signed_at, datetime):
        signed_at = _iso(signed_at)
    return SignedFederationDocument(
        document=json.loads(canonical_json(dict(document))),
        signature=sign_payload(
            document,
            purpose=schema,
            signer=signer,
            signed_at=signed_at,
        ),
    )


@dataclass(frozen=True)
class TargetAuthorityBundle:
    capability: SignedFederationDocument
    scope: SignedFederationDocument
    delegation: SignedFederationDocument

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability": self.capability.to_dict(),
            "scope": self.scope.to_dict(),
            "delegation": self.delegation.to_dict(),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "TargetAuthorityBundle":
        _require_exact(value, {"capability", "scope", "delegation"}, "authority bundle")
        return cls(
            capability=SignedFederationDocument.from_dict(value["capability"]),
            scope=SignedFederationDocument.from_dict(value["scope"]),
            delegation=SignedFederationDocument.from_dict(value["delegation"]),
        )


@dataclass(frozen=True)
class TransportAttestation:
    """Fresh target-adapter assertion; this object is never accepted from JSON."""

    local_node_id: str
    peer_node_id: str
    peer_principal_id: str
    peer_key_id: str
    peer_transport_spki_sha256: str
    channel_binding_sha256: str
    authenticated_at: str
    expires_at: str
    protocol_version: str = PROTOCOL_VERSION
    transport: str = "mtls"
    source: str = "target_transport_adapter"
    authenticated: bool = True


@dataclass(frozen=True)
class TargetAuthorityRequest:
    """Immutable data passed from the domain to the target-local gate owner."""

    phase: str
    local_node_id: str
    peer_node_id: str
    offer_id: str
    offer_sha256: str
    enrollment_id: str
    capability_id: str
    scope_id: str
    delegation_id: str
    target_resource_id: str
    card_id: str
    stage: str


@dataclass(frozen=True)
class TargetLocalAuthoritySnapshot:
    """Target-owned policy intersection.  Never deserialize this from wire data."""

    local_node_id: str
    offer_id: str
    enrollment_id: str
    capability_id: str
    scope_id: str
    delegation_id: str
    target_resource_id: str
    card_id: str
    policy_sha256: str
    max_stage: str
    protocol_enabled: bool
    execution_enabled: bool
    continuous_safe_enabled: bool
    queue_ready: bool
    budget_ready: bool
    sandbox_ready: bool
    prevention_clear: bool
    maintenance_open: bool
    kill_clear: bool
    clock_healthy: bool
    partition_state: str
    approved_offer_sha256: str | None
    approval_receipt_sha256: str | None
    expires_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "local_node_id": self.local_node_id,
            "offer_id": self.offer_id,
            "enrollment_id": self.enrollment_id,
            "capability_id": self.capability_id,
            "scope_id": self.scope_id,
            "delegation_id": self.delegation_id,
            "target_resource_id": self.target_resource_id,
            "card_id": self.card_id,
            "policy_sha256": self.policy_sha256,
            "max_stage": self.max_stage,
            "protocol_enabled": self.protocol_enabled,
            "execution_enabled": self.execution_enabled,
            "continuous_safe_enabled": self.continuous_safe_enabled,
            "queue_ready": self.queue_ready,
            "budget_ready": self.budget_ready,
            "sandbox_ready": self.sandbox_ready,
            "prevention_clear": self.prevention_clear,
            "maintenance_open": self.maintenance_open,
            "kill_clear": self.kill_clear,
            "clock_healthy": self.clock_healthy,
            "partition_state": self.partition_state,
            "approved_offer_sha256": self.approved_offer_sha256,
            "approval_receipt_sha256": self.approval_receipt_sha256,
            "expires_at": self.expires_at,
        }


@dataclass(frozen=True)
class AdmissionResult:
    receipt: SignedFederationDocument
    replay_state: str
    work_pending: bool


@dataclass(frozen=True)
class WorkClaim:
    work: Mapping[str, Any]
    receipt: SignedFederationDocument
    replay_state: str


@dataclass(frozen=True)
class ContinuationStatus:
    permitted: bool
    reason_code: str


def build_enrollment_proposal(
    *,
    enrollment_id: str,
    local_node_id: str,
    local_authorizer_principal_id: str,
    peer_node_id: str,
    peer_principal_id: str,
    peer_key_ids: Sequence[str],
    peer_transport_spki_sha256: str,
    rotation_epoch: int,
    previous_enrollment_sha256: str | None,
    issued_at: datetime,
    not_before: datetime,
    expires_at: datetime,
    nonce: str,
) -> dict[str, Any]:
    document = {
        "schema": ENROLLMENT_PROPOSAL_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "enrollment_id": _identifier(enrollment_id, "enrollment id"),
        "local_node_id": _identifier(local_node_id, "local node id"),
        "local_authorizer_principal_id": _identifier(
            local_authorizer_principal_id, "local authorizer principal id"
        ),
        "peer_node_id": _identifier(peer_node_id, "peer node id"),
        "peer_principal_id": _identifier(peer_principal_id, "peer principal id"),
        "peer_key_ids": [_key_handle(item, "peer key handle") for item in peer_key_ids],
        "peer_transport_spki_sha256": _digest(
            peer_transport_spki_sha256, "peer transport SPKI"
        ),
        "rotation_epoch": rotation_epoch,
        "previous_enrollment_sha256": previous_enrollment_sha256,
        "issued_at": _iso(issued_at),
        "not_before": _iso(not_before),
        "expires_at": _iso(expires_at),
        "nonce": _nonce(nonce),
        "status": "active",
    }
    _validate_enrollment_proposal(document, now=issued_at, skew_seconds=0)
    return document


def build_enrollment_acceptance(
    *,
    acceptance_id: str,
    enrollment_id: str,
    enrollment_proposal_sha256: str,
    issuer_node_id: str,
    issuer_principal_id: str,
    target_node_id: str,
    peer_key_ids: Sequence[str],
    peer_transport_spki_sha256: str,
    issued_at: datetime,
    not_before: datetime,
    expires_at: datetime,
    nonce: str,
) -> dict[str, Any]:
    document = {
        "schema": ENROLLMENT_ACCEPTANCE_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "acceptance_id": _identifier(acceptance_id, "acceptance id"),
        "enrollment_id": _identifier(enrollment_id, "enrollment id"),
        "enrollment_proposal_sha256": _digest(
            enrollment_proposal_sha256, "enrollment proposal"
        ),
        "issuer_node_id": _identifier(issuer_node_id, "issuer node id"),
        "issuer_principal_id": _identifier(issuer_principal_id, "issuer principal id"),
        "target_node_id": _identifier(target_node_id, "target node id"),
        "peer_key_ids": [_key_handle(item, "peer key handle") for item in peer_key_ids],
        "peer_transport_spki_sha256": _digest(
            peer_transport_spki_sha256, "peer transport SPKI"
        ),
        "issued_at": _iso(issued_at),
        "not_before": _iso(not_before),
        "expires_at": _iso(expires_at),
        "nonce": _nonce(nonce),
        "status": "active",
    }
    _validate_enrollment_acceptance(document, now=issued_at, skew_seconds=0)
    return document


def build_target_capability(
    *,
    capability_id: str,
    target_node_id: str,
    authorizer_principal_id: str,
    card_id: str,
    card_sha256: str,
    worker_artifact_sha256: str,
    sandbox_profile_sha256: str,
    allowed_stages: Sequence[str],
    issued_at: datetime,
    not_before: datetime,
    expires_at: datetime,
    nonce: str,
) -> dict[str, Any]:
    document = {
        "schema": CAPABILITY_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "capability_id": _identifier(capability_id, "capability id"),
        "target_node_id": _identifier(target_node_id, "target node id"),
        "authorizer_principal_id": _identifier(
            authorizer_principal_id, "authorizer principal id"
        ),
        "action": FIXED_ACTION,
        "card_id": _identifier(card_id, "Card id"),
        "card_sha256": _digest(card_sha256, "Card"),
        "worker_artifact_sha256": _digest(worker_artifact_sha256, "worker artifact"),
        "sandbox_profile_sha256": _digest(sandbox_profile_sha256, "sandbox profile"),
        "allowed_stages": list(allowed_stages),
        "maximum_budget": {
            "requests": 1,
            "time_ms": 5000,
            "concurrency": 1,
            "cost_minor": 0,
        },
        "evidence_exchange": "encrypted_references_only",
        "raw_evidence_transfer": False,
        "issued_at": _iso(issued_at),
        "not_before": _iso(not_before),
        "expires_at": _iso(expires_at),
        "nonce": _nonce(nonce),
        "status": "active",
    }
    _validate_capability(document, now=issued_at, skew_seconds=0)
    return document


def build_target_scope(
    *,
    scope_id: str,
    target_node_id: str,
    authorizer_principal_id: str,
    target_resource_id: str,
    card_id: str,
    card_sha256: str,
    maximum_stage: str,
    time_ms: int,
    exclusions: Sequence[str],
    policy_version: str,
    maintenance_policy_id: str,
    issued_at: datetime,
    not_before: datetime,
    expires_at: datetime,
    nonce: str,
) -> dict[str, Any]:
    document = {
        "schema": SCOPE_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "scope_id": _identifier(scope_id, "scope id"),
        "target_node_id": _identifier(target_node_id, "target node id"),
        "authorizer_principal_id": _identifier(
            authorizer_principal_id, "authorizer principal id"
        ),
        "target_resource_id": _identifier(target_resource_id, "target resource id"),
        "card_id": _identifier(card_id, "Card id"),
        "card_sha256": _digest(card_sha256, "Card"),
        "maximum_stage": maximum_stage,
        "impact_ceiling": "passive",
        "methods": ["GET", "HEAD"],
        "budget": {
            "requests": 1,
            "time_ms": time_ms,
            "concurrency": 1,
            "cost_minor": 0,
        },
        "exclusions": [_bounded_text(item, "exclusion") for item in exclusions],
        "evidence_policy": {
            "owner": "target",
            "exchange": "encrypted_references_only",
            "raw_evidence_transfer": False,
        },
        "policy_version": _identifier(policy_version, "policy version"),
        "maintenance_policy_id": _identifier(
            maintenance_policy_id, "maintenance policy id"
        ),
        "issued_at": _iso(issued_at),
        "not_before": _iso(not_before),
        "expires_at": _iso(expires_at),
        "nonce": _nonce(nonce),
        "status": "active",
    }
    _validate_scope(document, now=issued_at, skew_seconds=0)
    return document


def build_target_delegation(
    *,
    delegation_id: str,
    target_node_id: str,
    authorizer_principal_id: str,
    delegate_node_id: str,
    delegate_principal_id: str,
    enrollment_id: str,
    capability_id: str,
    capability_sha256: str,
    scope_id: str,
    scope_sha256: str,
    maximum_stage: str,
    issued_at: datetime,
    not_before: datetime,
    expires_at: datetime,
    nonce: str,
) -> dict[str, Any]:
    document = {
        "schema": DELEGATION_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "delegation_id": _identifier(delegation_id, "delegation id"),
        "target_node_id": _identifier(target_node_id, "target node id"),
        "authorizer_principal_id": _identifier(
            authorizer_principal_id, "authorizer principal id"
        ),
        "delegate_node_id": _identifier(delegate_node_id, "delegate node id"),
        "delegate_principal_id": _identifier(
            delegate_principal_id, "delegate principal id"
        ),
        "enrollment_id": _identifier(enrollment_id, "enrollment id"),
        "capability_id": _identifier(capability_id, "capability id"),
        "capability_sha256": _digest(capability_sha256, "capability"),
        "scope_id": _identifier(scope_id, "scope id"),
        "scope_sha256": _digest(scope_sha256, "scope"),
        "maximum_stage": maximum_stage,
        "continuous_safe_uses": 1,
        "issued_at": _iso(issued_at),
        "not_before": _iso(not_before),
        "expires_at": _iso(expires_at),
        "nonce": _nonce(nonce),
        "status": "active",
    }
    _validate_delegation(document, now=issued_at, skew_seconds=0)
    return document


def build_canary_offer(
    *,
    offer_id: str,
    issuer_node_id: str,
    issuer_principal_id: str,
    target_node_id: str,
    enrollment_id: str,
    delegation_id: str,
    delegation_sha256: str,
    capability_id: str,
    capability_sha256: str,
    scope_id: str,
    scope_sha256: str,
    target_resource_id: str,
    card_id: str,
    card_sha256: str,
    stage: str,
    sequence: int,
    time_ms: int,
    issued_at: datetime,
    not_before: datetime,
    expires_at: datetime,
    nonce: str,
) -> dict[str, Any]:
    document = {
        "schema": OFFER_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "offer_id": _identifier(offer_id, "offer id"),
        "issuer_node_id": _identifier(issuer_node_id, "issuer node id"),
        "issuer_principal_id": _identifier(issuer_principal_id, "issuer principal id"),
        "target_node_id": _identifier(target_node_id, "target node id"),
        "enrollment_id": _identifier(enrollment_id, "enrollment id"),
        "delegation_id": _identifier(delegation_id, "delegation id"),
        "delegation_sha256": _digest(delegation_sha256, "delegation"),
        "capability_id": _identifier(capability_id, "capability id"),
        "capability_sha256": _digest(capability_sha256, "capability"),
        "scope_id": _identifier(scope_id, "scope id"),
        "scope_sha256": _digest(scope_sha256, "scope"),
        "target_resource_id": _identifier(target_resource_id, "target resource id"),
        "card_id": _identifier(card_id, "Card id"),
        "card_sha256": _digest(card_sha256, "Card"),
        "stage": stage,
        "sequence": sequence,
        "nonce": _nonce(nonce),
        "issued_at": _iso(issued_at),
        "not_before": _iso(not_before),
        "expires_at": _iso(expires_at),
        "requested_budget": {
            "requests": 1,
            "time_ms": time_ms,
            "concurrency": 1,
            "cost_minor": 0,
        },
        "evidence_exchange": "encrypted_references_only",
        "raw_evidence_transfer": False,
    }
    _validate_offer(document, now=issued_at, skew_seconds=0)
    return document


def build_federation_control(
    *,
    control_id: str,
    action: str,
    subject_id: str,
    issuer_node_id: str,
    issuer_principal_id: str,
    target_node_id: str,
    reason_code: str,
    issued_at: datetime,
    not_before: datetime,
    expires_at: datetime,
    nonce: str,
) -> dict[str, Any]:
    subject_type = {
        "cancel_offer": "offer",
        "revoke_delegation": "delegation",
        "revoke_enrollment": "enrollment",
    }.get(action)
    if subject_type is None:
        raise TargetFederationError("federation control action is unsupported")
    document = {
        "schema": CONTROL_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "control_id": _identifier(control_id, "control id"),
        "action": action,
        "subject_type": subject_type,
        "subject_id": _identifier(subject_id, "control subject id"),
        "issuer_node_id": _identifier(issuer_node_id, "issuer node id"),
        "issuer_principal_id": _identifier(issuer_principal_id, "issuer principal id"),
        "target_node_id": _identifier(target_node_id, "target node id"),
        "reason_code": _identifier(reason_code, "reason code"),
        "issued_at": _iso(issued_at),
        "not_before": _iso(not_before),
        "expires_at": _iso(expires_at),
        "nonce": _nonce(nonce),
    }
    _validate_control(document, now=issued_at, skew_seconds=0)
    return document


def build_encrypted_evidence_reference(
    *,
    reference_id: str,
    owner_node_id: str,
    vault_id: str,
    content_id: str,
    manifest_sha256: str,
    ciphertext_sha256: str,
    checkpoint_sha256: str,
    key_handle: str,
    retention_expires_at: datetime,
) -> dict[str, Any]:
    value = {
        "schema": EVIDENCE_REFERENCE_SCHEMA,
        "reference_id": _identifier(reference_id, "evidence reference id"),
        "owner_node_id": _identifier(owner_node_id, "evidence owner node id"),
        "vault_id": _identifier(vault_id, "vault id"),
        "content_id": content_id,
        "manifest_sha256": _digest(manifest_sha256, "evidence manifest"),
        "ciphertext_sha256": _digest(ciphertext_sha256, "evidence ciphertext"),
        "checkpoint_sha256": _digest(checkpoint_sha256, "evidence checkpoint"),
        "key_handle": _key_handle(key_handle, "evidence key handle"),
        "encryption_assurance": NATIVE_EVIDENCE_ASSURANCE,
        "retention_expires_at": _iso(retention_expires_at),
        "disclosure": "reference_only",
        "access_requires_separate_authorization": True,
        "raw_evidence_included": False,
    }
    _validate_evidence_reference(value, owner_node_id=owner_node_id)
    return value


def _validate_enrollment_proposal(
    value: Mapping[str, Any], *, now: datetime, skew_seconds: int
) -> None:
    _require_exact(
        value,
        {
            "schema",
            "protocol_version",
            "enrollment_id",
            "local_node_id",
            "local_authorizer_principal_id",
            "peer_node_id",
            "peer_principal_id",
            "peer_key_ids",
            "peer_transport_spki_sha256",
            "rotation_epoch",
            "previous_enrollment_sha256",
            "issued_at",
            "not_before",
            "expires_at",
            "nonce",
            "status",
        },
        "enrollment proposal",
    )
    if value["schema"] != ENROLLMENT_PROPOSAL_SCHEMA or value["protocol_version"] != PROTOCOL_VERSION:
        raise TargetFederationError("enrollment proposal version is unsupported")
    if value["status"] != "active":
        raise TargetFederationError("enrollment proposal is not active")
    for field in (
        "enrollment_id",
        "local_node_id",
        "local_authorizer_principal_id",
        "peer_node_id",
        "peer_principal_id",
    ):
        _identifier(value[field], field.replace("_", " "))
    keys = value["peer_key_ids"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= 8 or len(set(keys)) != len(keys):
        raise TargetFederationError("enrollment peer key pins are invalid")
    for key in keys:
        _key_handle(key, "peer key handle")
    _digest(value["peer_transport_spki_sha256"], "peer transport SPKI")
    epoch = value["rotation_epoch"]
    if not isinstance(epoch, int) or isinstance(epoch, bool) or not 1 <= epoch <= 2**31 - 1:
        raise TargetFederationError("enrollment rotation epoch is invalid")
    previous = value["previous_enrollment_sha256"]
    if (epoch == 1 and previous is not None) or (epoch > 1 and previous is None):
        raise TargetFederationError("enrollment rotation ancestry is invalid")
    if previous is not None:
        _digest(previous, "previous enrollment")
    _nonce(value["nonce"])
    _validate_window(value, now=now, maximum_seconds=90 * 86400, skew_seconds=skew_seconds)


def _validate_enrollment_acceptance(
    value: Mapping[str, Any], *, now: datetime, skew_seconds: int
) -> None:
    _require_exact(
        value,
        {
            "schema",
            "protocol_version",
            "acceptance_id",
            "enrollment_id",
            "enrollment_proposal_sha256",
            "issuer_node_id",
            "issuer_principal_id",
            "target_node_id",
            "peer_key_ids",
            "peer_transport_spki_sha256",
            "issued_at",
            "not_before",
            "expires_at",
            "nonce",
            "status",
        },
        "enrollment acceptance",
    )
    if value["schema"] != ENROLLMENT_ACCEPTANCE_SCHEMA or value["protocol_version"] != PROTOCOL_VERSION:
        raise TargetFederationError("enrollment acceptance version is unsupported")
    if value["status"] != "active":
        raise TargetFederationError("enrollment acceptance is not active")
    for field in (
        "acceptance_id",
        "enrollment_id",
        "issuer_node_id",
        "issuer_principal_id",
        "target_node_id",
    ):
        _identifier(value[field], field.replace("_", " "))
    _digest(value["enrollment_proposal_sha256"], "enrollment proposal")
    keys = value["peer_key_ids"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= 8 or len(set(keys)) != len(keys):
        raise TargetFederationError("acceptance peer key pins are invalid")
    for key in keys:
        _key_handle(key, "peer key handle")
    _digest(value["peer_transport_spki_sha256"], "peer transport SPKI")
    _nonce(value["nonce"])
    _validate_window(value, now=now, maximum_seconds=90 * 86400, skew_seconds=skew_seconds)


def _validate_capability(value: Mapping[str, Any], *, now: datetime, skew_seconds: int) -> None:
    _require_exact(
        value,
        {
            "schema",
            "protocol_version",
            "capability_id",
            "target_node_id",
            "authorizer_principal_id",
            "action",
            "card_id",
            "card_sha256",
            "worker_artifact_sha256",
            "sandbox_profile_sha256",
            "allowed_stages",
            "maximum_budget",
            "evidence_exchange",
            "raw_evidence_transfer",
            "issued_at",
            "not_before",
            "expires_at",
            "nonce",
            "status",
        },
        "target capability",
    )
    if value["schema"] != CAPABILITY_SCHEMA or value["protocol_version"] != PROTOCOL_VERSION:
        raise TargetFederationError("target capability version is unsupported")
    if value["action"] != FIXED_ACTION or value["status"] != "active":
        raise TargetFederationError("target capability action or status is unsupported")
    for field in ("capability_id", "target_node_id", "authorizer_principal_id", "card_id"):
        _identifier(value[field], field.replace("_", " "))
    for field in ("card_sha256", "worker_artifact_sha256", "sandbox_profile_sha256"):
        _digest(value[field], field.replace("_", " "))
    stages = value["allowed_stages"]
    if not isinstance(stages, list) or not stages or stages != list(STAGES[: len(stages)]):
        raise TargetFederationError("capability stages must be an ordered ladder prefix")
    _validate_budget(value["maximum_budget"], label="capability budget")
    if value["evidence_exchange"] != "encrypted_references_only" or value["raw_evidence_transfer"] is not False:
        raise TargetFederationError("target capability evidence policy is unsafe")
    _nonce(value["nonce"])
    _validate_window(value, now=now, maximum_seconds=30 * 86400, skew_seconds=skew_seconds)


def _validate_scope(value: Mapping[str, Any], *, now: datetime, skew_seconds: int) -> None:
    _require_exact(
        value,
        {
            "schema",
            "protocol_version",
            "scope_id",
            "target_node_id",
            "authorizer_principal_id",
            "target_resource_id",
            "card_id",
            "card_sha256",
            "maximum_stage",
            "impact_ceiling",
            "methods",
            "budget",
            "exclusions",
            "evidence_policy",
            "policy_version",
            "maintenance_policy_id",
            "issued_at",
            "not_before",
            "expires_at",
            "nonce",
            "status",
        },
        "target scope",
    )
    if value["schema"] != SCOPE_SCHEMA or value["protocol_version"] != PROTOCOL_VERSION:
        raise TargetFederationError("target scope version is unsupported")
    if value["impact_ceiling"] != "passive" or value["methods"] != ["GET", "HEAD"]:
        raise TargetFederationError("target scope exceeds passive canary policy")
    if value["status"] != "active":
        raise TargetFederationError("target scope is not active")
    for field in (
        "scope_id",
        "target_node_id",
        "authorizer_principal_id",
        "target_resource_id",
        "card_id",
        "policy_version",
        "maintenance_policy_id",
    ):
        _identifier(value[field], field.replace("_", " "))
    _digest(value["card_sha256"], "Card")
    _stage_index(value["maximum_stage"])
    _validate_budget(value["budget"], label="scope budget")
    exclusions = value["exclusions"]
    if not isinstance(exclusions, list) or not exclusions or len(exclusions) > 64:
        raise TargetFederationError("target scope exclusions are required")
    for exclusion in exclusions:
        _bounded_text(exclusion, "exclusion")
    if value["evidence_policy"] != {
        "owner": "target",
        "exchange": "encrypted_references_only",
        "raw_evidence_transfer": False,
    }:
        raise TargetFederationError("target scope evidence policy is unsafe")
    _nonce(value["nonce"])
    _validate_window(value, now=now, maximum_seconds=30 * 86400, skew_seconds=skew_seconds)


def _validate_delegation(value: Mapping[str, Any], *, now: datetime, skew_seconds: int) -> None:
    _require_exact(
        value,
        {
            "schema",
            "protocol_version",
            "delegation_id",
            "target_node_id",
            "authorizer_principal_id",
            "delegate_node_id",
            "delegate_principal_id",
            "enrollment_id",
            "capability_id",
            "capability_sha256",
            "scope_id",
            "scope_sha256",
            "maximum_stage",
            "continuous_safe_uses",
            "issued_at",
            "not_before",
            "expires_at",
            "nonce",
            "status",
        },
        "target delegation",
    )
    if value["schema"] != DELEGATION_SCHEMA or value["protocol_version"] != PROTOCOL_VERSION:
        raise TargetFederationError("target delegation version is unsupported")
    if value["status"] != "active" or value["continuous_safe_uses"] != 1:
        raise TargetFederationError("target delegation is not a one-canary authority")
    for field in (
        "delegation_id",
        "target_node_id",
        "authorizer_principal_id",
        "delegate_node_id",
        "delegate_principal_id",
        "enrollment_id",
        "capability_id",
        "scope_id",
    ):
        _identifier(value[field], field.replace("_", " "))
    _digest(value["capability_sha256"], "capability")
    _digest(value["scope_sha256"], "scope")
    _stage_index(value["maximum_stage"])
    _nonce(value["nonce"])
    _validate_window(value, now=now, maximum_seconds=30 * 86400, skew_seconds=skew_seconds)


def _validate_offer(value: Mapping[str, Any], *, now: datetime, skew_seconds: int) -> None:
    _require_exact(
        value,
        {
            "schema",
            "protocol_version",
            "offer_id",
            "issuer_node_id",
            "issuer_principal_id",
            "target_node_id",
            "enrollment_id",
            "delegation_id",
            "delegation_sha256",
            "capability_id",
            "capability_sha256",
            "scope_id",
            "scope_sha256",
            "target_resource_id",
            "card_id",
            "card_sha256",
            "stage",
            "sequence",
            "nonce",
            "issued_at",
            "not_before",
            "expires_at",
            "requested_budget",
            "evidence_exchange",
            "raw_evidence_transfer",
        },
        "target canary offer",
    )
    if value["schema"] != OFFER_SCHEMA or value["protocol_version"] != PROTOCOL_VERSION:
        raise TargetFederationError("target canary offer version is unsupported")
    for field in (
        "offer_id",
        "issuer_node_id",
        "issuer_principal_id",
        "target_node_id",
        "enrollment_id",
        "delegation_id",
        "capability_id",
        "scope_id",
        "target_resource_id",
        "card_id",
    ):
        _identifier(value[field], field.replace("_", " "))
    for field in (
        "delegation_sha256",
        "capability_sha256",
        "scope_sha256",
        "card_sha256",
    ):
        _digest(value[field], field.replace("_", " "))
    _stage_index(value["stage"])
    if not isinstance(value["sequence"], int) or isinstance(value["sequence"], bool) or value["sequence"] < 1:
        raise TargetFederationError("offer sequence is invalid")
    _nonce(value["nonce"])
    _validate_budget(value["requested_budget"], label="offer budget")
    if value["evidence_exchange"] != "encrypted_references_only" or value["raw_evidence_transfer"] is not False:
        raise TargetFederationError("offer evidence policy is unsafe")
    _validate_window(value, now=now, maximum_seconds=300, skew_seconds=skew_seconds)


def _validate_control(value: Mapping[str, Any], *, now: datetime, skew_seconds: int) -> None:
    _require_exact(
        value,
        {
            "schema",
            "protocol_version",
            "control_id",
            "action",
            "subject_type",
            "subject_id",
            "issuer_node_id",
            "issuer_principal_id",
            "target_node_id",
            "reason_code",
            "issued_at",
            "not_before",
            "expires_at",
            "nonce",
        },
        "federation control",
    )
    if value["schema"] != CONTROL_SCHEMA or value["protocol_version"] != PROTOCOL_VERSION:
        raise TargetFederationError("federation control version is unsupported")
    if value["action"] not in CONTROL_ACTIONS:
        raise TargetFederationError("federation control action is unsupported")
    expected_subject = {
        "cancel_offer": "offer",
        "revoke_delegation": "delegation",
        "revoke_enrollment": "enrollment",
    }[value["action"]]
    if value["subject_type"] != expected_subject:
        raise TargetFederationError("federation control subject type does not match")
    for field in (
        "control_id",
        "subject_id",
        "issuer_node_id",
        "issuer_principal_id",
        "target_node_id",
        "reason_code",
    ):
        _identifier(value[field], field.replace("_", " "))
    _nonce(value["nonce"])
    _validate_window(value, now=now, maximum_seconds=300, skew_seconds=skew_seconds)


def _validate_evidence_reference(value: Mapping[str, Any], *, owner_node_id: str) -> None:
    _require_exact(
        value,
        {
            "schema",
            "reference_id",
            "owner_node_id",
            "vault_id",
            "content_id",
            "manifest_sha256",
            "ciphertext_sha256",
            "checkpoint_sha256",
            "key_handle",
            "encryption_assurance",
            "retention_expires_at",
            "disclosure",
            "access_requires_separate_authorization",
            "raw_evidence_included",
        },
        "encrypted evidence reference",
    )
    if value["schema"] != EVIDENCE_REFERENCE_SCHEMA:
        raise TargetFederationError("encrypted evidence reference schema is unsupported")
    for field in ("reference_id", "owner_node_id", "vault_id"):
        _identifier(value[field], field.replace("_", " "))
    if value["owner_node_id"] != owner_node_id:
        raise TargetFederationError("evidence reference is not owned by the target")
    if not isinstance(value["content_id"], str) or not _CONTENT_ID.fullmatch(
        value["content_id"]
    ):
        raise TargetFederationError("evidence content id is invalid")
    for field in ("manifest_sha256", "ciphertext_sha256", "checkpoint_sha256"):
        _digest(value[field], field.replace("_", " "))
    _key_handle(value["key_handle"], "evidence key handle")
    _parse_time(value["retention_expires_at"], "evidence retention expiry")
    if (
        value["encryption_assurance"] != NATIVE_EVIDENCE_ASSURANCE
        or value["disclosure"] != "reference_only"
        or value["access_requires_separate_authorization"] is not True
        or value["raw_evidence_included"] is not False
    ):
        raise TargetFederationError("evidence reference is not encrypted-reference-only")


def _validate_receipt_semantics(value: Mapping[str, Any]) -> None:
    """Reject signed-but-incoherent lifecycle claims at the trust boundary."""

    receipt_type = value["receipt_type"]
    subject_type = value["subject_type"]
    state = value["state"]
    stage = value["stage"]
    delegation_id = value["delegation_id"]
    work_id = value["work_id"]
    outcome = value["outcome"]
    snapshot_sha = value["authority_snapshot_sha256"]
    references = value["encrypted_evidence_references"]
    target_executed = value["target_executed"]

    if receipt_type == "enrollment":
        coherent = (
            subject_type == "enrollment"
            and state == "active"
            and stage is None
            and delegation_id is None
            and work_id is None
            and outcome is None
            and snapshot_sha is None
            and not references
            and target_executed is False
        )
    elif receipt_type == "acceptance":
        coherent = (
            subject_type == "offer"
            and state in {"accepted", "accepted_no_execution"}
            and stage in STAGES
            and delegation_id is not None
            and work_id is None
            and outcome is None
            and snapshot_sha is not None
            and not references
            and target_executed is False
        )
    elif receipt_type == "denial":
        coherent = (
            subject_type == "offer"
            and state == "denied"
            and stage in STAGES
            and delegation_id is not None
            and work_id is None
            and outcome is None
            and not references
            and target_executed is False
        )
    elif receipt_type == "run":
        coherent = (
            subject_type == "offer"
            and state == "running"
            and stage in EXECUTION_STAGES
            and delegation_id is not None
            and work_id is not None
            and outcome is None
            and snapshot_sha is not None
            and not references
            and target_executed is False
        )
    elif receipt_type == "completion":
        expected_state = {
            "passed": "completed",
            "finding": "completed",
            "cancelled": "cancelled",
            "failed": "failed",
        }.get(outcome)
        coherent = (
            subject_type == "offer"
            and state == expected_state
            and stage in EXECUTION_STAGES
            and delegation_id is not None
            and work_id is not None
            and snapshot_sha is None
            and target_executed is True
            and value["reason_code"] == f"target_local_{outcome}"
            and (outcome != "finding" or bool(references))
        )
    elif receipt_type == "cancellation":
        coherent = (
            subject_type == "offer"
            and state in {"cancelled", "cancel_requested"}
            and stage is None
            and delegation_id is not None
            and work_id is None
            and outcome is None
            and snapshot_sha is None
            and not references
            and target_executed is False
        )
    elif receipt_type == "revocation":
        coherent = (
            subject_type in {"delegation", "enrollment"}
            and state == "revoked"
            and stage is None
            and work_id is None
            and outcome is None
            and snapshot_sha is None
            and not references
            and target_executed is False
            and (
                (subject_type == "delegation" and delegation_id == value["subject_id"])
                or (subject_type == "enrollment" and delegation_id is None)
            )
        )
    else:
        coherent = False
    if not coherent:
        raise TargetFederationError(
            "target receipt lifecycle fields make an incoherent claim"
        )

    seed = {
        "receipt_type": receipt_type,
        "subject_type": subject_type,
        "subject_id": value["subject_id"],
        "in_reply_to_sha256": value["in_reply_to_sha256"],
        "state": state,
        "work_id": work_id,
        "outcome": outcome,
    }
    expected_receipt_id = f"receipt-{sha256_hex(canonical_bytes(seed))[:32]}"
    if not hmac.compare_digest(value["receipt_id"], expected_receipt_id):
        raise TargetFederationError("target receipt id is not bound to its lifecycle claim")


class TargetFederationStore:
    """Private durable replay, authority, receipt, and lifecycle store."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.RLock()
        with self._connect() as connection:
            connection.executescript(
                """
                PRAGMA journal_mode = WAL;
                PRAGMA foreign_keys = ON;
                CREATE TABLE IF NOT EXISTS target_enrollments (
                    enrollment_id TEXT PRIMARY KEY,
                    local_node_id TEXT NOT NULL,
                    peer_node_id TEXT NOT NULL,
                    peer_principal_id TEXT NOT NULL,
                    rotation_epoch INTEGER NOT NULL,
                    proposal_sha256 TEXT NOT NULL UNIQUE,
                    proposal_nonce TEXT NOT NULL UNIQUE,
                    acceptance_nonce TEXT NOT NULL UNIQUE,
                    proposal_json TEXT NOT NULL,
                    acceptance_json TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    peer_key_ids_json TEXT NOT NULL,
                    peer_transport_spki_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','rotated','revoked')),
                    expires_at TEXT NOT NULL,
                    UNIQUE(local_node_id, peer_node_id, rotation_epoch)
                );
                CREATE TABLE IF NOT EXISTS target_authorities (
                    artifact_type TEXT NOT NULL,
                    artifact_id TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    nonce TEXT NOT NULL UNIQUE,
                    signed_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','revoked')),
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY(artifact_type, artifact_id)
                );
                CREATE TABLE IF NOT EXISTS target_peer_sequence (
                    peer_node_id TEXT NOT NULL,
                    local_node_id TEXT NOT NULL,
                    highest_sequence INTEGER NOT NULL,
                    PRIMARY KEY(peer_node_id, local_node_id)
                );
                CREATE TABLE IF NOT EXISTS target_offers (
                    offer_id TEXT PRIMARY KEY,
                    offer_sha256 TEXT NOT NULL UNIQUE,
                    nonce TEXT NOT NULL UNIQUE,
                    peer_node_id TEXT NOT NULL,
                    local_node_id TEXT NOT NULL,
                    peer_sequence INTEGER NOT NULL,
                    enrollment_id TEXT NOT NULL,
                    capability_id TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    delegation_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    signed_offer_json TEXT NOT NULL,
                    authority_bundle_json TEXT NOT NULL,
                    decision_receipt_json TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('accepted','denied','running','completed','cancelled','failed')),
                    cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0,1)),
                    work_id TEXT UNIQUE,
                    worker_claim_id TEXT,
                    work_json TEXT,
                    run_receipt_json TEXT,
                    completion_input_sha256 TEXT,
                    completion_receipt_json TEXT,
                    UNIQUE(peer_node_id, local_node_id, peer_sequence)
                );
                CREATE TABLE IF NOT EXISTS target_stage_progress (
                    delegation_id TEXT PRIMARY KEY,
                    highest_completed_stage INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS target_controls (
                    control_id TEXT PRIMARY KEY,
                    nonce TEXT NOT NULL UNIQUE,
                    control_sha256 TEXT NOT NULL,
                    action TEXT NOT NULL,
                    subject_id TEXT NOT NULL,
                    signed_control_json TEXT NOT NULL,
                    receipt_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS target_protocol_nonces (
                    nonce TEXT PRIMARY KEY,
                    artifact_kind TEXT NOT NULL,
                    artifact_id TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL
                );
                """
            )
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def highest_sequence(self, peer_node_id: str, local_node_id: str) -> int:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT highest_sequence FROM target_peer_sequence WHERE peer_node_id = ? AND local_node_id = ?",
                (peer_node_id, local_node_id),
            ).fetchone()
        return int(row["highest_sequence"]) if row else 0

    def enrollment_status(self, enrollment_id: str) -> str | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT status FROM target_enrollments WHERE enrollment_id = ?",
                (enrollment_id,),
            ).fetchone()
        return str(row["status"]) if row else None

    def delegation_status(self, delegation_id: str) -> str | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT status FROM target_authorities WHERE artifact_type = 'delegation' AND artifact_id = ?",
                (delegation_id,),
            ).fetchone()
        return str(row["status"]) if row else None

    def offer_status(self, offer_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT state, cancel_requested, work_id, stage FROM target_offers WHERE offer_id = ?",
                (offer_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "offer_id": offer_id,
            "state": row["state"],
            "cancel_requested": bool(row["cancel_requested"]),
            "work_id": row["work_id"],
            "stage": row["stage"],
        }

    @staticmethod
    def claim_nonce(
        connection: sqlite3.Connection,
        *,
        nonce: str,
        artifact_kind: str,
        artifact_id: str,
        artifact_sha256: str,
    ) -> None:
        existing = connection.execute(
            """SELECT artifact_kind, artifact_id, artifact_sha256
                 FROM target_protocol_nonces WHERE nonce = ?""",
            (nonce,),
        ).fetchone()
        if existing is not None:
            if (
                existing["artifact_kind"] == artifact_kind
                and existing["artifact_id"] == artifact_id
                and hmac.compare_digest(existing["artifact_sha256"], artifact_sha256)
            ):
                return
            raise TargetFederationReplay(
                "protocol nonce was reused by different signed content"
            )
        connection.execute(
            """INSERT INTO target_protocol_nonces(
                   nonce, artifact_kind, artifact_id, artifact_sha256
               ) VALUES (?, ?, ?, ?)""",
            (nonce, artifact_kind, artifact_id, artifact_sha256),
        )


class TargetFederationDomain:
    """Target-side admission and lifecycle boundary for the RT-25 canary."""

    def __init__(
        self,
        *,
        local_node_id: str,
        receipt_principal_id: str,
        signer: Signer,
        registry: TrustRegistry,
        store: TargetFederationStore,
        authority_provider: Callable[[TargetAuthorityRequest], TargetLocalAuthoritySnapshot]
        | None = None,
        clock_skew_seconds: int = 30,
        transport_attestation_seconds: int = 60,
    ) -> None:
        self.local_node_id = _identifier(local_node_id, "local node id")
        self.receipt_principal_id = _identifier(
            receipt_principal_id, "receipt principal id"
        )
        if (
            not federation_signer_ready(signer)
            or not isinstance(signer.key_id, str)
            or not _KEY_HANDLE.fullmatch(signer.key_id)
        ):
            raise TargetFederationAuthentication(
                "target receipts require a canonical native-owner Ed25519 handle"
            )
        self.signer = signer
        self.registry = registry
        self.store = store
        self.authority_provider = authority_provider
        if (
            not isinstance(clock_skew_seconds, int)
            or isinstance(clock_skew_seconds, bool)
            or not 0 <= clock_skew_seconds <= 120
        ):
            raise TargetFederationError("clock skew policy is invalid")
        if (
            not isinstance(transport_attestation_seconds, int)
            or isinstance(transport_attestation_seconds, bool)
            or not 10 <= transport_attestation_seconds <= 300
        ):
            raise TargetFederationError("transport attestation policy is invalid")
        self.clock_skew_seconds = clock_skew_seconds
        self.transport_attestation_seconds = transport_attestation_seconds
        self._lock = threading.RLock()
        self._receipt_principal()

    def _receipt_principal(self) -> Principal:
        try:
            principal = self.registry.principal_for_key(self.signer.key_id)
        except Exception as exc:
            raise TargetFederationAuthentication(
                "target receipt signer is unknown or revoked"
            ) from exc
        if (
            principal.principal_id != self.receipt_principal_id
            or principal.kind not in {"node", "service"}
            or not ({"node_peer", "admin"} & set(principal.roles))
            or principal.metadata.get("node_id") != self.local_node_id
        ):
            raise TargetFederationAuthentication(
                "target receipt signer is not bound to the local node workload"
            )
        return principal

    def _verify_signed(
        self,
        value: SignedFederationDocument | Mapping[str, Any],
        *,
        expected_schema: str,
        now: datetime,
    ) -> tuple[SignedFederationDocument, Principal]:
        signed = (
            value
            if isinstance(value, SignedFederationDocument)
            else SignedFederationDocument.from_dict(value)
        )
        if signed.document.get("schema") != expected_schema:
            raise TargetFederationError("signed document schema does not match its use")
        if (
            signed.signature.algorithm != NATIVE_ALGORITHM
            or signed.signature.assurance != NATIVE_ASSURANCE
            or not _KEY_HANDLE.fullmatch(signed.signature.key_id)
        ):
            raise TargetFederationAuthentication(
                "federation signature lacks native-owner assurance"
            )
        try:
            principal = self.registry.verify_payload(
                signed.document,
                signed.signature,
                purpose=expected_schema,
                now=now,
            )
        except Exception as exc:
            raise TargetFederationAuthentication("federation signature is invalid") from exc
        return signed, principal

    def _verify_target_authorizer(
        self,
        value: SignedFederationDocument,
        principal: Principal,
        *,
        principal_field: str,
    ) -> None:
        if (
            value.document.get("target_node_id", value.document.get("local_node_id"))
            != self.local_node_id
            or principal.principal_id != value.document.get(principal_field)
            or principal.kind not in {"node", "service", "human"}
            or not ({"scope_admin", "admin"} & set(principal.roles))
            or principal.metadata.get("node_id") != self.local_node_id
        ):
            raise TargetFederationAuthentication(
                "target authority was not issued by a local target administrator"
            )

    @staticmethod
    def _verify_peer_principal(
        value: SignedFederationDocument,
        principal: Principal,
        *,
        node_field: str,
        principal_field: str,
    ) -> None:
        if (
            principal.principal_id != value.document.get(principal_field)
            or principal.kind not in {"node", "service"}
            or not ({"node_peer", "admin"} & set(principal.roles))
            or principal.metadata.get("node_id") != value.document.get(node_field)
        ):
            raise TargetFederationAuthentication(
                "peer signature is not bound to an enrolled node workload"
            )

    def _signed_receipt(
        self,
        *,
        receipt_type: str,
        peer_node_id: str,
        subject_type: str,
        subject_id: str,
        in_reply_to_sha256: str,
        state: str,
        reason_code: str,
        stage: str | None,
        delegation_id: str | None,
        work_id: str | None,
        outcome: str | None,
        authority_snapshot_sha256: str | None,
        evidence_references: Sequence[Mapping[str, Any]],
        target_executed: bool,
        now: datetime,
    ) -> SignedFederationDocument:
        self._receipt_principal()
        if type(target_executed) is not bool:
            raise TargetFederationError("target execution truth must be boolean")
        seed = {
            "receipt_type": receipt_type,
            "subject_type": subject_type,
            "subject_id": subject_id,
            "in_reply_to_sha256": in_reply_to_sha256,
            "state": state,
            "work_id": work_id,
            "outcome": outcome,
        }
        document = {
            "schema": RECEIPT_SCHEMA,
            "protocol_version": PROTOCOL_VERSION,
            "receipt_id": f"receipt-{sha256_hex(canonical_bytes(seed))[:32]}",
            "receipt_type": receipt_type,
            "target_node_id": self.local_node_id,
            "target_principal_id": self.receipt_principal_id,
            "peer_node_id": _identifier(peer_node_id, "peer node id"),
            "subject_type": subject_type,
            "subject_id": _identifier(subject_id, "receipt subject id"),
            "delegation_id": delegation_id,
            "in_reply_to_sha256": _digest(in_reply_to_sha256, "reply binding"),
            "stage": stage,
            "state": _identifier(state, "receipt state"),
            "reason_code": _identifier(reason_code, "receipt reason code"),
            "authority_snapshot_sha256": authority_snapshot_sha256,
            "work_id": work_id,
            "outcome": outcome,
            "encrypted_evidence_references": [dict(item) for item in evidence_references],
            "target_executed": target_executed,
            "execution_location": "target_local",
            "remote_administration": False,
            "raw_evidence_transferred": False,
            "issued_at": _iso(now),
        }
        return sign_federation_document(document, signer=self.signer, signed_at=now)

    def _validate_transport(
        self,
        attestation: TransportAttestation,
        *,
        enrollment: sqlite3.Row,
        peer_key_id: str,
        now: datetime,
    ) -> None:
        if not isinstance(attestation, TransportAttestation):
            raise TargetFederationAuthentication(
                "a target-adapter transport attestation is required"
            )
        authenticated = _parse_time(attestation.authenticated_at, "transport authenticated_at")
        expires = _parse_time(attestation.expires_at, "transport expires_at")
        try:
            _digest(attestation.channel_binding_sha256, "transport channel binding")
        except TargetFederationError as exc:
            raise TargetFederationAuthentication(
                "authenticated transport channel binding is invalid"
            ) from exc
        if (
            attestation.authenticated is not True
            or attestation.source != "target_transport_adapter"
            or attestation.transport != "mtls"
            or attestation.protocol_version != PROTOCOL_VERSION
            or attestation.local_node_id != self.local_node_id
            or attestation.peer_node_id != enrollment["peer_node_id"]
            or attestation.peer_principal_id != enrollment["peer_principal_id"]
            or attestation.peer_key_id != peer_key_id
            or peer_key_id not in json.loads(enrollment["peer_key_ids_json"])
            or attestation.peer_transport_spki_sha256
            != enrollment["peer_transport_spki_sha256"]
            or not authenticated <= now < expires
            or (expires - authenticated).total_seconds()
            > self.transport_attestation_seconds
        ):
            raise TargetFederationAuthentication(
                "authenticated transport does not match the current enrollment pins"
            )

    def _load_active_enrollment(
        self, connection: sqlite3.Connection, enrollment_id: str, *, now: datetime
    ) -> sqlite3.Row:
        row = connection.execute(
            "SELECT * FROM target_enrollments WHERE enrollment_id = ?",
            (enrollment_id,),
        ).fetchone()
        if row is None or row["status"] != "active":
            raise TargetFederationGateClosed("enrollment is unknown, rotated, or revoked")
        if now >= _parse_time(row["expires_at"], "enrollment expiry"):
            raise TargetFederationGateClosed("enrollment is expired")
        return row

    def enroll_peer(
        self,
        proposal: SignedFederationDocument | Mapping[str, Any],
        acceptance: SignedFederationDocument | Mapping[str, Any],
        *,
        now: datetime | None = None,
    ) -> SignedFederationDocument:
        now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        signed_proposal, local_principal = self._verify_signed(
            proposal, expected_schema=ENROLLMENT_PROPOSAL_SCHEMA, now=now
        )
        signed_acceptance, peer_principal = self._verify_signed(
            acceptance, expected_schema=ENROLLMENT_ACCEPTANCE_SCHEMA, now=now
        )
        _validate_enrollment_proposal(
            signed_proposal.document, now=now, skew_seconds=self.clock_skew_seconds
        )
        _validate_enrollment_acceptance(
            signed_acceptance.document, now=now, skew_seconds=self.clock_skew_seconds
        )
        self._verify_target_authorizer(
            signed_proposal,
            local_principal,
            principal_field="local_authorizer_principal_id",
        )
        self._verify_peer_principal(
            signed_acceptance,
            peer_principal,
            node_field="issuer_node_id",
            principal_field="issuer_principal_id",
        )
        proposal_doc = signed_proposal.document
        acceptance_doc = signed_acceptance.document
        proposal_hash = _artifact_digest(signed_proposal)
        combined_hash = sha256_hex(
            canonical_bytes(
                {
                    "proposal": signed_proposal.to_dict(),
                    "acceptance": signed_acceptance.to_dict(),
                }
            )
        )
        if (
            proposal_doc["local_node_id"] != self.local_node_id
            or acceptance_doc["target_node_id"] != self.local_node_id
            or acceptance_doc["enrollment_id"] != proposal_doc["enrollment_id"]
            or acceptance_doc["issuer_node_id"] != proposal_doc["peer_node_id"]
            or acceptance_doc["issuer_principal_id"] != proposal_doc["peer_principal_id"]
            or acceptance_doc["enrollment_proposal_sha256"] != proposal_hash
            or acceptance_doc["peer_key_ids"] != proposal_doc["peer_key_ids"]
            or acceptance_doc["peer_transport_spki_sha256"]
            != proposal_doc["peer_transport_spki_sha256"]
            or signed_acceptance.signature.key_id not in proposal_doc["peer_key_ids"]
        ):
            raise TargetFederationAuthentication(
                "mutual enrollment signatures or identity pins do not cross-bind"
            )
        receipt = self._signed_receipt(
            receipt_type="enrollment",
            peer_node_id=proposal_doc["peer_node_id"],
            subject_type="enrollment",
            subject_id=proposal_doc["enrollment_id"],
            in_reply_to_sha256=combined_hash,
            state="active",
            reason_code="mutual_enrollment_verified",
            stage=None,
            delegation_id=None,
            work_id=None,
            outcome=None,
            authority_snapshot_sha256=None,
            evidence_references=(),
            target_executed=False,
            now=now,
        )
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """SELECT proposal_sha256, acceptance_json, receipt_json
                     FROM target_enrollments WHERE enrollment_id = ?""",
                (proposal_doc["enrollment_id"],),
            ).fetchone()
            if existing is not None:
                if (
                    not hmac.compare_digest(existing["proposal_sha256"], proposal_hash)
                    or existing["acceptance_json"]
                    != canonical_json(signed_acceptance.to_dict())
                ):
                    raise TargetFederationReplay(
                        "enrollment id is already bound to different authority"
                    )
                return SignedFederationDocument.from_dict(json.loads(existing["receipt_json"]))
            current = connection.execute(
                """SELECT enrollment_id, rotation_epoch, proposal_sha256
                     FROM target_enrollments
                    WHERE local_node_id = ? AND peer_node_id = ? AND status = 'active'""",
                (self.local_node_id, proposal_doc["peer_node_id"]),
            ).fetchone()
            if current is None:
                if proposal_doc["rotation_epoch"] != 1:
                    raise TargetFederationGateClosed(
                        "first peer enrollment must begin at rotation epoch one"
                    )
            else:
                if (
                    proposal_doc["rotation_epoch"] != int(current["rotation_epoch"]) + 1
                    or proposal_doc["previous_enrollment_sha256"]
                    != current["proposal_sha256"]
                ):
                    raise TargetFederationGateClosed(
                        "peer key rotation does not extend the current enrollment"
                    )
                connection.execute(
                    "UPDATE target_enrollments SET status = 'rotated' WHERE enrollment_id = ?",
                    (current["enrollment_id"],),
                )
            try:
                self.store.claim_nonce(
                    connection,
                    nonce=proposal_doc["nonce"],
                    artifact_kind="enrollment_proposal",
                    artifact_id=proposal_doc["enrollment_id"],
                    artifact_sha256=proposal_hash,
                )
                self.store.claim_nonce(
                    connection,
                    nonce=acceptance_doc["nonce"],
                    artifact_kind="enrollment_acceptance",
                    artifact_id=acceptance_doc["acceptance_id"],
                    artifact_sha256=_artifact_digest(signed_acceptance),
                )
                connection.execute(
                    """INSERT INTO target_enrollments(
                           enrollment_id, local_node_id, peer_node_id,
                           peer_principal_id, rotation_epoch, proposal_sha256,
                           proposal_nonce, acceptance_nonce, proposal_json,
                           acceptance_json, receipt_json, peer_key_ids_json,
                           peer_transport_spki_sha256, status, expires_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)""",
                    (
                        proposal_doc["enrollment_id"],
                        self.local_node_id,
                        proposal_doc["peer_node_id"],
                        proposal_doc["peer_principal_id"],
                        proposal_doc["rotation_epoch"],
                        proposal_hash,
                        proposal_doc["nonce"],
                        acceptance_doc["nonce"],
                        canonical_json(signed_proposal.to_dict()),
                        canonical_json(signed_acceptance.to_dict()),
                        canonical_json(receipt.to_dict()),
                        canonical_json(proposal_doc["peer_key_ids"]),
                        proposal_doc["peer_transport_spki_sha256"],
                        _iso(
                            min(
                                _parse_time(proposal_doc["expires_at"]),
                                _parse_time(acceptance_doc["expires_at"]),
                            )
                        ),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise TargetFederationReplay(
                    "enrollment nonce, epoch, or identity was replayed"
                ) from exc
        return receipt

    def _verify_bundle_offer(
        self,
        bundle: TargetAuthorityBundle,
        offer: SignedFederationDocument,
        *,
        now: datetime,
    ) -> Principal:
        signed_capability, capability_principal = self._verify_signed(
            bundle.capability, expected_schema=CAPABILITY_SCHEMA, now=now
        )
        signed_scope, scope_principal = self._verify_signed(
            bundle.scope, expected_schema=SCOPE_SCHEMA, now=now
        )
        signed_delegation, delegation_principal = self._verify_signed(
            bundle.delegation, expected_schema=DELEGATION_SCHEMA, now=now
        )
        signed_offer, offer_principal = self._verify_signed(
            offer, expected_schema=OFFER_SCHEMA, now=now
        )
        for signed, validator in (
            (signed_capability, _validate_capability),
            (signed_scope, _validate_scope),
            (signed_delegation, _validate_delegation),
            (signed_offer, _validate_offer),
        ):
            validator(signed.document, now=now, skew_seconds=self.clock_skew_seconds)
        for signed, principal in (
            (signed_capability, capability_principal),
            (signed_scope, scope_principal),
            (signed_delegation, delegation_principal),
        ):
            self._verify_target_authorizer(
                signed, principal, principal_field="authorizer_principal_id"
            )
        self._verify_peer_principal(
            signed_offer,
            offer_principal,
            node_field="issuer_node_id",
            principal_field="issuer_principal_id",
        )
        capability = signed_capability.document
        scope = signed_scope.document
        delegation = signed_delegation.document
        offered = signed_offer.document
        stage = offered["stage"]
        capability_hash = _artifact_digest(signed_capability)
        scope_hash = _artifact_digest(signed_scope)
        delegation_hash = _artifact_digest(signed_delegation)
        if (
            offered["target_node_id"] != self.local_node_id
            or capability["target_node_id"] != self.local_node_id
            or scope["target_node_id"] != self.local_node_id
            or delegation["target_node_id"] != self.local_node_id
            or delegation["delegate_node_id"] != offered["issuer_node_id"]
            or delegation["delegate_principal_id"] != offered["issuer_principal_id"]
            or delegation["enrollment_id"] != offered["enrollment_id"]
            or delegation["capability_id"] != capability["capability_id"]
            or delegation["capability_sha256"] != capability_hash
            or delegation["scope_id"] != scope["scope_id"]
            or delegation["scope_sha256"] != scope_hash
            or offered["delegation_id"] != delegation["delegation_id"]
            or offered["delegation_sha256"] != delegation_hash
            or offered["capability_id"] != capability["capability_id"]
            or offered["capability_sha256"] != capability_hash
            or offered["scope_id"] != scope["scope_id"]
            or offered["scope_sha256"] != scope_hash
            or offered["target_resource_id"] != scope["target_resource_id"]
            or offered["card_id"] != capability["card_id"]
            or offered["card_id"] != scope["card_id"]
            or offered["card_sha256"] != capability["card_sha256"]
            or offered["card_sha256"] != scope["card_sha256"]
            or stage not in capability["allowed_stages"]
            or _stage_index(stage) > _stage_index(scope["maximum_stage"])
            or _stage_index(stage) > _stage_index(delegation["maximum_stage"])
            or offered["requested_budget"]["time_ms"] > scope["budget"]["time_ms"]
            or offered["requested_budget"]["time_ms"]
            > capability["maximum_budget"]["time_ms"]
        ):
            raise TargetFederationAuthentication(
                "offer does not exactly match target-issued capability, scope, and delegation"
            )
        offer_expires = _parse_time(offered["expires_at"], "offer expiry")
        if any(
            offer_expires > _parse_time(item["expires_at"], "authority expiry")
            for item in (capability, scope, delegation)
        ):
            raise TargetFederationGateClosed(
                "offer outlives its target-issued authority"
            )
        return offer_principal

    def _authority_request(
        self,
        *,
        phase: str,
        offered: Mapping[str, Any],
        offer_sha256: str,
    ) -> TargetAuthorityRequest:
        return TargetAuthorityRequest(
            phase=phase,
            local_node_id=self.local_node_id,
            peer_node_id=offered["issuer_node_id"],
            offer_id=offered["offer_id"],
            offer_sha256=offer_sha256,
            enrollment_id=offered["enrollment_id"],
            capability_id=offered["capability_id"],
            scope_id=offered["scope_id"],
            delegation_id=offered["delegation_id"],
            target_resource_id=offered["target_resource_id"],
            card_id=offered["card_id"],
            stage=offered["stage"],
        )

    def _snapshot(
        self, request: TargetAuthorityRequest
    ) -> TargetLocalAuthoritySnapshot | None:
        if self.authority_provider is None:
            return None
        try:
            snapshot = self.authority_provider(request)
        except Exception:
            return None
        return snapshot if isinstance(snapshot, TargetLocalAuthoritySnapshot) else None

    def _gate_reason(
        self,
        snapshot: TargetLocalAuthoritySnapshot | None,
        request: TargetAuthorityRequest,
        *,
        now: datetime,
    ) -> str | None:
        if snapshot is None:
            return "gate.target_authority_unavailable"
        expected = {
            "local_node_id": request.local_node_id,
            "offer_id": request.offer_id,
            "enrollment_id": request.enrollment_id,
            "capability_id": request.capability_id,
            "scope_id": request.scope_id,
            "delegation_id": request.delegation_id,
            "target_resource_id": request.target_resource_id,
            "card_id": request.card_id,
        }
        if any(getattr(snapshot, field) != value for field, value in expected.items()):
            return "gate.target_authority_binding_mismatch"
        boolean_fields = (
            "protocol_enabled",
            "execution_enabled",
            "continuous_safe_enabled",
            "queue_ready",
            "budget_ready",
            "sandbox_ready",
            "prevention_clear",
            "maintenance_open",
            "kill_clear",
            "clock_healthy",
        )
        if any(type(getattr(snapshot, field)) is not bool for field in boolean_fields):
            return "gate.target_authority_invalid"
        if snapshot.partition_state not in {"online", "partitioned", "offline"}:
            return "gate.target_authority_invalid"
        try:
            _digest(snapshot.policy_sha256, "target policy")
            _stage_index(snapshot.max_stage)
            expires = _parse_time(snapshot.expires_at, "target authority expiry")
            for field in ("approved_offer_sha256", "approval_receipt_sha256"):
                optional_digest = getattr(snapshot, field)
                if optional_digest is not None:
                    _digest(optional_digest, field.replace("_", " "))
        except TargetFederationError:
            return "gate.target_authority_invalid"
        if (snapshot.approved_offer_sha256 is None) != (
            snapshot.approval_receipt_sha256 is None
        ):
            return "gate.target_authority_invalid"
        if now >= expires:
            return "gate.target_authority_expired"
        if not snapshot.protocol_enabled:
            return "gate.protocol_disabled"
        if not snapshot.clock_healthy:
            return "gate.clock_unhealthy"
        if snapshot.partition_state != "online":
            return f"gate.{snapshot.partition_state}"
        if not snapshot.kill_clear:
            return "gate.kill_engaged"
        if _stage_index(request.stage) > _stage_index(snapshot.max_stage):
            return "gate.stage_above_local_policy"
        if request.stage in EXECUTION_STAGES:
            for allowed, reason in (
                (snapshot.execution_enabled, "gate.execution_disabled"),
                (snapshot.prevention_clear, "gate.prevention_active"),
                (snapshot.maintenance_open, "gate.maintenance_closed"),
                (snapshot.queue_ready, "gate.queue_unavailable"),
                (snapshot.budget_ready, "gate.budget_unavailable"),
                (snapshot.sandbox_ready, "gate.sandbox_unavailable"),
            ):
                if not allowed:
                    return reason
        if request.stage == "continuous_safe_canary":
            if not snapshot.continuous_safe_enabled:
                return "gate.continuous_safe_disabled"
            try:
                approval_receipt_sha256 = _digest(
                    snapshot.approval_receipt_sha256,
                    "target approval receipt",
                )
            except TargetFederationError:
                return "gate.exact_approval_missing"
            if snapshot.approved_offer_sha256 != request.offer_sha256 or not approval_receipt_sha256:
                return "gate.exact_approval_missing"
        return None

    @staticmethod
    def _upsert_authority(
        connection: sqlite3.Connection,
        *,
        artifact_type: str,
        artifact_id: str,
        signed: SignedFederationDocument,
    ) -> None:
        digest = _artifact_digest(signed)
        existing = connection.execute(
            "SELECT artifact_sha256, status FROM target_authorities WHERE artifact_type = ? AND artifact_id = ?",
            (artifact_type, artifact_id),
        ).fetchone()
        if existing is not None:
            if not hmac.compare_digest(existing["artifact_sha256"], digest):
                raise TargetFederationReplay(
                    f"{artifact_type} id is already bound to different authority"
                )
            if existing["status"] != "active":
                raise TargetFederationGateClosed(f"{artifact_type} is revoked")
            TargetFederationStore.claim_nonce(
                connection,
                nonce=signed.document["nonce"],
                artifact_kind=artifact_type,
                artifact_id=artifact_id,
                artifact_sha256=digest,
            )
            return
        try:
            TargetFederationStore.claim_nonce(
                connection,
                nonce=signed.document["nonce"],
                artifact_kind=artifact_type,
                artifact_id=artifact_id,
                artifact_sha256=digest,
            )
            connection.execute(
                """INSERT INTO target_authorities(
                       artifact_type, artifact_id, artifact_sha256, nonce,
                       signed_json, status, expires_at
                   ) VALUES (?, ?, ?, ?, ?, 'active', ?)""",
                (
                    artifact_type,
                    artifact_id,
                    digest,
                    signed.document["nonce"],
                    canonical_json(signed.to_dict()),
                    signed.document["expires_at"],
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise TargetFederationReplay(
                "target authority nonce was reused across signed artifacts"
            ) from exc

    def admit_offer(
        self,
        bundle: TargetAuthorityBundle | Mapping[str, Any],
        offer: SignedFederationDocument | Mapping[str, Any],
        *,
        transport: TransportAttestation,
        now: datetime | None = None,
    ) -> AdmissionResult:
        now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        bundle = (
            bundle
            if isinstance(bundle, TargetAuthorityBundle)
            else TargetAuthorityBundle.from_dict(bundle)
        )
        signed_offer = (
            offer
            if isinstance(offer, SignedFederationDocument)
            else SignedFederationDocument.from_dict(offer)
        )
        signed_offer, peer_principal = self._verify_signed(
            signed_offer, expected_schema=OFFER_SCHEMA, now=now
        )
        offered = signed_offer.document
        # Validate the immutable shape and bounded window independently of
        # current liveness so an exact persisted retry may retrieve its prior
        # receipt after message expiry. New work still takes the current-time
        # validation path below.
        _validate_offer(
            offered,
            now=_parse_time(offered.get("not_before"), "offer not_before"),
            skew_seconds=0,
        )
        if offered["target_node_id"] != self.local_node_id:
            raise TargetFederationAuthentication("offer is addressed to another target")
        offer_sha = _artifact_digest(signed_offer)
        with self.store._connect() as connection:
            enrollment = self._load_active_enrollment(
                connection, offered["enrollment_id"], now=now
            )
            if (
                enrollment["peer_node_id"] != offered["issuer_node_id"]
                or enrollment["peer_principal_id"] != offered["issuer_principal_id"]
                or peer_principal.principal_id != enrollment["peer_principal_id"]
                or signed_offer.signature.key_id
                not in json.loads(enrollment["peer_key_ids_json"])
            ):
                raise TargetFederationAuthentication(
                    "offer signer does not match the active mutual enrollment"
                )
            self._validate_transport(
                transport,
                enrollment=enrollment,
                peer_key_id=signed_offer.signature.key_id,
                now=now,
            )
            existing = connection.execute(
                """SELECT offer_sha256, authority_bundle_json,
                          decision_receipt_json, state
                     FROM target_offers WHERE offer_id = ?""",
                (offered["offer_id"],),
            ).fetchone()
            if existing is not None:
                if (
                    not hmac.compare_digest(existing["offer_sha256"], offer_sha)
                    or existing["authority_bundle_json"]
                    != canonical_json(bundle.to_dict())
                ):
                    raise TargetFederationReplay(
                        "offer id is already bound to different signed content"
                    )
                return AdmissionResult(
                    receipt=SignedFederationDocument.from_dict(
                        json.loads(existing["decision_receipt_json"])
                    ),
                    replay_state="duplicate",
                    work_pending=existing["state"] in {"accepted", "running"},
                )
            progress = connection.execute(
                "SELECT highest_completed_stage FROM target_stage_progress WHERE delegation_id = ?",
                (offered["delegation_id"],),
            ).fetchone()
            highest_completed = int(progress["highest_completed_stage"]) if progress else -1
            continuous_used = connection.execute(
                """SELECT 1 FROM target_offers
                    WHERE delegation_id = ? AND stage = 'continuous_safe_canary'
                      AND state != 'denied' LIMIT 1""",
                (offered["delegation_id"],),
            ).fetchone()
            peer_state = connection.execute(
                """SELECT highest_sequence FROM target_peer_sequence
                    WHERE peer_node_id = ? AND local_node_id = ?""",
                (offered["issuer_node_id"], self.local_node_id),
            ).fetchone()
            if peer_state is not None and offered["sequence"] <= int(
                peer_state["highest_sequence"]
            ):
                raise TargetFederationReplay("offer sequence is not monotonic")
            reused_nonce = connection.execute(
                """SELECT artifact_kind, artifact_id, artifact_sha256
                     FROM target_protocol_nonces WHERE nonce = ?""",
                (offered["nonce"],),
            ).fetchone()
            if reused_nonce is not None and (
                reused_nonce["artifact_kind"] != "offer"
                or reused_nonce["artifact_id"] != offered["offer_id"]
                or not hmac.compare_digest(reused_nonce["artifact_sha256"], offer_sha)
            ):
                raise TargetFederationReplay("offer nonce was replayed")
        # Only a new offer reaches the live authority validation path.
        peer_principal = self._verify_bundle_offer(bundle, signed_offer, now=now)
        request = self._authority_request(
            phase="admission", offered=offered, offer_sha256=offer_sha
        )
        snapshot = self._snapshot(request)
        reason = self._gate_reason(snapshot, request, now=now)
        stage_index = _stage_index(offered["stage"])
        if reason is None and stage_index > highest_completed + 1:
            reason = "gate.ladder_prerequisite_missing"
        if reason is None and offered["stage"] == "continuous_safe_canary" and continuous_used:
            reason = "gate.continuous_safe_already_used"
        snapshot_sha = None
        if snapshot is not None:
            try:
                snapshot_sha = sha256_hex(canonical_bytes(snapshot.to_dict()))
            except Exception:
                reason = "gate.target_authority_invalid"
        accepted = reason is None
        work_pending = accepted and offered["stage"] in EXECUTION_STAGES
        receipt = self._signed_receipt(
            receipt_type="acceptance" if accepted else "denial",
            peer_node_id=offered["issuer_node_id"],
            subject_type="offer",
            subject_id=offered["offer_id"],
            in_reply_to_sha256=offer_sha,
            state=("accepted" if work_pending else "accepted_no_execution")
            if accepted
            else "denied",
            reason_code="target_local_authority_passed" if accepted else str(reason),
            stage=offered["stage"],
            delegation_id=offered["delegation_id"],
            work_id=None,
            outcome=None,
            authority_snapshot_sha256=snapshot_sha,
            evidence_references=(),
            target_executed=False,
            now=now,
        )
        state = "accepted" if work_pending else ("completed" if accepted else "denied")
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT offer_sha256, decision_receipt_json, state FROM target_offers WHERE offer_id = ?",
                (offered["offer_id"],),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(existing["offer_sha256"], offer_sha):
                    raise TargetFederationReplay(
                        "offer id is already bound to different signed content"
                    )
                return AdmissionResult(
                    SignedFederationDocument.from_dict(
                        json.loads(existing["decision_receipt_json"])
                    ),
                    "duplicate",
                    existing["state"] in {"accepted", "running"},
                )
            enrollment = self._load_active_enrollment(
                connection, offered["enrollment_id"], now=now
            )
            self._validate_transport(
                transport,
                enrollment=enrollment,
                peer_key_id=signed_offer.signature.key_id,
                now=now,
            )
            peer_state = connection.execute(
                "SELECT highest_sequence FROM target_peer_sequence WHERE peer_node_id = ? AND local_node_id = ?",
                (offered["issuer_node_id"], self.local_node_id),
            ).fetchone()
            if peer_state is not None and offered["sequence"] <= int(peer_state["highest_sequence"]):
                raise TargetFederationReplay("offer sequence is not monotonic")
            self._upsert_authority(
                connection,
                artifact_type="capability",
                artifact_id=offered["capability_id"],
                signed=bundle.capability,
            )
            self._upsert_authority(
                connection,
                artifact_type="scope",
                artifact_id=offered["scope_id"],
                signed=bundle.scope,
            )
            self._upsert_authority(
                connection,
                artifact_type="delegation",
                artifact_id=offered["delegation_id"],
                signed=bundle.delegation,
            )
            progress = connection.execute(
                "SELECT highest_completed_stage FROM target_stage_progress WHERE delegation_id = ?",
                (offered["delegation_id"],),
            ).fetchone()
            current_progress = int(progress["highest_completed_stage"]) if progress else -1
            if accepted and stage_index > current_progress + 1:
                raise TargetFederationGateClosed(
                    "stage ladder changed before offer admission"
                )
            if accepted and offered["stage"] == "continuous_safe_canary":
                used = connection.execute(
                    """SELECT 1 FROM target_offers
                        WHERE delegation_id = ? AND stage = 'continuous_safe_canary'
                          AND state != 'denied' LIMIT 1""",
                    (offered["delegation_id"],),
                ).fetchone()
                if used:
                    raise TargetFederationGateClosed(
                        "the one continuous-safe canary was already consumed"
                    )
            try:
                self.store.claim_nonce(
                    connection,
                    nonce=offered["nonce"],
                    artifact_kind="offer",
                    artifact_id=offered["offer_id"],
                    artifact_sha256=offer_sha,
                )
                connection.execute(
                    """INSERT INTO target_offers(
                           offer_id, offer_sha256, nonce, peer_node_id,
                           local_node_id, peer_sequence, enrollment_id,
                           capability_id, scope_id, delegation_id, stage,
                           signed_offer_json, authority_bundle_json,
                           decision_receipt_json, state
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        offered["offer_id"],
                        offer_sha,
                        offered["nonce"],
                        offered["issuer_node_id"],
                        self.local_node_id,
                        offered["sequence"],
                        offered["enrollment_id"],
                        offered["capability_id"],
                        offered["scope_id"],
                        offered["delegation_id"],
                        offered["stage"],
                        canonical_json(signed_offer.to_dict()),
                        canonical_json(bundle.to_dict()),
                        canonical_json(receipt.to_dict()),
                        state,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise TargetFederationReplay(
                    "offer nonce or sequence was replayed"
                ) from exc
            connection.execute(
                """INSERT INTO target_peer_sequence(peer_node_id, local_node_id, highest_sequence)
                   VALUES (?, ?, ?)
                   ON CONFLICT(peer_node_id, local_node_id)
                   DO UPDATE SET highest_sequence = excluded.highest_sequence""",
                (offered["issuer_node_id"], self.local_node_id, offered["sequence"]),
            )
            if accepted and not work_pending:
                connection.execute(
                    """INSERT INTO target_stage_progress(delegation_id, highest_completed_stage)
                       VALUES (?, ?)
                       ON CONFLICT(delegation_id) DO UPDATE SET
                           highest_completed_stage = MAX(highest_completed_stage, excluded.highest_completed_stage)""",
                    (offered["delegation_id"], stage_index),
                )
        return AdmissionResult(receipt, "accepted", work_pending)

    def _load_offer_authority(
        self, row: sqlite3.Row, *, now: datetime
    ) -> tuple[SignedFederationDocument, TargetAuthorityBundle]:
        signed_offer = SignedFederationDocument.from_dict(
            json.loads(row["signed_offer_json"])
        )
        bundle = TargetAuthorityBundle.from_dict(
            json.loads(row["authority_bundle_json"])
        )
        self._verify_bundle_offer(bundle, signed_offer, now=now)
        return signed_offer, bundle

    def claim_work(
        self,
        offer_id: str,
        *,
        worker_claim_id: str,
        now: datetime | None = None,
    ) -> WorkClaim:
        offer_id = _identifier(offer_id, "offer id")
        worker_claim_id = _identifier(worker_claim_id, "worker claim id")
        now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM target_offers WHERE offer_id = ?", (offer_id,)
            ).fetchone()
            if row is None:
                raise TargetFederationGateClosed("offer is unknown")
            if row["state"] == "running":
                if row["worker_claim_id"] != worker_claim_id:
                    raise TargetFederationGateClosed(
                        "work is already claimed by another target-local worker"
                    )
            elif row["state"] != "accepted":
                raise TargetFederationGateClosed("offer is not claimable")
            if row["cancel_requested"]:
                raise TargetFederationGateClosed("offer cancellation is requested")
            enrollment = self._load_active_enrollment(
                connection, row["enrollment_id"], now=now
            )
            delegation = connection.execute(
                "SELECT status FROM target_authorities WHERE artifact_type = 'delegation' AND artifact_id = ?",
                (row["delegation_id"],),
            ).fetchone()
            if delegation is None or delegation["status"] != "active":
                raise TargetFederationGateClosed("delegation is unknown or revoked")
            signed_offer, _ = self._load_offer_authority(row, now=now)
            if row["state"] == "running":
                request = self._authority_request(
                    phase="claim",
                    offered=signed_offer.document,
                    offer_sha256=row["offer_sha256"],
                )
                reason = self._gate_reason(self._snapshot(request), request, now=now)
                if reason is not None:
                    raise TargetFederationGateClosed(reason)
                return WorkClaim(
                    work=json.loads(row["work_json"]),
                    receipt=SignedFederationDocument.from_dict(
                        json.loads(row["run_receipt_json"])
                    ),
                    replay_state="duplicate",
                )
            offered = signed_offer.document
        request = self._authority_request(
            phase="claim", offered=offered, offer_sha256=_artifact_digest(signed_offer)
        )
        snapshot = self._snapshot(request)
        reason = self._gate_reason(snapshot, request, now=now)
        if reason is not None:
            raise TargetFederationGateClosed(reason)
        assert snapshot is not None
        work_id = f"work-{sha256_hex(canonical_bytes({'offer': offer_id, 'offer_sha256': _artifact_digest(signed_offer)}))[:32]}"
        deadline = min(
            _parse_time(offered["expires_at"], "offer expiry"),
            _parse_time(snapshot.expires_at, "target authority expiry"),
        )
        if now >= deadline:
            raise TargetFederationGateClosed("gate.execution_deadline_expired")
        work = {
            "schema": WORK_SCHEMA,
            "work_id": work_id,
            "idempotency_key": work_id,
            "offer_id": offer_id,
            "target_node_id": self.local_node_id,
            "target_resource_id": offered["target_resource_id"],
            "card_id": offered["card_id"],
            "card_sha256": offered["card_sha256"],
            "action": FIXED_ACTION,
            "stage": offered["stage"],
            "budget": dict(offered["requested_budget"]),
            "enrollment_id": offered["enrollment_id"],
            "capability_sha256": offered["capability_sha256"],
            "scope_sha256": offered["scope_sha256"],
            "delegation_sha256": offered["delegation_sha256"],
            "authority_snapshot_sha256": sha256_hex(
                canonical_bytes(snapshot.to_dict())
            ),
            "target_owned": True,
            "remote_command": False,
            "raw_evidence_transfer": False,
            "created_at": _iso(now),
            "deadline": _iso(deadline),
        }
        receipt = self._signed_receipt(
            receipt_type="run",
            peer_node_id=offered["issuer_node_id"],
            subject_type="offer",
            subject_id=offer_id,
            in_reply_to_sha256=_artifact_digest(signed_offer),
            state="running",
            reason_code="target_local_work_claimed",
            stage=offered["stage"],
            delegation_id=offered["delegation_id"],
            work_id=work_id,
            outcome=None,
            authority_snapshot_sha256=work["authority_snapshot_sha256"],
            evidence_references=(),
            target_executed=False,
            now=now,
        )
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM target_offers WHERE offer_id = ?", (offer_id,)
            ).fetchone()
            if row is None or row["cancel_requested"]:
                raise TargetFederationGateClosed("offer is no longer claimable")
            if row["state"] == "running":
                if row["worker_claim_id"] != worker_claim_id:
                    raise TargetFederationGateClosed(
                        "work is already claimed by another target-local worker"
                    )
                return WorkClaim(
                    json.loads(row["work_json"]),
                    SignedFederationDocument.from_dict(
                        json.loads(row["run_receipt_json"])
                    ),
                    "duplicate",
                )
            if row["state"] != "accepted":
                raise TargetFederationGateClosed("offer is no longer claimable")
            self._load_active_enrollment(connection, row["enrollment_id"], now=now)
            delegation = connection.execute(
                "SELECT status FROM target_authorities WHERE artifact_type = 'delegation' AND artifact_id = ?",
                (row["delegation_id"],),
            ).fetchone()
            if delegation is None or delegation["status"] != "active":
                raise TargetFederationGateClosed("delegation was revoked before claim")
            connection.execute(
                """UPDATE target_offers SET state = 'running', work_id = ?,
                       worker_claim_id = ?, work_json = ?, run_receipt_json = ?
                    WHERE offer_id = ?""",
                (
                    work_id,
                    worker_claim_id,
                    canonical_json(work),
                    canonical_json(receipt.to_dict()),
                    offer_id,
                ),
            )
        return WorkClaim(work, receipt, "accepted")

    def continuation_status(
        self, work_id: str, *, now: datetime | None = None
    ) -> ContinuationStatus:
        work_id = _identifier(work_id, "work id")
        now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        try:
            with self.store._connect() as connection:
                row = connection.execute(
                    "SELECT * FROM target_offers WHERE work_id = ?", (work_id,)
                ).fetchone()
                if row is None or row["state"] != "running":
                    return ContinuationStatus(False, "lifecycle.not_running")
                if row["cancel_requested"]:
                    return ContinuationStatus(False, "lifecycle.cancel_requested")
                self._load_active_enrollment(connection, row["enrollment_id"], now=now)
                delegation = connection.execute(
                    "SELECT status FROM target_authorities WHERE artifact_type = 'delegation' AND artifact_id = ?",
                    (row["delegation_id"],),
                ).fetchone()
                if delegation is None or delegation["status"] != "active":
                    return ContinuationStatus(False, "lifecycle.delegation_revoked")
                signed_offer, _ = self._load_offer_authority(row, now=now)
            request = self._authority_request(
                phase="continue",
                offered=signed_offer.document,
                offer_sha256=_artifact_digest(signed_offer),
            )
            reason = self._gate_reason(self._snapshot(request), request, now=now)
            return ContinuationStatus(reason is None, reason or "continuation.permitted")
        except Exception:
            return ContinuationStatus(False, "continuation.authority_unavailable")

    def complete_work(
        self,
        work_id: str,
        *,
        outcome: str,
        executor_receipt_sha256: str,
        evidence_references: Sequence[Mapping[str, Any]] = (),
        now: datetime | None = None,
    ) -> SignedFederationDocument:
        work_id = _identifier(work_id, "work id")
        if outcome not in {"passed", "finding", "cancelled", "failed"}:
            raise TargetFederationError("target-local work outcome is unsupported")
        executor_receipt_sha256 = _digest(
            executor_receipt_sha256, "target-local executor receipt"
        )
        now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if not isinstance(evidence_references, Sequence) or isinstance(
            evidence_references, (str, bytes)
        ) or len(evidence_references) > 32:
            raise TargetFederationError("encrypted evidence reference list is invalid")
        normalized_refs: list[dict[str, Any]] = []
        expired_reference = False
        for item in evidence_references:
            if not isinstance(item, Mapping):
                raise TargetFederationError(
                    "encrypted evidence references must be objects"
                )
            normalized_refs.append(dict(item))
        for reference in normalized_refs:
            _validate_evidence_reference(reference, owner_node_id=self.local_node_id)
            if _parse_time(
                reference["retention_expires_at"], "evidence retention expiry"
            ) <= now:
                expired_reference = True
        if outcome == "finding" and not normalized_refs:
            raise TargetFederationError(
                "a finding completion requires an encrypted target-owned evidence reference"
            )
        completion_input = {
            "work_id": work_id,
            "outcome": outcome,
            "executor_receipt_sha256": executor_receipt_sha256,
            "encrypted_evidence_references": normalized_refs,
        }
        completion_input_sha = sha256_hex(canonical_bytes(completion_input))
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM target_offers WHERE work_id = ?", (work_id,)
            ).fetchone()
            if row is None:
                raise TargetFederationGateClosed("target-local work is unknown")
            if row["completion_receipt_json"] is not None:
                if not hmac.compare_digest(
                    row["completion_input_sha256"], completion_input_sha
                ):
                    raise TargetFederationReplay(
                        "work completion was replayed with a different result"
                    )
                return SignedFederationDocument.from_dict(
                    json.loads(row["completion_receipt_json"])
                )
            if row["state"] != "running":
                raise TargetFederationGateClosed("target-local work is not running")
            if row["cancel_requested"] and outcome not in {"cancelled", "failed"}:
                raise TargetFederationGateClosed(
                    "cancelled or revoked work cannot report a success or finding"
                )
            signed_offer = SignedFederationDocument.from_dict(
                json.loads(row["signed_offer_json"])
            )
            offered = signed_offer.document
        if expired_reference:
            raise TargetFederationGateClosed(
                "encrypted evidence reference is already expired"
            )
        if outcome in {"passed", "finding"}:
            continuation = self.continuation_status(work_id, now=now)
            if not continuation.permitted:
                raise TargetFederationGateClosed(continuation.reason_code)
        terminal_state = {
            "passed": "completed",
            "finding": "completed",
            "cancelled": "cancelled",
            "failed": "failed",
        }[outcome]
        receipt = self._signed_receipt(
            receipt_type="completion",
            peer_node_id=offered["issuer_node_id"],
            subject_type="offer",
            subject_id=offered["offer_id"],
            in_reply_to_sha256=executor_receipt_sha256,
            state=terminal_state,
            reason_code=f"target_local_{outcome}",
            stage=offered["stage"],
            delegation_id=offered["delegation_id"],
            work_id=work_id,
            outcome=outcome,
            authority_snapshot_sha256=None,
            evidence_references=normalized_refs,
            target_executed=True,
            now=now,
        )
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM target_offers WHERE work_id = ?", (work_id,)
            ).fetchone()
            if row is None:
                raise TargetFederationGateClosed("target-local work disappeared")
            if row["completion_receipt_json"] is not None:
                if not hmac.compare_digest(
                    row["completion_input_sha256"], completion_input_sha
                ):
                    raise TargetFederationReplay(
                        "work completion was replayed with a different result"
                    )
                return SignedFederationDocument.from_dict(
                    json.loads(row["completion_receipt_json"])
                )
            if row["state"] != "running":
                raise TargetFederationGateClosed("target-local work is not running")
            if row["cancel_requested"] and outcome not in {"cancelled", "failed"}:
                raise TargetFederationGateClosed(
                    "cancelled work cannot report a success or finding"
                )
            connection.execute(
                """UPDATE target_offers SET state = ?, completion_input_sha256 = ?,
                       completion_receipt_json = ? WHERE work_id = ?""",
                (
                    terminal_state,
                    completion_input_sha,
                    canonical_json(receipt.to_dict()),
                    work_id,
                ),
            )
            if outcome in {"passed", "finding"}:
                connection.execute(
                    """INSERT INTO target_stage_progress(delegation_id, highest_completed_stage)
                       VALUES (?, ?)
                       ON CONFLICT(delegation_id) DO UPDATE SET
                           highest_completed_stage = MAX(highest_completed_stage, excluded.highest_completed_stage)""",
                    (row["delegation_id"], _stage_index(row["stage"])),
                )
        return receipt

    def apply_control(
        self,
        control: SignedFederationDocument | Mapping[str, Any],
        *,
        transport: TransportAttestation | None = None,
        now: datetime | None = None,
    ) -> SignedFederationDocument:
        now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        signed, principal = self._verify_signed(
            control, expected_schema=CONTROL_SCHEMA, now=now
        )
        document = signed.document
        _validate_control(
            document,
            now=_parse_time(document.get("not_before"), "control not_before"),
            skew_seconds=0,
        )
        if document["target_node_id"] != self.local_node_id:
            raise TargetFederationAuthentication("control is addressed to another target")
        control_sha = _artifact_digest(signed)
        with self.store._connect() as connection:
            existing = connection.execute(
                "SELECT control_sha256, receipt_json FROM target_controls WHERE control_id = ?",
                (document["control_id"],),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(existing["control_sha256"], control_sha):
                    raise TargetFederationReplay(
                        "control id is already bound to different signed content"
                    )
                return SignedFederationDocument.from_dict(
                    json.loads(existing["receipt_json"])
                )
            _validate_control(
                document, now=now, skew_seconds=self.clock_skew_seconds
            )
            if document["action"] == "cancel_offer":
                row = connection.execute(
                    "SELECT * FROM target_offers WHERE offer_id = ?",
                    (document["subject_id"],),
                ).fetchone()
                if row is None:
                    raise TargetFederationGateClosed("cancelled offer is unknown")
                local_actor = bool(
                    principal.kind in {"node", "service", "human"}
                    and principal.metadata.get("node_id") == self.local_node_id
                    and ({"scope_admin", "admin"} & set(principal.roles))
                )
                if local_actor:
                    if (
                        document["issuer_node_id"] != self.local_node_id
                        or document["issuer_principal_id"] != principal.principal_id
                    ):
                        raise TargetFederationAuthentication(
                            "target-local cancellation attribution does not match its signer"
                        )
                else:
                    self._verify_peer_principal(
                        signed,
                        principal,
                        node_field="issuer_node_id",
                        principal_field="issuer_principal_id",
                    )
                    if (
                        document["issuer_node_id"] != row["peer_node_id"]
                        or document["issuer_principal_id"]
                        != SignedFederationDocument.from_dict(
                            json.loads(row["signed_offer_json"])
                        ).document["issuer_principal_id"]
                    ):
                        raise TargetFederationAuthentication(
                            "peer may cancel only its own exact offer"
                        )
                    enrollment = self._load_active_enrollment(
                        connection, row["enrollment_id"], now=now
                    )
                    if transport is None:
                        raise TargetFederationAuthentication(
                            "peer cancellation requires authenticated transport"
                        )
                    self._validate_transport(
                        transport,
                        enrollment=enrollment,
                        peer_key_id=signed.signature.key_id,
                        now=now,
                    )
                if row["state"] not in {"accepted", "running"}:
                    raise TargetFederationGateClosed("offer is already terminal")
                peer_node_id = row["peer_node_id"]
                state = "cancel_requested" if row["state"] == "running" else "cancelled"
                delegation_id = row["delegation_id"]
            else:
                self._verify_target_authorizer(
                    signed, principal, principal_field="issuer_principal_id"
                )
                table_filter = (
                    ("delegation", document["subject_id"])
                    if document["action"] == "revoke_delegation"
                    else None
                )
                if table_filter:
                    row = connection.execute(
                        "SELECT status, signed_json FROM target_authorities WHERE artifact_type = ? AND artifact_id = ?",
                        table_filter,
                    ).fetchone()
                    if row is None or row["status"] != "active":
                        raise TargetFederationGateClosed(
                            "delegation is unknown or already revoked"
                        )
                    authority_doc = SignedFederationDocument.from_dict(
                        json.loads(row["signed_json"])
                    ).document
                    peer_node_id = authority_doc["delegate_node_id"]
                    delegation_id = document["subject_id"]
                else:
                    row = connection.execute(
                        "SELECT status, peer_node_id FROM target_enrollments WHERE enrollment_id = ?",
                        (document["subject_id"],),
                    ).fetchone()
                    if row is None or row["status"] != "active":
                        raise TargetFederationGateClosed(
                            "enrollment is unknown or already inactive"
                        )
                    peer_node_id = row["peer_node_id"]
                    delegation_id = None
                state = "revoked"
        receipt = self._signed_receipt(
            receipt_type="cancellation"
            if document["action"] == "cancel_offer"
            else "revocation",
            peer_node_id=peer_node_id,
            subject_type=document["subject_type"],
            subject_id=document["subject_id"],
            in_reply_to_sha256=control_sha,
            state=state,
            reason_code=document["reason_code"],
            stage=None,
            delegation_id=delegation_id,
            work_id=None,
            outcome=None,
            authority_snapshot_sha256=None,
            evidence_references=(),
            target_executed=False,
            now=now,
        )
        with self._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT control_sha256, receipt_json FROM target_controls WHERE control_id = ?",
                (document["control_id"],),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(existing["control_sha256"], control_sha):
                    raise TargetFederationReplay(
                        "control id is already bound to different signed content"
                    )
                return SignedFederationDocument.from_dict(
                    json.loads(existing["receipt_json"])
                )
            try:
                self.store.claim_nonce(
                    connection,
                    nonce=document["nonce"],
                    artifact_kind="control",
                    artifact_id=document["control_id"],
                    artifact_sha256=control_sha,
                )
                connection.execute(
                    """INSERT INTO target_controls(
                           control_id, nonce, control_sha256, action,
                           subject_id, signed_control_json, receipt_json
                       ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        document["control_id"],
                        document["nonce"],
                        control_sha,
                        document["action"],
                        document["subject_id"],
                        canonical_json(signed.to_dict()),
                        canonical_json(receipt.to_dict()),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise TargetFederationReplay("control nonce was replayed") from exc
            if document["action"] == "cancel_offer":
                row = connection.execute(
                    "SELECT state FROM target_offers WHERE offer_id = ?",
                    (document["subject_id"],),
                ).fetchone()
                if row is None or row["state"] not in {"accepted", "running"}:
                    raise TargetFederationGateClosed("offer became terminal before cancellation")
                if row["state"] == "running":
                    connection.execute(
                        "UPDATE target_offers SET cancel_requested = 1 WHERE offer_id = ?",
                        (document["subject_id"],),
                    )
                else:
                    connection.execute(
                        "UPDATE target_offers SET state = 'cancelled', cancel_requested = 1 WHERE offer_id = ?",
                        (document["subject_id"],),
                    )
            elif document["action"] == "revoke_delegation":
                changed = connection.execute(
                    """UPDATE target_authorities SET status = 'revoked'
                        WHERE artifact_type = 'delegation' AND artifact_id = ? AND status = 'active'""",
                    (document["subject_id"],),
                ).rowcount
                if changed != 1:
                    raise TargetFederationGateClosed("delegation became inactive before revocation")
                connection.execute(
                    """UPDATE target_offers SET
                           state = CASE WHEN state = 'accepted' THEN 'cancelled' ELSE state END,
                           cancel_requested = CASE WHEN state IN ('accepted','running') THEN 1 ELSE cancel_requested END
                        WHERE delegation_id = ?""",
                    (document["subject_id"],),
                )
            else:
                changed = connection.execute(
                    """UPDATE target_enrollments SET status = 'revoked'
                        WHERE enrollment_id = ? AND status = 'active'""",
                    (document["subject_id"],),
                ).rowcount
                if changed != 1:
                    raise TargetFederationGateClosed("enrollment became inactive before revocation")
                connection.execute(
                    """UPDATE target_offers SET
                           state = CASE WHEN state = 'accepted' THEN 'cancelled' ELSE state END,
                           cancel_requested = CASE WHEN state IN ('accepted','running') THEN 1 ELSE cancel_requested END
                        WHERE enrollment_id = ?""",
                    (document["subject_id"],),
                )
        return receipt


def verify_target_receipt(
    receipt: SignedFederationDocument | Mapping[str, Any],
    *,
    registry: TrustRegistry,
    expected_target_node_id: str,
    now: datetime | None = None,
) -> Principal:
    """Verify a target receipt without mutating any replay state."""

    signed = (
        receipt
        if isinstance(receipt, SignedFederationDocument)
        else SignedFederationDocument.from_dict(receipt)
    )
    document = signed.document
    _require_exact(
        document,
        {
            "schema",
            "protocol_version",
            "receipt_id",
            "receipt_type",
            "target_node_id",
            "target_principal_id",
            "peer_node_id",
            "subject_type",
            "subject_id",
            "delegation_id",
            "in_reply_to_sha256",
            "stage",
            "state",
            "reason_code",
            "authority_snapshot_sha256",
            "work_id",
            "outcome",
            "encrypted_evidence_references",
            "target_executed",
            "execution_location",
            "remote_administration",
            "raw_evidence_transferred",
            "issued_at",
        },
        "target federation receipt",
    )
    if (
        document["schema"] != RECEIPT_SCHEMA
        or document["protocol_version"] != PROTOCOL_VERSION
        or document["target_node_id"] != expected_target_node_id
        or signed.signature.algorithm != NATIVE_ALGORITHM
        or signed.signature.assurance != NATIVE_ASSURANCE
        or not _KEY_HANDLE.fullmatch(signed.signature.key_id)
        or document["execution_location"] != "target_local"
        or document["remote_administration"] is not False
        or document["raw_evidence_transferred"] is not False
        or type(document["target_executed"]) is not bool
    ):
        raise TargetFederationAuthentication("target receipt trust boundary is invalid")
    if (
        not isinstance(document["receipt_type"], str)
        or document["receipt_type"]
        not in (
            "enrollment",
            "acceptance",
            "denial",
            "run",
            "completion",
            "cancellation",
            "revocation",
        )
        or not isinstance(document["subject_type"], str)
        or document["subject_type"] not in ("enrollment", "delegation", "offer")
    ):
        raise TargetFederationError("target receipt lifecycle type is invalid")
    if document["stage"] is not None:
        _stage_index(document["stage"])
    if document["outcome"] is not None and (
        not isinstance(document["outcome"], str)
        or document["outcome"] not in ("passed", "finding", "cancelled", "failed")
    ):
        raise TargetFederationError("target receipt outcome is invalid")
    for optional_id in ("delegation_id", "work_id"):
        if document[optional_id] is not None:
            _identifier(document[optional_id], optional_id.replace("_", " "))
    for field in (
        "receipt_id",
        "target_node_id",
        "target_principal_id",
        "peer_node_id",
        "subject_id",
        "state",
        "reason_code",
    ):
        _identifier(document[field], field.replace("_", " "))
    _digest(document["in_reply_to_sha256"], "receipt reply binding")
    if document["authority_snapshot_sha256"] is not None:
        _digest(document["authority_snapshot_sha256"], "authority snapshot")
    references = document["encrypted_evidence_references"]
    if not isinstance(references, list) or len(references) > 32:
        raise TargetFederationError("target receipt evidence references are invalid")
    for reference in references:
        _validate_evidence_reference(
            reference, owner_node_id=expected_target_node_id
        )
    _parse_time(document["issued_at"], "target receipt issued_at")
    if document["issued_at"] != signed.signature.signed_at:
        raise TargetFederationAuthentication(
            "target receipt issue time does not match its signature time"
        )
    _validate_receipt_semantics(document)
    try:
        principal = registry.verify_payload(
            document,
            signed.signature,
            purpose=RECEIPT_SCHEMA,
            now=(now or datetime.now(timezone.utc)).astimezone(timezone.utc),
        )
    except Exception as exc:
        raise TargetFederationAuthentication("target receipt signature is invalid") from exc
    if (
        principal.principal_id != document["target_principal_id"]
        or principal.kind not in {"node", "service"}
        or principal.metadata.get("node_id") != expected_target_node_id
        or not ({"node_peer", "admin"} & set(principal.roles))
    ):
        raise TargetFederationAuthentication(
            "target receipt signer is not the target workload"
        )
    return principal


__all__ = [
    "CAPABILITY_SCHEMA",
    "CONTROL_SCHEMA",
    "DELEGATION_SCHEMA",
    "ENROLLMENT_ACCEPTANCE_SCHEMA",
    "ENROLLMENT_PROPOSAL_SCHEMA",
    "EVIDENCE_REFERENCE_SCHEMA",
    "FIXED_ACTION",
    "OFFER_SCHEMA",
    "PROTOCOL_VERSION",
    "RECEIPT_SCHEMA",
    "SCOPE_SCHEMA",
    "STAGES",
    "AdmissionResult",
    "ContinuationStatus",
    "SignedFederationDocument",
    "TargetAuthorityBundle",
    "TargetAuthorityRequest",
    "TargetFederationAuthentication",
    "TargetFederationDomain",
    "TargetFederationError",
    "TargetFederationGateClosed",
    "TargetFederationReplay",
    "TargetFederationStore",
    "TargetLocalAuthoritySnapshot",
    "TransportAttestation",
    "WorkClaim",
    "build_canary_offer",
    "build_encrypted_evidence_reference",
    "build_enrollment_acceptance",
    "build_enrollment_proposal",
    "build_federation_control",
    "build_target_capability",
    "build_target_delegation",
    "build_target_scope",
    "sign_federation_document",
    "verify_target_receipt",
]
