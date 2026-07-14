"""Signed policy, actor authorization, revocation, and atomic campaign budgets.

This module is deliberately independent from the application service and its
event store.  It provides a fail-closed security boundary that can be wired in
without changing existing projections, then migrated to Hapa Keys/Crypto and a
target-owned policy service when those contracts are ready.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from .identity import (
    AuthorizationError,
    IdentityError,
    Principal,
    SignatureEnvelope,
    Signer,
    TrustRegistry,
    canonical_bytes,
    permissions_for,
    sha256_hex,
    sign_payload,
)
from .policy import PolicyDenied, target_origin, validate_local_url
from .util import canonical_json, sanitize_text, utc_now


GRANT_SCHEMA = "hapa.red-team.signed-scope-grant.v2"
REVOCATION_SCHEMA = "hapa.red-team.scope-revocation.v1"
STATUS_ACTION_SCHEMA = "hapa.red-team.scope-status-action.v1"
ACTION_SCHEMA = "hapa.red-team.control-action.v1"
WATCH_DELEGATION_SCHEMA = "hapa.red-team.watch-delegation.v1"
AUTHORITY_OUTBOX_SCHEMA = "hapa.red-team.authority-outbox-event.v1"
GRANT_SIGNATURE_PURPOSE = "hapa.red-team.scope-grant.v2"
REVOCATION_SIGNATURE_PURPOSE = "hapa.red-team.scope-revocation.v1"
STATUS_ACTION_SIGNATURE_PURPOSE = "hapa.red-team.scope-status-action.v1"
ACTION_SIGNATURE_PURPOSE = "hapa.red-team.control-action.v1"
WATCH_DELEGATION_SIGNATURE_PURPOSE = "hapa.red-team.watch-delegation.v1"
SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")
IDENTIFIER_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,159}$")


class SecurityStateError(RuntimeError):
    """Durable security state is inconsistent or cannot fail closed."""


class BudgetExceeded(PolicyDenied):
    """A signed grant does not have enough remaining campaign budget."""


class GrantRevoked(PolicyDenied):
    """A grant was explicitly and terminally revoked."""


class GrantSuspended(PolicyDenied):
    """A reversible signed operator pause blocks new reservations."""


def _grant_control_mode(principal: Principal, issuer_principal_id: str) -> str:
    """Bind grant control to its issuer unless explicit admin break-glass is set."""

    if principal.principal_id == issuer_principal_id:
        return "issuer"
    if (
        "admin" in principal.roles
        and principal.metadata.get("scope_break_glass_authorized") == "true"
    ):
        return "admin-break-glass"
    raise AuthorizationError(
        "Scope Grant control requires its issuer or metadata-authorized admin break-glass"
    )


def _authority_outbox_id(kind: str, value: object) -> str:
    return f"authority-{kind}-{sha256_hex(str(value).encode('utf-8'))[:32]}"


def _parse_time(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise PolicyDenied("security timestamp is invalid") from exc
    if parsed.tzinfo is None:
        raise PolicyDenied("security timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def _require_identifier(value: object, label: str) -> str:
    value = str(value)
    if not IDENTIFIER_PATTERN.fullmatch(value):
        raise PolicyDenied(f"{label} must be a stable lowercase identifier")
    return value


def _require_digest(value: object, label: str) -> str:
    value = str(value)
    if not SHA256_PATTERN.fullmatch(value):
        raise PolicyDenied(f"{label} must be a lowercase SHA-256 hex digest")
    return value


def _bounded_int(value: object, *, minimum: int, maximum: int, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise PolicyDenied(f"{label} must be an integer")
    if not minimum <= value <= maximum:
        raise PolicyDenied(f"{label} is outside policy")
    return value


@dataclass(frozen=True)
class CampaignBudgets:
    requests: int
    response_bytes: int
    time_ms: int
    cost_minor: int
    concurrency: int

    def __post_init__(self) -> None:
        _bounded_int(self.requests, minimum=1, maximum=1_000_000, label="request budget")
        _bounded_int(
            self.response_bytes,
            minimum=0,
            maximum=1024 * 1024 * 1024,
            label="response byte budget",
        )
        _bounded_int(self.time_ms, minimum=100, maximum=7 * 24 * 60 * 60 * 1000, label="time budget")
        _bounded_int(self.cost_minor, minimum=0, maximum=1_000_000_000, label="cost budget")
        _bounded_int(self.concurrency, minimum=1, maximum=64, label="concurrency budget")

    def to_dict(self) -> dict[str, int]:
        return {
            "requests": self.requests,
            "response_bytes": self.response_bytes,
            "time_ms": self.time_ms,
            "cost_minor": self.cost_minor,
            "concurrency": self.concurrency,
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "CampaignBudgets":
        required = {"requests", "response_bytes", "time_ms", "cost_minor", "concurrency"}
        if set(value) != required:
            raise PolicyDenied("campaign budget fields do not match the v2 contract")
        return cls(**{name: value[name] for name in required})


@dataclass(frozen=True)
class BudgetRequest:
    requests: int = 0
    response_bytes: int = 0
    time_ms: int = 0
    cost_minor: int = 0
    concurrency: int = 1

    def __post_init__(self) -> None:
        for name in ("requests", "response_bytes", "time_ms", "cost_minor"):
            _bounded_int(getattr(self, name), minimum=0, maximum=1_000_000_000, label=name)
        _bounded_int(self.concurrency, minimum=1, maximum=64, label="concurrency")
        if not any((self.requests, self.response_bytes, self.time_ms, self.cost_minor)):
            raise PolicyDenied("a budget reservation must consume at least one cumulative dimension")

    def to_dict(self) -> dict[str, int]:
        return {
            "requests": self.requests,
            "response_bytes": self.response_bytes,
            "time_ms": self.time_ms,
            "cost_minor": self.cost_minor,
            "concurrency": self.concurrency,
        }


@dataclass(frozen=True)
class SignedScopeGrant:
    grant: Mapping[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"grant": dict(self.grant), "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedScopeGrant":
        if set(value) != {"grant", "signature"} or not isinstance(value["grant"], dict):
            raise PolicyDenied("signed Scope Grant envelope is invalid")
        return cls(
            grant=dict(value["grant"]),
            signature=SignatureEnvelope.from_dict(value["signature"]),
        )


def build_scope_grant(
    *,
    grant_id: str,
    issuer_principal_id: str,
    target_ids: Sequence[str],
    permitted_destinations: Sequence[str],
    card_digests: Mapping[str, str],
    modes: Sequence[str],
    methods: Sequence[str],
    exclusions: Sequence[str],
    budgets: CampaignBudgets,
    starts_at: datetime,
    expires_at: datetime,
    nonce: str,
    policy_version: str,
    evidence_visibility: str = "local",
    evidence_retention_days: int = 30,
) -> dict[str, Any]:
    """Build, normalize, and validate a passive target-owned v2 grant."""

    grant = {
        "schema": GRANT_SCHEMA,
        "grant_id": _require_identifier(grant_id, "grant id"),
        "issuer_principal_id": _require_identifier(issuer_principal_id, "issuer principal id"),
        "target_ids": [str(item) for item in target_ids],
        "permitted_destinations": [target_origin(str(item)) for item in permitted_destinations],
        "card_digests": {str(key): str(value) for key, value in sorted(card_digests.items())},
        "modes": [str(item) for item in modes],
        "methods": [str(item).upper() for item in methods],
        "impact_ceiling": "passive",
        "exclusions": [sanitize_text(item, limit=160) for item in exclusions],
        "budgets": budgets.to_dict(),
        "evidence_policy": {
            "visibility": str(evidence_visibility),
            "retention_days": int(evidence_retention_days),
            "raw_body": False,
        },
        "issued_at": utc_now(),
        "starts_at": _iso(starts_at),
        "expires_at": _iso(expires_at),
        "nonce": str(nonce),
        "policy_version": str(policy_version),
        "status": "active",
    }
    validate_scope_grant(grant)
    return grant


def validate_scope_grant(grant: Mapping[str, Any], *, now: datetime | None = None) -> None:
    required = {
        "schema",
        "grant_id",
        "issuer_principal_id",
        "target_ids",
        "permitted_destinations",
        "card_digests",
        "modes",
        "methods",
        "impact_ceiling",
        "exclusions",
        "budgets",
        "evidence_policy",
        "issued_at",
        "starts_at",
        "expires_at",
        "nonce",
        "policy_version",
        "status",
    }
    if set(grant) != required:
        raise PolicyDenied("Scope Grant fields do not match the v2 contract")
    if grant.get("schema") != GRANT_SCHEMA or grant.get("status") != "active":
        raise PolicyDenied("Scope Grant schema or status is unsupported")
    _require_identifier(grant["grant_id"], "grant id")
    _require_identifier(grant["issuer_principal_id"], "issuer principal id")
    targets = grant["target_ids"]
    if not isinstance(targets, list) or not targets or len(targets) > 32:
        raise PolicyDenied("Scope Grant target ids are invalid")
    for target_id in targets:
        _require_identifier(target_id, "target id")
    destinations = grant["permitted_destinations"]
    if not isinstance(destinations, list) or not destinations or len(destinations) > 32:
        raise PolicyDenied("Scope Grant destinations are invalid")
    for destination in destinations:
        # ``target_origin`` intentionally removes the fixture path.  Preserve
        # that one canonical non-network origin while keeping every HTTP(S)
        # destination subject to the existing literal-loopback validator.
        if str(destination) != "fixture://training-range":
            validate_local_url(str(destination))
    cards = grant["card_digests"]
    if not isinstance(cards, dict) or not cards or len(cards) > 128:
        raise PolicyDenied("Scope Grant Card digests are invalid")
    for card_id, digest in cards.items():
        _require_identifier(card_id, "Card id")
        _require_digest(digest, "Card digest")
    modes = grant["modes"]
    if not isinstance(modes, list) or not modes or not set(modes) <= {
        "observation",
        "simulation",
        "validation",
    }:
        raise PolicyDenied("Scope Grant modes are invalid")
    methods = grant["methods"]
    if not isinstance(methods, list) or not methods or not set(methods) <= {"GET", "HEAD"}:
        raise PolicyDenied("Scope Grant methods must remain non-mutating")
    if grant["impact_ceiling"] != "passive":
        raise PolicyDenied("v2 foundation grants remain passive")
    exclusions = grant["exclusions"]
    if not isinstance(exclusions, list) or not exclusions or any(not str(item) for item in exclusions):
        raise PolicyDenied("Scope Grant exclusions must be explicit")
    CampaignBudgets.from_mapping(grant["budgets"])
    evidence = grant["evidence_policy"]
    if not isinstance(evidence, dict) or set(evidence) != {
        "visibility",
        "retention_days",
        "raw_body",
    }:
        raise PolicyDenied("Scope Grant evidence policy is invalid")
    if evidence["visibility"] not in {"local", "target-owner", "private-team"}:
        raise PolicyDenied("evidence visibility is unsupported")
    _bounded_int(
        evidence["retention_days"], minimum=1, maximum=3650, label="evidence retention"
    )
    if evidence["raw_body"] is not False:
        raise PolicyDenied("raw response bodies are disabled by the v2 foundation")
    issued = _parse_time(str(grant["issued_at"]))
    starts = _parse_time(str(grant["starts_at"]))
    expires = _parse_time(str(grant["expires_at"]))
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if issued > now + timedelta(minutes=5):
        raise PolicyDenied("Scope Grant issue time is too far in the future")
    if not starts < expires or expires <= now:
        raise PolicyDenied("Scope Grant is expired or has an invalid validity window")
    if len(str(grant["nonce"])) < 24 or len(str(grant["nonce"])) > 200:
        raise PolicyDenied("Scope Grant nonce is invalid")
    if not str(grant["policy_version"]) or len(str(grant["policy_version"])) > 160:
        raise PolicyDenied("Scope Grant policy version is invalid")


def sign_scope_grant(grant: Mapping[str, Any], *, signer: Signer) -> SignedScopeGrant:
    validate_scope_grant(grant)
    if str(grant["issuer_principal_id"]) == "":
        raise PolicyDenied("grant issuer is required")
    return SignedScopeGrant(
        grant=dict(grant),
        signature=sign_payload(
            grant,
            purpose=GRANT_SIGNATURE_PURPOSE,
            signer=signer,
        ),
    )


def verify_signed_scope_grant(
    signed: SignedScopeGrant | Mapping[str, Any],
    *,
    registry: TrustRegistry,
    now: datetime | None = None,
) -> Principal:
    signed = signed if isinstance(signed, SignedScopeGrant) else SignedScopeGrant.from_dict(signed)
    validate_scope_grant(signed.grant, now=now)
    principal = registry.verify_payload(
        signed.grant,
        signed.signature,
        purpose=GRANT_SIGNATURE_PURPOSE,
        now=now,
    )
    if principal.principal_id != signed.grant["issuer_principal_id"]:
        raise PolicyDenied("Scope Grant issuer does not match the signing principal")
    if "scope_admin" not in principal.roles and "admin" not in principal.roles:
        raise AuthorizationError("signing principal is not authorized to issue Scope Grants")
    return principal


@dataclass(frozen=True)
class SignedControlAction:
    action: Mapping[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"action": dict(self.action), "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedControlAction":
        if (
            not isinstance(value, Mapping)
            or set(value) != {"action", "signature"}
            or not isinstance(value.get("action"), Mapping)
            or not isinstance(value.get("signature"), Mapping)
        ):
            raise PolicyDenied("signed control action envelope is invalid")
        return cls(
            action=dict(value["action"]),
            signature=SignatureEnvelope.from_dict(value["signature"]),
        )


@dataclass(frozen=True)
class SignedWatchDelegation:
    delegation: Mapping[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {
            "delegation": dict(self.delegation),
            "signature": self.signature.to_dict(),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedWatchDelegation":
        if (
            not isinstance(value, Mapping)
            or set(value) != {"delegation", "signature"}
            or not isinstance(value.get("delegation"), Mapping)
            or not isinstance(value.get("signature"), Mapping)
        ):
            raise PolicyDenied("signed Watch delegation envelope is invalid")
        return cls(
            delegation=dict(value["delegation"]),
            signature=SignatureEnvelope.from_dict(value["signature"]),
        )


def build_watch_delegation(
    *,
    delegation_id: str,
    issuer_principal_id: str,
    avatar_id: str,
    plan_id: str,
    plan_generation: int,
    target_id: str,
    card_id: str,
    card_digest: str,
    plan_contract_hash: str,
    scope_grant_id: str,
    scope_authority_hash: str,
    starts_at: datetime,
    expires_at: datetime,
    nonce: str,
) -> dict[str, Any]:
    delegation = {
        "schema": WATCH_DELEGATION_SCHEMA,
        "delegation_id": _require_identifier(delegation_id, "Watch delegation id"),
        "issuer_principal_id": _require_identifier(
            issuer_principal_id, "Watch delegation issuer"
        ),
        "avatar_id": _require_identifier(avatar_id, "Watch delegation Avatar"),
        "plan_id": _require_identifier(plan_id, "Watch Plan id"),
        "plan_generation": _bounded_int(
            plan_generation, minimum=1, maximum=2**31 - 1, label="Watch Plan generation"
        ),
        "target_id": _require_identifier(target_id, "Watch target id"),
        "card_id": _require_identifier(card_id, "Watch Card id"),
        "card_digest": _require_digest(card_digest, "Watch Card digest"),
        "plan_contract_hash": _require_digest(
            plan_contract_hash, "Watch Plan contract hash"
        ),
        "scope_grant_id": _require_identifier(scope_grant_id, "Watch Scope Grant id"),
        "scope_authority_hash": str(scope_authority_hash),
        "permission": "watch.run",
        "method": "GET",
        "effect": "passive-observation",
        "issued_at": utc_now(),
        "starts_at": _iso(starts_at),
        "expires_at": _iso(expires_at),
        "nonce": str(nonce),
        "status": "active",
    }
    validate_watch_delegation(delegation)
    return delegation


def validate_watch_delegation(
    delegation: Mapping[str, Any], *, now: datetime | None = None
) -> None:
    required = {
        "schema",
        "delegation_id",
        "issuer_principal_id",
        "avatar_id",
        "plan_id",
        "plan_generation",
        "target_id",
        "card_id",
        "card_digest",
        "plan_contract_hash",
        "scope_grant_id",
        "scope_authority_hash",
        "permission",
        "method",
        "effect",
        "issued_at",
        "starts_at",
        "expires_at",
        "nonce",
        "status",
    }
    if set(delegation) != required:
        raise PolicyDenied("Watch delegation fields do not match the v1 contract")
    if (
        delegation.get("schema") != WATCH_DELEGATION_SCHEMA
        or delegation.get("status") != "active"
        or delegation.get("permission") != "watch.run"
        or delegation.get("method") != "GET"
        or delegation.get("effect") != "passive-observation"
    ):
        raise PolicyDenied("Watch delegation policy is unsupported")
    for name, label in (
        ("delegation_id", "Watch delegation id"),
        ("issuer_principal_id", "Watch delegation issuer"),
        ("avatar_id", "Watch delegation Avatar"),
        ("plan_id", "Watch Plan id"),
        ("target_id", "Watch target id"),
        ("card_id", "Watch Card id"),
        ("scope_grant_id", "Watch Scope Grant id"),
    ):
        _require_identifier(delegation[name], label)
    _bounded_int(
        delegation["plan_generation"],
        minimum=1,
        maximum=2**31 - 1,
        label="Watch Plan generation",
    )
    _require_digest(delegation["card_digest"], "Watch Card digest")
    _require_digest(
        delegation["plan_contract_hash"], "Watch Plan contract hash"
    )
    authority_hash = str(delegation["scope_authority_hash"])
    if not 1 <= len(authority_hash) <= 160:
        raise PolicyDenied("Watch delegation authority hash is invalid")
    issued = _parse_time(str(delegation["issued_at"]))
    starts = _parse_time(str(delegation["starts_at"]))
    expires = _parse_time(str(delegation["expires_at"]))
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if (
        issued > now + timedelta(minutes=5)
        or not starts < expires
        or starts > now
        or expires <= now
    ):
        raise PolicyDenied("Watch delegation is outside its validity window")
    if (expires - starts).total_seconds() > 90 * 24 * 60 * 60:
        raise PolicyDenied("Watch delegation lifetime exceeds 90 days")
    if not 24 <= len(str(delegation["nonce"])) <= 200:
        raise PolicyDenied("Watch delegation nonce is invalid")


def sign_watch_delegation(
    delegation: Mapping[str, Any], *, signer: Signer
) -> SignedWatchDelegation:
    validate_watch_delegation(delegation)
    return SignedWatchDelegation(
        delegation=dict(delegation),
        signature=sign_payload(
            delegation,
            purpose=WATCH_DELEGATION_SIGNATURE_PURPOSE,
            signer=signer,
        ),
    )


def verify_watch_delegation(
    signed: SignedWatchDelegation | Mapping[str, Any],
    *,
    registry: TrustRegistry,
    now: datetime | None = None,
    require_native_owner: bool = True,
) -> Principal:
    signed = (
        signed
        if isinstance(signed, SignedWatchDelegation)
        else SignedWatchDelegation.from_dict(signed)
    )
    validate_watch_delegation(signed.delegation, now=now)
    principal = registry.verify_payload(
        signed.delegation,
        signed.signature,
        purpose=WATCH_DELEGATION_SIGNATURE_PURPOSE,
        now=now,
    )
    if principal.principal_id != signed.delegation["issuer_principal_id"]:
        raise AuthorizationError("Watch delegation issuer does not match its signing key")
    if "discoverer" not in principal.roles and "admin" not in principal.roles:
        raise AuthorizationError("Watch delegation issuer lacks the discoverer duty")
    expected_avatar = (
        principal.principal_id
        if principal.kind == "avatar"
        else principal.metadata.get("avatar_id")
    )
    if expected_avatar != signed.delegation["avatar_id"]:
        raise AuthorizationError("Watch delegation Avatar is not bound to its issuer")
    if require_native_owner and not (
        signed.signature.algorithm == "ed25519"
        and signed.signature.assurance == "hapa-crypto-asymmetric-native-owner"
    ):
        raise AuthorizationError("production Watch delegation requires native owner assurance")
    return principal


def sign_control_action(
    *,
    principal_id: str,
    avatar_id: str | None,
    permission: str,
    resource_id: str,
    signer: Signer,
    ttl_seconds: int = 120,
    now: datetime | None = None,
) -> SignedControlAction:
    if not (10 <= ttl_seconds <= 600):
        raise PolicyDenied("control action lifetime is outside policy")
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    action = {
        "schema": ACTION_SCHEMA,
        "action_id": f"action-{uuid.uuid4().hex}",
        "principal_id": _require_identifier(principal_id, "principal id"),
        "avatar_id": _require_identifier(avatar_id, "Avatar id") if avatar_id else None,
        "permission": str(permission),
        "resource_id": _require_identifier(resource_id, "control action resource id"),
        "issued_at": _iso(now),
        "expires_at": _iso(now + timedelta(seconds=ttl_seconds)),
        "nonce": uuid.uuid4().hex,
    }
    return SignedControlAction(
        action=action,
        signature=sign_payload(action, purpose=ACTION_SIGNATURE_PURPOSE, signer=signer),
    )


def verify_control_action(
    signed: SignedControlAction | Mapping[str, Any],
    *,
    registry: TrustRegistry,
    required_permission: str,
    resource_id: str,
    require_avatar_binding: bool = False,
    required_role: str | None = None,
    now: datetime | None = None,
) -> Principal:
    signed = (
        signed
        if isinstance(signed, SignedControlAction)
        else SignedControlAction.from_dict(signed)
    )
    required = {
        "schema",
        "action_id",
        "principal_id",
        "avatar_id",
        "permission",
        "resource_id",
        "issued_at",
        "expires_at",
        "nonce",
    }
    action = signed.action
    if set(action) != required or action.get("schema") != ACTION_SCHEMA:
        raise PolicyDenied("control action fields are invalid")
    _require_identifier(action["action_id"], "control action id")
    _require_identifier(action["principal_id"], "control action principal id")
    if action["avatar_id"] is not None:
        _require_identifier(action["avatar_id"], "control action Avatar id")
    if not isinstance(action["permission"], str) or not 1 <= len(action["permission"]) <= 160:
        raise PolicyDenied("control action permission is invalid")
    _require_identifier(action["resource_id"], "control action resource id")
    if not isinstance(action["nonce"], str) or not re.fullmatch(r"[a-f0-9]{32}", action["nonce"]):
        raise PolicyDenied("control action nonce is invalid")
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    issued_at = _parse_time(str(action["issued_at"]))
    expires_at = _parse_time(str(action["expires_at"]))
    if (
        issued_at > now
        or expires_at <= now
        or expires_at <= issued_at
        or (expires_at - issued_at).total_seconds() > 600
    ):
        raise PolicyDenied("control action is outside its validity window")
    if action["permission"] != required_permission or action["resource_id"] != resource_id:
        raise AuthorizationError("control action does not authorize this operation")
    principal = registry.verify_payload(
        action,
        signed.signature,
        purpose=ACTION_SIGNATURE_PURPOSE,
        now=now,
    )
    if principal.principal_id != action["principal_id"]:
        raise AuthorizationError("control action principal does not match its signing key")
    if required_permission not in permissions_for(principal):
        raise AuthorizationError("control action principal lacks the required role")
    if required_role is not None and required_role not in principal.roles and "admin" not in principal.roles:
        raise AuthorizationError(f"control action principal lacks the {required_role} duty")
    if require_avatar_binding:
        expected_avatar = principal.metadata.get("avatar_id")
        if principal.kind == "avatar":
            expected_avatar = principal.principal_id
        if not expected_avatar or action["avatar_id"] != expected_avatar:
            raise AuthorizationError("control action is not bound to the principal's Avatar")
    return principal


def sign_scope_revocation(
    *,
    grant_id: str,
    actor_principal_id: str,
    reason_code: str,
    signer: Signer,
    revoked_at: str | None = None,
) -> SignedControlAction:
    reason = sanitize_text(reason_code, limit=120)
    if not reason:
        raise PolicyDenied("revocation reason is required")
    payload = {
        "schema": REVOCATION_SCHEMA,
        "revocation_id": f"revoke-{uuid.uuid4().hex}",
        "grant_id": _require_identifier(grant_id, "grant id"),
        "actor_principal_id": _require_identifier(actor_principal_id, "actor principal id"),
        "reason_code": reason,
        "revoked_at": revoked_at or utc_now(),
        "nonce": uuid.uuid4().hex,
    }
    return SignedControlAction(
        action=payload,
        signature=sign_payload(payload, purpose=REVOCATION_SIGNATURE_PURPOSE, signer=signer),
    )


def sign_scope_status_action(
    *,
    grant_id: str,
    actor_principal_id: str,
    action: str,
    reason_code: str,
    signer: Signer,
    occurred_at: str | None = None,
) -> SignedControlAction:
    if action not in {"suspend", "resume"}:
        raise PolicyDenied("Scope Grant status action must be suspend or resume")
    reason = sanitize_text(reason_code, limit=120)
    if not reason:
        raise PolicyDenied("Scope Grant status reason is required")
    payload = {
        "schema": STATUS_ACTION_SCHEMA,
        "status_action_id": f"scope-status-{uuid.uuid4().hex}",
        "grant_id": _require_identifier(grant_id, "grant id"),
        "actor_principal_id": _require_identifier(actor_principal_id, "actor principal id"),
        "action": action,
        "reason_code": reason,
        "occurred_at": occurred_at or utc_now(),
        "nonce": uuid.uuid4().hex,
    }
    return SignedControlAction(
        action=payload,
        signature=sign_payload(
            payload,
            purpose=STATUS_ACTION_SIGNATURE_PURPOSE,
            signer=signer,
        ),
    )


@dataclass(frozen=True)
class BudgetLease:
    store: "CampaignBudgetStore"
    reservation_id: str
    grant_id: str
    idempotency_key: str
    request: BudgetRequest
    state: str
    expires_at_epoch: int

    def release(self) -> bool:
        return self.store.release(self.reservation_id)

    def __enter__(self) -> "BudgetLease":
        if self.state != "active":
            raise SecurityStateError("an inactive idempotent lease cannot be entered")
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:  # noqa: ANN001
        self.release()


class CampaignBudgetStore:
    """Durable, cross-process atomic Scope Grant and budget ledger."""

    def __init__(self, path: str | os.PathLike[str], *, registry: TrustRegistry):
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.path.parent.chmod(0o700)
        except OSError:
            pass
        self.registry = registry
        self._lock = threading.RLock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS grants (
                    grant_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    signature_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    starts_at_epoch INTEGER NOT NULL,
                    expires_at_epoch INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active', 'suspended', 'revoked')),
                    revocation_json TEXT
                );
                CREATE TABLE IF NOT EXISTS usage (
                    grant_id TEXT PRIMARY KEY REFERENCES grants(grant_id),
                    used_requests INTEGER NOT NULL DEFAULT 0,
                    used_response_bytes INTEGER NOT NULL DEFAULT 0,
                    used_time_ms INTEGER NOT NULL DEFAULT 0,
                    used_cost_minor INTEGER NOT NULL DEFAULT 0,
                    active_concurrency INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS reservations (
                    reservation_id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    grant_id TEXT NOT NULL REFERENCES grants(grant_id),
                    request_json TEXT NOT NULL,
                    concurrency INTEGER NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('active', 'released', 'expired')),
                    created_at_epoch INTEGER NOT NULL,
                    expires_at_epoch INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS reservations_grant_state_idx
                    ON reservations(grant_id, state, expires_at_epoch);
                CREATE TABLE IF NOT EXISTS scope_status_actions (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    status_action_id TEXT NOT NULL UNIQUE,
                    nonce TEXT NOT NULL UNIQUE,
                    grant_id TEXT NOT NULL REFERENCES grants(grant_id),
                    action TEXT NOT NULL CHECK(action IN ('suspend', 'resume')),
                    signed_action_json TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    occurred_at_epoch INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS scope_status_actions_grant_idx
                    ON scope_status_actions(grant_id, sequence);
                CREATE TABLE IF NOT EXISTS authority_outbox (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    outbox_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    aggregate_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    acknowledged_at TEXT,
                    acknowledgment_receipt_id TEXT
                );
                CREATE INDEX IF NOT EXISTS authority_outbox_pending_idx
                    ON authority_outbox(acknowledged_at, sequence);
                """
            )
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    @staticmethod
    def _enqueue_authority_event(
        connection: sqlite3.Connection,
        *,
        outbox_id: str,
        event_type: str,
        aggregate_id: str,
        payload: Mapping[str, Any],
    ) -> bool:
        envelope = {
            "schema": AUTHORITY_OUTBOX_SCHEMA,
            "event_type": str(event_type),
            "aggregate_id": str(aggregate_id),
            "payload": dict(payload),
        }
        payload_json = canonical_json(envelope)
        existing = connection.execute(
            """SELECT event_type, aggregate_id, payload_json
                 FROM authority_outbox WHERE outbox_id = ?""",
            (outbox_id,),
        ).fetchone()
        if existing is not None:
            if (
                existing["event_type"] != event_type
                or existing["aggregate_id"] != aggregate_id
                or existing["payload_json"] != payload_json
            ):
                raise SecurityStateError(
                    "authority outbox id is already bound to different content"
                )
            return False
        connection.execute(
            """INSERT INTO authority_outbox(
                   outbox_id, event_type, aggregate_id, payload_json, created_at
               ) VALUES (?, ?, ?, ?, ?)""",
            (outbox_id, event_type, aggregate_id, payload_json, utc_now()),
        )
        return True

    def pending_authority_events(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """Return unacknowledged authority transitions in commit order."""

        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise PolicyDenied("authority outbox limit is outside policy")
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT sequence, outbox_id, event_type, aggregate_id,
                          payload_json, created_at
                     FROM authority_outbox
                    WHERE acknowledged_at IS NULL
                    ORDER BY sequence ASC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [
            {
                "sequence": int(row["sequence"]),
                "outbox_id": row["outbox_id"],
                "event_type": row["event_type"],
                "aggregate_id": row["aggregate_id"],
                "event": json.loads(row["payload_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def acknowledge_authority_event(
        self,
        outbox_id: str,
        *,
        receipt_id: str,
    ) -> dict[str, Any]:
        """Acknowledge one outbox event only after its owning event receipt exists."""

        outbox_id = _require_identifier(outbox_id, "authority outbox id")
        receipt_id = _require_identifier(receipt_id, "authority acknowledgment receipt id")
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT acknowledged_at, acknowledgment_receipt_id
                     FROM authority_outbox WHERE outbox_id = ?""",
                (outbox_id,),
            ).fetchone()
            if row is None:
                raise SecurityStateError("authority outbox event is unknown")
            if row["acknowledged_at"] is not None:
                if row["acknowledgment_receipt_id"] != receipt_id:
                    raise SecurityStateError(
                        "authority outbox event was acknowledged by a different receipt"
                    )
                return {
                    "outbox_id": outbox_id,
                    "receipt_id": receipt_id,
                    "acknowledged": False,
                    "replayed": True,
                    "acknowledged_at": row["acknowledged_at"],
                }
            acknowledged_at = utc_now()
            connection.execute(
                """UPDATE authority_outbox
                      SET acknowledged_at = ?, acknowledgment_receipt_id = ?
                    WHERE outbox_id = ? AND acknowledged_at IS NULL""",
                (acknowledged_at, receipt_id, outbox_id),
            )
        return {
            "outbox_id": outbox_id,
            "receipt_id": receipt_id,
            "acknowledged": True,
            "replayed": False,
            "acknowledged_at": acknowledged_at,
        }

    def register_grant(self, signed: SignedScopeGrant | Mapping[str, Any]) -> dict[str, Any]:
        signed = signed if isinstance(signed, SignedScopeGrant) else SignedScopeGrant.from_dict(signed)
        verify_signed_scope_grant(signed, registry=self.registry)
        payload_json = canonical_json(signed.grant)
        signature_json = canonical_json(signed.signature.to_dict())
        digest = sha256_hex(payload_json.encode("utf-8"))
        starts = int(_parse_time(str(signed.grant["starts_at"])).timestamp())
        expires = int(_parse_time(str(signed.grant["expires_at"])).timestamp())
        grant_id = str(signed.grant["grant_id"])
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT payload_sha256, signature_json, status FROM grants WHERE grant_id = ?",
                (grant_id,),
            ).fetchone()
            if existing is not None:
                if existing["payload_sha256"] != digest or existing["signature_json"] != signature_json:
                    raise SecurityStateError("grant id is already registered with different signed content")
                self._enqueue_authority_event(
                    connection,
                    outbox_id=_authority_outbox_id("grant", grant_id),
                    event_type="scope_grant.registered",
                    aggregate_id=grant_id,
                    payload={
                        "grant_id": grant_id,
                        "issuer_principal_id": signed.grant["issuer_principal_id"],
                        "payload_sha256": digest,
                        "signature_sha256": sha256_hex(signature_json.encode("utf-8")),
                        "signature_assurance": signed.signature.assurance,
                        "signature_key_id": signed.signature.key_id,
                        "status": "active",
                    },
                )
                return {"grant_id": grant_id, "status": existing["status"], "registered": False}
            connection.execute(
                """INSERT INTO grants(
                       grant_id, payload_json, signature_json, payload_sha256,
                       starts_at_epoch, expires_at_epoch, status
                   ) VALUES (?, ?, ?, ?, ?, ?, 'active')""",
                (grant_id, payload_json, signature_json, digest, starts, expires),
            )
            connection.execute("INSERT INTO usage(grant_id) VALUES (?)", (grant_id,))
            self._enqueue_authority_event(
                connection,
                outbox_id=_authority_outbox_id("grant", grant_id),
                event_type="scope_grant.registered",
                aggregate_id=grant_id,
                payload={
                    "grant_id": grant_id,
                    "issuer_principal_id": signed.grant["issuer_principal_id"],
                    "payload_sha256": digest,
                    "signature_sha256": sha256_hex(signature_json.encode("utf-8")),
                    "signature_assurance": signed.signature.assurance,
                    "signature_key_id": signed.signature.key_id,
                    "status": "active",
                },
            )
        return {"grant_id": grant_id, "status": "active", "registered": True}

    def revoke(self, signed_revocation: SignedControlAction) -> dict[str, Any]:
        payload = signed_revocation.action
        required = {
            "schema",
            "revocation_id",
            "grant_id",
            "actor_principal_id",
            "reason_code",
            "revoked_at",
            "nonce",
        }
        if set(payload) != required or payload.get("schema") != REVOCATION_SCHEMA:
            raise PolicyDenied("Scope Grant revocation fields are invalid")
        principal = self.registry.verify_payload(
            payload,
            signed_revocation.signature,
            purpose=REVOCATION_SIGNATURE_PURPOSE,
        )
        if principal.principal_id != payload["actor_principal_id"]:
            raise AuthorizationError("revocation actor does not match signing principal")
        if "scope_admin" not in principal.roles and "admin" not in principal.roles:
            raise AuthorizationError("revocation requires the scope_admin role")
        _parse_time(str(payload["revoked_at"]))
        grant_id = _require_identifier(payload["grant_id"], "grant id")
        revocation_id = _require_identifier(payload["revocation_id"], "revocation id")
        nonce = str(payload["nonce"])
        if len(nonce) < 24 or len(nonce) > 200:
            raise PolicyDenied("Scope Grant revocation nonce is invalid")
        signed_revocation_json = canonical_json(signed_revocation.to_dict())
        receipt = {
            "schema": "hapa.red-team.scope-status-receipt.v1",
            "status_action_id": payload["revocation_id"],
            "grant_id": grant_id,
            "actor_principal_id": principal.principal_id,
            "action": "revoke",
            "reason_code": sanitize_text(payload["reason_code"], limit=120),
            "prior_status": None,
            "new_status": "revoked",
            "changed": True,
            "recorded_at": utc_now(),
            "signed_action_sha256": sha256_hex(canonical_bytes(signed_revocation.to_dict())),
        }
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT status, revocation_json, payload_json
                     FROM grants WHERE grant_id = ?""",
                (grant_id,),
            ).fetchone()
            if row is None:
                raise SecurityStateError("cannot revoke an unknown grant")
            registered_grant = json.loads(row["payload_json"])
            authority_mode = _grant_control_mode(
                principal, str(registered_grant["issuer_principal_id"])
            )
            if row["status"] == "revoked":
                stored = json.loads(row["revocation_json"])
                if canonical_json(stored.get("signed_revocation")) != signed_revocation_json:
                    raise SecurityStateError("grant was already revoked by a different receipt")
                self._enqueue_authority_event(
                    connection,
                    outbox_id=_authority_outbox_id("status", revocation_id),
                    event_type="scope_grant.revoked",
                    aggregate_id=grant_id,
                    payload={"receipt": stored["receipt"]},
                )
                stored_receipt = dict(stored["receipt"])
                stored_receipt["changed"] = False
                stored_receipt["replayed"] = True
                return {
                    "grant_id": grant_id,
                    "status": "revoked",
                    "changed": False,
                    "receipt": stored_receipt,
                }
            receipt["authority_mode"] = authority_mode
            receipt["prior_status"] = row["status"]
            receipt["replayed"] = False
            active = connection.execute(
                """SELECT COUNT(*) AS reservation_count,
                          COALESCE(SUM(concurrency), 0) AS total
                     FROM reservations
                    WHERE grant_id = ? AND state = 'active'""",
                (grant_id,),
            ).fetchone()
            active_concurrency = int(active["total"]) if active is not None else 0
            receipt["invalidated_reservations"] = (
                int(active["reservation_count"]) if active is not None else 0
            )
            receipt["invalidated_concurrency"] = active_concurrency
            revocation_json = canonical_json(
                {
                    "signed_revocation": signed_revocation.to_dict(),
                    "receipt": receipt,
                }
            )
            connection.execute(
                "UPDATE grants SET status = 'revoked', revocation_json = ? WHERE grant_id = ?",
                (revocation_json, grant_id),
            )
            connection.execute(
                """UPDATE reservations SET state = 'expired'
                    WHERE grant_id = ? AND state = 'active'""",
                (grant_id,),
            )
            connection.execute(
                """UPDATE usage
                      SET active_concurrency = MAX(0, active_concurrency - ?)
                    WHERE grant_id = ?""",
                (active_concurrency, grant_id),
            )
            self._enqueue_authority_event(
                connection,
                outbox_id=_authority_outbox_id("status", revocation_id),
                event_type="scope_grant.revoked",
                aggregate_id=grant_id,
                payload={"receipt": receipt},
            )
        return {
            "grant_id": grant_id,
            "status": "revoked",
            "changed": True,
            "receipt": receipt,
        }

    def apply_status_action(self, signed_action: SignedControlAction) -> dict[str, Any]:
        payload = signed_action.action
        required = {
            "schema",
            "status_action_id",
            "grant_id",
            "actor_principal_id",
            "action",
            "reason_code",
            "occurred_at",
            "nonce",
        }
        if set(payload) != required or payload.get("schema") != STATUS_ACTION_SCHEMA:
            raise PolicyDenied("Scope Grant status action fields are invalid")
        if payload.get("action") not in {"suspend", "resume"}:
            raise PolicyDenied("Scope Grant status action is unsupported")
        principal = self.registry.verify_payload(
            payload,
            signed_action.signature,
            purpose=STATUS_ACTION_SIGNATURE_PURPOSE,
            max_age_seconds=15 * 60,
        )
        if principal.principal_id != payload["actor_principal_id"]:
            raise AuthorizationError("Scope Grant status actor does not match signing principal")
        if "scope_admin" not in principal.roles and "admin" not in principal.roles:
            raise AuthorizationError("Scope Grant status changes require the scope_admin role")
        occurred_at = _parse_time(str(payload["occurred_at"]))
        now = datetime.now(timezone.utc)
        if occurred_at > now + timedelta(minutes=1) or occurred_at < now - timedelta(minutes=15):
            raise PolicyDenied("Scope Grant status action is outside the replay window")
        grant_id = _require_identifier(payload["grant_id"], "grant id")
        action_id = _require_identifier(payload["status_action_id"], "status action id")
        nonce = str(payload["nonce"])
        if len(nonce) < 24 or len(nonce) > 200:
            raise PolicyDenied("Scope Grant status action nonce is invalid")
        signed_json = canonical_json(signed_action.to_dict())
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            grant = connection.execute(
                "SELECT status, payload_json FROM grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if grant is None:
                raise SecurityStateError("cannot change status of an unknown grant")
            registered_grant = json.loads(grant["payload_json"])
            authority_mode = _grant_control_mode(
                principal, str(registered_grant["issuer_principal_id"])
            )
            existing = connection.execute(
                """SELECT signed_action_json, receipt_json
                     FROM scope_status_actions WHERE status_action_id = ?""",
                (action_id,),
            ).fetchone()
            if existing is not None:
                if existing["signed_action_json"] != signed_json:
                    raise SecurityStateError("status action id was replayed with different content")
                receipt = json.loads(existing["receipt_json"])
                self._enqueue_authority_event(
                    connection,
                    outbox_id=_authority_outbox_id("status", action_id),
                    event_type=(
                        "scope_grant.suspended"
                        if payload["action"] == "suspend"
                        else "scope_grant.resumed"
                    ),
                    aggregate_id=grant_id,
                    payload={"receipt": receipt},
                )
                return {**receipt, "changed": False, "replayed": True}
            nonce_row = connection.execute(
                "SELECT status_action_id FROM scope_status_actions WHERE nonce = ?", (nonce,)
            ).fetchone()
            if nonce_row is not None:
                raise SecurityStateError("Scope Grant status action nonce replay detected")
            prior = str(grant["status"])
            if prior == "revoked":
                raise GrantRevoked("revocation is terminal")
            if payload["action"] == "suspend":
                if prior != "active":
                    raise PolicyDenied("only an active Scope Grant may be suspended")
                new_status = "suspended"
            else:
                if prior != "suspended":
                    raise PolicyDenied("only a suspended Scope Grant may be resumed")
                new_status = "active"
            receipt = {
                "schema": "hapa.red-team.scope-status-receipt.v1",
                "status_action_id": action_id,
                "grant_id": grant_id,
                "actor_principal_id": principal.principal_id,
                "authority_mode": authority_mode,
                "action": payload["action"],
                "reason_code": sanitize_text(payload["reason_code"], limit=120),
                "prior_status": prior,
                "new_status": new_status,
                "changed": True,
                "replayed": False,
                "recorded_at": utc_now(),
                "signed_action_sha256": sha256_hex(canonical_bytes(signed_action.to_dict())),
            }
            connection.execute(
                "UPDATE grants SET status = ? WHERE grant_id = ?",
                (new_status, grant_id),
            )
            connection.execute(
                """INSERT INTO scope_status_actions(
                       status_action_id, nonce, grant_id, action, signed_action_json,
                       receipt_json, occurred_at_epoch
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    action_id,
                    nonce,
                    grant_id,
                    payload["action"],
                    signed_json,
                    canonical_json(receipt),
                    int(occurred_at.timestamp()),
                ),
            )
            self._enqueue_authority_event(
                connection,
                outbox_id=_authority_outbox_id("status", action_id),
                event_type=(
                    "scope_grant.suspended"
                    if payload["action"] == "suspend"
                    else "scope_grant.resumed"
                ),
                aggregate_id=grant_id,
                payload={"receipt": receipt},
            )
        return receipt

    def _reap_locked(self, connection: sqlite3.Connection, now_epoch: int) -> int:
        rows = connection.execute(
            """SELECT reservation_id, grant_id, concurrency, expires_at_epoch
                 FROM reservations
                WHERE state = 'active' AND expires_at_epoch <= ?""",
            (now_epoch,),
        ).fetchall()
        for row in rows:
            connection.execute(
                """UPDATE usage
                      SET active_concurrency = MAX(0, active_concurrency - ?)
                    WHERE grant_id = ?""",
                (row["concurrency"], row["grant_id"]),
            )
            connection.execute(
                "UPDATE reservations SET state = 'expired' WHERE reservation_id = ?",
                (row["reservation_id"],),
            )
            self._enqueue_authority_event(
                connection,
                outbox_id=_authority_outbox_id("budget-expired", row["reservation_id"]),
                event_type="campaign_budget.expired",
                aggregate_id=row["reservation_id"],
                payload={
                    "reservation_id": row["reservation_id"],
                    "grant_id": row["grant_id"],
                    "concurrency": int(row["concurrency"]),
                    "expires_at_epoch": int(row["expires_at_epoch"]),
                    "state": "expired",
                },
            )
        return len(rows)

    def reap_expired(self, *, now_epoch: int | None = None) -> int:
        now_epoch = int(datetime.now(timezone.utc).timestamp()) if now_epoch is None else int(now_epoch)
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return self._reap_locked(connection, now_epoch)

    def reserve(
        self,
        grant_id: str,
        request: BudgetRequest,
        *,
        idempotency_key: str,
        lease_seconds: int = 30,
        now_epoch: int | None = None,
    ) -> BudgetLease:
        grant_id = _require_identifier(grant_id, "grant id")
        if not idempotency_key or len(idempotency_key) > 240:
            raise PolicyDenied("budget idempotency key is invalid")
        if not (1 <= lease_seconds <= 600):
            raise PolicyDenied("budget lease lifetime is outside policy")
        now_epoch = int(datetime.now(timezone.utc).timestamp()) if now_epoch is None else int(now_epoch)
        request_json = canonical_json(request.to_dict())
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._reap_locked(connection, now_epoch)
            existing = connection.execute(
                "SELECT * FROM reservations WHERE idempotency_key = ?", (idempotency_key,)
            ).fetchone()
            if existing is not None:
                if existing["grant_id"] != grant_id or existing["request_json"] != request_json:
                    raise SecurityStateError("idempotency key was reused for a different reservation")
                self._enqueue_authority_event(
                    connection,
                    outbox_id=_authority_outbox_id(
                        "budget-reserved", existing["reservation_id"]
                    ),
                    event_type="campaign_budget.reserved",
                    aggregate_id=existing["reservation_id"],
                    payload={
                        "reservation_id": existing["reservation_id"],
                        "grant_id": grant_id,
                        "request": json.loads(existing["request_json"]),
                        "idempotency_sha256": sha256_hex(idempotency_key.encode("utf-8")),
                        "expires_at_epoch": int(existing["expires_at_epoch"]),
                    },
                )
                return BudgetLease(
                    store=self,
                    reservation_id=existing["reservation_id"],
                    grant_id=grant_id,
                    idempotency_key=idempotency_key,
                    request=request,
                    state=existing["state"],
                    expires_at_epoch=existing["expires_at_epoch"],
                )
            grant = connection.execute(
                "SELECT * FROM grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if grant is None:
                raise PolicyDenied("signed Scope Grant is not registered")
            if grant["status"] == "revoked":
                raise GrantRevoked("signed Scope Grant is revoked")
            if grant["status"] == "suspended":
                raise GrantSuspended("signed Scope Grant is suspended")
            if grant["status"] != "active":
                raise SecurityStateError("signed Scope Grant has an unknown status")
            if not (grant["starts_at_epoch"] <= now_epoch < grant["expires_at_epoch"]):
                raise PolicyDenied("signed Scope Grant is outside its validity window")
            grant_payload = json.loads(grant["payload_json"])
            limits = CampaignBudgets.from_mapping(grant_payload["budgets"])
            usage = connection.execute(
                "SELECT * FROM usage WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if usage is None:
                raise SecurityStateError("grant usage ledger is missing")
            checks = {
                "requests": (usage["used_requests"], request.requests, limits.requests),
                "response_bytes": (
                    usage["used_response_bytes"],
                    request.response_bytes,
                    limits.response_bytes,
                ),
                "time_ms": (usage["used_time_ms"], request.time_ms, limits.time_ms),
                "cost_minor": (usage["used_cost_minor"], request.cost_minor, limits.cost_minor),
                "concurrency": (
                    usage["active_concurrency"],
                    request.concurrency,
                    limits.concurrency,
                ),
            }
            for dimension, (used, requested, limit) in checks.items():
                if used + requested > limit:
                    raise BudgetExceeded(f"campaign {dimension} budget is exhausted")
            reservation_id = f"budget-{uuid.uuid4().hex}"
            expires_at = min(now_epoch + int(lease_seconds), int(grant["expires_at_epoch"]))
            connection.execute(
                """UPDATE usage SET
                       used_requests = used_requests + ?,
                       used_response_bytes = used_response_bytes + ?,
                       used_time_ms = used_time_ms + ?,
                       used_cost_minor = used_cost_minor + ?,
                       active_concurrency = active_concurrency + ?
                     WHERE grant_id = ?""",
                (
                    request.requests,
                    request.response_bytes,
                    request.time_ms,
                    request.cost_minor,
                    request.concurrency,
                    grant_id,
                ),
            )
            connection.execute(
                """INSERT INTO reservations(
                       reservation_id, idempotency_key, grant_id, request_json,
                       concurrency, state, created_at_epoch, expires_at_epoch
                   ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?)""",
                (
                    reservation_id,
                    idempotency_key,
                    grant_id,
                    request_json,
                    request.concurrency,
                    now_epoch,
                    expires_at,
                ),
            )
            self._enqueue_authority_event(
                connection,
                outbox_id=_authority_outbox_id("budget-reserved", reservation_id),
                event_type="campaign_budget.reserved",
                aggregate_id=reservation_id,
                payload={
                    "reservation_id": reservation_id,
                    "grant_id": grant_id,
                    "request": request.to_dict(),
                    "idempotency_sha256": sha256_hex(idempotency_key.encode("utf-8")),
                    "expires_at_epoch": expires_at,
                },
            )
        return BudgetLease(
            store=self,
            reservation_id=reservation_id,
            grant_id=grant_id,
            idempotency_key=idempotency_key,
            request=request,
            state="active",
            expires_at_epoch=expires_at,
        )

    def release(self, reservation_id: str) -> bool:
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT grant_id, concurrency, state FROM reservations WHERE reservation_id = ?",
                (reservation_id,),
            ).fetchone()
            if row is None:
                raise SecurityStateError("budget reservation is unknown")
            if row["state"] != "active":
                if row["state"] == "released":
                    self._enqueue_authority_event(
                        connection,
                        outbox_id=_authority_outbox_id("budget-released", reservation_id),
                        event_type="campaign_budget.released",
                        aggregate_id=reservation_id,
                        payload={
                            "reservation_id": reservation_id,
                            "grant_id": row["grant_id"],
                            "concurrency": int(row["concurrency"]),
                            "state": "released",
                        },
                    )
                return False
            connection.execute(
                """UPDATE usage
                      SET active_concurrency = MAX(0, active_concurrency - ?)
                    WHERE grant_id = ?""",
                (row["concurrency"], row["grant_id"]),
            )
            connection.execute(
                "UPDATE reservations SET state = 'released' WHERE reservation_id = ?",
                (reservation_id,),
            )
            self._enqueue_authority_event(
                connection,
                outbox_id=_authority_outbox_id("budget-released", reservation_id),
                event_type="campaign_budget.released",
                aggregate_id=reservation_id,
                payload={
                    "reservation_id": reservation_id,
                    "grant_id": row["grant_id"],
                    "concurrency": int(row["concurrency"]),
                    "state": "released",
                },
            )
        return True

    def usage(self, grant_id: str) -> dict[str, int | str]:
        with self._connect() as connection:
            grant = connection.execute(
                "SELECT status FROM grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            usage = connection.execute(
                "SELECT * FROM usage WHERE grant_id = ?", (grant_id,)
            ).fetchone()
        if grant is None or usage is None:
            raise SecurityStateError("grant usage is unknown")
        return {
            "grant_id": grant_id,
            "status": grant["status"],
            "used_requests": usage["used_requests"],
            "used_response_bytes": usage["used_response_bytes"],
            "used_time_ms": usage["used_time_ms"],
            "used_cost_minor": usage["used_cost_minor"],
            "active_concurrency": usage["active_concurrency"],
        }

    def status(self, grant_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            grant = connection.execute(
                """SELECT status, payload_sha256, starts_at_epoch, expires_at_epoch,
                          revocation_json
                     FROM grants WHERE grant_id = ?""",
                (grant_id,),
            ).fetchone()
            latest = connection.execute(
                """SELECT receipt_json FROM scope_status_actions
                    WHERE grant_id = ?
                    ORDER BY sequence DESC LIMIT 1""",
                (grant_id,),
            ).fetchone()
        if grant is None:
            raise SecurityStateError("Scope Grant status is unknown")
        revocation_receipt = None
        if grant["revocation_json"]:
            revocation_receipt = json.loads(grant["revocation_json"]).get("receipt")
        return {
            "grant_id": grant_id,
            "status": grant["status"],
            "payload_sha256": grant["payload_sha256"],
            "starts_at_epoch": grant["starts_at_epoch"],
            "expires_at_epoch": grant["expires_at_epoch"],
            "latest_status_receipt": json.loads(latest["receipt_json"]) if latest else None,
            "revocation_receipt": revocation_receipt,
        }

    def status_receipts(self, grant_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            exists = connection.execute(
                "SELECT 1 FROM grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            rows = connection.execute(
                """SELECT receipt_json FROM scope_status_actions
                    WHERE grant_id = ?
                    ORDER BY sequence ASC""",
                (grant_id,),
            ).fetchall()
        if exists is None:
            raise SecurityStateError("Scope Grant status is unknown")
        return [json.loads(row["receipt_json"]) for row in rows]

    def active_reservations(self, grant_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT reservation_id, idempotency_key, request_json, expires_at_epoch
                     FROM reservations WHERE grant_id = ? AND state = 'active'
                     ORDER BY created_at_epoch ASC""",
                (grant_id,),
            ).fetchall()
        return [
            {
                "reservation_id": row["reservation_id"],
                "idempotency_key": row["idempotency_key"],
                "request": json.loads(row["request_json"]),
                "expires_at_epoch": row["expires_at_epoch"],
            }
            for row in rows
        ]


__all__ = [
    "ACTION_SCHEMA",
    "AUTHORITY_OUTBOX_SCHEMA",
    "BudgetExceeded",
    "BudgetLease",
    "BudgetRequest",
    "CampaignBudgetStore",
    "CampaignBudgets",
    "GRANT_SCHEMA",
    "GrantRevoked",
    "GrantSuspended",
    "SecurityStateError",
    "SignedControlAction",
    "SignedScopeGrant",
    "SignedWatchDelegation",
    "WATCH_DELEGATION_SCHEMA",
    "build_scope_grant",
    "build_watch_delegation",
    "sign_control_action",
    "sign_scope_grant",
    "sign_scope_revocation",
    "sign_scope_status_action",
    "sign_watch_delegation",
    "validate_scope_grant",
    "validate_watch_delegation",
    "verify_control_action",
    "verify_signed_scope_grant",
    "verify_watch_delegation",
]
