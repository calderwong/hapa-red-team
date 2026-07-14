"""Fail-closed response playbook primitives for RT-24.

The module is deliberately not wired into the service, API, CLI, or UI.  It
defines the authority boundary for a future integration: signed versioned
Cards compile into immutable dry-run proposals, verified humans approve exact
proposal hashes, and only explicitly registered narrow adapters may perform a
bounded effect.  There is no shell, package, credential, file-publisher, or
generic HTTP adapter here.

All state-changing methods require a short-lived signed command and a fresh
target-local authority decision.  Adapters return their own native-owner
signed receipts, which prevents a compromised coordinator from inventing a
successful target mutation.  The local SQLite ledger is a durable projection;
signed receipts remain the portable proof.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence

from .identity import (
    AuthenticationError,
    Principal,
    SignatureEnvelope,
    Signer,
    TrustRegistry,
    canonical_bytes,
    federation_signer_ready,
    sha256_hex,
    sign_payload,
)


PLAYBOOK_SCHEMA = "hapa.red-team.response-playbook-card.v1"
PLAYBOOK_ENVELOPE_SCHEMA = "hapa.red-team.signed-response-playbook.v1"
PLAYBOOK_SIGNATURE_PURPOSE = PLAYBOOK_SCHEMA
CONTEXT_SCHEMA = "hapa.red-team.response-context.v1"
PROPOSAL_SCHEMA = "hapa.red-team.response-proposal.v1"
APPROVAL_SCHEMA = "hapa.red-team.response-approval.v1"
APPROVAL_SIGNATURE_PURPOSE = APPROVAL_SCHEMA
COMMAND_SCHEMA = "hapa.red-team.response-command.v1"
COMMAND_SIGNATURE_PURPOSE = COMMAND_SCHEMA
AUTHORITY_SCHEMA = "hapa.red-team.response-authority-decision.v1"
AUTHORITY_SIGNATURE_PURPOSE = AUTHORITY_SCHEMA
ADAPTER_REQUEST_SCHEMA = "hapa.red-team.response-adapter-request.v1"
ADAPTER_REQUEST_SIGNATURE_PURPOSE = ADAPTER_REQUEST_SCHEMA
ADAPTER_RECEIPT_SCHEMA = "hapa.red-team.response-adapter-receipt.v1"
ADAPTER_RECEIPT_SIGNATURE_PURPOSE = ADAPTER_RECEIPT_SCHEMA
RETEST_SCHEMA = "hapa.red-team.response-retest-receipt.v1"
RETEST_SIGNATURE_PURPOSE = RETEST_SCHEMA
RECEIPT_SCHEMA = "hapa.red-team.response-action-receipt.v1"
RECEIPT_SIGNATURE_PURPOSE = RECEIPT_SCHEMA

RISK_ORDER = {"low": 1, "moderate": 2, "high": 3, "critical": 4}
RISK_MINIMUM_APPROVALS = {"low": 1, "moderate": 1, "high": 2, "critical": 2}
APPROVER_ROLES = frozenset({"response_approver", "admin"})
OPERATOR_ROLES = frozenset({"response_operator", "admin"})
AUTHOR_ROLES = frozenset({"response_author", "admin"})
ADAPTER_ROLES = frozenset({"response_adapter", "admin"})
RETESTER_ROLES = frozenset({"retester", "admin"})
COORDINATOR_ROLES = frozenset({"response_coordinator", "admin"})
AUTHORITY_ROLES = frozenset({"response_authority", "admin"})

_IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,159}$")
_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.-]+)?$")
_DIGEST = re.compile(r"^[a-f0-9]{64}$")
_KEY_HANDLE = re.compile(r"^hapa-key:[a-f0-9]{32}$")
_FORBIDDEN_PARAMETER = re.compile(
    r"(?i)(?:^|[_-])(?:argv|auth(?:orization)?|cmd|command|credential|env|"
    r"executable|package|password|path|private[_-]?key|script|secret|shell|"
    r"socket|token|url)(?:$|[_-])"
)
_FORBIDDEN_ACTION = re.compile(
    r"(?i)(?:^|[._:-])(?:arbitrary|command|credential|exec|executable|file-write|"
    r"http-request|install|package|script|shell|spawn)(?:$|[._:-])"
)
_ALLOWED_EVIDENCE_CLASSIFICATIONS = frozenset(
    {"sanitized-summary", "encrypted-local", "target-owner-encrypted"}
)
_MUTATING_COMMANDS = frozenset(
    {"execute_stage", "pause", "resume", "kill", "rollback", "record_retest"}
)


class ResponsePolicyError(RuntimeError):
    """A response operation is malformed or outside the safe policy."""


class ResponseAuthorizationError(ResponsePolicyError):
    """A verified actor or current authority is insufficient."""


class ResponseReplay(ResponsePolicyError):
    """An identifier or nonce was reused with different content."""


class AdapterReceiptError(ResponsePolicyError):
    """A target adapter did not return an exact native-owner receipt."""


def _parse_time(value: object, label: str = "timestamp") -> datetime:
    if not isinstance(value, str):
        raise ResponsePolicyError(f"{label} must be a string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ResponsePolicyError(f"{label} is invalid") from exc
    if parsed.tzinfo is None:
        raise ResponsePolicyError(f"{label} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def _now(value: datetime | None = None) -> datetime:
    return (value or datetime.now(timezone.utc)).astimezone(timezone.utc)


def _identifier(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ResponsePolicyError(f"{label} must be a string")
    text = value
    if not _IDENTIFIER.fullmatch(text):
        raise ResponsePolicyError(f"{label} is not a stable identifier")
    return text


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ResponsePolicyError(f"{label} must be a string")
    text = value
    if text.startswith("sha256:"):
        text = text.split(":", 1)[1]
    if not _DIGEST.fullmatch(text):
        raise ResponsePolicyError(f"{label} must be a lowercase SHA-256 digest")
    return text


def _hash(value: Any) -> str:
    return sha256_hex(canonical_bytes(value))


def _integer(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _safe_action_identifier(value: object, label: str) -> str:
    result = _identifier(value, label)
    if _FORBIDDEN_ACTION.search(result):
        raise ResponsePolicyError(f"{label} exposes a forbidden general-purpose action")
    return result


def _exact(value: Mapping[str, Any], fields: set[str], label: str) -> None:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ResponsePolicyError(f"{label} fields do not match the contract")


def _native_signature(envelope: SignatureEnvelope) -> None:
    if (
        envelope.algorithm != "ed25519"
        or envelope.assurance != "hapa-crypto-asymmetric-native-owner"
        or not _KEY_HANDLE.fullmatch(envelope.key_id)
    ):
        raise AuthenticationError("response authority requires native-owner Ed25519 assurance")


def _native_signer_ready(signer: Signer) -> bool:
    return (
        federation_signer_ready(signer)
        and isinstance(signer.key_id, str)
        and bool(_KEY_HANDLE.fullmatch(signer.key_id))
    )


def _principal_role(principal: Principal, roles: frozenset[str], label: str) -> None:
    if not roles.intersection(principal.roles):
        raise ResponseAuthorizationError(f"{label} lacks the required role")


def _scalar_parameters(value: Mapping[str, Any], allowed: frozenset[str]) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != set(allowed):
        raise ResponsePolicyError("effect parameters do not exactly match the adapter contract")
    clean: dict[str, Any] = {}
    for key, item in value.items():
        key = _identifier(key, "parameter key")
        if _FORBIDDEN_PARAMETER.search(key):
            raise ResponsePolicyError("unsafe authority-bearing parameter names are forbidden")
        if isinstance(item, bool) or item is None:
            clean[key] = item
        elif isinstance(item, int) and not isinstance(item, bool) and abs(item) <= 1_000_000:
            clean[key] = item
        elif isinstance(item, str) and 0 < len(item) <= 240 and "://" not in item:
            clean[key] = item
        else:
            raise ResponsePolicyError("adapter parameters must be bounded non-URL scalars")
    return clean


def _validate_evidence_refs(
    value: object,
    *,
    minimum: int = 1,
    allowed_classifications: frozenset[str] | None = None,
) -> list[dict[str, str]]:
    if not isinstance(value, list) or not minimum <= len(value) <= 32:
        raise ResponsePolicyError("bounded evidence references are required")
    allowed = allowed_classifications or _ALLOWED_EVIDENCE_CLASSIFICATIONS
    if not allowed or not allowed <= _ALLOWED_EVIDENCE_CLASSIFICATIONS:
        raise ResponsePolicyError("evidence classification policy is invalid")
    results: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in value:
        _exact(
            item,
            {"manifest_id", "artifact_sha256", "classification", "owner_node_id"},
            "evidence reference",
        )
        if not isinstance(item["classification"], str):
            raise ResponsePolicyError("evidence classification must be a string")
        classification = item["classification"]
        if classification not in allowed:
            raise ResponsePolicyError("raw or shareable exploit evidence is forbidden")
        result = {
            "manifest_id": _identifier(item["manifest_id"], "evidence manifest id"),
            "artifact_sha256": _digest(item["artifact_sha256"], "evidence artifact digest"),
            "classification": classification,
            "owner_node_id": _identifier(item["owner_node_id"], "evidence owner node"),
        }
        marker = (result["manifest_id"], result["artifact_sha256"])
        if marker in seen:
            raise ResponsePolicyError("duplicate evidence references are forbidden")
        seen.add(marker)
        results.append(result)
    return results


@dataclass(frozen=True)
class SignedResponsePlaybook:
    card: dict[str, Any]
    artifact_sha256: str
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": PLAYBOOK_ENVELOPE_SCHEMA,
            "card": self.card,
            "artifact_sha256": self.artifact_sha256,
            "signature": self.signature.to_dict(),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedResponsePlaybook":
        _exact(value, {"schema", "card", "artifact_sha256", "signature"}, "playbook envelope")
        if value["schema"] != PLAYBOOK_ENVELOPE_SCHEMA or not isinstance(value["card"], dict):
            raise ResponsePolicyError("playbook envelope schema is unsupported")
        return cls(
            card=dict(value["card"]),
            artifact_sha256=_digest(value["artifact_sha256"], "playbook artifact digest"),
            signature=SignatureEnvelope.from_dict(value["signature"]),
        )


@dataclass(frozen=True)
class SignedResponseApproval:
    approval: dict[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"approval": self.approval, "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedResponseApproval":
        _exact(value, {"approval", "signature"}, "approval envelope")
        if not isinstance(value["approval"], dict):
            raise ResponsePolicyError("approval payload must be an object")
        return cls(dict(value["approval"]), SignatureEnvelope.from_dict(value["signature"]))


@dataclass(frozen=True)
class SignedResponseCommand:
    command: dict[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"command": self.command, "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedResponseCommand":
        _exact(value, {"command", "signature"}, "command envelope")
        if not isinstance(value["command"], dict):
            raise ResponsePolicyError("command payload must be an object")
        return cls(dict(value["command"]), SignatureEnvelope.from_dict(value["signature"]))


@dataclass(frozen=True)
class SignedAuthorityDecision:
    decision: dict[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"decision": self.decision, "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedAuthorityDecision":
        _exact(value, {"decision", "signature"}, "authority decision envelope")
        if not isinstance(value["decision"], dict):
            raise ResponseAuthorizationError("authority decision payload must be an object")
        return cls(dict(value["decision"]), SignatureEnvelope.from_dict(value["signature"]))


@dataclass(frozen=True)
class SignedAdapterRequest:
    request: dict[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"request": self.request, "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedAdapterRequest":
        _exact(value, {"request", "signature"}, "adapter request envelope")
        if not isinstance(value["request"], dict):
            raise ResponsePolicyError("adapter request payload must be an object")
        return cls(dict(value["request"]), SignatureEnvelope.from_dict(value["signature"]))


@dataclass(frozen=True)
class SignedAdapterReceipt:
    receipt: dict[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"receipt": self.receipt, "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedAdapterReceipt":
        _exact(value, {"receipt", "signature"}, "adapter receipt envelope")
        if not isinstance(value["receipt"], dict):
            raise AdapterReceiptError("adapter receipt payload must be an object")
        return cls(dict(value["receipt"]), SignatureEnvelope.from_dict(value["signature"]))


@dataclass(frozen=True)
class SignedRetestReceipt:
    retest: dict[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"retest": self.retest, "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedRetestReceipt":
        _exact(value, {"retest", "signature"}, "retest envelope")
        if not isinstance(value["retest"], dict):
            raise ResponsePolicyError("retest payload must be an object")
        return cls(dict(value["retest"]), SignatureEnvelope.from_dict(value["signature"]))


@dataclass(frozen=True)
class SignedResponseReceipt:
    receipt: dict[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"receipt": self.receipt, "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedResponseReceipt":
        _exact(value, {"receipt", "signature"}, "response receipt envelope")
        if not isinstance(value["receipt"], dict):
            raise ResponsePolicyError("response receipt payload must be an object")
        return cls(dict(value["receipt"]), SignatureEnvelope.from_dict(value["signature"]))


@dataclass(frozen=True)
class AdapterActionContract:
    action_id: str
    rollback_action_id: str
    allowed_parameter_keys: frozenset[str]
    resource_kind: str
    minimum_risk: str = "low"

    def __post_init__(self) -> None:
        _safe_action_identifier(self.action_id, "adapter action")
        _safe_action_identifier(self.rollback_action_id, "adapter rollback action")
        _identifier(self.resource_kind, "adapter resource kind")
        if self.minimum_risk not in RISK_ORDER:
            raise ResponsePolicyError("adapter minimum risk is invalid")
        if not self.allowed_parameter_keys or len(self.allowed_parameter_keys) > 16:
            raise ResponsePolicyError("adapter parameter contract is empty or unbounded")
        for key in self.allowed_parameter_keys:
            _identifier(key, "adapter parameter key")
            if _FORBIDDEN_PARAMETER.search(key):
                raise ResponsePolicyError("adapter exposes an unsafe parameter name")


@dataclass(frozen=True)
class AdapterContract:
    adapter_id: str
    owner_node_id: str
    actions: Mapping[str, AdapterActionContract]
    supports_canary: bool = True
    supports_rollback: bool = True
    max_effects_per_call: int = 1

    def __post_init__(self) -> None:
        _identifier(self.adapter_id, "adapter id")
        _identifier(self.owner_node_id, "adapter owner node")
        if not self.actions or len(self.actions) > 16:
            raise ResponsePolicyError("adapter action contract is empty or unbounded")
        if set(self.actions) != {item.action_id for item in self.actions.values()}:
            raise ResponsePolicyError("adapter action map keys must match action ids")
        if self.supports_canary is not True or self.supports_rollback is not True:
            raise ResponsePolicyError("state-changing response adapters require canary and rollback")
        if not _integer(self.max_effects_per_call) or self.max_effects_per_call != 1:
            raise ResponsePolicyError("response adapters must accept exactly one effect per call")


def _adapter_contract_hash(contract: AdapterContract) -> str:
    material = {
        "schema": "hapa.red-team.response-adapter-contract.v1",
        "adapter_id": contract.adapter_id,
        "owner_node_id": contract.owner_node_id,
        "supports_canary": contract.supports_canary,
        "supports_rollback": contract.supports_rollback,
        "max_effects_per_call": contract.max_effects_per_call,
        "actions": [
            {
                "action_id": action.action_id,
                "rollback_action_id": action.rollback_action_id,
                "allowed_parameter_keys": sorted(action.allowed_parameter_keys),
                "resource_kind": action.resource_kind,
                "minimum_risk": action.minimum_risk,
            }
            for action in sorted(
                contract.actions.values(), key=lambda item: item.action_id
            )
        ],
    }
    return _hash(material)


class ResponseAdapter(Protocol):
    @property
    def contract(self) -> AdapterContract: ...

    def apply(self, request: SignedAdapterRequest) -> SignedAdapterReceipt: ...

    def rollback(self, request: SignedAdapterRequest) -> SignedAdapterReceipt: ...


@dataclass(frozen=True)
class AuthorityDecision:
    decision_id: str
    authority_principal_id: str
    allowed: bool
    proposal_id: str
    proposal_hash: str
    target_id: str
    scope_grant_id: str
    scope_authority_hash: str
    policy_decision_id: str
    policy_decision_hash: str
    precondition_snapshot_hash: str
    permitted_effects_hash: str
    operation: str
    issued_at: str
    expires_at: str
    nonce: str
    prevention_active: bool = False
    maintenance_allowed: bool = True
    remaining_effects: int = 0
    remaining_duration_ms: int = 0
    reason_code: str = "allowed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": AUTHORITY_SCHEMA,
            "decision_id": self.decision_id,
            "authority_principal_id": self.authority_principal_id,
            "allowed": self.allowed,
            "proposal_id": self.proposal_id,
            "proposal_hash": self.proposal_hash,
            "target_id": self.target_id,
            "scope_grant_id": self.scope_grant_id,
            "scope_authority_hash": self.scope_authority_hash,
            "policy_decision_id": self.policy_decision_id,
            "policy_decision_hash": self.policy_decision_hash,
            "precondition_snapshot_hash": self.precondition_snapshot_hash,
            "permitted_effects_hash": self.permitted_effects_hash,
            "operation": self.operation,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
            "prevention_active": self.prevention_active,
            "maintenance_allowed": self.maintenance_allowed,
            "remaining_effects": self.remaining_effects,
            "remaining_duration_ms": self.remaining_duration_ms,
            "reason_code": self.reason_code,
        }


def build_authority_decision(
    proposal: Mapping[str, Any],
    *,
    authority_principal_id: str,
    operation: str,
    allowed: bool,
    remaining_effects: int,
    remaining_duration_ms: int,
    signer: Signer,
    nonce: str,
    reason_code: str = "allowed",
    prevention_active: bool = False,
    maintenance_allowed: bool = True,
    ttl_seconds: int = 60,
    now: datetime | None = None,
) -> SignedAuthorityDecision:
    if operation not in {"apply", "rollback"}:
        raise ResponsePolicyError("authority decision operation is unsupported")
    if not _native_signer_ready(signer):
        raise AuthenticationError("target authority decisions require native-owner signing")
    if not 10 <= ttl_seconds <= 120:
        raise ResponsePolicyError("target authority decision lifetime is outside policy")
    if not all(
        isinstance(item, bool)
        for item in (allowed, prevention_active, maintenance_allowed)
    ):
        raise ResponsePolicyError("target authority decision flags must be booleans")
    if not _integer(remaining_effects) or remaining_effects < 0:
        raise ResponsePolicyError("target authority remaining effect budget is invalid")
    if not _integer(remaining_duration_ms) or remaining_duration_ms < 0:
        raise ResponsePolicyError("target authority remaining time budget is invalid")
    now = _now(now)
    decision = AuthorityDecision(
        decision_id=f"response-authority-{_hash([proposal['proposal_id'], operation, nonce])[:32]}",
        authority_principal_id=_identifier(authority_principal_id, "authority principal"),
        allowed=allowed,
        proposal_id=_identifier(proposal["proposal_id"], "authority proposal id"),
        proposal_hash=_digest(proposal["proposal_hash"], "authority proposal hash"),
        target_id=_identifier(proposal["target_id"], "target id"),
        scope_grant_id=_identifier(proposal["scope_grant_id"], "scope grant id"),
        scope_authority_hash=_digest(proposal["scope_authority_hash"], "scope authority hash"),
        policy_decision_id=_identifier(proposal["policy_decision_id"], "policy decision id"),
        policy_decision_hash=_digest(proposal["policy_decision_hash"], "policy decision hash"),
        precondition_snapshot_hash=_digest(proposal["precondition_snapshot_hash"], "precondition snapshot hash"),
        permitted_effects_hash=_digest(proposal["effects_hash"], "permitted effects hash"),
        operation=operation,
        issued_at=_iso(now),
        expires_at=_iso(now + timedelta(seconds=ttl_seconds)),
        nonce=_identifier(nonce, "authority nonce"),
        prevention_active=prevention_active,
        maintenance_allowed=maintenance_allowed,
        remaining_effects=remaining_effects,
        remaining_duration_ms=remaining_duration_ms,
        reason_code=_identifier(reason_code, "authority reason code"),
    ).to_dict()
    return SignedAuthorityDecision(
        decision,
        sign_payload(decision, purpose=AUTHORITY_SIGNATURE_PURPOSE, signer=signer, signed_at=_iso(now)),
    )


def validate_playbook_card(card: Mapping[str, Any], *, now: datetime | None = None) -> None:
    fields = {
        "schema", "playbook_id", "version", "title", "purpose",
        "author_principal_id", "risk_tier", "preconditions", "allowed_effects",
        "budgets", "rollback", "evidence_policy", "approver_rule", "rollout",
        "created_at", "expires_at",
    }
    _exact(card, fields, "response playbook Card")
    if card["schema"] != PLAYBOOK_SCHEMA:
        raise ResponsePolicyError("response playbook schema is unsupported")
    _identifier(card["playbook_id"], "playbook id")
    _identifier(card["author_principal_id"], "playbook author principal")
    if not _VERSION.fullmatch(str(card["version"])):
        raise ResponsePolicyError("playbook version must be semantic")
    for label in ("title", "purpose"):
        if not isinstance(card[label], str) or not 4 <= len(card[label]) <= 240:
            raise ResponsePolicyError(f"playbook {label} is invalid")
    risk = str(card["risk_tier"])
    if risk not in RISK_ORDER:
        raise ResponsePolicyError("playbook risk tier is invalid")
    created = _parse_time(card["created_at"], "playbook created_at")
    expires = _parse_time(card["expires_at"], "playbook expires_at")
    if not created < expires or (expires - created) > timedelta(days=366):
        raise ResponsePolicyError("playbook validity window is invalid")
    if now is not None and not created <= _now(now) < expires:
        raise ResponsePolicyError("playbook is not currently active")

    preconditions = card["preconditions"]
    if not isinstance(preconditions, list) or not 1 <= len(preconditions) <= 16:
        raise ResponsePolicyError("playbook preconditions are empty or unbounded")
    for item in preconditions:
        _exact(item, {"precondition_id", "kind", "source_kind"}, "playbook precondition")
        _identifier(item["precondition_id"], "precondition id")
        if item["kind"] not in {"finding_verified", "scope_current", "policy_allows", "state_matches"}:
            raise ResponsePolicyError("playbook precondition kind is unsupported")
        if item["source_kind"] not in {"case", "finding", "scope", "policy", "target-state"}:
            raise ResponsePolicyError("playbook precondition source is unsupported")

    effects = card["allowed_effects"]
    if not isinstance(effects, list) or not 1 <= len(effects) <= 8:
        raise ResponsePolicyError("playbook effects are empty or unbounded")
    effect_ids: set[str] = set()
    for effect in effects:
        _exact(
            effect,
            {"effect_id", "adapter_id", "action_id", "rollback_action_id", "resource_kind", "parameter_keys"},
            "allowed effect",
        )
        effect_id = _identifier(effect["effect_id"], "effect id")
        if effect_id in effect_ids:
            raise ResponsePolicyError("effect ids must be unique")
        effect_ids.add(effect_id)
        _identifier(effect["adapter_id"], "effect adapter_id")
        _safe_action_identifier(effect["action_id"], "effect action_id")
        _safe_action_identifier(effect["rollback_action_id"], "effect rollback_action_id")
        _identifier(effect["resource_kind"], "effect resource_kind")
        keys = effect["parameter_keys"]
        if not isinstance(keys, list) or not 1 <= len(keys) <= 16 or len(set(keys)) != len(keys):
            raise ResponsePolicyError("effect parameter keys are empty, duplicate, or unbounded")
        for key in keys:
            _identifier(key, "effect parameter key")
            if _FORBIDDEN_PARAMETER.search(key):
                raise ResponsePolicyError("effect exposes an unsafe authority-bearing parameter")

    budgets = card["budgets"]
    _exact(budgets, {"max_targets", "max_effects", "max_duration_ms", "max_concurrency", "max_cost_minor"}, "response budget")
    if not _integer(budgets["max_targets"]) or not 1 <= budgets["max_targets"] <= 32:
        raise ResponsePolicyError("response target budget is invalid")
    if not _integer(budgets["max_effects"]) or not 1 <= budgets["max_effects"] <= 64:
        raise ResponsePolicyError("response effect budget is invalid")
    if not _integer(budgets["max_duration_ms"]) or not 100 <= budgets["max_duration_ms"] <= 300_000:
        raise ResponsePolicyError("response time budget is invalid")
    if (
        not _integer(budgets["max_concurrency"])
        or not _integer(budgets["max_cost_minor"])
        or budgets["max_concurrency"] != 1
        or budgets["max_cost_minor"] != 0
    ):
        raise ResponsePolicyError("response execution must be serial and zero-cost")

    rollback = card["rollback"]
    _exact(rollback, {"required", "strategy", "deadline_seconds"}, "rollback policy")
    if rollback["required"] is not True or rollback["strategy"] != "reverse-order":
        raise ResponsePolicyError("state-changing playbooks require reverse-order rollback")
    if not _integer(rollback["deadline_seconds"]) or not 60 <= rollback["deadline_seconds"] <= 86400:
        raise ResponsePolicyError("rollback deadline is outside policy")

    evidence = card["evidence_policy"]
    _exact(evidence, {"required", "raw_evidence", "minimum_refs", "allowed_classifications"}, "evidence policy")
    if evidence["required"] is not True or evidence["raw_evidence"] is not False:
        raise ResponsePolicyError("response evidence must be reference-only")
    if not _integer(evidence["minimum_refs"]) or not 1 <= evidence["minimum_refs"] <= 8:
        raise ResponsePolicyError("evidence minimum is invalid")
    classes = evidence["allowed_classifications"]
    if (
        not isinstance(classes, list)
        or not classes
        or len(set(classes)) != len(classes)
        or not set(classes) <= _ALLOWED_EVIDENCE_CLASSIFICATIONS
    ):
        raise ResponsePolicyError("evidence classifications are unsafe")

    approval = card["approver_rule"]
    _exact(
        approval,
        {"minimum_approvals", "required_roles", "distinct_principals", "executor_must_be_distinct", "approval_ttl_seconds"},
        "approver rule",
    )
    if not _integer(approval["minimum_approvals"]) or approval["minimum_approvals"] < RISK_MINIMUM_APPROVALS[risk]:
        raise ResponsePolicyError("approver rule weakens the risk-tier minimum")
    if approval["minimum_approvals"] > 4:
        raise ResponsePolicyError("approver rule is unbounded")
    if approval["distinct_principals"] is not True or approval["executor_must_be_distinct"] is not True:
        raise ResponsePolicyError("response duties must remain separated")
    roles = approval["required_roles"]
    if not isinstance(roles, list) or not roles or not set(roles) <= APPROVER_ROLES:
        raise ResponsePolicyError("approver roles are invalid")
    if not _integer(approval["approval_ttl_seconds"]) or not 60 <= approval["approval_ttl_seconds"] <= 3600:
        raise ResponsePolicyError("approval TTL is outside policy")

    rollout = card["rollout"]
    _exact(
        rollout,
        {"canary_required", "max_stage_targets", "manual_stage_advance", "post_action_retest_required"},
        "rollout policy",
    )
    if rollout["canary_required"] is not True or rollout["manual_stage_advance"] is not True or rollout["post_action_retest_required"] is not True:
        raise ResponsePolicyError("response rollout must require canary, manual advance, and retest")
    if not _integer(rollout["max_stage_targets"]) or not 1 <= rollout["max_stage_targets"] <= 8:
        raise ResponsePolicyError("rollout stage size is invalid")


def sign_response_playbook(
    card: Mapping[str, Any], *, signer: Signer, now: datetime | None = None
) -> SignedResponsePlaybook:
    signing_time = _now(now)
    validate_playbook_card(card, now=signing_time)
    if not _native_signer_ready(signer):
        raise AuthenticationError("playbook Cards require a native-owner signer")
    normalized = json.loads(canonical_bytes(dict(card)).decode("utf-8"))
    artifact_sha256 = _hash(normalized)
    signed_payload = {"card": normalized, "artifact_sha256": artifact_sha256}
    return SignedResponsePlaybook(
        normalized,
        artifact_sha256,
        sign_payload(
            signed_payload,
            purpose=PLAYBOOK_SIGNATURE_PURPOSE,
            signer=signer,
            signed_at=_iso(signing_time),
        ),
    )


def verify_signed_response_playbook(
    value: SignedResponsePlaybook | Mapping[str, Any],
    *,
    registry: TrustRegistry,
    now: datetime | None = None,
) -> tuple[SignedResponsePlaybook, Principal]:
    signed = value if isinstance(value, SignedResponsePlaybook) else SignedResponsePlaybook.from_dict(value)
    validate_playbook_card(signed.card, now=now)
    if signed.artifact_sha256 != _hash(signed.card):
        raise AuthenticationError("playbook artifact digest does not match")
    _native_signature(signed.signature)
    principal = registry.verify_payload(
        {"card": signed.card, "artifact_sha256": signed.artifact_sha256},
        signed.signature,
        purpose=PLAYBOOK_SIGNATURE_PURPOSE,
        now=_now(now),
    )
    if principal.principal_id != signed.card["author_principal_id"]:
        raise AuthenticationError("playbook author does not match its signature")
    _principal_role(principal, AUTHOR_ROLES, "playbook author")
    return signed, principal


def _validate_context(context: Mapping[str, Any], card: Mapping[str, Any]) -> dict[str, Any]:
    fields = {
        "schema", "case_id", "finding_id", "target_id", "scope_grant_id",
        "scope_authority_hash", "policy_decision_id", "policy_decision_hash",
        "precondition_snapshot_hash", "evidence_refs", "effects", "stages", "expires_at",
    }
    _exact(context, fields, "response context")
    if context["schema"] != CONTEXT_SCHEMA:
        raise ResponsePolicyError("response context schema is unsupported")
    normalized: dict[str, Any] = {
        "schema": CONTEXT_SCHEMA,
        "case_id": _identifier(context["case_id"], "case id"),
        "finding_id": _identifier(context["finding_id"], "finding id"),
        "target_id": _identifier(context["target_id"], "target id"),
        "scope_grant_id": _identifier(context["scope_grant_id"], "scope grant id"),
        "scope_authority_hash": _digest(context["scope_authority_hash"], "scope authority hash"),
        "policy_decision_id": _identifier(context["policy_decision_id"], "policy decision id"),
        "policy_decision_hash": _digest(context["policy_decision_hash"], "policy decision hash"),
        "precondition_snapshot_hash": _digest(context["precondition_snapshot_hash"], "precondition snapshot hash"),
        "evidence_refs": _validate_evidence_refs(
            context["evidence_refs"],
            minimum=int(card["evidence_policy"]["minimum_refs"]),
            allowed_classifications=frozenset(
                card["evidence_policy"]["allowed_classifications"]
            ),
        ),
        "expires_at": _iso(_parse_time(context["expires_at"], "response context expiry")),
    }
    allowed = {item["effect_id"]: item for item in card["allowed_effects"]}
    effects = context["effects"]
    if not isinstance(effects, list) or not 1 <= len(effects) <= int(card["budgets"]["max_effects"]):
        raise ResponsePolicyError("response effect instances are empty or exceed budget")
    instances: list[dict[str, Any]] = []
    instance_ids: set[str] = set()
    resources: set[str] = set()
    for item in effects:
        _exact(item, {"effect_instance_id", "effect_id", "resource_id", "parameters"}, "effect instance")
        instance_id = _identifier(item["effect_instance_id"], "effect instance id")
        if instance_id in instance_ids:
            raise ResponsePolicyError("effect instance ids must be unique")
        instance_ids.add(instance_id)
        effect_id = _identifier(item["effect_id"], "effect id")
        definition = allowed.get(effect_id)
        if definition is None:
            raise ResponsePolicyError("effect instance is not declared by the signed Card")
        resource = _identifier(item["resource_id"], "effect resource")
        resources.add(resource)
        parameters = _scalar_parameters(
            item["parameters"], frozenset(str(key) for key in definition["parameter_keys"])
        )
        instances.append(
            {
                "effect_instance_id": instance_id,
                "effect_id": effect_id,
                "resource_id": resource,
                "parameters": parameters,
            }
        )
    if len(resources) > int(card["budgets"]["max_targets"]):
        raise ResponsePolicyError("response target budget is exceeded")
    normalized["effects"] = instances

    stages = context["stages"]
    if not isinstance(stages, list) or not stages:
        raise ResponsePolicyError("an explicit canary/stage plan is required")
    observed: list[str] = []
    normalized_stages: list[dict[str, Any]] = []
    max_stage = int(card["rollout"]["max_stage_targets"])
    for index, stage in enumerate(stages):
        _exact(stage, {"stage_index", "kind", "effect_instance_ids"}, "rollout stage")
        if not _integer(stage["stage_index"]) or stage["stage_index"] != index:
            raise ResponsePolicyError("rollout stages must be contiguous and ordered")
        expected_kind = "canary" if index == 0 else "stage"
        if stage["kind"] != expected_kind:
            raise ResponsePolicyError("the first rollout stage must be the canary")
        ids = stage["effect_instance_ids"]
        if not isinstance(ids, list) or not ids or len(ids) > max_stage:
            raise ResponsePolicyError("rollout stage is empty or exceeds its target bound")
        if index == 0 and len(ids) != 1:
            raise ResponsePolicyError("the canary stage must contain exactly one effect")
        if len(set(ids)) != len(ids) or not set(ids) <= instance_ids:
            raise ResponsePolicyError("rollout stage contains duplicate or unknown effects")
        observed.extend(ids)
        normalized_stages.append(
            {"stage_index": index, "kind": expected_kind, "effect_instance_ids": list(ids)}
        )
    if len(observed) != len(instance_ids) or set(observed) != instance_ids:
        raise ResponsePolicyError("every exact effect must appear in one rollout stage")
    normalized["stages"] = normalized_stages
    return normalized


def build_response_approval(
    proposal: Mapping[str, Any],
    *,
    approver_principal_id: str,
    decision: str,
    signer: Signer,
    nonce: str,
    ttl_seconds: int = 600,
    now: datetime | None = None,
) -> SignedResponseApproval:
    if decision not in {"approve", "deny"}:
        raise ResponsePolicyError("approval decision is unsupported")
    if not _native_signer_ready(signer):
        raise AuthenticationError("response approvals require native-owner signing")
    if not 60 <= ttl_seconds <= 3600:
        raise ResponsePolicyError("approval lifetime is outside policy")
    now = _now(now)
    proposal_id = _identifier(proposal["proposal_id"], "proposal id")
    proposal_hash = _digest(proposal["proposal_hash"], "proposal hash")
    approval = {
        "schema": APPROVAL_SCHEMA,
        "approval_id": f"response-approval-{_hash([proposal_id, approver_principal_id, nonce])[:32]}",
        "proposal_id": proposal_id,
        "proposal_hash": proposal_hash,
        "playbook_artifact_sha256": _digest(proposal["playbook_artifact_sha256"], "playbook digest"),
        "scope_authority_hash": _digest(proposal["scope_authority_hash"], "scope authority hash"),
        "risk_tier": str(proposal["risk_tier"]),
        "approver_principal_id": _identifier(approver_principal_id, "approver principal"),
        "decision": decision,
        "issued_at": _iso(now),
        "expires_at": _iso(now + timedelta(seconds=ttl_seconds)),
        "nonce": _identifier(nonce, "approval nonce"),
    }
    return SignedResponseApproval(
        approval,
        sign_payload(approval, purpose=APPROVAL_SIGNATURE_PURPOSE, signer=signer, signed_at=_iso(now)),
    )


def build_response_command(
    proposal: Mapping[str, Any],
    *,
    action: str,
    actor_principal_id: str,
    expected_state: str,
    signer: Signer,
    nonce: str,
    stage_index: int | None = None,
    detail_sha256: str | None = None,
    ttl_seconds: int = 120,
    now: datetime | None = None,
) -> SignedResponseCommand:
    if action not in _MUTATING_COMMANDS:
        raise ResponsePolicyError("response command action is unsupported")
    if not _native_signer_ready(signer):
        raise AuthenticationError("response commands require native-owner signing")
    if not 10 <= ttl_seconds <= 300:
        raise ResponsePolicyError("response command lifetime is outside policy")
    now = _now(now)
    command = {
        "schema": COMMAND_SCHEMA,
        "command_id": f"response-command-{_hash([proposal['proposal_id'], action, nonce])[:32]}",
        "proposal_id": _identifier(proposal["proposal_id"], "proposal id"),
        "proposal_hash": _digest(proposal["proposal_hash"], "proposal hash"),
        "scope_authority_hash": _digest(proposal["scope_authority_hash"], "scope authority hash"),
        "action": action,
        "actor_principal_id": _identifier(actor_principal_id, "command actor principal"),
        "expected_state": _identifier(expected_state, "expected response state"),
        "stage_index": stage_index,
        "detail_sha256": _digest(detail_sha256, "command detail hash") if detail_sha256 else None,
        "issued_at": _iso(now),
        "expires_at": _iso(now + timedelta(seconds=ttl_seconds)),
        "nonce": _identifier(nonce, "command nonce"),
    }
    return SignedResponseCommand(
        command,
        sign_payload(command, purpose=COMMAND_SIGNATURE_PURPOSE, signer=signer, signed_at=_iso(now)),
    )


def build_adapter_receipt(
    request: Mapping[str, Any],
    *,
    adapter_principal_id: str,
    status: str,
    state_changed: bool,
    state_before_sha256: str,
    state_after_sha256: str,
    rollback_reference: str | None,
    evidence_refs: Sequence[Mapping[str, Any]],
    signer: Signer,
    now: datetime | None = None,
) -> SignedAdapterReceipt:
    if status not in {"succeeded", "failed"}:
        raise AdapterReceiptError("adapter receipt status is unsupported")
    if not isinstance(state_changed, bool):
        raise AdapterReceiptError("adapter state_changed must be a boolean")
    if not _native_signer_ready(signer):
        raise AuthenticationError("adapter receipts require native-owner signing")
    now = _now(now)
    receipt = {
        "schema": ADAPTER_RECEIPT_SCHEMA,
        "adapter_receipt_id": f"adapter-receipt-{_hash([request['request_id'], status, state_after_sha256])[:32]}",
        "adapter_principal_id": _identifier(adapter_principal_id, "adapter principal"),
        "adapter_id": _identifier(request["adapter_id"], "adapter id"),
        "action_id": _identifier(request["action_id"], "adapter action"),
        "operation": str(request["operation"]),
        "request_sha256": _hash(request),
        "proposal_id": _identifier(request["proposal_id"], "proposal id"),
        "proposal_hash": _digest(request["proposal_hash"], "proposal hash"),
        "effect_instance_id": _identifier(request["effect_instance_id"], "effect instance id"),
        "resource_id": _identifier(request["resource_id"], "resource id"),
        "authority_decision_hash": _digest(request["authority_decision_hash"], "authority decision hash"),
        "status": status,
        "state_changed": state_changed,
        "state_before_sha256": _digest(state_before_sha256, "before-state digest"),
        "state_after_sha256": _digest(state_after_sha256, "after-state digest"),
        "rollback_reference": _digest(rollback_reference, "rollback reference") if rollback_reference else None,
        "evidence_refs": _validate_evidence_refs(list(evidence_refs)),
        "occurred_at": _iso(now),
    }
    if state_changed and receipt["rollback_reference"] is None:
        raise AdapterReceiptError("a changed state requires an opaque rollback reference")
    if state_changed == (
        receipt["state_before_sha256"] == receipt["state_after_sha256"]
    ):
        raise AdapterReceiptError(
            "adapter state_changed does not match the before/after state digests"
        )
    return SignedAdapterReceipt(
        receipt,
        sign_payload(receipt, purpose=ADAPTER_RECEIPT_SIGNATURE_PURPOSE, signer=signer, signed_at=_iso(now)),
    )


def build_retest_receipt(
    proposal: Mapping[str, Any],
    *,
    retester_principal_id: str,
    passed: bool,
    before_state_sha256: str,
    after_state_sha256: str,
    evidence_refs: Sequence[Mapping[str, Any]],
    signer: Signer,
    nonce: str,
    now: datetime | None = None,
) -> SignedRetestReceipt:
    if not _native_signer_ready(signer):
        raise AuthenticationError("retest receipts require native-owner signing")
    if not isinstance(passed, bool):
        raise ResponsePolicyError("retest passed must be a boolean")
    now = _now(now)
    retest = {
        "schema": RETEST_SCHEMA,
        "retest_id": f"response-retest-{_hash([proposal['proposal_id'], retester_principal_id, nonce])[:32]}",
        "proposal_id": _identifier(proposal["proposal_id"], "proposal id"),
        "proposal_hash": _digest(proposal["proposal_hash"], "proposal hash"),
        "retester_principal_id": _identifier(retester_principal_id, "retester principal"),
        "passed": passed,
        "before_state_sha256": _digest(before_state_sha256, "retest before-state digest"),
        "after_state_sha256": _digest(after_state_sha256, "retest after-state digest"),
        "evidence_refs": _validate_evidence_refs(list(evidence_refs)),
        "occurred_at": _iso(now),
        "nonce": _identifier(nonce, "retest nonce"),
    }
    return SignedRetestReceipt(
        retest,
        sign_payload(retest, purpose=RETEST_SIGNATURE_PURPOSE, signer=signer, signed_at=_iso(now)),
    )


def verify_response_receipt(
    value: SignedResponseReceipt | Mapping[str, Any],
    *,
    registry: TrustRegistry,
    now: datetime | None = None,
    max_age_seconds: int | None = None,
) -> tuple[SignedResponseReceipt, Principal]:
    """Verify a portable response timeline receipt and its workload owner."""

    signed = value if isinstance(value, SignedResponseReceipt) else SignedResponseReceipt.from_dict(value)
    receipt = signed.receipt
    fields = {
        "schema", "receipt_id", "proposal_id", "proposal_hash",
        "playbook_artifact_sha256", "case_id", "finding_id", "target_id",
        "scope_grant_id", "scope_authority_hash", "action", "result",
        "actor_principal_id", "coordinator_principal_id", "command_hash",
        "authority_decision_hash", "adapter_receipt_hashes", "evidence_refs",
        "previous_receipt_hash", "detail", "occurred_at",
    }
    _exact(receipt, fields, "response action receipt")
    if receipt["schema"] != RECEIPT_SCHEMA:
        raise ResponsePolicyError("response receipt schema is unsupported")
    for key in (
        "receipt_id", "proposal_id", "case_id", "finding_id", "target_id",
        "scope_grant_id", "action", "result", "actor_principal_id",
        "coordinator_principal_id",
    ):
        _identifier(receipt[key], f"response receipt {key}")
    for key in ("proposal_hash", "playbook_artifact_sha256", "scope_authority_hash"):
        _digest(receipt[key], f"response receipt {key}")
    for key in ("command_hash", "authority_decision_hash", "previous_receipt_hash"):
        if receipt[key] is not None:
            _digest(receipt[key], f"response receipt {key}")
    hashes = receipt["adapter_receipt_hashes"]
    if not isinstance(hashes, list) or len(hashes) > 64:
        raise ResponsePolicyError("response receipt adapter hashes are invalid")
    for item in hashes:
        _digest(item, "adapter receipt hash")
    _validate_evidence_refs(receipt["evidence_refs"])
    if not isinstance(receipt["detail"], dict) or len(receipt["detail"]) > 32:
        raise ResponsePolicyError("response receipt detail is invalid")
    _parse_time(receipt["occurred_at"], "response receipt time")
    _native_signature(signed.signature)
    principal = registry.verify_payload(
        receipt,
        signed.signature,
        purpose=RECEIPT_SIGNATURE_PURPOSE,
        max_age_seconds=max_age_seconds,
        now=_now(now),
    )
    if principal.principal_id != receipt["coordinator_principal_id"]:
        raise AuthenticationError("response receipt coordinator does not match its signature")
    _principal_role(principal, COORDINATOR_ROLES, "response receipt coordinator")
    if principal.kind not in {"node", "service"}:
        raise ResponseAuthorizationError("response receipt owner must be a workload identity")
    return signed, principal


class ResponseLedger:
    """Small durable ledger for immutable proposals, commands, and receipts."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.RLock()
        with self._connect() as connection:
            connection.executescript(
                """
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS response_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    proposal_hash TEXT NOT NULL UNIQUE,
                    proposal_json TEXT NOT NULL,
                    playbook_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    resume_state TEXT,
                    current_stage INTEGER NOT NULL DEFAULT 0,
                    last_receipt_hash TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS response_approvals (
                    approval_id TEXT PRIMARY KEY,
                    proposal_id TEXT NOT NULL,
                    approval_hash TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    envelope_json TEXT NOT NULL,
                    UNIQUE(proposal_id, approval_hash)
                );
                CREATE TABLE IF NOT EXISTS response_commands (
                    command_id TEXT PRIMARY KEY,
                    proposal_id TEXT NOT NULL,
                    command_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    result_receipt_id TEXT,
                    envelope_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS response_effects (
                    proposal_id TEXT NOT NULL,
                    effect_instance_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    apply_order INTEGER,
                    apply_receipt_json TEXT,
                    rollback_receipt_json TEXT,
                    PRIMARY KEY(proposal_id, effect_instance_id)
                );
                CREATE TABLE IF NOT EXISTS response_authorities (
                    decision_id TEXT PRIMARY KEY,
                    nonce TEXT NOT NULL UNIQUE,
                    decision_hash TEXT NOT NULL UNIQUE,
                    command_id TEXT NOT NULL UNIQUE,
                    proposal_id TEXT NOT NULL,
                    operation TEXT NOT NULL CHECK(operation IN ('apply','rollback')),
                    envelope_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS response_retests (
                    retest_id TEXT PRIMARY KEY,
                    proposal_id TEXT NOT NULL,
                    command_id TEXT NOT NULL UNIQUE,
                    retest_hash TEXT NOT NULL UNIQUE,
                    envelope_json TEXT NOT NULL,
                    occurred_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS response_receipts (
                    receipt_id TEXT PRIMARY KEY,
                    proposal_id TEXT NOT NULL,
                    receipt_hash TEXT NOT NULL UNIQUE,
                    action TEXT NOT NULL,
                    envelope_json TEXT NOT NULL,
                    occurred_at TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS response_proposals_immutable
                    BEFORE UPDATE OF proposal_hash, proposal_json, playbook_json ON response_proposals
                    BEGIN SELECT RAISE(ABORT, 'response proposal content is immutable'); END;
                CREATE TRIGGER IF NOT EXISTS response_approvals_no_update
                    BEFORE UPDATE ON response_approvals
                    BEGIN SELECT RAISE(ABORT, 'response approvals are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS response_approvals_no_delete
                    BEFORE DELETE ON response_approvals
                    BEGIN SELECT RAISE(ABORT, 'response approvals are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS response_receipts_no_update
                    BEFORE UPDATE ON response_receipts
                    BEGIN SELECT RAISE(ABORT, 'response receipts are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS response_receipts_no_delete
                    BEFORE DELETE ON response_receipts
                    BEGIN SELECT RAISE(ABORT, 'response receipts are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS response_authorities_no_update
                    BEFORE UPDATE ON response_authorities
                    BEGIN SELECT RAISE(ABORT, 'response authorities are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS response_authorities_no_delete
                    BEFORE DELETE ON response_authorities
                    BEGIN SELECT RAISE(ABORT, 'response authorities are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS response_retests_no_update
                    BEFORE UPDATE ON response_retests
                    BEGIN SELECT RAISE(ABORT, 'response retests are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS response_retests_no_delete
                    BEFORE DELETE ON response_retests
                    BEGIN SELECT RAISE(ABORT, 'response retests are append-only'); END;
                """
            )
            effect_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(response_effects)")
            }
            if "apply_order" not in effect_columns:
                connection.execute(
                    "ALTER TABLE response_effects ADD COLUMN apply_order INTEGER"
                )
            connection.execute(
                """CREATE UNIQUE INDEX IF NOT EXISTS response_effect_apply_order_unique
                   ON response_effects(proposal_id, apply_order)
                   WHERE apply_order IS NOT NULL"""
            )
            connection.execute(
                """CREATE UNIQUE INDEX IF NOT EXISTS response_one_pending_command
                   ON response_commands(proposal_id)
                   WHERE status = 'pending'"""
            )
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def put_proposal(self, proposal: Mapping[str, Any], playbook: Mapping[str, Any]) -> dict[str, Any]:
        encoded = canonical_bytes(proposal).decode("utf-8")
        playbook_encoded = canonical_bytes(playbook).decode("utf-8")
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT proposal_hash, proposal_json FROM response_proposals WHERE proposal_id = ?",
                (proposal["proposal_id"],),
            ).fetchone()
            if row is not None:
                if row["proposal_hash"] != proposal["proposal_hash"] or row["proposal_json"] != encoded:
                    raise ResponseReplay("proposal id was reused with different content")
                return self.get_proposal(str(proposal["proposal_id"]))
            connection.execute(
                """INSERT INTO response_proposals(
                       proposal_id, proposal_hash, proposal_json, playbook_json,
                       state, current_stage, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, 'awaiting_approval', 0, ?, ?)""",
                (
                    proposal["proposal_id"], proposal["proposal_hash"], encoded,
                    playbook_encoded, proposal["created_at"], proposal["created_at"],
                ),
            )
            for effect in proposal["effects"]:
                connection.execute(
                    "INSERT INTO response_effects(proposal_id, effect_instance_id, state) VALUES (?, ?, 'pending')",
                    (proposal["proposal_id"], effect["effect_instance_id"]),
                )
        return self.get_proposal(str(proposal["proposal_id"]))

    def get_proposal(self, proposal_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM response_proposals WHERE proposal_id = ?", (proposal_id,)
            ).fetchone()
            if row is None:
                raise KeyError(proposal_id)
            effects = connection.execute(
                "SELECT * FROM response_effects WHERE proposal_id = ? ORDER BY effect_instance_id",
                (proposal_id,),
            ).fetchall()
        result = json.loads(row["proposal_json"])
        result.update(
            {
                "state": row["state"],
                "resume_state": row["resume_state"],
                "current_stage": int(row["current_stage"]),
                "last_receipt_hash": row["last_receipt_hash"],
                "effects_state": [dict(item) for item in effects],
            }
        )
        return result

    def playbook_envelope(self, proposal_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT playbook_json FROM response_proposals WHERE proposal_id = ?", (proposal_id,)
            ).fetchone()
        if row is None:
            raise KeyError(proposal_id)
        return json.loads(row["playbook_json"])

    def set_state(
        self, proposal_id: str, state: str, *, current_stage: int | None = None,
        resume_state: str | None = None, last_receipt_hash: str | None = None,
        now: datetime | None = None,
    ) -> None:
        updates = ["state = ?", "resume_state = ?", "updated_at = ?"]
        values: list[Any] = [state, resume_state, _iso(_now(now))]
        if current_stage is not None:
            updates.append("current_stage = ?")
            values.append(int(current_stage))
        if last_receipt_hash is not None:
            updates.append("last_receipt_hash = ?")
            values.append(last_receipt_hash)
        values.append(proposal_id)
        with self._lock, self._connect() as connection:
            connection.execute(
                f"UPDATE response_proposals SET {', '.join(updates)} WHERE proposal_id = ?", values
            )

    def put_approval(self, signed: SignedResponseApproval) -> None:
        approval = signed.approval
        envelope = canonical_bytes(signed.to_dict()).decode("utf-8")
        digest = _hash(signed.to_dict())
        with self._lock, self._connect() as connection:
            existing = connection.execute(
                "SELECT approval_hash FROM response_approvals WHERE approval_id = ?",
                (approval["approval_id"],),
            ).fetchone()
            if existing is not None:
                if existing["approval_hash"] != digest:
                    raise ResponseReplay("approval id was reused with different content")
                return
            decisions = connection.execute(
                "SELECT DISTINCT decision FROM response_approvals WHERE proposal_id = ? AND principal_id = ?",
                (approval["proposal_id"], approval["approver_principal_id"]),
            ).fetchall()
            if decisions and any(row["decision"] != approval["decision"] for row in decisions):
                raise ResponseReplay("an approver cannot reverse an immutable decision on one proposal")
            connection.execute(
                """INSERT INTO response_approvals(
                       approval_id, proposal_id, approval_hash, principal_id,
                       decision, expires_at, envelope_json
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    approval["approval_id"], approval["proposal_id"], digest,
                    approval["approver_principal_id"], approval["decision"],
                    approval["expires_at"], envelope,
                ),
            )

    def approvals(self, proposal_id: str) -> list[SignedResponseApproval]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT envelope_json FROM response_approvals WHERE proposal_id = ? ORDER BY approval_id",
                (proposal_id,),
            ).fetchall()
        return [SignedResponseApproval.from_dict(json.loads(row["envelope_json"])) for row in rows]

    def begin_command(self, signed: SignedResponseCommand) -> tuple[str, str | None]:
        command = signed.command
        envelope = canonical_bytes(signed.to_dict()).decode("utf-8")
        digest = _hash(signed.to_dict())
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT command_hash, status, result_receipt_id FROM response_commands WHERE command_id = ?",
                (command["command_id"],),
            ).fetchone()
            if row is not None:
                if row["command_hash"] != digest:
                    raise ResponseReplay("command id was reused with different content")
                return str(row["status"]), row["result_receipt_id"]
            nonce_row = connection.execute(
                "SELECT command_hash FROM response_commands WHERE proposal_id = ? AND json_extract(envelope_json, '$.command.nonce') = ?",
                (command["proposal_id"], command["nonce"]),
            ).fetchone()
            if nonce_row is not None:
                raise ResponseReplay("response command nonce was replayed")
            try:
                connection.execute(
                    """INSERT INTO response_commands(
                           command_id, proposal_id, command_hash, status,
                           envelope_json, created_at
                       ) VALUES (?, ?, ?, 'pending', ?, ?)""",
                    (
                        command["command_id"], command["proposal_id"], digest,
                        envelope, command["issued_at"],
                    ),
                )
            except sqlite3.IntegrityError as exc:
                pending = connection.execute(
                    """SELECT command_id FROM response_commands
                        WHERE proposal_id = ? AND status = 'pending'""",
                    (command["proposal_id"],),
                ).fetchone()
                if pending is not None:
                    raise ResponseAuthorizationError(
                        "another response command is pending for this proposal"
                    ) from exc
                raise ResponseReplay("response command could not be claimed") from exc
        return "new", None

    def command_status(
        self, signed: SignedResponseCommand
    ) -> tuple[str, str | None] | None:
        digest = _hash(signed.to_dict())
        with self._connect() as connection:
            row = connection.execute(
                "SELECT command_hash, status, result_receipt_id FROM response_commands WHERE command_id = ?",
                (signed.command["command_id"],),
            ).fetchone()
        if row is None:
            return None
        if row["command_hash"] != digest:
            raise ResponseReplay("command id was reused with different content")
        return str(row["status"]), row["result_receipt_id"]

    def complete_command(self, command_id: str, receipt_id: str) -> None:
        with self._lock, self._connect() as connection:
            changed = connection.execute(
                """UPDATE response_commands SET status = 'complete', result_receipt_id = ?
                    WHERE command_id = ? AND status = 'pending'""",
                (receipt_id, command_id),
            ).rowcount
            if changed != 1:
                row = connection.execute(
                    "SELECT status, result_receipt_id FROM response_commands WHERE command_id = ?",
                    (command_id,),
                ).fetchone()
                if row is None or row["status"] != "complete" or row["result_receipt_id"] != receipt_id:
                    raise ResponseReplay("response command completion state is inconsistent")

    def command_receipt(self, receipt_id: str) -> SignedResponseReceipt:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT envelope_json FROM response_receipts WHERE receipt_id = ?", (receipt_id,)
            ).fetchone()
        if row is None:
            raise KeyError(receipt_id)
        value = json.loads(row["envelope_json"])
        return SignedResponseReceipt(value["receipt"], SignatureEnvelope.from_dict(value["signature"]))

    def receipt_for_command_hash(
        self, proposal_id: str, command_hash: str
    ) -> SignedResponseReceipt | None:
        matches: list[SignedResponseReceipt] = []
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT envelope_json FROM response_receipts WHERE proposal_id = ?",
                (proposal_id,),
            ).fetchall()
        for row in rows:
            value = json.loads(row["envelope_json"])
            if value["receipt"].get("command_hash") == command_hash:
                matches.append(
                    SignedResponseReceipt(
                        value["receipt"],
                        SignatureEnvelope.from_dict(value["signature"]),
                    )
                )
        if len(matches) > 1:
            raise ResponseReplay(
                "multiple receipts exist for one response command; recovery is required"
            )
        return matches[0] if matches else None

    def put_authority(
        self, signed: SignedAuthorityDecision, *, command_id: str
    ) -> None:
        decision = signed.decision
        encoded = canonical_bytes(signed.to_dict()).decode("utf-8")
        decision_hash = _hash(signed.to_dict())
        with self._lock, self._connect() as connection:
            existing = connection.execute(
                """SELECT decision_hash, command_id FROM response_authorities
                    WHERE decision_id = ?""",
                (decision["decision_id"],),
            ).fetchone()
            if existing is not None:
                if (
                    existing["decision_hash"] != decision_hash
                    or existing["command_id"] != command_id
                ):
                    raise ResponseReplay(
                        "authority decision id was reused across commands"
                    )
                return
            command_authority = connection.execute(
                """SELECT decision_hash FROM response_authorities
                    WHERE command_id = ?""",
                (command_id,),
            ).fetchone()
            if command_authority is not None:
                if command_authority["decision_hash"] != decision_hash:
                    raise ResponseReplay(
                        "response command is already bound to different authority"
                    )
                return
            try:
                connection.execute(
                    """INSERT INTO response_authorities(
                           decision_id, nonce, decision_hash, command_id,
                           proposal_id, operation, envelope_json, created_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        decision["decision_id"],
                        decision["nonce"],
                        decision_hash,
                        command_id,
                        decision["proposal_id"],
                        decision["operation"],
                        encoded,
                        decision["issued_at"],
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ResponseReplay(
                    "authority nonce or signed decision was already consumed"
                ) from exc

    def authority_for_command(
        self, command_id: str
    ) -> SignedAuthorityDecision | None:
        with self._connect() as connection:
            row = connection.execute(
                """SELECT envelope_json FROM response_authorities
                    WHERE command_id = ?""",
                (command_id,),
            ).fetchone()
        if row is None:
            return None
        return SignedAuthorityDecision.from_dict(json.loads(row["envelope_json"]))

    def put_retest(
        self, signed: SignedRetestReceipt, *, command_id: str
    ) -> None:
        retest = signed.retest
        encoded = canonical_bytes(signed.to_dict()).decode("utf-8")
        retest_hash = _hash(signed.to_dict())
        with self._lock, self._connect() as connection:
            existing = connection.execute(
                "SELECT retest_hash, command_id FROM response_retests WHERE retest_id = ?",
                (retest["retest_id"],),
            ).fetchone()
            if existing is not None:
                if (
                    existing["retest_hash"] != retest_hash
                    or existing["command_id"] != command_id
                ):
                    raise ResponseReplay("retest id was reused with different proof")
                return
            try:
                connection.execute(
                    """INSERT INTO response_retests(
                           retest_id, proposal_id, command_id, retest_hash,
                           envelope_json, occurred_at
                       ) VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        retest["retest_id"],
                        retest["proposal_id"],
                        command_id,
                        retest_hash,
                        encoded,
                        retest["occurred_at"],
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ResponseReplay(
                    "retest proof or command was already consumed"
                ) from exc

    def retests(self, proposal_id: str) -> list[SignedRetestReceipt]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT envelope_json FROM response_retests
                    WHERE proposal_id = ? ORDER BY occurred_at, retest_id""",
                (proposal_id,),
            ).fetchall()
        return [
            SignedRetestReceipt.from_dict(json.loads(row["envelope_json"]))
            for row in rows
        ]

    def set_effect(
        self, proposal_id: str, effect_instance_id: str, state: str,
        *, apply_receipt: SignedAdapterReceipt | None = None,
        rollback_receipt: SignedAdapterReceipt | None = None,
    ) -> None:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                """SELECT apply_order, apply_receipt_json, rollback_receipt_json
                    FROM response_effects
                    WHERE proposal_id = ? AND effect_instance_id = ?""",
                (proposal_id, effect_instance_id),
            ).fetchone()
            if row is None:
                raise KeyError(effect_instance_id)
            apply_json = row["apply_receipt_json"]
            rollback_json = row["rollback_receipt_json"]
            apply_order = row["apply_order"]
            if apply_receipt is not None:
                encoded = canonical_bytes(apply_receipt.to_dict()).decode("utf-8")
                if apply_json is not None and apply_json != encoded:
                    raise ResponseReplay("effect apply receipt changed after persistence")
                apply_json = encoded
                if state in {"applied", "partially_applied"} and apply_order is None:
                    order_row = connection.execute(
                        """SELECT COALESCE(MAX(apply_order), 0) + 1 AS next_order
                            FROM response_effects WHERE proposal_id = ?""",
                        (proposal_id,),
                    ).fetchone()
                    apply_order = int(order_row["next_order"])
            if rollback_receipt is not None:
                encoded = canonical_bytes(rollback_receipt.to_dict()).decode("utf-8")
                if rollback_json is not None and rollback_json != encoded:
                    raise ResponseReplay("effect rollback receipt changed after persistence")
                rollback_json = encoded
            connection.execute(
                """UPDATE response_effects
                   SET state = ?, apply_order = ?, apply_receipt_json = ?, rollback_receipt_json = ?
                   WHERE proposal_id = ? AND effect_instance_id = ?""",
                (
                    state,
                    apply_order,
                    apply_json,
                    rollback_json,
                    proposal_id,
                    effect_instance_id,
                ),
            )

    def put_receipt(self, signed: SignedResponseReceipt) -> None:
        receipt = signed.receipt
        encoded = canonical_bytes(signed.to_dict()).decode("utf-8")
        digest = _hash(signed.to_dict())
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT receipt_hash FROM response_receipts WHERE receipt_id = ?",
                (receipt["receipt_id"],),
            ).fetchone()
            if row is not None:
                if row["receipt_hash"] != digest:
                    raise ResponseReplay("response receipt id was reused with different content")
                return
            connection.execute(
                """INSERT INTO response_receipts(
                       receipt_id, proposal_id, receipt_hash, action,
                       envelope_json, occurred_at
                   ) VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    receipt["receipt_id"], receipt["proposal_id"], digest,
                    receipt["action"], encoded, receipt["occurred_at"],
                ),
            )

    def timeline(self, proposal_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT envelope_json FROM response_receipts WHERE proposal_id = ? ORDER BY occurred_at, receipt_id",
                (proposal_id,),
            ).fetchall()
        return [json.loads(row["envelope_json"]) for row in rows]


class ResponsePlaybookEngine:
    """Durable orchestrator that never supplies a general execution primitive."""

    def __init__(
        self,
        *,
        ledger: ResponseLedger,
        registry: TrustRegistry,
        coordinator_principal_id: str,
        coordinator_signer: Signer,
        authority_resolver: Callable[
            [Mapping[str, Any], str], SignedAuthorityDecision | Mapping[str, Any]
        ],
        adapters: Sequence[ResponseAdapter],
    ) -> None:
        if not _native_signer_ready(coordinator_signer):
            raise AuthenticationError("response coordinator requires native-owner signing")
        self.ledger = ledger
        self.registry = registry
        self.coordinator_principal_id = _identifier(coordinator_principal_id, "coordinator principal")
        self.coordinator_signer = coordinator_signer
        self.authority_resolver = authority_resolver
        self.adapters = {item.contract.adapter_id: item for item in adapters}
        if len(self.adapters) != len(adapters):
            raise ResponsePolicyError("adapter ids must be unique")
        principal = registry.principal_for_key(coordinator_signer.key_id)
        if principal.principal_id != self.coordinator_principal_id:
            raise AuthenticationError("coordinator signer is bound to another principal")
        _principal_role(principal, COORDINATOR_ROLES, "response coordinator")
        if principal.kind not in {"node", "service"}:
            raise ResponseAuthorizationError("response coordinator must be a workload identity")

    def _resolve_adapter(
        self,
        definition: Mapping[str, Any],
        instance: Mapping[str, Any],
    ) -> tuple[ResponseAdapter, AdapterActionContract]:
        adapter = self.adapters.get(str(definition["adapter_id"]))
        if adapter is None:
            raise ResponsePolicyError("playbook references an unregistered narrow adapter")
        contract = adapter.contract.actions.get(str(definition["action_id"]))
        if contract is None:
            raise ResponsePolicyError("playbook action is absent from the adapter contract")
        if (
            contract.rollback_action_id != definition["rollback_action_id"]
            or contract.resource_kind != definition["resource_kind"]
            or set(contract.allowed_parameter_keys) != set(definition["parameter_keys"])
        ):
            raise ResponsePolicyError("playbook effect widens the reviewed adapter contract")
        _scalar_parameters(instance["parameters"], contract.allowed_parameter_keys)
        return adapter, contract

    @staticmethod
    def _verify_adapter_contract_binding(
        proposal: Mapping[str, Any], adapter: ResponseAdapter
    ) -> None:
        reviewed = proposal.get("adapter_contract_hashes")
        if not isinstance(reviewed, Mapping):
            raise ResponseAuthorizationError(
                "proposal has no reviewed adapter-contract bindings"
            )
        current = adapter.contract
        expected = reviewed.get(current.adapter_id)
        if not isinstance(expected, str) or expected != _adapter_contract_hash(current):
            raise ResponseAuthorizationError(
                "adapter contract changed after the approved dry-run preview"
            )

    def preview(
        self,
        playbook: SignedResponsePlaybook | Mapping[str, Any],
        context: Mapping[str, Any],
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now = _now(now)
        signed, author = verify_signed_response_playbook(playbook, registry=self.registry, now=now)
        normalized = _validate_context(context, signed.card)
        if not now < _parse_time(normalized["expires_at"], "response context expiry"):
            raise ResponsePolicyError("response context has expired")
        definitions = {item["effect_id"]: item for item in signed.card["allowed_effects"]}
        effective_risk = signed.card["risk_tier"]
        adapter_contract_hashes: dict[str, str] = {}
        for instance in normalized["effects"]:
            definition = definitions[instance["effect_id"]]
            adapter, contract = self._resolve_adapter(definition, instance)
            contract_hash = _adapter_contract_hash(adapter.contract)
            existing_hash = adapter_contract_hashes.get(adapter.contract.adapter_id)
            if existing_hash is not None and existing_hash != contract_hash:
                raise ResponsePolicyError(
                    "adapter contract changed during proposal preview"
                )
            adapter_contract_hashes[adapter.contract.adapter_id] = contract_hash
            if RISK_ORDER[contract.minimum_risk] > RISK_ORDER[effective_risk]:
                effective_risk = contract.minimum_risk
        required_approvals = max(
            int(signed.card["approver_rule"]["minimum_approvals"]),
            RISK_MINIMUM_APPROVALS[effective_risk],
        )
        proposal_body = {
            "schema": PROPOSAL_SCHEMA,
            "mode": "dry-run",
            "playbook_id": signed.card["playbook_id"],
            "playbook_version": signed.card["version"],
            "playbook_artifact_sha256": signed.artifact_sha256,
            "playbook_author_principal_id": author.principal_id,
            "case_id": normalized["case_id"],
            "finding_id": normalized["finding_id"],
            "target_id": normalized["target_id"],
            "scope_grant_id": normalized["scope_grant_id"],
            "scope_authority_hash": normalized["scope_authority_hash"],
            "policy_decision_id": normalized["policy_decision_id"],
            "policy_decision_hash": normalized["policy_decision_hash"],
            "precondition_snapshot_hash": normalized["precondition_snapshot_hash"],
            "evidence_refs": normalized["evidence_refs"],
            "evidence_policy": json.loads(
                canonical_bytes(signed.card["evidence_policy"]).decode("utf-8")
            ),
            "effects": normalized["effects"],
            "stages": normalized["stages"],
            "effects_hash": _hash(normalized["effects"]),
            "adapter_contract_hashes": dict(sorted(adapter_contract_hashes.items())),
            "risk_tier": effective_risk,
            "required_approvals": required_approvals,
            "required_approver_roles": sorted(
                set(signed.card["approver_rule"]["required_roles"])
            ),
            "approval_ttl_seconds": signed.card["approver_rule"]["approval_ttl_seconds"],
            "budgets": signed.card["budgets"],
            "created_at": _iso(now),
            "expires_at": normalized["expires_at"],
        }
        proposal_hash = _hash(proposal_body)
        proposal = {
            **proposal_body,
            "proposal_id": f"response-proposal-{proposal_hash[:32]}",
            "proposal_hash": proposal_hash,
        }
        return self.ledger.put_proposal(proposal, signed.to_dict())

    def _verify_current_approval(
        self,
        signed: SignedResponseApproval,
        proposal: Mapping[str, Any],
        *,
        now: datetime,
    ) -> Principal:
        approval = signed.approval
        _exact(
            approval,
            {
                "schema",
                "approval_id",
                "proposal_id",
                "proposal_hash",
                "playbook_artifact_sha256",
                "scope_authority_hash",
                "risk_tier",
                "approver_principal_id",
                "decision",
                "issued_at",
                "expires_at",
                "nonce",
            },
            "response approval",
        )
        if (
            approval["schema"] != APPROVAL_SCHEMA
            or approval["decision"] not in {"approve", "deny"}
        ):
            raise ResponsePolicyError("response approval is invalid")
        approval_id = _identifier(
            approval["approval_id"], "response approval id"
        )
        proposal_id = _identifier(approval["proposal_id"], "proposal id")
        approver_id = _identifier(
            approval["approver_principal_id"], "approver principal"
        )
        nonce = _identifier(approval["nonce"], "approval nonce")
        expected_approval_id = (
            f"response-approval-{_hash([proposal_id, approver_id, nonce])[:32]}"
        )
        if approval_id != expected_approval_id:
            raise ResponseReplay(
                "response approval id is not bound to its principal and nonce"
            )
        if proposal_id != proposal["proposal_id"]:
            raise ResponseAuthorizationError(
                "approval is bound to another proposal"
            )
        for key in (
            "proposal_hash",
            "playbook_artifact_sha256",
            "scope_authority_hash",
            "risk_tier",
        ):
            if approval[key] != proposal[key]:
                raise ResponseAuthorizationError(
                    f"approval {key} does not match the proposal"
                )
        issued = _parse_time(approval["issued_at"], "approval issued_at")
        expires = _parse_time(approval["expires_at"], "approval expires_at")
        if not issued <= now < expires:
            raise ResponseAuthorizationError(
                "approval is stale or not yet active"
            )
        if (expires - issued).total_seconds() > int(
            proposal["approval_ttl_seconds"]
        ):
            raise ResponseAuthorizationError(
                "approval exceeds the signed Card TTL"
            )
        if signed.signature.signed_at != approval["issued_at"]:
            raise ResponseAuthorizationError(
                "approval issue time does not match its signature"
            )
        _native_signature(signed.signature)
        principal = self.registry.verify_payload(
            approval,
            signed.signature,
            purpose=APPROVAL_SIGNATURE_PURPOSE,
            max_age_seconds=int(proposal["approval_ttl_seconds"]),
            now=now,
        )
        if principal.principal_id != approver_id or principal.kind != "human":
            raise ResponseAuthorizationError(
                "approval must be signed by its verified human principal"
            )
        _principal_role(principal, APPROVER_ROLES, "response approver")
        _principal_role(
            principal,
            frozenset(
                str(role) for role in proposal["required_approver_roles"]
            ),
            "Card-specific response approver",
        )
        return principal

    def record_approval(
        self,
        signed: SignedResponseApproval | Mapping[str, Any],
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now = _now(now)
        signed = signed if isinstance(signed, SignedResponseApproval) else SignedResponseApproval.from_dict(signed)
        approval = signed.approval
        proposal = self.ledger.get_proposal(_identifier(approval["proposal_id"], "proposal id"))
        self._verify_current_approval(signed, proposal, now=now)
        self.ledger.put_approval(signed)
        return self.status(proposal["proposal_id"], now=now)

    def _verify_command(
        self,
        value: SignedResponseCommand | Mapping[str, Any],
        *,
        action: str,
        now: datetime,
    ) -> tuple[SignedResponseCommand, Principal, dict[str, Any]]:
        signed = value if isinstance(value, SignedResponseCommand) else SignedResponseCommand.from_dict(value)
        command = signed.command
        _exact(
            command,
            {"schema", "command_id", "proposal_id", "proposal_hash", "scope_authority_hash", "action", "actor_principal_id", "expected_state", "stage_index", "detail_sha256", "issued_at", "expires_at", "nonce"},
            "response command",
        )
        if command["schema"] != COMMAND_SCHEMA or command["action"] != action:
            raise ResponseAuthorizationError("response command action does not match")
        command_id = _identifier(command["command_id"], "response command id")
        proposal_id = _identifier(command["proposal_id"], "proposal id")
        actor_id = _identifier(command["actor_principal_id"], "command actor")
        _identifier(command["expected_state"], "command expected state")
        nonce = _identifier(command["nonce"], "command nonce")
        _digest(command["proposal_hash"], "command proposal hash")
        _digest(command["scope_authority_hash"], "command scope authority hash")
        if command["detail_sha256"] is not None:
            _digest(command["detail_sha256"], "command detail hash")
        if command["stage_index"] is not None and (
            not _integer(command["stage_index"]) or command["stage_index"] < 0
        ):
            raise ResponsePolicyError("response command stage index is invalid")
        expected_command_id = (
            f"response-command-{_hash([proposal_id, action, nonce])[:32]}"
        )
        if command_id != expected_command_id:
            raise ResponseReplay("response command id is not bound to its content")
        proposal = self.ledger.get_proposal(proposal_id)
        if command["proposal_hash"] != proposal["proposal_hash"] or command["scope_authority_hash"] != proposal["scope_authority_hash"]:
            raise ResponseAuthorizationError("response command is bound to other authority")
        known_command = self.ledger.command_status(signed)
        completed_replay = known_command is not None and known_command[0] == "complete"
        committed_pending_replay = bool(
            known_command is not None
            and known_command[0] == "pending"
            and self.ledger.receipt_for_command_hash(
                proposal_id, _hash(signed.to_dict())
            )
            is not None
        )
        settled_replay = completed_replay or committed_pending_replay
        if (
            not settled_replay
            and action in {"execute_stage", "resume", "record_retest"}
            and now >= _parse_time(proposal["expires_at"], "response proposal expiry")
        ):
            raise ResponseAuthorizationError(
                "response proposal authority has expired"
            )
        if command["expected_state"] != proposal["state"] and known_command is None:
            raise ResponseAuthorizationError("response command expected state is stale")
        issued = _parse_time(command["issued_at"], "command issued_at")
        expires = _parse_time(command["expires_at"], "command expires_at")
        if (
            not settled_replay
            and (
                not issued <= now < expires
                or (expires - issued).total_seconds() > 300
            )
        ):
            raise ResponseAuthorizationError("response command is stale or not yet active")
        if signed.signature.signed_at != command["issued_at"]:
            raise ResponseAuthorizationError(
                "response command issue time does not match its signature"
            )
        _native_signature(signed.signature)
        principal = self.registry.verify_payload(
            command, signed.signature, purpose=COMMAND_SIGNATURE_PURPOSE,
            max_age_seconds=None if settled_replay else 300, now=now,
        )
        if principal.principal_id != actor_id or principal.kind != "human":
            raise ResponseAuthorizationError("response command must name its verified human signer")
        expected_roles = RETESTER_ROLES if action == "record_retest" else OPERATOR_ROLES
        _principal_role(principal, expected_roles, "response command actor")
        return signed, principal, proposal

    def _current_approvals(
        self, proposal: Mapping[str, Any], executor: Principal, *, now: datetime
    ) -> list[str]:
        approved: list[str] = []
        denied = False
        for signed in self.ledger.approvals(str(proposal["proposal_id"])):
            approval = signed.approval
            try:
                principal = self._verify_current_approval(
                    signed, proposal, now=now
                )
            except (
                AuthenticationError,
                ResponseAuthorizationError,
                ResponsePolicyError,
                ResponseReplay,
                KeyError,
                TypeError,
                ValueError,
            ):
                continue
            if approval["decision"] == "deny":
                denied = True
            else:
                approved.append(principal.principal_id)
        if denied:
            raise ResponseAuthorizationError("an immutable current denial blocks this proposal")
        if len(set(approved)) < int(proposal["required_approvals"]):
            raise ResponseAuthorizationError("the current human approval threshold is not met")
        if executor.principal_id in approved:
            raise ResponseAuthorizationError("the executor must be distinct from every approver")
        return sorted(set(approved))

    def _authority(
        self,
        proposal: Mapping[str, Any],
        operation: str,
        *,
        now: datetime,
        supplied: SignedAuthorityDecision | Mapping[str, Any] | None = None,
    ) -> tuple[AuthorityDecision, SignedAuthorityDecision, str]:
        raw = supplied if supplied is not None else self.authority_resolver(proposal, operation)
        signed = raw if isinstance(raw, SignedAuthorityDecision) else SignedAuthorityDecision.from_dict(raw)
        value = signed.decision
        fields = {
            "schema", "decision_id", "authority_principal_id", "allowed",
            "proposal_id", "proposal_hash",
            "target_id", "scope_grant_id", "scope_authority_hash",
            "policy_decision_id", "policy_decision_hash", "precondition_snapshot_hash",
            "permitted_effects_hash", "operation", "issued_at", "expires_at", "nonce",
            "prevention_active", "maintenance_allowed", "remaining_effects",
            "remaining_duration_ms", "reason_code",
        }
        _exact(value, fields, "target-local authority decision")
        if value["schema"] != AUTHORITY_SCHEMA:
            raise ResponseAuthorizationError("target-local authority schema is unsupported")
        if not all(
            isinstance(value[key], bool)
            for key in ("allowed", "prevention_active", "maintenance_allowed")
        ):
            raise ResponseAuthorizationError("target-local authority flags are invalid")
        if not _integer(value["remaining_effects"]) or not _integer(
            value["remaining_duration_ms"]
        ) or value["remaining_effects"] < 0 or value["remaining_duration_ms"] < 0:
            raise ResponseAuthorizationError("target-local authority budgets are invalid")
        if not isinstance(value["operation"], str):
            raise ResponseAuthorizationError("target-local authority operation is invalid")
        decision = AuthorityDecision(
            decision_id=_identifier(value["decision_id"], "authority decision id"),
            authority_principal_id=_identifier(value["authority_principal_id"], "authority principal"),
            allowed=value["allowed"],
            proposal_id=_identifier(value["proposal_id"], "authority proposal id"),
            proposal_hash=_digest(value["proposal_hash"], "authority proposal hash"),
            target_id=_identifier(value["target_id"], "authority target"),
            scope_grant_id=_identifier(value["scope_grant_id"], "authority scope grant"),
            scope_authority_hash=_digest(value["scope_authority_hash"], "authority scope hash"),
            policy_decision_id=_identifier(value["policy_decision_id"], "authority policy decision"),
            policy_decision_hash=_digest(value["policy_decision_hash"], "authority policy hash"),
            precondition_snapshot_hash=_digest(value["precondition_snapshot_hash"], "authority precondition hash"),
            permitted_effects_hash=_digest(value["permitted_effects_hash"], "authority effects hash"),
            operation=value["operation"],
            issued_at=value["issued_at"],
            expires_at=value["expires_at"],
            nonce=_identifier(value["nonce"], "authority nonce"),
            prevention_active=value["prevention_active"],
            maintenance_allowed=value["maintenance_allowed"],
            remaining_effects=value["remaining_effects"],
            remaining_duration_ms=value["remaining_duration_ms"],
            reason_code=_identifier(value["reason_code"], "authority reason code"),
        )
        expected = {
            "proposal_id": proposal["proposal_id"],
            "proposal_hash": proposal["proposal_hash"],
            "target_id": proposal["target_id"],
            "scope_grant_id": proposal["scope_grant_id"],
            "scope_authority_hash": proposal["scope_authority_hash"],
            "policy_decision_id": proposal["policy_decision_id"],
            "policy_decision_hash": proposal["policy_decision_hash"],
            "precondition_snapshot_hash": proposal["precondition_snapshot_hash"],
            "permitted_effects_hash": proposal["effects_hash"],
            "operation": operation,
        }
        material = decision.to_dict()
        for key, expected_value in expected.items():
            if material[key] != expected_value:
                raise ResponseAuthorizationError(f"target-local authority {key} does not match")
        issued = _parse_time(decision.issued_at, "authority issued_at")
        expires = _parse_time(decision.expires_at, "authority expiry")
        if not issued <= now < expires or (expires - issued).total_seconds() > 120:
            raise ResponseAuthorizationError("target-local authority decision is stale or not yet active")
        expected_decision_id = (
            f"response-authority-{_hash([proposal['proposal_id'], operation, decision.nonce])[:32]}"
        )
        if decision.decision_id != expected_decision_id:
            raise ResponseReplay(
                "target-local authority id is not bound to its proposal and nonce"
            )
        if signed.signature.signed_at != decision.issued_at:
            raise ResponseAuthorizationError(
                "target-local authority issue time does not match its signature"
            )
        _native_signature(signed.signature)
        principal = self.registry.verify_payload(
            value, signed.signature, purpose=AUTHORITY_SIGNATURE_PURPOSE,
            max_age_seconds=120, now=now,
        )
        if principal.principal_id != decision.authority_principal_id:
            raise ResponseAuthorizationError("target authority principal does not match its signature")
        _principal_role(principal, AUTHORITY_ROLES, "target response authority")
        if principal.kind not in {"node", "service"}:
            raise ResponseAuthorizationError("target response authority must be a workload identity")
        if principal.metadata.get("target_id") != proposal["target_id"]:
            raise ResponseAuthorizationError("target response authority is bound to another target")
        if not decision.allowed or decision.prevention_active or not decision.maintenance_allowed:
            raise ResponseAuthorizationError(f"target-local authority denied: {decision.reason_code}")
        if operation == "apply":
            needed_effects = sum(
                item["state"] == "pending" for item in proposal["effects_state"]
            )
        else:
            needed_effects = sum(
                item["state"] in {"applied", "partially_applied"}
                for item in proposal["effects_state"]
            )
        if decision.remaining_effects < needed_effects:
            raise ResponseAuthorizationError("current authority effect budget is insufficient")
        if decision.remaining_duration_ms < int(proposal["budgets"]["max_duration_ms"]):
            raise ResponseAuthorizationError("current authority time budget is insufficient")
        decision_hash = _hash(signed.to_dict())
        return decision, signed, decision_hash

    def _authority_for_command(
        self,
        proposal: Mapping[str, Any],
        operation: str,
        command: SignedResponseCommand,
        *,
        now: datetime,
    ) -> tuple[AuthorityDecision, SignedAuthorityDecision, str]:
        stored = self.ledger.authority_for_command(command.command["command_id"])
        verified = self._authority(
            proposal,
            operation,
            now=now,
            supplied=stored,
        )
        if stored is None:
            self.ledger.put_authority(
                verified[1], command_id=command.command["command_id"]
            )
        return verified

    def _adapter_request(
        self,
        *,
        proposal: Mapping[str, Any], effect: Mapping[str, Any], definition: Mapping[str, Any],
        operation: str, action_id: str, authority: SignedAuthorityDecision,
        authority_hash: str, approval_hash: str,
        actor: Principal, stage_index: int, original_receipt_hash: str | None,
        rollback_reference: str | None, now: datetime,
    ) -> SignedAdapterRequest:
        body = {
            "schema": ADAPTER_REQUEST_SCHEMA,
            "request_id": f"response-adapter-{_hash([proposal['proposal_id'], effect['effect_instance_id'], operation])[:32]}",
            "coordinator_principal_id": self.coordinator_principal_id,
            "proposal_id": proposal["proposal_id"],
            "proposal_hash": proposal["proposal_hash"],
            "playbook_artifact_sha256": proposal["playbook_artifact_sha256"],
            "target_id": proposal["target_id"],
            "scope_grant_id": proposal["scope_grant_id"],
            "scope_authority_hash": proposal["scope_authority_hash"],
            "authority_decision": authority.to_dict(),
            "authority_decision_hash": authority_hash,
            "approval_set_hash": approval_hash,
            "executor_principal_id": actor.principal_id,
            "stage_index": stage_index,
            "effect_instance_id": effect["effect_instance_id"],
            "adapter_id": definition["adapter_id"],
            "action_id": action_id,
            "operation": operation,
            "resource_id": effect["resource_id"],
            "parameters": effect["parameters"] if operation == "apply" else {},
            "original_adapter_receipt_hash": original_receipt_hash,
            "rollback_reference": rollback_reference,
            "issued_at": _iso(now),
            "expires_at": _iso(now + timedelta(seconds=60)),
        }
        return SignedAdapterRequest(
            body,
            sign_payload(body, purpose=ADAPTER_REQUEST_SIGNATURE_PURPOSE, signer=self.coordinator_signer, signed_at=_iso(now)),
        )

    def _verify_adapter_receipt(
        self,
        signed: SignedAdapterReceipt | Mapping[str, Any],
        *,
        request: SignedAdapterRequest,
        adapter: ResponseAdapter,
        proposal: Mapping[str, Any],
        now: datetime,
    ) -> SignedAdapterReceipt:
        signed = signed if isinstance(signed, SignedAdapterReceipt) else SignedAdapterReceipt.from_dict(signed)
        receipt = signed.receipt
        fields = {
            "schema", "adapter_receipt_id", "adapter_principal_id", "adapter_id",
            "action_id", "operation", "request_sha256", "proposal_id", "proposal_hash",
            "effect_instance_id", "resource_id", "authority_decision_hash", "status",
            "state_changed", "state_before_sha256", "state_after_sha256",
            "rollback_reference", "evidence_refs", "occurred_at",
        }
        _exact(receipt, fields, "adapter receipt")
        if receipt["schema"] != ADAPTER_RECEIPT_SCHEMA:
            raise AdapterReceiptError("adapter receipt schema is unsupported")
        expected = {
            "adapter_id": request.request["adapter_id"],
            "action_id": request.request["action_id"],
            "operation": request.request["operation"],
            "request_sha256": _hash(request.request),
            "proposal_id": request.request["proposal_id"],
            "proposal_hash": request.request["proposal_hash"],
            "effect_instance_id": request.request["effect_instance_id"],
            "resource_id": request.request["resource_id"],
            "authority_decision_hash": request.request["authority_decision_hash"],
        }
        for key, value in expected.items():
            if receipt[key] != value:
                raise AdapterReceiptError(f"adapter receipt {key} is not bound to the request")
        if receipt["status"] not in {"succeeded", "failed"} or not isinstance(receipt["state_changed"], bool):
            raise AdapterReceiptError("adapter receipt result is invalid")
        _digest(receipt["state_before_sha256"], "adapter before-state digest")
        _digest(receipt["state_after_sha256"], "adapter after-state digest")
        if receipt["state_changed"] and receipt["rollback_reference"] is None:
            raise AdapterReceiptError("changed adapter state lacks a rollback reference")
        if receipt["state_changed"] == (
            receipt["state_before_sha256"] == receipt["state_after_sha256"]
        ):
            raise AdapterReceiptError(
                "adapter state_changed conflicts with before/after state digests"
            )
        if receipt["rollback_reference"] is not None:
            _digest(receipt["rollback_reference"], "adapter rollback reference")
        evidence_policy = proposal["evidence_policy"]
        _validate_evidence_refs(
            receipt["evidence_refs"],
            minimum=int(evidence_policy["minimum_refs"]),
            allowed_classifications=frozenset(
                evidence_policy["allowed_classifications"]
            ),
        )
        occurred = _parse_time(receipt["occurred_at"], "adapter receipt time")
        if occurred > now + timedelta(seconds=30) or now - occurred > timedelta(minutes=5):
            raise AdapterReceiptError("adapter receipt is outside the freshness window")
        if signed.signature.signed_at != receipt["occurred_at"]:
            raise AdapterReceiptError(
                "adapter receipt time does not match its signature"
            )
        _native_signature(signed.signature)
        principal = self.registry.verify_payload(
            receipt, signed.signature, purpose=ADAPTER_RECEIPT_SIGNATURE_PURPOSE,
            max_age_seconds=300, now=now,
        )
        if principal.principal_id != receipt["adapter_principal_id"]:
            raise AdapterReceiptError("adapter receipt principal does not match its signature")
        _principal_role(principal, ADAPTER_ROLES, "response adapter")
        if principal.kind not in {"node", "service"}:
            raise AdapterReceiptError("response adapter must be a workload identity")
        if principal.metadata.get("adapter_id") != adapter.contract.adapter_id:
            raise AdapterReceiptError("adapter principal is bound to another adapter")
        if principal.metadata.get("node_id") != adapter.contract.owner_node_id:
            raise AdapterReceiptError("adapter principal is bound to another owner node")
        return signed

    def _receipt(
        self,
        proposal: Mapping[str, Any], *, action: str, result: str,
        actor_principal_id: str, command_hash: str | None,
        authority_hash: str | None, adapter_receipt_hashes: Sequence[str],
        detail: Mapping[str, Any], now: datetime,
    ) -> SignedResponseReceipt:
        previous = proposal.get("last_receipt_hash")
        body = {
            "schema": RECEIPT_SCHEMA,
            "receipt_id": f"response-receipt-{_hash([proposal['proposal_id'], action, command_hash, previous, detail])[:32]}",
            "proposal_id": proposal["proposal_id"],
            "proposal_hash": proposal["proposal_hash"],
            "playbook_artifact_sha256": proposal["playbook_artifact_sha256"],
            "case_id": proposal["case_id"],
            "finding_id": proposal["finding_id"],
            "target_id": proposal["target_id"],
            "scope_grant_id": proposal["scope_grant_id"],
            "scope_authority_hash": proposal["scope_authority_hash"],
            "action": action,
            "result": result,
            "actor_principal_id": actor_principal_id,
            "coordinator_principal_id": self.coordinator_principal_id,
            "command_hash": command_hash,
            "authority_decision_hash": authority_hash,
            "adapter_receipt_hashes": list(adapter_receipt_hashes),
            "evidence_refs": proposal["evidence_refs"],
            "previous_receipt_hash": previous,
            "detail": json.loads(canonical_bytes(dict(detail)).decode("utf-8")),
            "occurred_at": _iso(now),
        }
        signed = SignedResponseReceipt(
            body,
            sign_payload(body, purpose=RECEIPT_SIGNATURE_PURPOSE, signer=self.coordinator_signer, signed_at=_iso(now)),
        )
        self.ledger.put_receipt(signed)
        self.ledger.set_state(
            proposal["proposal_id"], proposal["state"],
            current_stage=int(proposal["current_stage"]),
            resume_state=proposal.get("resume_state"),
            last_receipt_hash=_hash(signed.to_dict()), now=now,
        )
        return signed

    def _command_start(
        self, signed: SignedResponseCommand, proposal: Mapping[str, Any]
    ) -> SignedResponseReceipt | None:
        status, receipt_id = self.ledger.begin_command(signed)
        if status == "complete":
            if receipt_id is None:
                raise ResponseReplay("completed response command has no receipt")
            return self.ledger.command_receipt(receipt_id)
        return None

    def _command_replay(
        self,
        signed: SignedResponseCommand,
        proposal: Mapping[str, Any],
    ) -> tuple[SignedResponseReceipt | None, bool]:
        """Recover a committed receipt or report an unresolved pending command."""

        known = self.ledger.command_status(signed)
        if known is None:
            return None, False
        if known[0] == "complete":
            if known[1] is None:
                raise ResponseReplay("completed response command has no receipt")
            return self.ledger.command_receipt(known[1]), True
        command_hash = _hash(signed.to_dict())
        recovered = self.ledger.receipt_for_command_hash(
            proposal["proposal_id"], command_hash
        )
        if recovered is not None:
            current = self.ledger.get_proposal(proposal["proposal_id"])
            self.ledger.set_state(
                proposal["proposal_id"],
                current["state"],
                current_stage=current["current_stage"],
                resume_state=current.get("resume_state"),
                last_receipt_hash=_hash(recovered.to_dict()),
            )
            self.ledger.complete_command(
                signed.command["command_id"], recovered.receipt["receipt_id"]
            )
            return recovered, True
        return None, True

    def execute_stage(
        self,
        command: SignedResponseCommand | Mapping[str, Any],
        *,
        now: datetime | None = None,
    ) -> SignedResponseReceipt:
        now = _now(now)
        signed, actor, proposal = self._verify_command(command, action="execute_stage", now=now)
        cached, pending = self._command_replay(signed, proposal)
        if cached is not None:
            return cached
        if (
            proposal["state"] not in {"awaiting_approval", "stage_complete"}
            or signed.command["expected_state"] != proposal["state"]
            or signed.command["stage_index"] != proposal["current_stage"]
        ):
            if pending:
                raise ResponseReplay(
                    "pending stage command no longer matches projection; explicit recovery is required"
                )
            raise ResponseAuthorizationError("response is not ready for the signed stage")
        approvals = self._current_approvals(proposal, actor, now=now)
        approval_hash = _hash(approvals)
        signed_playbook, _ = verify_signed_response_playbook(
            self.ledger.playbook_envelope(proposal["proposal_id"]), registry=self.registry, now=now
        )
        definitions = {item["effect_id"]: item for item in signed_playbook.card["allowed_effects"]}
        instances = {item["effect_instance_id"]: item for item in proposal["effects"]}
        stage = proposal["stages"][proposal["current_stage"]]
        # Recheck every adapter contract before consuming target authority or
        # claiming the command.  This closes preview-to-execution policy drift,
        # including a raised risk floor or changed owner/action contract.
        for instance_id in stage["effect_instance_ids"]:
            effect = instances[instance_id]
            definition = definitions[effect["effect_id"]]
            adapter, _contract = self._resolve_adapter(definition, effect)
            self._verify_adapter_contract_binding(proposal, adapter)
        if pending:
            authority, signed_authority, authority_hash = self._authority_for_command(
                proposal, "apply", signed, now=now
            )
        else:
            authority, signed_authority, authority_hash = self._authority(
                proposal, "apply", now=now
            )
            cached = self._command_start(signed, proposal)
            if cached is not None:
                return cached
            self.ledger.put_authority(
                signed_authority, command_id=signed.command["command_id"]
            )
        adapter_hashes: list[str] = []
        changed = False
        failure = None
        for instance_id in stage["effect_instance_ids"]:
            effect = instances[instance_id]
            definition = definitions[effect["effect_id"]]
            adapter, _contract = self._resolve_adapter(definition, effect)
            try:
                self._verify_adapter_contract_binding(proposal, adapter)
            except ResponseAuthorizationError:
                failure = "adapter_contract_changed"
                break
            request = self._adapter_request(
                proposal=proposal, effect=effect, definition=definition,
                operation="apply", action_id=definition["action_id"],
                authority=signed_authority, authority_hash=authority_hash,
                approval_hash=approval_hash,
                actor=actor, stage_index=proposal["current_stage"],
                original_receipt_hash=None, rollback_reference=None, now=now,
            )
            try:
                receipt = self._verify_adapter_receipt(
                    adapter.apply(request),
                    request=request,
                    adapter=adapter,
                    proposal=proposal,
                    now=now,
                )
            except Exception as exc:
                self.ledger.set_effect(
                    proposal["proposal_id"], instance_id, "outcome_unknown"
                )
                failure = f"adapter_unavailable:{type(exc).__name__}"
                break
            receipt_hash = _hash(receipt.to_dict())
            adapter_hashes.append(receipt_hash)
            changed = changed or receipt.receipt["state_changed"]
            if receipt.receipt["status"] == "succeeded":
                self.ledger.set_effect(proposal["proposal_id"], instance_id, "applied", apply_receipt=receipt)
            else:
                self.ledger.set_effect(
                    proposal["proposal_id"], instance_id,
                    "partially_applied" if receipt.receipt["state_changed"] else "failed",
                    apply_receipt=receipt,
                )
                failure = "adapter_reported_failure"
                break
        command_hash = _hash(signed.to_dict())
        if failure is not None:
            state = "rollback_required" if changed or any(
                item["state"] in {"applied", "partially_applied", "outcome_unknown"}
                for item in self.ledger.get_proposal(proposal["proposal_id"])["effects_state"]
            ) else "failed_closed"
            self.ledger.set_state(proposal["proposal_id"], state, current_stage=proposal["current_stage"], now=now)
            proposal = self.ledger.get_proposal(proposal["proposal_id"])
            receipt = self._receipt(
                proposal, action="stage.failed", result=state,
                actor_principal_id=actor.principal_id, command_hash=command_hash,
                authority_hash=authority_hash, adapter_receipt_hashes=adapter_hashes,
                detail={"stage_index": proposal["current_stage"], "reason_code": failure}, now=now,
            )
        else:
            next_stage = proposal["current_stage"] + 1
            state = "awaiting_retest" if next_stage >= len(proposal["stages"]) else "stage_complete"
            self.ledger.set_state(proposal["proposal_id"], state, current_stage=next_stage, now=now)
            proposal = self.ledger.get_proposal(proposal["proposal_id"])
            receipt = self._receipt(
                proposal, action="stage.completed", result=state,
                actor_principal_id=actor.principal_id, command_hash=command_hash,
                authority_hash=authority_hash, adapter_receipt_hashes=adapter_hashes,
                detail={"stage_index": next_stage - 1, "next_state": state}, now=now,
            )
        self.ledger.complete_command(signed.command["command_id"], receipt.receipt["receipt_id"])
        return receipt

    def control(
        self,
        command: SignedResponseCommand | Mapping[str, Any],
        *,
        now: datetime | None = None,
    ) -> SignedResponseReceipt:
        now = _now(now)
        raw = command.command if isinstance(command, SignedResponseCommand) else command.get("command", {})
        action = str(raw.get("action"))
        if action not in {"pause", "resume", "kill"}:
            raise ResponsePolicyError("control action is unsupported")
        signed, actor, proposal = self._verify_command(command, action=action, now=now)
        cached, pending = self._command_replay(signed, proposal)
        if cached is not None:
            return cached
        if signed.command["expected_state"] != proposal["state"]:
            if pending:
                raise ResponseReplay(
                    "pending control command no longer matches projection; explicit recovery is required"
                )
            raise ResponseAuthorizationError(
                "control command expected state is stale"
            )
        authority_hash = None
        signed_authority: SignedAuthorityDecision | None = None
        if action == "pause":
            if proposal["state"] in {
                "retest_passed",
                "rolled_back",
                "rollback_failed",
                "killed",
                "failed_closed",
            }:
                raise ResponseAuthorizationError("terminal response cannot be paused")
            new_state = "paused"
            resume_state = proposal["state"]
        elif action == "resume":
            if proposal["state"] != "paused" or not proposal.get("resume_state"):
                raise ResponseAuthorizationError("response is not paused")
            self._current_approvals(proposal, actor, now=now)
            if pending:
                _authority, signed_authority, authority_hash = self._authority_for_command(
                    proposal, "apply", signed, now=now
                )
            else:
                _authority, signed_authority, authority_hash = self._authority(
                    proposal, "apply", now=now
                )
            new_state = str(proposal["resume_state"])
            resume_state = None
        else:
            if proposal["state"] in {
                "retest_passed",
                "rolled_back",
                "rollback_failed",
                "killed",
                "failed_closed",
            }:
                raise ResponseAuthorizationError(
                    "terminal or unresolved rollback state cannot be overwritten by kill"
                )
            new_state = "rollback_required" if any(
                item["state"]
                in {
                    "applied",
                    "partially_applied",
                    "outcome_unknown",
                    "rollback_failed",
                }
                for item in proposal["effects_state"]
            ) else "killed"
            resume_state = None
        cached = self._command_start(signed, proposal)
        if cached is not None:
            return cached
        if action == "resume" and not pending:
            assert signed_authority is not None
            self.ledger.put_authority(
                signed_authority, command_id=signed.command["command_id"]
            )
        self.ledger.set_state(
            proposal["proposal_id"], new_state, current_stage=proposal["current_stage"],
            resume_state=resume_state, now=now,
        )
        proposal = self.ledger.get_proposal(proposal["proposal_id"])
        receipt = self._receipt(
            proposal, action=f"response.{action}", result=new_state,
            actor_principal_id=actor.principal_id, command_hash=_hash(signed.to_dict()),
            authority_hash=authority_hash, adapter_receipt_hashes=[],
            detail={"previous_state": signed.command["expected_state"], "new_state": new_state}, now=now,
        )
        self.ledger.complete_command(signed.command["command_id"], receipt.receipt["receipt_id"])
        return receipt

    def rollback(
        self,
        command: SignedResponseCommand | Mapping[str, Any],
        *,
        now: datetime | None = None,
    ) -> SignedResponseReceipt:
        now = _now(now)
        signed, actor, proposal = self._verify_command(command, action="rollback", now=now)
        cached, pending = self._command_replay(signed, proposal)
        if cached is not None:
            return cached
        if (
            signed.command["expected_state"] != proposal["state"]
            or proposal["state"] not in {
            "rollback_required", "awaiting_retest", "paused", "retest_failed"
            }
        ):
            if pending:
                raise ResponseReplay(
                    "pending rollback command no longer matches projection; explicit recovery is required"
                )
            raise ResponseAuthorizationError("response has no rollback-eligible state")
        # Rollback remains available if the Card author's key is revoked after
        # an apply.  The immutable stored artifact was verified at preview and
        # the target-local rollback authority plus adapter owner signature are
        # both rechecked here.  Revocation still blocks every new apply.
        signed_playbook = SignedResponsePlaybook.from_dict(
            self.ledger.playbook_envelope(proposal["proposal_id"])
        )
        validate_playbook_card(signed_playbook.card)
        if signed_playbook.artifact_sha256 != _hash(signed_playbook.card):
            raise AuthenticationError("stored playbook artifact digest does not match")
        if signed_playbook.artifact_sha256 != proposal["playbook_artifact_sha256"]:
            raise AuthenticationError("stored playbook is bound to another proposal")
        definitions = {item["effect_id"]: item for item in signed_playbook.card["allowed_effects"]}
        effects = {item["effect_instance_id"]: item for item in proposal["effects"]}
        for state in proposal["effects_state"]:
            if state["state"] not in {"applied", "partially_applied"}:
                continue
            effect = effects[state["effect_instance_id"]]
            definition = definitions[effect["effect_id"]]
            adapter, _contract = self._resolve_adapter(definition, effect)
            self._verify_adapter_contract_binding(proposal, adapter)
        if pending:
            authority, signed_authority, authority_hash = self._authority_for_command(
                proposal, "rollback", signed, now=now
            )
        else:
            authority, signed_authority, authority_hash = self._authority(
                proposal, "rollback", now=now
            )
            cached = self._command_start(signed, proposal)
            if cached is not None:
                return cached
            self.ledger.put_authority(
                signed_authority, command_id=signed.command["command_id"]
            )
        applied = [
            item
            for item in proposal["effects_state"]
            if item["state"] in {"applied", "partially_applied"}
        ]
        if any(item.get("apply_order") is None for item in applied):
            raise ResponseReplay(
                "applied effect order is missing; rollback requires explicit recovery"
            )
        applied.sort(key=lambda item: int(item["apply_order"]), reverse=True)
        for state in applied:
            effect = effects[state["effect_instance_id"]]
            definition = definitions[effect["effect_id"]]
            adapter, _contract = self._resolve_adapter(definition, effect)
            try:
                self._verify_adapter_contract_binding(proposal, adapter)
            except ResponseAuthorizationError:
                self.ledger.set_effect(
                    proposal["proposal_id"],
                    effect["effect_instance_id"],
                    "rollback_failed",
                )
                continue
            if not state["apply_receipt_json"]:
                continue
            original = SignedAdapterReceipt.from_dict(json.loads(state["apply_receipt_json"]))
            request = self._adapter_request(
                proposal=proposal, effect=effect, definition=definition,
                operation="rollback", action_id=definition["rollback_action_id"],
                authority=signed_authority, authority_hash=authority_hash,
                approval_hash=_hash([]), actor=actor,
                stage_index=proposal["current_stage"],
                original_receipt_hash=_hash(original.to_dict()),
                rollback_reference=original.receipt["rollback_reference"], now=now,
            )
            try:
                receipt = self._verify_adapter_receipt(
                    adapter.rollback(request),
                    request=request,
                    adapter=adapter,
                    proposal=proposal,
                    now=now,
                )
            except Exception:
                continue
            if (
                receipt.receipt["status"] != "succeeded"
                or receipt.receipt["state_before_sha256"]
                != original.receipt["state_after_sha256"]
                or receipt.receipt["state_after_sha256"]
                != original.receipt["state_before_sha256"]
            ):
                self.ledger.set_effect(proposal["proposal_id"], effect["effect_instance_id"], "rollback_failed", rollback_receipt=receipt)
            else:
                self.ledger.set_effect(proposal["proposal_id"], effect["effect_instance_id"], "rolled_back", rollback_receipt=receipt)

        # The final result is derived from the durable effect projection, not
        # only from work attempted in this process.  A retry after a crash must
        # retain prior rollback failures, successful receipt hashes, and counts.
        durable = self.ledger.get_proposal(proposal["proposal_id"])
        ordered_effects = sorted(
            durable["effects_state"],
            key=lambda item: (
                int(item["apply_order"])
                if item.get("apply_order") is not None
                else -1
            ),
            reverse=True,
        )
        failures = [
            item["effect_instance_id"]
            for item in ordered_effects
            if item["state"]
            in {
                "rollback_failed",
                "outcome_unknown",
                "applied",
                "partially_applied",
            }
        ]
        adapter_hashes: list[str] = []
        seen_adapter_hashes: set[str] = set()
        for item in ordered_effects:
            encoded = item.get("rollback_receipt_json")
            if not encoded:
                continue
            try:
                persisted = SignedAdapterReceipt.from_dict(json.loads(encoded))
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                raise ResponseReplay(
                    "persisted rollback receipt is malformed; explicit recovery is required"
                ) from exc
            receipt_hash = _hash(persisted.to_dict())
            if receipt_hash not in seen_adapter_hashes:
                seen_adapter_hashes.add(receipt_hash)
                adapter_hashes.append(receipt_hash)
        new_state = "rollback_failed" if failures else "rolled_back"
        self.ledger.set_state(proposal["proposal_id"], new_state, current_stage=proposal["current_stage"], now=now)
        proposal = self.ledger.get_proposal(proposal["proposal_id"])
        rolled_back_count = sum(
            item["state"] == "rolled_back" for item in ordered_effects
        )
        receipt = self._receipt(
            proposal, action="response.rollback", result=new_state,
            actor_principal_id=actor.principal_id, command_hash=_hash(signed.to_dict()),
            authority_hash=authority_hash, adapter_receipt_hashes=adapter_hashes,
            detail={
                "failed_effect_ids": failures,
                "rolled_back_count": rolled_back_count,
            },
            now=now,
        )
        self.ledger.complete_command(signed.command["command_id"], receipt.receipt["receipt_id"])
        return receipt

    def record_retest(
        self,
        command: SignedResponseCommand | Mapping[str, Any],
        retest: SignedRetestReceipt | Mapping[str, Any],
        *,
        now: datetime | None = None,
    ) -> SignedResponseReceipt:
        now = _now(now)
        signed_command, actor, proposal = self._verify_command(command, action="record_retest", now=now)
        cached, pending = self._command_replay(signed_command, proposal)
        if cached is not None:
            return cached
        if (
            signed_command.command["expected_state"] != proposal["state"]
            or proposal["state"] != "awaiting_retest"
        ):
            if pending:
                raise ResponseReplay(
                    "pending retest command no longer matches projection; explicit recovery is required"
                )
            raise ResponseAuthorizationError("response is not awaiting a retest")
        retest = retest if isinstance(retest, SignedRetestReceipt) else SignedRetestReceipt.from_dict(retest)
        value = retest.retest
        _exact(
            value,
            {"schema", "retest_id", "proposal_id", "proposal_hash", "retester_principal_id", "passed", "before_state_sha256", "after_state_sha256", "evidence_refs", "occurred_at", "nonce"},
            "response retest",
        )
        if value["schema"] != RETEST_SCHEMA or value["proposal_id"] != proposal["proposal_id"] or value["proposal_hash"] != proposal["proposal_hash"]:
            raise ResponseAuthorizationError("retest receipt is bound to another proposal")
        if signed_command.command["detail_sha256"] != _hash(retest.to_dict()):
            raise ResponseAuthorizationError("retest command does not bind the supplied receipt")
        retest_id = _identifier(value["retest_id"], "response retest id")
        retester_id = _identifier(
            value["retester_principal_id"], "response retester principal"
        )
        nonce = _identifier(value["nonce"], "response retest nonce")
        _digest(value["before_state_sha256"], "retest before-state digest")
        _digest(value["after_state_sha256"], "retest after-state digest")
        if type(value["passed"]) is not bool:
            raise ResponsePolicyError("retest passed must be a boolean")
        expected_retest_id = (
            f"response-retest-{_hash([proposal['proposal_id'], retester_id, nonce])[:32]}"
        )
        if retest_id != expected_retest_id:
            raise ResponseReplay("retest id is not bound to its signed proof")
        evidence_policy = proposal["evidence_policy"]
        _validate_evidence_refs(
            value["evidence_refs"],
            minimum=int(evidence_policy["minimum_refs"]),
            allowed_classifications=frozenset(
                evidence_policy["allowed_classifications"]
            ),
        )
        occurred = _parse_time(value["occurred_at"], "response retest time")
        if occurred > now + timedelta(seconds=30) or now - occurred > timedelta(minutes=5):
            raise ResponseAuthorizationError("response retest proof is outside the freshness window")
        if retest.signature.signed_at != value["occurred_at"]:
            raise ResponseAuthorizationError(
                "response retest time does not match its signature"
            )
        _native_signature(retest.signature)
        principal = self.registry.verify_payload(
            value, retest.signature, purpose=RETEST_SIGNATURE_PURPOSE,
            max_age_seconds=300, now=now,
        )
        if (
            principal.principal_id != retester_id
            or principal.principal_id != actor.principal_id
            or principal.kind != "human"
        ):
            raise ResponseAuthorizationError("retest signer and command actor must match")
        _principal_role(principal, RETESTER_ROLES, "response retester")
        approvers = {item.approval["approver_principal_id"] for item in self.ledger.approvals(proposal["proposal_id"])}
        if principal.principal_id in approvers:
            raise ResponseAuthorizationError("retester must be distinct from approvers")
        executors = {
            item["receipt"]["actor_principal_id"]
            for item in self.ledger.timeline(proposal["proposal_id"])
            if item["receipt"]["action"] in {"stage.completed", "stage.failed"}
        }
        if principal.principal_id in executors:
            raise ResponseAuthorizationError("retester must be distinct from response executors")
        cached = self._command_start(signed_command, proposal)
        if cached is not None:
            return cached
        self.ledger.put_retest(
            retest, command_id=signed_command.command["command_id"]
        )
        state = "retest_passed" if value["passed"] is True else "retest_failed"
        self.ledger.set_state(proposal["proposal_id"], state, current_stage=proposal["current_stage"], now=now)
        proposal = self.ledger.get_proposal(proposal["proposal_id"])
        receipt = self._receipt(
            proposal, action="response.retest", result=state,
            actor_principal_id=principal.principal_id,
            command_hash=_hash(signed_command.to_dict()), authority_hash=None,
            adapter_receipt_hashes=[],
            detail={"retest_receipt_hash": _hash(retest.to_dict()), "passed": value["passed"]}, now=now,
        )
        self.ledger.complete_command(signed_command.command["command_id"], receipt.receipt["receipt_id"])
        return receipt

    def status(self, proposal_id: str, *, now: datetime | None = None) -> dict[str, Any]:
        now = _now(now)
        proposal = self.ledger.get_proposal(proposal_id)
        approvals = self.ledger.approvals(proposal_id)
        current: list[dict[str, Any]] = []
        expired = 0
        inactive = 0
        invalid_or_revoked = 0
        for signed in approvals:
            approval = signed.approval
            try:
                issued = _parse_time(approval["issued_at"], "approval issued_at")
                expires = _parse_time(
                    approval["expires_at"], "approval expires_at"
                )
            except (KeyError, TypeError, ValueError, ResponsePolicyError):
                invalid_or_revoked += 1
                continue
            if now < issued:
                inactive += 1
                continue
            if now >= expires:
                expired += 1
                continue
            try:
                self._verify_current_approval(signed, proposal, now=now)
            except (
                AuthenticationError,
                ResponseAuthorizationError,
                ResponsePolicyError,
                ResponseReplay,
                KeyError,
                TypeError,
                ValueError,
            ):
                invalid_or_revoked += 1
                continue
            current.append(approval)
        return {
            "schema": "hapa.red-team.response-status.v1",
            "proposal": proposal,
            "approval_summary": {
                "required": proposal["required_approvals"],
                "current_approvals": len({item["approver_principal_id"] for item in current if item["decision"] == "approve"}),
                "current_denials": len({item["approver_principal_id"] for item in current if item["decision"] == "deny"}),
                "expired": expired,
                "inactive": inactive,
                "invalid_or_revoked": invalid_or_revoked,
            },
            "approvals": [item.to_dict() for item in approvals],
            "retests": [item.to_dict() for item in self.ledger.retests(proposal_id)],
            "timeline": self.ledger.timeline(proposal_id),
            "unsafe_auto_execution": False,
            "integration_state": "domain-only-not-wired",
        }


__all__ = [
    "ADAPTER_RECEIPT_SCHEMA",
    "APPROVAL_SCHEMA",
    "AdapterActionContract",
    "AdapterContract",
    "AdapterReceiptError",
    "AuthorityDecision",
    "ResponseAdapter",
    "ResponseAuthorizationError",
    "ResponseLedger",
    "ResponsePlaybookEngine",
    "ResponsePolicyError",
    "ResponseReplay",
    "SignedAdapterReceipt",
    "SignedAdapterRequest",
    "SignedAuthorityDecision",
    "SignedResponseApproval",
    "SignedResponseCommand",
    "SignedResponsePlaybook",
    "SignedResponseReceipt",
    "SignedRetestReceipt",
    "build_adapter_receipt",
    "build_authority_decision",
    "build_response_approval",
    "build_response_command",
    "build_retest_receipt",
    "sign_response_playbook",
    "validate_playbook_card",
    "verify_signed_response_playbook",
    "verify_response_receipt",
]
