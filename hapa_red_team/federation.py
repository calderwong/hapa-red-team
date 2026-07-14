"""Signed target-executed federation v2 primitives and a canary-only harness.

This module never sends commands or executes work on a coordinator's behalf.
The target validates a signed envelope, applies a caller-supplied local policy
decision, and may run only the built-in ``sentinel_canary`` worker action.  The
protocol refuses local HMAC assurance and remains unsuitable for real remote
assessment until Hapa Keys/Crypto exposes opaque-handle asymmetric signing.
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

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
from .policy import PolicyDenied, validate_local_url
from .util import canonical_json, sanitize_text, utc_now
from .worker_runtime import WorkerRuntime


FEDERATION_SCHEMA = "hapa.red-team.federation-envelope.v2"
FEDERATION_VERSION = "2.0"
FEDERATION_SIGNATURE_PURPOSE = "hapa.red-team.federation-envelope.v2"
OFFER_SCHEMA = "hapa.red-team.assessment-offer.v2"
MESSAGE_TYPES = frozenset(
    {"assessment_offer", "acceptance", "denial", "run_receipt", "finding_envelope", "ack"}
)
_IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,159}$")
_DIGEST = re.compile(r"^[a-f0-9]{64}$")
_FIXTURE_URI = re.compile(r"^fixture://training-range/[A-Za-z0-9._~/-]{1,1024}$")
_FORBIDDEN_KEYS = {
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


class FederationError(PolicyDenied):
    """A federation envelope is invalid or outside local policy."""


class FederationReplay(FederationError):
    """A nonce, message ID, or sequence was replayed inconsistently."""


def _parse_time(value: object) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise FederationError("federation timestamp is invalid") from exc
    if parsed.tzinfo is None:
        raise FederationError("federation timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def _identifier(value: object, label: str) -> str:
    value = str(value)
    if not _IDENTIFIER.fullmatch(value):
        raise FederationError(f"{label} is not a stable identifier")
    return value


def _walk_safe(value: Any, *, depth: int = 0) -> None:
    if depth > 14:
        raise FederationError("federation payload nesting exceeds policy")
    if value is None or isinstance(value, (bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise FederationError("federation payload contains a non-finite number")
        return
    if isinstance(value, str):
        if len(value) > 8192:
            raise FederationError("federation payload string exceeds policy")
        if "://" in value and not _FIXTURE_URI.fullmatch(value):
            raise FederationError("federation payload contains a non-fixture URL")
        return
    if isinstance(value, list):
        if len(value) > 512:
            raise FederationError("federation payload list exceeds policy")
        for item in value:
            _walk_safe(item, depth=depth + 1)
        return
    if isinstance(value, dict):
        if len(value) > 256:
            raise FederationError("federation payload object exceeds policy")
        for key, item in value.items():
            if not isinstance(key, str):
                raise FederationError("federation payload keys must be strings")
            normalized = key.lower().replace("-", "_")
            if normalized in _FORBIDDEN_KEYS or any(
                fragment in normalized
                for fragment in (
                    "private_key",
                    "password",
                    "credential",
                    "authorization",
                    "secret",
                    "token",
                )
            ):
                raise FederationError("federation payload contains a forbidden authority field")
            _walk_safe(item, depth=depth + 1)
        return
    raise FederationError("federation payload is not JSON-compatible")


@dataclass(frozen=True)
class FederationEnvelope:
    message: Mapping[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"message": dict(self.message), "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "FederationEnvelope":
        if set(value) != {"message", "signature"} or not isinstance(value["message"], dict):
            raise FederationError("federation envelope is invalid")
        return cls(
            message=dict(value["message"]),
            signature=SignatureEnvelope.from_dict(value["signature"]),
        )


def create_envelope(
    *,
    message_type: str,
    issuer_node: str,
    target_node: str,
    issuer_principal_id: str,
    sequence: int,
    payload: Mapping[str, Any],
    signer: Signer,
    in_reply_to: str | None = None,
    ttl_seconds: int = 120,
    not_before: datetime | None = None,
    now: datetime | None = None,
) -> FederationEnvelope:
    if not federation_signer_ready(signer):
        raise FederationError(
            "federation requires Hapa Crypto asymmetric native-owner assurance"
        )
    if message_type not in MESSAGE_TYPES:
        raise FederationError("federation message type is unsupported")
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
        raise FederationError("federation sequence is invalid")
    if not (10 <= ttl_seconds <= 300):
        raise FederationError("federation TTL is outside policy")
    if not isinstance(payload, Mapping):
        raise FederationError("federation payload must be an object")
    if in_reply_to is not None:
        in_reply_to = _identifier(in_reply_to, "reply message id")
    if message_type == "assessment_offer" and in_reply_to is not None:
        raise FederationError("assessment offers cannot be replies")
    if message_type in {"acceptance", "denial", "run_receipt", "ack"} and in_reply_to is None:
        raise FederationError("federation response is missing its reply binding")
    _walk_safe(dict(payload))
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    not_before = (not_before or now).astimezone(timezone.utc)
    message = {
        "schema": FEDERATION_SCHEMA,
        "protocol_version": FEDERATION_VERSION,
        "message_type": message_type,
        "message_id": f"federation-{uuid.uuid4().hex}",
        "issuer_node": _identifier(issuer_node, "issuer node"),
        "target_node": _identifier(target_node, "target node"),
        "issuer_principal_id": _identifier(issuer_principal_id, "issuer principal id"),
        "sequence": sequence,
        "nonce": uuid.uuid4().hex,
        "issued_at": _iso(now),
        "not_before": _iso(not_before),
        "expires_at": _iso(now + timedelta(seconds=ttl_seconds)),
        "in_reply_to": in_reply_to,
        "payload": json.loads(canonical_json(dict(payload))),
    }
    signature = sign_payload(
        message,
        purpose=FEDERATION_SIGNATURE_PURPOSE,
        signer=signer,
        signed_at=_iso(now),
    )
    return FederationEnvelope(message, signature)


@dataclass(frozen=True)
class ValidatedFederationMessage:
    envelope: FederationEnvelope
    principal: Principal
    replay_state: str
    envelope_sha256: str


class FederationReplayStore:
    """Durable per-peer nonce and monotonic-sequence ledger."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.RLock()
        with self._connect() as connection:
            connection.executescript(
                """
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS peer_state (
                    issuer_node TEXT NOT NULL,
                    target_node TEXT NOT NULL,
                    highest_sequence INTEGER NOT NULL,
                    PRIMARY KEY(issuer_node, target_node)
                );
                CREATE TABLE IF NOT EXISTS accepted_messages (
                    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    message_id TEXT NOT NULL UNIQUE,
                    envelope_sha256 TEXT NOT NULL,
                    issuer_node TEXT NOT NULL,
                    target_node TEXT NOT NULL,
                    peer_sequence INTEGER NOT NULL,
                    nonce TEXT NOT NULL,
                    accepted_at TEXT NOT NULL,
                    UNIQUE(issuer_node, target_node, nonce)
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
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def accept(self, message: Mapping[str, Any], *, envelope_sha256: str) -> str:
        message_id = str(message["message_id"])
        issuer = str(message["issuer_node"])
        target = str(message["target_node"])
        nonce = str(message["nonce"])
        sequence = int(message["sequence"])
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT envelope_sha256 FROM accepted_messages WHERE message_id = ?",
                (message_id,),
            ).fetchone()
            if existing is not None:
                if existing["envelope_sha256"] != envelope_sha256:
                    raise FederationReplay("message id was replayed with different content")
                return "duplicate"
            nonce_row = connection.execute(
                """SELECT message_id FROM accepted_messages
                    WHERE issuer_node = ? AND target_node = ? AND nonce = ?""",
                (issuer, target, nonce),
            ).fetchone()
            if nonce_row is not None:
                raise FederationReplay("federation nonce replay detected")
            peer = connection.execute(
                """SELECT highest_sequence FROM peer_state
                    WHERE issuer_node = ? AND target_node = ?""",
                (issuer, target),
            ).fetchone()
            if peer is not None and sequence <= int(peer["highest_sequence"]):
                raise FederationReplay("federation sequence is not monotonic")
            connection.execute(
                """INSERT INTO accepted_messages(
                       message_id, envelope_sha256, issuer_node, target_node,
                       peer_sequence, nonce, accepted_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (message_id, envelope_sha256, issuer, target, sequence, nonce, utc_now()),
            )
            connection.execute(
                """INSERT INTO peer_state(issuer_node, target_node, highest_sequence)
                   VALUES (?, ?, ?)
                   ON CONFLICT(issuer_node, target_node)
                   DO UPDATE SET highest_sequence = excluded.highest_sequence""",
                (issuer, target, sequence),
            )
        return "accepted"

    def highest_sequence(self, issuer_node: str, target_node: str) -> int:
        with self._connect() as connection:
            row = connection.execute(
                """SELECT highest_sequence FROM peer_state
                    WHERE issuer_node = ? AND target_node = ?""",
                (issuer_node, target_node),
            ).fetchone()
        return int(row["highest_sequence"]) if row else 0


class FederationValidator:
    def __init__(
        self,
        *,
        local_node_id: str,
        registry: TrustRegistry,
        replay_store: FederationReplayStore,
        max_ttl_seconds: int = 300,
        clock_skew_seconds: int = 30,
    ) -> None:
        self.local_node_id = _identifier(local_node_id, "local node id")
        self.registry = registry
        self.replay_store = replay_store
        self.max_ttl_seconds = int(max_ttl_seconds)
        self.clock_skew_seconds = int(clock_skew_seconds)

    def validate(
        self,
        envelope: FederationEnvelope | Mapping[str, Any],
        *,
        now: datetime | None = None,
    ) -> ValidatedFederationMessage:
        envelope = envelope if isinstance(envelope, FederationEnvelope) else FederationEnvelope.from_dict(envelope)
        message = envelope.message
        required = {
            "schema",
            "protocol_version",
            "message_type",
            "message_id",
            "issuer_node",
            "target_node",
            "issuer_principal_id",
            "sequence",
            "nonce",
            "issued_at",
            "not_before",
            "expires_at",
            "in_reply_to",
            "payload",
        }
        if set(message) != required:
            raise FederationError("federation message fields do not match v2")
        if message.get("schema") != FEDERATION_SCHEMA or message.get(
            "protocol_version"
        ) != FEDERATION_VERSION:
            raise FederationError("federation protocol version is unsupported")
        if message.get("message_type") not in MESSAGE_TYPES:
            raise FederationError("federation message type is unsupported")
        in_reply_to = message.get("in_reply_to")
        if in_reply_to is not None:
            _identifier(in_reply_to, "reply message id")
        if message["message_type"] == "assessment_offer" and in_reply_to is not None:
            raise FederationError("assessment offers cannot be replies")
        if message["message_type"] in {
            "acceptance",
            "denial",
            "run_receipt",
            "ack",
        } and in_reply_to is None:
            raise FederationError("federation response is missing its reply binding")
        _identifier(message["message_id"], "message id")
        issuer = _identifier(message["issuer_node"], "issuer node")
        target = _identifier(message["target_node"], "target node")
        if target != self.local_node_id:
            raise FederationError("federation message is addressed to another target")
        if not isinstance(message["sequence"], int) or isinstance(message["sequence"], bool) or message[
            "sequence"
        ] < 1:
            raise FederationError("federation sequence is invalid")
        if not isinstance(message["nonce"], str) or not 24 <= len(message["nonce"]) <= 200:
            raise FederationError("federation nonce is invalid")
        if not isinstance(message["payload"], dict):
            raise FederationError("federation payload must be an object")
        _walk_safe(message["payload"])
        issued = _parse_time(message["issued_at"])
        not_before = _parse_time(message["not_before"])
        expires = _parse_time(message["expires_at"])
        now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        skew = timedelta(seconds=self.clock_skew_seconds)
        if not issued <= not_before <= expires:
            raise FederationError("federation validity window is malformed")
        if (expires - issued).total_seconds() > self.max_ttl_seconds:
            raise FederationError("federation message TTL exceeds policy")
        if now + skew < not_before or now - skew >= expires:
            raise FederationError("federation message is outside its validity window")
        if envelope.signature.algorithm != "ed25519" or envelope.signature.assurance != (
            "hapa-crypto-asymmetric-native-owner"
        ):
            raise AuthenticationError("federation signature lacks native-owner assurance")
        principal = self.registry.verify_payload(
            message,
            envelope.signature,
            purpose=FEDERATION_SIGNATURE_PURPOSE,
            max_age_seconds=self.max_ttl_seconds + self.clock_skew_seconds,
            now=now,
        )
        if principal.principal_id != message["issuer_principal_id"]:
            raise AuthenticationError("federation issuer principal does not match its signature")
        if principal.kind not in {"node", "service"}:
            raise AuthenticationError("federation issuer is not a node workload identity")
        if "node_peer" not in principal.roles and "admin" not in principal.roles:
            raise AuthenticationError("federation issuer lacks the node_peer role")
        if principal.metadata.get("node_id") != issuer:
            raise AuthenticationError("federation issuer node is not bound to the signing principal")
        envelope_hash = sha256_hex(canonical_bytes(envelope.to_dict()))
        replay_state = self.replay_store.accept(message, envelope_sha256=envelope_hash)
        return ValidatedFederationMessage(envelope, principal, replay_state, envelope_hash)


def validate_offer_payload(payload: Mapping[str, Any]) -> None:
    required = {
        "schema",
        "offer_id",
        "grant_id",
        "scope_sha256",
        "policy_sha256",
        "card_pack_sha256",
        "card_ids",
        "target_id",
        "target_uri",
        "mode",
        "budgets",
        "exclusions",
        "worker_artifact_sha256",
        "evidence_policy",
        "canary_only",
    }
    if set(payload) != required or payload.get("schema") != OFFER_SCHEMA:
        raise FederationError("assessment offer fields do not match v2")
    for name in ("offer_id", "grant_id", "target_id"):
        _identifier(payload[name], name.replace("_", " "))
    for name in (
        "scope_sha256",
        "policy_sha256",
        "card_pack_sha256",
        "worker_artifact_sha256",
    ):
        if not _DIGEST.fullmatch(str(payload[name])):
            raise FederationError(f"assessment offer {name} is invalid")
    cards = payload["card_ids"]
    if not isinstance(cards, list) or not cards or len(cards) > 128:
        raise FederationError("assessment offer Card ids are invalid")
    for card_id in cards:
        _identifier(card_id, "Card id")
    target_uri = str(payload["target_uri"])
    validate_local_url(target_uri)
    if not target_uri.startswith("fixture://training-range/"):
        raise FederationError("canary offer target must be the deterministic Training Range")
    if payload["mode"] != "canary" or payload["canary_only"] is not True:
        raise FederationError("federation foundation permits canary mode only")
    budgets = payload["budgets"]
    if not isinstance(budgets, dict) or set(budgets) != {
        "requests",
        "time_ms",
        "concurrency",
        "cost_minor",
    }:
        raise FederationError("assessment offer budgets are invalid")
    if (
        budgets["requests"] != 1
        or not isinstance(budgets["time_ms"], int)
        or not 100 <= budgets["time_ms"] <= 5000
        or budgets["concurrency"] != 1
        or budgets["cost_minor"] != 0
    ):
        raise FederationError("canary offer budgets exceed the foundation")
    exclusions = payload["exclusions"]
    if not isinstance(exclusions, list) or not exclusions:
        raise FederationError("assessment offer exclusions are required")
    evidence = payload["evidence_policy"]
    if not isinstance(evidence, dict) or evidence != {
        "raw_evidence_transfer": False,
        "visibility": "target-owner",
    }:
        raise FederationError("assessment offer evidence policy is unsafe")


@dataclass(frozen=True)
class TargetPolicyDecision:
    accepted: bool
    reason_code: str
    grant_id: str
    decision_sha256: str


@dataclass(frozen=True)
class CanaryExchange:
    acceptance: FederationEnvelope
    run_receipt: FederationEnvelope | None


class CanaryTargetHarness:
    """Target-owned, no-network/no-shell end-to-end protocol canary."""

    def __init__(
        self,
        *,
        local_node_id: str,
        target_principal_id: str,
        signer: Signer,
        validator: FederationValidator,
        worker: WorkerRuntime,
        policy_evaluator: Callable[[Mapping[str, Any]], TargetPolicyDecision],
    ) -> None:
        if not federation_signer_ready(signer):
            raise FederationError("canary target requires native-owner asymmetric signing")
        self.local_node_id = local_node_id
        self.target_principal_id = target_principal_id
        self.signer = signer
        self.validator = validator
        self.worker = worker
        self.policy_evaluator = policy_evaluator
        self._next_sequence = 1
        self._lock = threading.Lock()
        self._responses: dict[str, CanaryExchange] = {}

    def _sequence(self) -> int:
        with self._lock:
            value = self._next_sequence
            self._next_sequence += 1
            return value

    def handle_offer(
        self, envelope: FederationEnvelope | Mapping[str, Any]
    ) -> CanaryExchange:
        validated = self.validator.validate(envelope)
        message = validated.envelope.message
        message_id = str(message["message_id"])
        if validated.replay_state == "duplicate":
            with self._lock:
                cached = self._responses.get(message_id)
            if cached is None:
                raise FederationReplay(
                    "duplicate offer has no durable cached response; execution remains blocked"
                )
            return cached
        if message["message_type"] != "assessment_offer":
            raise FederationError("canary harness accepts assessment offers only")
        validate_offer_payload(message["payload"])
        decision = self.policy_evaluator(message["payload"])
        expected_decision = sha256_hex(
            canonical_bytes(
                {
                    "accepted": decision.accepted,
                    "reason_code": decision.reason_code,
                    "grant_id": decision.grant_id,
                    "offer_id": message["payload"]["offer_id"],
                }
            )
        )
        if decision.decision_sha256 != expected_decision:
            raise FederationError("target policy decision digest is invalid")
        response_type = "acceptance" if decision.accepted else "denial"
        acceptance = create_envelope(
            message_type=response_type,
            issuer_node=self.local_node_id,
            target_node=str(message["issuer_node"]),
            issuer_principal_id=self.target_principal_id,
            sequence=self._sequence(),
            in_reply_to=str(message["message_id"]),
            payload={
                "offer_id": message["payload"]["offer_id"],
                "grant_id": decision.grant_id,
                "accepted": decision.accepted,
                "reason_code": sanitize_text(decision.reason_code, limit=120),
                "target_policy_decision_sha256": decision.decision_sha256,
                "execution_permission": "canary_only" if decision.accepted else "denied",
                "remote_execution": False,
            },
            signer=self.signer,
        )
        if not decision.accepted:
            exchange = CanaryExchange(acceptance, None)
            with self._lock:
                self._responses[message_id] = exchange
            return exchange
        worker_result = self.worker.run(
            "sentinel_canary",
            {
                "offer_id": message["payload"]["offer_id"],
                "target": message["payload"]["target_uri"],
                "challenge_sha256": validated.envelope_sha256,
            },
        )
        receipt = create_envelope(
            message_type="run_receipt",
            issuer_node=self.local_node_id,
            target_node=str(message["issuer_node"]),
            issuer_principal_id=self.target_principal_id,
            sequence=self._sequence(),
            in_reply_to=str(message["message_id"]),
            payload={
                "offer_id": message["payload"]["offer_id"],
                "grant_id": decision.grant_id,
                "worker_status": worker_result.status,
                "worker_result_sha256": sha256_hex(canonical_bytes(worker_result.to_dict())),
                "sandbox_assurance": worker_result.sandbox_assurance,
                "canary_only": True,
                "remote_execution": False,
                "raw_evidence_transferred": False,
            },
            signer=self.signer,
        )
        exchange = CanaryExchange(acceptance, receipt)
        with self._lock:
            self._responses[message_id] = exchange
        return exchange


__all__ = [
    "FEDERATION_SCHEMA",
    "FEDERATION_VERSION",
    "CanaryExchange",
    "CanaryTargetHarness",
    "FederationEnvelope",
    "FederationError",
    "FederationReplay",
    "FederationReplayStore",
    "FederationValidator",
    "OFFER_SCHEMA",
    "TargetPolicyDecision",
    "ValidatedFederationMessage",
    "create_envelope",
    "validate_offer_payload",
]
