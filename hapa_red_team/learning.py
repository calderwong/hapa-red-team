"""Explainable Avatar learning and receipt-gated reward trust projections.

This module owns local projections only.  Second Brain owns promoted memory,
Overwind owns replicated Cards, and Hapa Bank owns settlement truth.
"""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping, Sequence

from .operations import _as_datetime, _iso, _safe_identifier, sanitize_operational_payload
from .storage import EventStore
from .util import canonical_json, content_hash, sanitize_text, utc_now


XP_POLICY_VERSION = "hapa.red-team.xp-policy.v2"
REWARD_POLICY_VERSION = "hapa.red-team.reward-policy.v2"
BANK_RECEIPT_SCHEMA = "hapa.bank.settlement-receipt.v1"
LOCAL_NODE_ID = "hapa-red-team-node"
XP_ACTIONS = {
    "recon": "finding.discovered_and_verified",
    "validation": "finding.independently_verified",
    "repair": "resolution.independently_retested",
    "stewardship": "retest.passed",
}
ACTIVE_REWARD_STATES = {"proposed", "awaiting_approval", "approved", "settlement_unavailable"}


class LearningPolicyError(RuntimeError):
    """A learning or reward operation failed a local safety policy."""


class OwnerReceiptError(RuntimeError):
    """A native owner receipt is absent, malformed, or bound to other content."""


def _event_id(prefix: str, material: Any) -> str:
    digest = content_hash(material).split(":", 1)[1]
    return f"evt-{prefix}-{digest}"


def _principal(attribution: Mapping[str, Any] | None) -> dict[str, Any]:
    value = dict(attribution or {})
    return {
        "principal_id": value.get("principal_id"),
        "principal_verified": value.get("principal_verified") is True,
        "native_owner_verified": value.get("native_owner_verified") is True,
        "avatar_id": value.get("avatar_id"),
        "attribution_receipt_id": value.get("receipt_id"),
        "verification_mode": value.get("verification_mode"),
    }


class ExperienceLedger:
    """Project explainable XP decisions and append-only reversals."""

    def __init__(self, store: EventStore):
        self.store = store

    @staticmethod
    def enrich_award(payload: Mapping[str, Any]) -> dict[str, Any]:
        item = dict(payload)
        category = str(item.get("category") or item.get("track") or "")
        amount = int(item.get("amount", item.get("delta", 0)) or 0)
        actor = _principal(item.get("actor_attribution") or {})
        source = item.get("source")
        if not isinstance(source, Mapping):
            source = {
                "finding_id": item.get("finding_id"),
                "run_id": item.get("run_id"),
                "source_event": "xp.awarded",
            }
        formula = item.get("formula")
        if not isinstance(formula, Mapping):
            formula = {
                "expression": "eligible_points",
                "base_points": amount,
                "multipliers": [],
                "caps_applied": [],
                "result": amount,
            }
        receipt = item.get("receipt_details")
        if not isinstance(receipt, Mapping):
            receipt = {
                "receipt_id": item.get("receipt"),
                "owner": LOCAL_NODE_ID,
                "kind": "local_append_only_event",
                "event_id": item.get("event_id") or item.get("id"),
            }
        return {
            **item,
            "action": item.get("action") or XP_ACTIONS.get(category, "security.work_recorded"),
            "category": category,
            "formula": dict(formula),
            "policy_version": item.get("policy_version") or XP_POLICY_VERSION,
            "source": dict(source),
            "verified_principal": actor,
            "receipt_details": dict(receipt),
            "zero_award_reason": item.get("zero_award_reason"),
            "reversal": item.get("reversal"),
            "effective_delta": amount,
        }

    def record_zero(
        self,
        *,
        avatar_id: str,
        action: str,
        category: str,
        finding_id: str | None,
        run_id: str | None,
        zero_award_reason: str,
        actor_attribution: Mapping[str, Any] | None,
        idempotency_key: str,
        formula: Mapping[str, Any] | None = None,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        avatar_id = _safe_identifier(avatar_id, "Avatar id")
        category = _safe_identifier(category, "XP category")
        idempotency_key = _safe_identifier(idempotency_key, "XP idempotency key")
        reason = sanitize_text(zero_award_reason, limit=240)
        if not reason:
            raise ValueError("zero-award reason is required")
        existing = self.store.find_by_payload(
            "xp.zero_recorded", "idempotency_key", idempotency_key
        )
        if existing is not None:
            return self.enrich_award(existing["payload"])
        recorded_at = _iso(now)
        digest = content_hash(idempotency_key).split(":", 1)[1]
        event_key = f"xp-zero-{digest}"
        value = {
            "schema": "hapa.red-team.experience-event.v1",
            "id": event_key,
            "event_id": event_key,
            "avatar_id": avatar_id,
            "actor_attribution": dict(actor_attribution or {}),
            "track": category,
            "category": category,
            "action": sanitize_text(action, limit=120),
            "amount": 0,
            "delta": 0,
            "effective_delta": 0,
            "reason": reason,
            "zero_award_reason": reason,
            "finding_id": finding_id,
            "run_id": run_id or "run-not-applicable",
            "idempotency_key": idempotency_key,
            "policy_version": XP_POLICY_VERSION,
            "formula": sanitize_operational_payload(
                formula
                or {
                    "expression": "eligible ? points : 0",
                    "base_points": 0,
                    "multipliers": [],
                    "caps_applied": [reason],
                    "result": 0,
                }
            ),
            "source": {
                "finding_id": finding_id,
                "run_id": run_id,
                "source_event": "xp.zero_recorded",
            },
            "verified_principal": _principal(actor_attribution),
            "receipt": f"local:{event_key}",
            "receipt_details": {
                "receipt_id": f"local:{event_key}",
                "owner": LOCAL_NODE_ID,
                "kind": "local_append_only_event",
                "event_id": event_key,
            },
            "reversal": None,
            "occurred_at": recorded_at,
            "awarded_at": recorded_at,
            "created_at": recorded_at,
            "status": "active",
        }
        try:
            self.store.append(
                "avatar", avatar_id, "xp.zero_recorded", value,
                event_id=_event_id("xp-zero", idempotency_key),
                occurred_at=recorded_at,
            )
        except sqlite3.IntegrityError:
            winner = self.store.find_by_payload(
                "xp.zero_recorded", "idempotency_key", idempotency_key
            )
            if winner is None:
                raise
            value = winner["payload"]
        return self.enrich_award(value)

    def reverse(
        self,
        xp_event_id: str,
        *,
        reason: str,
        actor_attribution: Mapping[str, Any],
        receipt_id: str,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        xp_event_id = _safe_identifier(xp_event_id, "XP event id")
        receipt_id = _safe_identifier(receipt_id, "reversal receipt id")
        original = next(
            (item for item in self.events(include_reversed=True) if item["event_id"] == xp_event_id),
            None,
        )
        if original is None:
            raise KeyError(xp_event_id)
        if original.get("reversal") is not None:
            return dict(original["reversal"])
        actor = _principal(actor_attribution)
        if not actor["principal_verified"]:
            raise LearningPolicyError("XP reversal requires a verified principal")
        body = {
            "schema": "hapa.red-team.experience-reversal.v1",
            "reversal_id": f"xp-reversal-{content_hash(receipt_id).split(':', 1)[1]}",
            "xp_event_id": xp_event_id,
            "avatar_id": original["avatar_id"],
            "category": original["category"],
            "reversed_delta": -int(original.get("amount", original.get("delta", 0))),
            "reason": sanitize_text(reason, limit=240),
            "verified_principal": actor,
            "receipt_id": receipt_id,
            "recorded_at": _iso(now),
        }
        self.store.append(
            "avatar",
            original["avatar_id"],
            "xp.reversed",
            body,
            event_id=_event_id("xp-reversal", {"event": xp_event_id, "receipt": receipt_id}),
            occurred_at=body["recorded_at"],
        )
        return body

    def events(self, *, include_reversed: bool = True) -> list[dict[str, Any]]:
        reversals = {
            event["payload"]["xp_event_id"]: event["payload"]
            for event in self.store.iter_events(event_type="xp.reversed")
        }
        results: list[dict[str, Any]] = []
        for event_type in ("xp.awarded", "xp.zero_recorded"):
            for event in self.store.iter_events(event_type=event_type):
                item = self.enrich_award(event["payload"])
                reversal = reversals.get(item["event_id"])
                if reversal is not None:
                    item["reversal"] = reversal
                    item["effective_delta"] = 0
                    item["status"] = "reversed"
                if include_reversed or reversal is None:
                    results.append(item)
        return sorted(results, key=lambda item: (item.get("occurred_at", ""), item["event_id"]))

    def reconciliation(self) -> dict[str, Any]:
        totals: dict[str, dict[str, Any]] = {}
        raw_awards = 0
        reversals = 0
        zero_decisions = 0
        for event in self.events(include_reversed=True):
            amount = int(event.get("amount", event.get("delta", 0)))
            raw_awards += amount
            if event.get("zero_award_reason"):
                zero_decisions += 1
            if event.get("reversal") is not None:
                reversals += amount
            effective = int(event.get("effective_delta", amount))
            item = totals.setdefault(
                event["avatar_id"],
                {"avatar_id": event["avatar_id"], "total": 0, "tracks": {}},
            )
            item["total"] += effective
            item["tracks"][event["category"]] = (
                item["tracks"].get(event["category"], 0) + effective
            )
        projected_total = sum(item["total"] for item in totals.values())
        ledger_total = raw_awards - reversals
        return {
            "schema": "hapa.red-team.xp-reconciliation.v1",
            "policy_version": XP_POLICY_VERSION,
            "events": len(self.events(include_reversed=True)),
            "zero_award_decisions": zero_decisions,
            "raw_awards": raw_awards,
            "reversed_awards": reversals,
            "ledger_total": ledger_total,
            "projected_total": projected_total,
            "balanced": ledger_total == projected_total,
            "totals": sorted(totals.values(), key=lambda item: item["avatar_id"]),
            "source": "append_only_event_ledger",
        }


class MemoryTrustCenter:
    """Preview sanitized Avatar memories and their owner-controlled lifecycle."""

    def __init__(self, store: EventStore):
        self.store = store

    def _memory(self, memory_id: str) -> dict[str, Any]:
        memory_id = _safe_identifier(memory_id, "memory id")
        event = self.store.find_by_payload("avatar.memory_recorded", "memory_id", memory_id)
        if event is None:
            event = self.store.find_by_payload("avatar.memory_recorded", "id", memory_id)
        if event is None:
            raise KeyError(memory_id)
        return dict(event["payload"])

    def preview(self, memory_id: str) -> dict[str, Any]:
        original = self._memory(memory_id)
        corrections = [
            event["payload"]
            for event in self.store.iter_events(event_type="avatar.memory_corrected")
            if event["payload"].get("memory_id") == memory_id
        ]
        promotions = [
            event["payload"]
            for event in self.store.iter_events(event_type="avatar.memory_promoted")
            if event["payload"].get("memory_id") == memory_id
        ]
        current_summary = (
            corrections[-1]["corrected_summary"] if corrections else original["summary"]
        )
        current_hash = content_hash(current_summary)
        promotion = promotions[-1] if promotions else None
        sanitizer_passed = (
            sanitize_text(current_summary, limit=500) == current_summary
            and original.get("contains_raw_evidence") is False
        )
        return {
            "schema": "hapa.red-team.memory-preview.v1",
            "memory_id": memory_id,
            "avatar_id": original["avatar_id"],
            "kind": original["kind"],
            "title": original["title"],
            "summary": current_summary,
            "summary_hash": current_hash,
            "sanitizer": {
                "passed": sanitizer_passed,
                "contains_raw_evidence": original.get("contains_raw_evidence") is not False,
                "original_hash_valid": content_hash(original["summary"]) == original["summary_hash"],
                "bounded_characters": len(current_summary),
                "policy": "sanitized-summary-only",
            },
            "visibility": original.get("visibility", "private"),
            "confidence": original.get("confidence", "soft"),
            "lifecycle": {
                "local": {
                    "state": "recorded",
                    "owner": original.get("residency_owner", LOCAL_NODE_ID),
                    "receipt": original.get("receipt"),
                },
                "outbox": {
                    "state": original.get("outbox_state", "unknown"),
                    "promotion_state": original.get("promotion_state", "local_only"),
                },
                "promoted": {
                    "state": "promoted" if promotion else "not_promoted",
                    "owner": "second-brain" if promotion else None,
                    "owner_receipt": promotion,
                },
            },
            "owner_receipt_id": (
                promotion.get("receipt_id") if promotion else original.get("owner_receipt_id")
            ),
            "correction_path": {
                "supported": True,
                "append_only": True,
                "corrections": corrections,
                "next_action": "append_correction" if sanitizer_passed else "review_required",
            },
            "relationship_updates": original.get("relationship_updates", []),
            "state_patch": original.get("state_patch", {}),
            "context_update": original.get("next_turn_context_capsule", {}),
            "references": original.get("references", {}),
            "recorded_at": original.get("recorded_at"),
            "truth_owner": {
                "local_packet": LOCAL_NODE_ID,
                "promoted_memory": "second-brain",
            },
        }

    def previews(self, *, avatar_id: str | None = None) -> list[dict[str, Any]]:
        memory_ids = [
            event["payload"].get("memory_id") or event["payload"].get("id")
            for event in self.store.iter_events(event_type="avatar.memory_recorded")
            if avatar_id is None or event["payload"].get("avatar_id") == avatar_id
        ]
        return [self.preview(memory_id) for memory_id in reversed(memory_ids) if memory_id]

    def correct(
        self,
        memory_id: str,
        *,
        corrected_summary: str,
        reason: str,
        actor_attribution: Mapping[str, Any],
        receipt_id: str,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        original = self._memory(memory_id)
        actor = _principal(actor_attribution)
        if not actor["principal_verified"]:
            raise LearningPolicyError("memory correction requires a verified principal")
        summary = sanitize_text(corrected_summary, limit=500)
        if not summary:
            raise ValueError("corrected memory summary is required")
        receipt_id = _safe_identifier(receipt_id, "correction receipt id")
        prior = self.store.find_by_payload(
            "avatar.memory_corrected", "receipt_id", receipt_id
        )
        if prior is not None:
            if prior["payload"].get("memory_id") != memory_id:
                raise OwnerReceiptError("correction receipt is already bound elsewhere")
            return prior["payload"]
        body = {
            "schema": "hapa.red-team.memory-correction.v1",
            "correction_id": f"memory-correction-{content_hash(receipt_id).split(':', 1)[1]}",
            "memory_id": memory_id,
            "avatar_id": original["avatar_id"],
            "supersedes_summary_hash": self.preview(memory_id)["summary_hash"],
            "corrected_summary": summary,
            "corrected_summary_hash": content_hash(summary),
            "reason": sanitize_text(reason, limit=240),
            "verified_principal": actor,
            "receipt_id": receipt_id,
            "corrected_at": _iso(now),
        }
        self.store.append(
            "memory", memory_id, "avatar.memory_corrected", body,
            event_id=_event_id("memory-correction", receipt_id),
            occurred_at=body["corrected_at"],
        )
        return body

    def record_promotion_receipt(
        self,
        memory_id: str,
        receipt: Mapping[str, Any],
        *,
        signature_verified: bool,
    ) -> dict[str, Any]:
        preview = self.preview(memory_id)
        safe = sanitize_operational_payload(receipt)
        required = {
            "schema", "receipt_id", "owner", "memory_id", "summary_hash",
            "visibility", "ledger_position", "promoted_at",
        }
        if required - set(safe):
            raise OwnerReceiptError("memory owner receipt is incomplete")
        if safe.get("schema") != "hapa.second-brain.memory-receipt.v1":
            raise OwnerReceiptError("memory owner receipt schema is unsupported")
        expected = {
            "owner": "second-brain",
            "memory_id": memory_id,
            "summary_hash": preview["summary_hash"],
            "visibility": preview["visibility"],
        }
        if any(str(safe.get(key)) != str(value) for key, value in expected.items()):
            raise OwnerReceiptError("memory owner receipt is bound to other content")
        if not signature_verified:
            raise OwnerReceiptError("memory owner signature was not verified")
        if not isinstance(safe.get("ledger_position"), int) or safe["ledger_position"] < 1:
            raise OwnerReceiptError("memory owner ledger position is invalid")
        _as_datetime(safe.get("promoted_at"))
        receipt_id = _safe_identifier(safe.get("receipt_id"), "memory owner receipt id")
        existing = self.store.find_by_payload(
            "avatar.memory_promoted", "receipt_id", receipt_id
        )
        if existing is not None:
            if existing["payload"].get("memory_id") != memory_id:
                raise OwnerReceiptError("memory owner receipt was replayed")
            return existing["payload"]
        body = {
            **{key: safe[key] for key in sorted(required)},
            "signature_verified": True,
            "receipt_hash": content_hash({key: safe[key] for key in sorted(required)}),
            "recorded_at": utc_now(),
        }
        self.store.append(
            "memory", memory_id, "avatar.memory_promoted", body,
            event_id=_event_id("memory-promotion", receipt_id),
        )
        return body


class RewardTrustCenter:
    """Build anti-abuse dossiers and verify native Bank settlement receipts."""

    def __init__(
        self,
        store: EventStore,
        *,
        campaign_count_cap: int = 5,
        campaign_amount_minor_cap: int = 50_000,
        two_person_threshold_minor: int = 10_000,
        similarity_threshold: float = 0.90,
    ):
        self.store = store
        self.campaign_count_cap = int(campaign_count_cap)
        self.campaign_amount_minor_cap = int(campaign_amount_minor_cap)
        self.two_person_threshold_minor = int(two_person_threshold_minor)
        self.similarity_threshold = float(similarity_threshold)

    def record_similarity(
        self,
        *,
        finding_id: str,
        fingerprint: str,
        source_node_id: str,
        compared_node_id: str,
        similarity: float,
        source_receipt_id: str,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        finding_id = _safe_identifier(finding_id, "finding id")
        source_node_id = _safe_identifier(source_node_id, "source node id")
        compared_node_id = _safe_identifier(compared_node_id, "compared node id")
        source_receipt_id = _safe_identifier(source_receipt_id, "similarity receipt id")
        if not 0 <= float(similarity) <= 1:
            raise ValueError("similarity must be between zero and one")
        body = {
            "schema": "hapa.red-team.cross-node-similarity.v1",
            "finding_id": finding_id,
            "fingerprint": sanitize_text(fingerprint, limit=200),
            "source_node_id": source_node_id,
            "compared_node_id": compared_node_id,
            "similarity": round(float(similarity), 6),
            "source_receipt_id": source_receipt_id,
            "observed_at": _iso(now),
        }
        existing = self.store.find_by_payload(
            "reward.similarity_observed", "source_receipt_id", source_receipt_id
        )
        if existing is not None:
            if content_hash(existing["payload"]) != content_hash(body):
                raise OwnerReceiptError("similarity receipt was replayed with other content")
            return existing["payload"]
        self.store.append(
            "finding", finding_id, "reward.similarity_observed", body,
            event_id=_event_id("reward-similarity", source_receipt_id),
            occurred_at=body["observed_at"],
        )
        return body

    def record_severity_justification(
        self,
        *,
        finding_id: str,
        prior_severity: str,
        current_severity: str,
        justification: str,
        actor_attribution: Mapping[str, Any],
        receipt_id: str,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        actor = _principal(actor_attribution)
        if not actor["principal_verified"]:
            raise LearningPolicyError("severity justification requires a verified principal")
        body = {
            "schema": "hapa.red-team.severity-justification.v1",
            "finding_id": _safe_identifier(finding_id, "finding id"),
            "prior_severity": _safe_identifier(prior_severity, "prior severity"),
            "current_severity": _safe_identifier(current_severity, "current severity"),
            "justification": sanitize_text(justification, limit=500),
            "verified_principal": actor,
            "receipt_id": _safe_identifier(receipt_id, "severity receipt id"),
            "recorded_at": _iso(now),
        }
        self.store.append(
            "finding", body["finding_id"], "reward.severity_justified", body,
            event_id=_event_id("severity-justification", body["receipt_id"]),
            occurred_at=body["recorded_at"],
        )
        return body

    def record_approval(
        self,
        proposal: Mapping[str, Any],
        *,
        actor_attribution: Mapping[str, Any],
        approval_receipt_id: str,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        proposal_id = _safe_identifier(
            proposal.get("proposal_id") or proposal.get("id"), "proposal id"
        )
        actor = _principal(actor_attribution)
        if not actor["principal_verified"] or not actor["principal_id"]:
            raise LearningPolicyError("reward approval requires a verified principal")
        chain_ids = {
            value.get("principal_id")
            for value in (proposal.get("actor_chain") or {}).values()
            if isinstance(value, Mapping) and value.get("principal_verified")
        }
        if actor["principal_id"] in chain_ids:
            raise LearningPolicyError("reward approver is not independent from the work chain")
        receipt_id = _safe_identifier(approval_receipt_id, "approval receipt id")
        prior = self.store.find_by_payload(
            "reward.trust_approval_recorded", "approval_receipt_id", receipt_id
        )
        if prior is not None:
            if prior["payload"].get("proposal_id") != proposal_id:
                raise OwnerReceiptError("approval receipt was replayed")
            return prior["payload"]
        existing_principals = {
            event["payload"].get("verified_principal", {}).get("principal_id")
            for event in self.store.iter_events(event_type="reward.trust_approval_recorded")
            if event["payload"].get("proposal_id") == proposal_id
        }
        if actor["principal_id"] in existing_principals:
            raise LearningPolicyError("one principal cannot fill two approval seats")
        body = {
            "schema": "hapa.red-team.reward-trust-approval.v1",
            "proposal_id": proposal_id,
            "proposal_hash": self.proposal_hash(proposal),
            "verified_principal": actor,
            "approval_receipt_id": receipt_id,
            "approved_at": _iso(now),
        }
        self.store.append(
            "reward", proposal_id, "reward.trust_approval_recorded", body,
            event_id=_event_id("reward-trust-approval", receipt_id),
            occurred_at=body["approved_at"],
        )
        return body

    @staticmethod
    def proposal_hash(proposal: Mapping[str, Any]) -> str:
        excluded = {"bank_receipt", "bank_receipt_id", "settlement_state", "status", "state"}
        stable = {key: value for key, value in proposal.items() if key not in excluded}
        return content_hash(stable)

    @staticmethod
    def _bank_write_available(capability: Mapping[str, Any] | None) -> bool:
        value = dict(capability or {})
        operations = set(value.get("supported_operations") or [])
        return bool(
            value.get("owner") == "hapa-bank"
            and value.get("mutation_contract_reviewed") is True
            and "settlement.append" in operations
            and value.get("receipt_schema") == BANK_RECEIPT_SCHEMA
        )

    def record_bank_receipt(
        self,
        proposal: Mapping[str, Any],
        receipt: Mapping[str, Any],
        *,
        bank_capability: Mapping[str, Any],
        verify_signature: Callable[[Mapping[str, Any]], bool],
    ) -> dict[str, Any]:
        if not self._bank_write_available(bank_capability):
            raise OwnerReceiptError("reviewed Hapa Bank mutation capability is unavailable")
        safe = sanitize_operational_payload(receipt)
        required = {
            "schema", "owner", "receipt_id", "proposal_id", "proposal_hash",
            "beneficiary_avatar_id", "amount_minor", "currency", "ledger_position",
            "settled_at", "immutable_hash", "signature",
        }
        if required - set(safe):
            raise OwnerReceiptError("Bank receipt is incomplete")
        stable = {key: safe[key] for key in sorted(required - {"immutable_hash", "signature"})}
        expected = {
            "schema": BANK_RECEIPT_SCHEMA,
            "owner": "hapa-bank",
            "proposal_id": proposal.get("proposal_id") or proposal.get("id"),
            "proposal_hash": self.proposal_hash(proposal),
            "beneficiary_avatar_id": proposal.get("beneficiary_avatar_id"),
            "amount_minor": proposal.get("amount_minor"),
            "currency": proposal.get("currency"),
        }
        if any(safe.get(key) != value for key, value in expected.items()):
            raise OwnerReceiptError("Bank receipt is bound to another proposal")
        if safe.get("immutable_hash") != content_hash(stable):
            raise OwnerReceiptError("Bank receipt immutable hash is invalid")
        if not isinstance(safe.get("ledger_position"), int) or safe["ledger_position"] < 1:
            raise OwnerReceiptError("Bank receipt ledger position is invalid")
        _as_datetime(safe.get("settled_at"))
        if not verify_signature(dict(safe)):
            raise OwnerReceiptError("Bank owner signature was not verified")
        receipt_id = _safe_identifier(safe.get("receipt_id"), "Bank receipt id")
        proposal_id = _safe_identifier(expected["proposal_id"], "proposal id")
        for event in self.store.iter_events(event_type="reward.bank_receipt_verified"):
            prior = event["payload"]
            if prior.get("receipt_id") == receipt_id or prior.get("ledger_position") == safe["ledger_position"]:
                if prior.get("proposal_id") == proposal_id and prior.get("receipt_hash") == content_hash(safe):
                    return prior
                raise OwnerReceiptError("Bank receipt or ledger position was replayed")
        body = {
            **{key: safe[key] for key in sorted(required)},
            "receipt_hash": content_hash(safe),
            "signature_verified": True,
            "payment_state": "paid",
            "recorded_at": utc_now(),
        }
        self.store.append(
            "reward", proposal_id, "reward.bank_receipt_verified", body,
            event_id=_event_id("bank-settlement", receipt_id),
        )
        return body

    def dossier(
        self,
        proposal: Mapping[str, Any],
        finding: Mapping[str, Any],
        *,
        proposals: Sequence[Mapping[str, Any]] = (),
        findings_by_id: Mapping[str, Mapping[str, Any]] | None = None,
        bank_capability: Mapping[str, Any] | None = None,
        now: datetime | str | None = None,
    ) -> dict[str, Any]:
        proposal_id = str(proposal.get("proposal_id") or proposal.get("id"))
        proposal_hash = self.proposal_hash(proposal)
        amount = int(proposal.get("amount_minor", 0) or 0)
        source_node_id = str(proposal.get("source_node_id") or LOCAL_NODE_ID)
        chain = proposal.get("actor_chain") or {}
        chain_principals = [
            value.get("principal_id")
            for value in chain.values()
            if isinstance(value, Mapping) and value.get("principal_verified")
        ]
        chain_unique = (
            len(chain_principals) == len(chain)
            and len(set(chain_principals)) == len(chain_principals)
            and None not in chain_principals
        )
        chain_native = len(chain) >= 4 and all(
            isinstance(value, Mapping)
            and value.get("principal_verified") is True
            and value.get("native_owner_verified") is True
            for value in chain.values()
        )
        approvals: list[dict[str, Any]] = []
        for event_type in ("reward.approved", "reward.trust_approval_recorded"):
            for event in self.store.iter_events(event_type=event_type):
                payload = event["payload"]
                if payload.get("proposal_id") != proposal_id:
                    continue
                actor = payload.get("verified_principal") or _principal(
                    payload.get("actor_attribution") or {}
                )
                approvals.append(
                    {
                        "event_id": event["event_id"],
                        "receipt_id": payload.get("approval_receipt_id")
                        or payload.get("actor_attribution_receipt_id"),
                        "principal": actor,
                        "approved_at": payload.get("approved_at") or event["occurred_at"],
                    }
                )
        independent_approval_principals = {
            item["principal"].get("principal_id")
            for item in approvals
            if item["principal"].get("principal_verified")
            and item["principal"].get("principal_id") not in set(chain_principals)
        }
        required_approvals = 2 if amount >= self.two_person_threshold_minor else 1
        approval_gate = len(independent_approval_principals) >= required_approvals

        original_event = self.store.find_by_payload(
            "finding.created", "id", finding.get("id")
        )
        original_severity = (
            original_event["payload"].get("severity") if original_event else finding.get("severity")
        )
        severity_changed = original_severity != finding.get("severity")
        severity_justifications = [
            event["payload"]
            for event in self.store.iter_events(event_type="reward.severity_justified")
            if event["payload"].get("finding_id") == finding.get("id")
            and event["payload"].get("prior_severity") == original_severity
            and event["payload"].get("current_severity") == finding.get("severity")
        ]
        severity_gate = not severity_changed or bool(severity_justifications)

        similarities = [
            event["payload"]
            for event in self.store.iter_events(event_type="reward.similarity_observed")
            if event["payload"].get("finding_id") == finding.get("id")
        ]
        high_similarity = [
            item for item in similarities if float(item.get("similarity", 0)) >= self.similarity_threshold
        ]
        similarity_gate = source_node_id == LOCAL_NODE_ID and not high_similarity
        if source_node_id != LOCAL_NODE_ID:
            similarity_gate = bool(similarities) and not high_similarity

        active_same_finding = [
            item for item in proposals
            if item.get("finding_id") == proposal.get("finding_id")
            and item.get("state") in ACTIVE_REWARD_STATES
        ]
        duplicate_gate = len(active_same_finding) <= 1
        by_id = dict(findings_by_id or {})
        campaign = []
        for item in proposals:
            other = by_id.get(str(item.get("finding_id")))
            if other is None:
                continue
            if (
                other.get("target_id") == finding.get("target_id")
                and other.get("card_id") == finding.get("card_id")
                and item.get("state") in ACTIVE_REWARD_STATES
            ):
                campaign.append(item)
        if not campaign and proposal:
            campaign = [proposal]
        campaign_amount = sum(int(item.get("amount_minor", 0) or 0) for item in campaign)
        campaign_gate = (
            len(campaign) <= self.campaign_count_cap
            and campaign_amount <= self.campaign_amount_minor_cap
        )

        regression = bool(finding.get("regressions")) or proposal.get("state") in {
            "superseded", "reversed"
        }
        bank_available = self._bank_write_available(bank_capability)
        settlements = [
            event["payload"]
            for event in self.store.iter_events(event_type="reward.bank_receipt_verified")
            if event["payload"].get("proposal_id") == proposal_id
            and event["payload"].get("proposal_hash") == proposal_hash
        ]
        settlement = settlements[-1] if settlements else None
        gates = [
            ("lifecycle_complete", finding.get("status") == "resolved", "verified, repaired, and retested"),
            ("duplicate_guard", duplicate_gate, f"{len(active_same_finding)} active proposal(s) for finding"),
            ("campaign_cap", campaign_gate, f"{len(campaign)} proposal(s), {campaign_amount} minor units"),
            ("cross_node_similarity", similarity_gate, f"{len(high_similarity)} high-similarity match(es)"),
            ("severity_justification", severity_gate, "unchanged" if not severity_changed else "justification required"),
            ("separation_of_duties", chain_unique, f"{len(set(chain_principals))}/{len(chain)} unique verified principals"),
            ("native_actor_chain", chain_native, "all lifecycle actors require native-owner verification"),
            ("approval_threshold", approval_gate, f"{len(independent_approval_principals)}/{required_approvals} independent approval(s)"),
            ("no_regression", not regression, "proposal reverses on regression"),
            ("bank_mutation_capability", bank_available, "reviewed receipt-producing Bank append contract"),
            ("bank_receipt", settlement is not None, "exact immutable owner receipt required"),
        ]
        gate_items = [
            {"gate": gate, "passed": bool(passed), "detail": detail}
            for gate, passed, detail in gates
        ]
        funding_gates = gate_items[:-1]
        eligible = all(item["passed"] for item in funding_gates)
        paid = eligible and settlement is not None and all(item["passed"] for item in gate_items)
        if regression:
            payment_state = "reversed"
        elif paid:
            payment_state = "paid"
        elif bank_available and eligible:
            payment_state = "pending_owner_receipt"
        else:
            payment_state = "unavailable"
        return {
            "schema": "hapa.red-team.reward-trust-dossier.v1",
            "dossier_id": f"reward-dossier-{content_hash(proposal_id).split(':', 1)[1]}",
            "proposal_id": proposal_id,
            "proposal_hash": proposal_hash,
            "policy_version": REWARD_POLICY_VERSION,
            "eligibility_gates": gate_items,
            "eligible_for_funding": eligible,
            "amount_calculation": {
                "severity": finding.get("severity"),
                "base_amount_minor": amount,
                "multipliers": [],
                "caps": {
                    "campaign_count": self.campaign_count_cap,
                    "campaign_amount_minor": self.campaign_amount_minor_cap,
                },
                "result_amount_minor": amount,
                "currency": proposal.get("currency"),
            },
            "proposal": sanitize_operational_payload(proposal),
            "approvals": approvals,
            "approval_threshold": {
                "required": required_approvals,
                "observed": len(independent_approval_principals),
                "met": approval_gate,
            },
            "anti_abuse": {
                "duplicate_active_count": len(active_same_finding),
                "campaign_count": len(campaign),
                "campaign_amount_minor": campaign_amount,
                "similarity_threshold": self.similarity_threshold,
                "similarity_observations": similarities,
                "severity_changed": severity_changed,
                "severity_justifications": severity_justifications,
                "unique_work_principals": sorted(
                    str(value) for value in set(chain_principals) if value
                ),
            },
            "bank_capability": sanitize_operational_payload(bank_capability or {}),
            "settlement_receipt": settlement,
            "payment_state": payment_state,
            "paid": paid,
            "regression": {
                "observed": regression,
                "epoch": finding.get("regression_epoch", 0),
                "proposal_state": proposal.get("state"),
            },
            "reversal": (
                {
                    "required": True,
                    "reason": "finding regression or proposal reversal",
                    "events": [
                        event["payload"]
                        for event_type in ("reward.superseded", "reward.reversed")
                        for event in self.store.iter_events(event_type=event_type)
                        if event["payload"].get("proposal_id") == proposal_id
                    ],
                }
                if regression
                else None
            ),
            "generated_at": _iso(now),
            "truth_owners": {
                "proposal_and_dossier": LOCAL_NODE_ID,
                "settlement": "hapa-bank",
            },
        }


__all__ = [
    "BANK_RECEIPT_SCHEMA",
    "ExperienceLedger",
    "LearningPolicyError",
    "MemoryTrustCenter",
    "OwnerReceiptError",
    "REWARD_POLICY_VERSION",
    "RewardTrustCenter",
    "XP_POLICY_VERSION",
]
