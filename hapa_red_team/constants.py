"""Stable product constants and bootstrap fixtures."""

from __future__ import annotations

NODE_ID = "hapa-red-team-node"
SCHEMA_VERSION = "hapa.red-team.v1"
DEFAULT_PORT = 8891
DEFAULT_HOST = "127.0.0.1"

AVATARS = (
    {
        "id": "avatar-vigil",
        "name": "Vigil Scout",
        "role": "reconnaissance",
        "description": "Continuously observes explicitly scoped local surfaces.",
    },
    {
        "id": "avatar-vera",
        "name": "Red Reaper",
        "role": "validation",
        "description": "Independently reproduces findings before credit is awarded.",
    },
    {
        "id": "avatar-patch",
        "name": "Green Healer",
        "role": "repair",
        "description": "Records mitigations and owns evidence-backed resolution work.",
    },
    {
        "id": "avatar-steward",
        "name": "BLUE.NULL Warden",
        "role": "stewardship",
        "description": "Reviews retests, provenance, and reward eligibility.",
    },
    {
        "id": "avatar-approver",
        "name": "Aegis Overwatch",
        "role": "approval",
        "description": "Independently approves eligible reward proposals without settling funds.",
    },
)

ATTACK_CARDS = (
    {
        "id": "card-header-hygiene-v1",
        "name": "Header Hygiene",
        "version": 1,
        "scanner": "security_headers",
        "mode": "observation",
        "continuous_safe": True,
        "impact": "passive",
        "methods": ["GET"],
        "summary": "Observe defensive response-header posture without reading a body.",
        "description": "Observe defensive response-header posture without reading a body.",
        "type": "protocol",
        "requests": 1,
        "checks": ["content-security-policy", "x-content-type-options", "referrer-policy"],
    },
    {
        "id": "card-auth-guard-v1",
        "name": "Authentication Guard",
        "version": 1,
        "scanner": "auth_guard",
        "mode": "observation",
        "continuous_safe": True,
        "impact": "passive",
        "methods": ["GET"],
        "summary": "Confirm a registered protected path rejects an anonymous request.",
        "description": "Confirm a registered protected path rejects an anonymous request.",
        "type": "protocol",
        "requests": 1,
        "checks": ["anonymous-access-denied"],
    },
)

TRAINING_TARGET = {
    "id": "target-training-range",
    "name": "Deterministic Training Range",
    "url": "fixture://training-range/vulnerable",
    "kind": "training_fixture",
    "enabled": True,
    "fixture_profile": "vulnerable-v1",
    "auth_path": "/private",
    "summary": "Offline deterministic fixture; it never opens a network connection.",
    "status": "healthy",
    "scope_grant_id": "scope-training-range-v1",
}

TRAINING_SCOPE = {
    "id": "scope-training-range-v1",
    "target_id": TRAINING_TARGET["id"],
    "card_ids": [card["id"] for card in ATTACK_CARDS],
    "modes": ["observation", "simulation", "validation"],
    "methods": ["GET"],
    "max_impact": "passive",
    "issued_by": "hapa-red-team-bootstrap",
    "starts_at": "2025-01-01T00:00:00Z",
    "expires_at": "2099-12-31T23:59:59Z",
    "nonce": "training-range-v1-nonce",
    "policy_version": "hapa.red-team.scope-policy.v1",
    "status": "active",
}

SEVERITY_XP = {"critical": 80, "high": 50, "medium": 30, "low": 15, "info": 5}
SEVERITY_REWARD_MINOR = {
    "critical": 25000,
    "high": 10000,
    "medium": 5000,
    "low": 2000,
    "info": 500,
}

DOC_ALLOWLIST = {
    "architecture": "ARCHITECTURE.md",
    "rules-of-engagement": "RULES_OF_ENGAGEMENT.md",
    "threat-model": "THREAT_MODEL.md",
    "feature-parity": "FEATURE_PARITY.md",
    "api": "API.md",
    "quickstart": "QUICKSTART.md",
    "persistent-watch-service": "PERSISTENT_WATCH_SERVICE.md",
}
