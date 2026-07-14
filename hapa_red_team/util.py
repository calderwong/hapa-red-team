"""Small dependency-free helpers used across adapters."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(bearer)\s+[a-z0-9._~+/-]+=*"),
    re.compile(r"(?i)\b(api[_ -]?key|token|password|passwd|secret)\b\s*[:=]\s*[^\s,;]+"),
    re.compile(r"\b(?:sk|ghp|github_pat)_[A-Za-z0-9_-]{12,}\b"),
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def content_hash(value: Any) -> str:
    raw = value if isinstance(value, str) else canonical_json(value)
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def sanitize_text(value: object, *, limit: int = 500) -> str:
    """Return a compact, share-safe summary; never a raw evidence container."""
    text = " ".join(str(value).replace("\x00", "").split())
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text[:limit]


def public_copy(value: Any) -> Any:
    """Recursively scrub free-form strings before a shareable projection."""
    if isinstance(value, dict):
        return {str(key): public_copy(item) for key, item in value.items()}
    if isinstance(value, list):
        return [public_copy(item) for item in value]
    if isinstance(value, tuple):
        return [public_copy(item) for item in value]
    if isinstance(value, str):
        return sanitize_text(value, limit=1000)
    return value
