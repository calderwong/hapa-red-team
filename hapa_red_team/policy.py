"""Fail-closed local Scope Grant policy."""

from __future__ import annotations

import ipaddress
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit


class PolicyDenied(ValueError):
    """The requested activity is outside the local release boundary."""


def _parse_time(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise PolicyDenied("scope expiry must include a timezone")
    return parsed.astimezone(timezone.utc)


def validate_local_url(url: str) -> str:
    """Accept deterministic fixtures or literal/exact loopback HTTP endpoints only."""
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except (TypeError, ValueError) as exc:
        raise PolicyDenied("target URL is malformed") from exc
    if parsed.fragment or parsed.username or parsed.password:
        raise PolicyDenied("target URL may not contain credentials or fragments")
    if parsed.scheme == "fixture":
        if parsed.netloc != "training-range" or not parsed.path.startswith("/"):
            raise PolicyDenied("only the registered training-range fixture is supported")
        return url
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise PolicyDenied("only loopback HTTP(S) targets are supported")
    host = parsed.hostname.rstrip(".").lower()
    if host == "localhost":
        raise PolicyDenied("use a literal loopback address; hostnames are disabled against DNS rebinding")
    try:
        if not ipaddress.ip_address(host).is_loopback:
            raise PolicyDenied("public, LAN, and remote targets are disabled")
    except ValueError as exc:
        raise PolicyDenied("hostnames are disabled against DNS rebinding") from exc
    if port is not None and not (1 <= port <= 65535):
        raise PolicyDenied("target port is invalid")
    return url


def validate_target(target: dict) -> None:
    validate_local_url(str(target.get("url", "")))
    if target.get("enabled") is not True:
        raise PolicyDenied("target is not enabled")


def target_origin(url: str) -> str:
    parsed = urlsplit(validate_local_url(url))
    if parsed.scheme == "fixture":
        return f"fixture://{parsed.netloc}"
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    default = 443 if parsed.scheme == "https" else 80
    port = f":{parsed.port}" if parsed.port and parsed.port != default else ""
    return f"{parsed.scheme}://{host}{port}"


def scope_integrity_hash(grant: dict) -> str:
    payload = {key: value for key, value in grant.items() if key != "integrity_hash"}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def authorize(
    target: dict,
    card: dict,
    scopes: list[dict],
    *,
    mode: str,
    method: str = "GET",
    continuous: bool = False,
    now: datetime | None = None,
) -> dict:
    validate_target(target)
    method = method.upper()
    if mode not in {"observation", "simulation", "validation"}:
        raise PolicyDenied("mode is not recognized")
    if mode == "simulation" and urlsplit(str(target.get("url", ""))).scheme != "fixture":
        raise PolicyDenied("simulation mode is restricted to the deterministic Training Range")
    if method not in {"GET", "HEAD"}:
        raise PolicyDenied("only non-mutating HTTP methods are supported")
    if card.get("impact") != "passive":
        raise PolicyDenied("the local release permits passive Cards only")
    if mode == "observation" and card.get("mode") != "observation":
        raise PolicyDenied("Card does not support observation mode")
    if method not in card.get("methods", []):
        raise PolicyDenied("method is not declared by the Card")
    if continuous and (mode != "observation" or card.get("continuous_safe") is not True):
        raise PolicyDenied("continuous watch accepts continuous-safe observation Cards only")
    now = now or datetime.now(timezone.utc)
    for grant in scopes:
        try:
            integrity_ok = (
                isinstance(grant.get("integrity_hash"), str)
                and grant["integrity_hash"] == scope_integrity_hash(grant)
            )
            starts_at = _parse_time(str(grant.get("starts_at", "")))
            destination_ok = target_origin(str(target.get("url", ""))) in grant.get(
                "permitted_destinations", []
            )
            matches = (
                integrity_ok
                and grant.get("status") == "active"
                and grant.get("target_id") == target.get("id")
                and card.get("id") in grant.get("card_ids", [])
                and mode in grant.get("modes", [])
                and method in grant.get("methods", [])
                and grant.get("max_impact") == "passive"
                and starts_at <= now
                and _parse_time(str(grant.get("expires_at", ""))) > now
                and destination_ok
            )
        except (TypeError, ValueError, PolicyDenied):
            matches = False
        if matches:
            return grant
    raise PolicyDenied("no active Scope Grant authorizes this target, Card, mode, and method")


@dataclass(frozen=True)
class RunBudget:
    timeout_seconds: float = 3.0
    max_response_bytes: int = 64 * 1024
    max_findings: int = 20

    def validate(self) -> "RunBudget":
        if not (0.1 <= self.timeout_seconds <= 10):
            raise PolicyDenied("timeout is outside the local safety budget")
        if not (0 <= self.max_response_bytes <= 1024 * 1024):
            raise PolicyDenied("response budget is outside the local safety limit")
        if not (1 <= self.max_findings <= 100):
            raise PolicyDenied("finding budget is outside the local safety limit")
        return self
