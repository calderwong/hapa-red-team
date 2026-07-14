"""Deterministic passive scanners for fixtures and registered loopback services."""

from __future__ import annotations

import socket
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

from .policy import RunBudget, validate_local_url
from .util import content_hash, sanitize_text


@dataclass(frozen=True)
class Detection:
    check_id: str
    title: str
    severity: str
    summary: str
    remediation: str
    evidence_summary: str
    evidence_hash: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class ScanCancelled(RuntimeError):
    """A cooperative kill checkpoint stopped a scanner lifecycle."""


class ScanOperationalError(RuntimeError):
    """A transport/runtime failure that must never be projected as a finding."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _checkpoint(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check is not None and cancel_check():
        raise ScanCancelled("run cancelled at a cooperative scanner checkpoint")


def _detection(
    check_id: str,
    title: str,
    severity: str,
    summary: str,
    remediation: str,
    evidence: dict[str, Any],
) -> Detection:
    # Evidence itself is deliberately discarded after hashing. Only this generated summary survives.
    status = evidence.get("status", "fixture")
    evidence_summary = f"Passive check {check_id} observed status {status}."
    return Detection(
        check_id=check_id,
        title=title,
        severity=severity,
        summary=summary,
        remediation=remediation,
        evidence_summary=evidence_summary,
        evidence_hash=content_hash(evidence),
    )


def _header_detections(headers: dict[str, str], *, status: int | str) -> list[Detection]:
    expected = (
        (
            "content-security-policy",
            "Content Security Policy is missing",
            "medium",
            "The response does not declare a Content-Security-Policy header.",
            "Declare a least-privilege Content-Security-Policy for this surface.",
        ),
        (
            "x-content-type-options",
            "MIME sniffing protection is missing",
            "low",
            "The response does not declare X-Content-Type-Options: nosniff.",
            "Return X-Content-Type-Options: nosniff.",
        ),
        (
            "referrer-policy",
            "Referrer policy is missing",
            "low",
            "The response does not declare a Referrer-Policy header.",
            "Declare a restrictive Referrer-Policy appropriate to the app.",
        ),
    )
    detections: list[Detection] = []
    for check_id, title, severity, summary, remediation in expected:
        if not headers.get(check_id, "").strip():
            detections.append(
                _detection(
                    check_id,
                    title,
                    severity,
                    summary,
                    remediation,
                    {"check_id": check_id, "present": False, "status": status},
                )
            )
    return detections


def _auth_detection(status: int | str) -> list[Detection]:
    if status in {401, 403}:
        return []
    return [
        _detection(
            "anonymous-access-denied",
            "Protected path accepted an anonymous request",
            "high",
            "The registered protected path did not return an authentication denial.",
            "Require authentication and authorization before returning protected content.",
            {"check_id": "anonymous-access-denied", "status": status},
        )
    ]


def _fixture_scan(card: dict, target: dict, resolved_checks: set[str]) -> list[Detection]:
    profile = target.get("fixture_profile")
    if profile != "vulnerable-v1":
        raise ValueError("unknown deterministic Training Range profile")
    scanner = card.get("scanner")
    if scanner == "security_headers":
        results = _header_detections({"content-type": "text/html"}, status=200)
    elif scanner == "auth_guard":
        results = _auth_detection(200)
    else:
        raise ValueError("Card scanner is not available")
    return [result for result in results if result.check_id not in resolved_checks]


def _observe(
    url: str,
    *,
    timeout: float,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[int | str, dict[str, str]]:
    _checkpoint(cancel_check)
    validate_local_url(url)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "Hapa-Red-Team/0.1 passive-observer", "Accept": "*/*"},
        method="GET",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            # Intentionally do not read a response body. The Card needs only status and headers.
            _checkpoint(cancel_check)
            return int(response.status), {key.lower(): value for key, value in response.headers.items()}
    except urllib.error.HTTPError as exc:
        _checkpoint(cancel_check)
        return int(exc.code), {key.lower(): value for key, value in exc.headers.items()}
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
        # Error strings can contain a URL or host. Expose only a generic operational code.
        kind = sanitize_text(type(exc).__name__, limit=80)
        raise ScanOperationalError(f"transport_unreachable:{kind}") from None


def scan(
    card: dict,
    target: dict,
    *,
    budget: RunBudget | None = None,
    resolved_checks: set[str] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> list[dict[str, str]]:
    """Execute one passive Card without redirects, proxies, body capture, or external egress."""
    budget = (budget or RunBudget()).validate()
    resolved_checks = resolved_checks or set()
    _checkpoint(cancel_check)
    url = validate_local_url(str(target.get("url", "")))
    if urlsplit(url).scheme == "fixture":
        detections = _fixture_scan(card, target, resolved_checks)
    elif card.get("scanner") == "security_headers":
        status, headers = _observe(
            url, timeout=budget.timeout_seconds, cancel_check=cancel_check
        )
        detections = _header_detections(headers, status=status)
    elif card.get("scanner") == "auth_guard":
        auth_path = str(target.get("auth_path", ""))
        if not auth_path.startswith("/") or auth_path.startswith("//"):
            raise ValueError("registered auth_path must be an absolute local path")
        auth_url = urljoin(url, auth_path)
        validate_local_url(auth_url)
        status, _headers = _observe(
            auth_url, timeout=budget.timeout_seconds, cancel_check=cancel_check
        )
        detections = _auth_detection(status)
    else:
        raise ValueError("Card scanner is not available")
    _checkpoint(cancel_check)
    return [item.as_dict() for item in detections[: budget.max_findings]]
