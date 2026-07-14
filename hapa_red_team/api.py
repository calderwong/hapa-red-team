"""Protected loopback HTTP API and static Watchtower UI adapter."""

from __future__ import annotations

import hmac
import json
import mimetypes
import os
import secrets
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .constants import DEFAULT_HOST, DEFAULT_PORT
from .identity import (
    AuthenticationError,
    AuthorizationError,
    LocalHMACSigner,
    Principal,
    SessionAuthority,
    TrustRegistry,
)
from .policy import PolicyDenied
from .scanners import ScanOperationalError
from .service import Conflict, NotFound, RedTeamService

MAX_REQUEST_BYTES = 64 * 1024
SESSION_AUDIENCE = "hapa-red-team-ui"
READ_PERMISSIONS = (
    "health.read",
    "watch.read",
    "scope.read",
    "evidence.read",
    "telemetry.read",
)
MUTATION_PERMISSIONS = (
    "watch.run",
    "watch.manage",
    "scope.issue",
    "scope.revoke",
    "control.kill",
    "evidence.write",
    "reward.propose",
    "reward.approve",
    "federation.offer",
    "federation.receipt",
)
KNOWN_PERMISSIONS = READ_PERMISSIONS + MUTATION_PERMISSIONS


def ensure_api_token(state_root: Path) -> tuple[str, Path]:
    path = state_root / "api.token"
    if path.exists():
        token = path.read_text(encoding="utf-8").strip()
        if len(token) < 32:
            raise RuntimeError("local API token is invalid")
    else:
        token = secrets.token_urlsafe(36)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(token + "\n")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return token, path


def ensure_telemetry_token(state_root: Path) -> tuple[str, Path]:
    """Create the local telemetry-only bearer, distinct from launcher authority."""
    path = state_root / "telemetry.token"
    if path.exists():
        token = path.read_text(encoding="utf-8").strip()
        if len(token) < 32:
            raise RuntimeError("local telemetry token is invalid")
    else:
        token = secrets.token_urlsafe(36)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(token + "\n")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return token, path


def make_handler(service: RedTeamService, api_token: str, telemetry_token: str):
    registry = TrustRegistry()
    reader_key = LocalHMACSigner.generate("key-ui-reader-local")
    operator_key = LocalHMACSigner.generate("key-ui-operator-local")
    registry.register(
        Principal(
            principal_id="principal-ui-reader",
            kind="human",
            roles=("observer", "scope_admin", "evidence_custodian", "telemetry_reader"),
            key_ids=(reader_key.key_id,),
        ),
        [reader_key],
    )
    registry.register(
        Principal(
            principal_id="principal-ui-operator",
            kind="human",
            roles=(
                "observer",
                "operator",
                "scope_admin",
                "warden",
                "evidence_custodian",
                "reward_proposer",
                "reward_approver",
                "node_peer",
                "telemetry_reader",
            ),
            key_ids=(operator_key.key_id,),
        ),
        [operator_key],
    )
    session_authority = SessionAuthority(
        registry,
        LocalHMACSigner.generate("key-ui-session-local"),
        max_session_seconds=3600,
    )
    web_root = (service.app_root / "web").resolve()

    def issue_bootstrap(
        *,
        origin: str,
        requested_permissions: tuple[str, ...] | list[str] = KNOWN_PERMISSIONS,
        ttl_seconds: int = 120,
    ) -> str:
        return session_authority.create_bootstrap(
            "principal-ui-operator",
            audience=SESSION_AUDIENCE,
            origin=origin,
            requested_permissions=requested_permissions,
            ttl_seconds=ttl_seconds,
        )

    def create_read_session(origin: str) -> str:
        bootstrap = session_authority.create_bootstrap(
            "principal-ui-reader",
            audience=SESSION_AUDIENCE,
            origin=origin,
            requested_permissions=READ_PERMISSIONS,
            ttl_seconds=30,
        )
        return session_authority.exchange_bootstrap(
            bootstrap,
            audience=SESSION_AUDIENCE,
            origin=origin,
            ttl_seconds=3600,
        ).token

    class Handler(BaseHTTPRequestHandler):
        server_version = "HapaRedTeam/0.1"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            # Avoid URLs, tokens, and target-derived content in default logs.
            return

        def _json(
            self,
            status: int,
            payload: Any,
            *,
            cookie: str | None = None,
            cookie_max_age: int = 3600,
        ) -> None:
            body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            if cookie:
                self.send_header(
                    "Set-Cookie",
                    "hapa_red_team_session="
                    f"{cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age={int(cookie_max_age)}",
                )
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, code: str, message: str) -> None:
            self._json(status, {"ok": False, "error": code, "message": message})

        def _bearer_permissions(self) -> frozenset[str]:
            value = self.headers.get("Authorization", "")
            if not value.startswith("Bearer "):
                return frozenset()
            supplied = value[7:]
            if hmac.compare_digest(supplied, api_token):
                return frozenset(KNOWN_PERMISSIONS)
            if hmac.compare_digest(supplied, telemetry_token):
                return frozenset({"telemetry.read"})
            return frozenset()

        def _launcher_bearer_ok(self) -> bool:
            value = self.headers.get("Authorization", "")
            return value.startswith("Bearer ") and hmac.compare_digest(value[7:], api_token)

        def _session_token(self) -> str | None:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            morsel = cookie.get("hapa_red_team_session")
            return morsel.value if morsel else None

        def _valid_host(self) -> bool:
            values = self.headers.get_all("Host", failobj=[])
            if len(values) != 1:
                return False
            expected = str(getattr(self.server, "canonical_host_header", ""))
            return bool(expected and hmac.compare_digest(values[0].strip().lower(), expected))

        def _authorized(self, permission: str, *, write: bool = False) -> bool:
            if permission in self._bearer_permissions():
                return True
            token = self._session_token()
            if not token:
                return False
            expected = str(getattr(self.server, "canonical_origin", ""))
            if write:
                origin = self.headers.get("Origin", "")
                if not origin or not hmac.compare_digest(origin, expected):
                    return False
            try:
                session_authority.verify_session(
                    token,
                    audience=SESSION_AUDIENCE,
                    origin=expected,
                    permission=permission,
                )
                return True
            except (AuthenticationError, AuthorizationError):
                return False

        def _session_permissions(self) -> list[str]:
            bearer_permissions = self._bearer_permissions()
            if bearer_permissions:
                return sorted(bearer_permissions)
            return [
                permission
                for permission in KNOWN_PERMISSIONS
                if self._authorized(permission, write=False)
            ]

        def _authenticated_session_principal_id(self, permission: str) -> str | None:
            """Return the verified browser principal; bearer auth is transport only."""

            if permission in self._bearer_permissions():
                return None
            token = self._session_token()
            if not token:
                return None
            expected = str(getattr(self.server, "canonical_origin", ""))
            principal = session_authority.verify_session(
                token,
                audience=SESSION_AUDIENCE,
                origin=expected,
                permission=permission,
            )
            return principal.principal_id

        def _actor_kwargs(self, body: dict[str, Any], permission: str) -> dict[str, Any]:
            actor_action = body.get("actor_action")
            if actor_action is not None and not isinstance(actor_action, dict):
                raise ValueError("actor_action must be a signed control action object")
            actor_mode = body.get("actor_mode")
            if actor_mode not in {None, "training-range-local-compatibility"}:
                raise ValueError("actor_mode is unsupported")
            return {
                "actor_action": actor_action,
                "authenticated_principal_id": self._authenticated_session_principal_id(
                    permission
                ),
                # Passing False is intentional: an API caller must request the
                # compatibility lane on every operation; a service-wide demo
                # switch cannot silently turn a session into an Avatar.
                "training_range_compatibility": (
                    actor_mode == "training-range-local-compatibility"
                ),
            }

        def _require_valid_host(self) -> bool:
            if self._valid_host():
                return True
            self._error(
                HTTPStatus.MISDIRECTED_REQUEST,
                "invalid_host",
                "Request Host does not match this loopback service.",
            )
            return False

        def _require_auth(self, permission: str = "watch.read", *, write: bool = False) -> bool:
            if self._authorized(permission, write=write):
                return True
            self._error(
                HTTPStatus.UNAUTHORIZED,
                "authentication_required",
                f"A local session with {permission} permission is required.",
            )
            return False

        def _require_bearer(self) -> bool:
            if self._launcher_bearer_ok():
                return True
            self._error(
                HTTPStatus.UNAUTHORIZED,
                "launcher_authentication_required",
                "The mode-0600 launcher token is required.",
            )
            return False

        @staticmethod
        def _get_permission(path: str) -> str:
            if path == "/v1/telemetry":
                return "telemetry.read"
            if path in {"/v1/scopes", "/v1/scope-grants", "/v1/signed-scope-grants"} or path.startswith(
                "/v1/signed-scope-grants/"
            ):
                return "scope.read"
            if path in {
                "/v1/runs",
                "/v1/findings",
                "/v1/memories",
                "/v1/memory-previews",
                "/v1/xp",
                "/v1/xp-events",
                "/v1/xp-reconciliation",
                "/v1/rewards",
                "/v1/reward-proposals",
                "/v1/reward-dossiers",
                "/v1/card-outbox",
                "/v1/bank-status",
                "/v1/diagnostics",
                "/v1/events",
            } or path.startswith("/v1/findings/"):
                return "evidence.read"
            return "watch.read"

        @staticmethod
        def _post_permission(path: str) -> str:
            if path in {
                "/v1/bootstrap",
                "/v1/targets",
                "/v1/scope-grants",
                "/v1/signed-scope-grants",
            }:
                return "scope.issue"
            if path.startswith("/v1/signed-scope-grants/") and path.endswith("/actions"):
                return "scope.revoke"
            if path in {"/v1/runs", "/v1/watch-once", "/v1/watcher"}:
                return "watch.run"
            if path == "/v1/watch-plans" or path.startswith("/v1/watch-plans/") or path == "/v1/supervisor":
                return "watch.manage"
            if path == "/v1/control/kill":
                return "control.kill"
            if path == "/v1/diagnostics/deep":
                return "evidence.read"
            if path == "/v1/reward-proposals" or (
                path.startswith("/v1/findings/") and path.endswith("/reward")
            ):
                return "reward.propose"
            if path.startswith("/v1/reward-proposals/") and path.endswith("/approve"):
                return "reward.approve"
            if path.startswith("/v1/findings/"):
                return "evidence.write"
            if path == "/v1/federation/validate-offer":
                return "federation.offer"
            return "admin"

        def _body(self) -> dict[str, Any]:
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                return {}
            try:
                length = int(raw_length)
            except ValueError as exc:
                raise ValueError("Content-Length is invalid") from exc
            if length < 0 or length > MAX_REQUEST_BYTES:
                raise ValueError("request body exceeds the local API limit")
            if not length:
                return {}
            if self.headers.get_content_type() != "application/json":
                raise ValueError("application/json is required")
            value = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(value, dict):
                raise ValueError("JSON body must be an object")
            return value

        def _static(self, request_path: str) -> bool:
            relative = "index.html" if request_path == "/" else unquote(request_path).lstrip("/")
            if relative.startswith("static/"):
                relative = relative[len("static/") :]
            candidate = (web_root / relative).resolve()
            if web_root not in candidate.parents or not candidate.is_file():
                return False
            data = candidate.read_bytes()
            origin = str(getattr(self.server, "canonical_origin", ""))
            session = create_read_session(origin) if request_path == "/" else None
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mimetypes.guess_type(candidate.name)[0] or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; connect-src 'self'; img-src 'self' data:; "
                "style-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
            )
            if session:
                self.send_header(
                    "Set-Cookie",
                    f"hapa_red_team_session={session}; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600",
                )
            self.end_headers()
            self.wfile.write(data)
            return True

        def do_GET(self) -> None:  # noqa: N802
            if not self._require_valid_host():
                return
            parsed = urlsplit(self.path)
            path = parsed.path
            if path == "/health":
                self._json(HTTPStatus.OK, service.health())
                return
            if path == "/" or (not path.startswith("/v1/") and path != "/capabilities"):
                if self._static(path):
                    return
                self._error(HTTPStatus.NOT_FOUND, "not_found", "Route not found.")
                return
            if not self._require_auth(self._get_permission(path)):
                return
            try:
                query = parse_qs(parsed.query)
                if path == "/capabilities":
                    result = service.capabilities()
                elif path == "/v1/session":
                    permissions = self._session_permissions()
                    result = {
                        "schema": "hapa.red-team.ui-session.v1",
                        "authenticated": bool(permissions),
                        "permissions": permissions,
                        "write_authority": any(
                            permission in permissions for permission in MUTATION_PERMISSIONS
                        ),
                        "bootstrap_required_for_writes": True,
                    }
                elif path in {"/v1/dashboard", "/v1/overview"}:
                    result = service.dashboard()
                elif path == "/v1/avatars":
                    result = {"items": service.avatars()}
                elif path in {"/v1/cards", "/v1/attack-cards"}:
                    items = service.attack_cards()
                    result = {"items": items, "attack_cards": items}
                elif path == "/v1/targets":
                    result = {"items": service.targets()}
                elif path in {"/v1/scopes", "/v1/scope-grants"}:
                    items = service.scopes()
                    result = {"items": items, "scope_grants": items}
                elif path == "/v1/signed-scope-grants":
                    items = service.signed_scopes()
                    result = {"items": items, "signed_scope_grants": items}
                elif path.startswith("/v1/signed-scope-grants/") and path.endswith("/status"):
                    parts = path.strip("/").split("/")
                    if len(parts) != 4:
                        raise NotFound("route not found")
                    result = service.signed_scope_status(parts[2])
                elif path == "/v1/runs":
                    result = {"items": service.runs()}
                elif path == "/v1/findings":
                    result = {"items": service.findings()}
                elif path.startswith("/v1/findings/") and path.count("/") == 3:
                    result = service.finding(path.rsplit("/", 1)[1])
                elif path == "/v1/memories":
                    result = {"items": service.memories(query.get("avatar_id", [None])[0])}
                elif path == "/v1/memory-previews":
                    result = {
                        "items": service.memory_previews(
                            query.get("avatar_id", [None])[0]
                        )
                    }
                elif path in {"/v1/xp", "/v1/xp-events"}:
                    events = service.xp_events()
                    result = {"totals": service.xp_totals(), "events": events, "xp_events": events}
                elif path == "/v1/xp-reconciliation":
                    result = service.xp_reconciliation()
                elif path in {"/v1/rewards", "/v1/reward-proposals"}:
                    items = service.rewards()
                    result = {"items": items, "reward_proposals": items, "settlement_state": "unavailable"}
                elif path == "/v1/reward-dossiers":
                    result = {"items": service.reward_dossiers()}
                elif path == "/v1/card-outbox":
                    result = {"items": service.card_outbox(), "acknowledgement_state": "local_unacknowledged"}
                elif path == "/v1/bank-status":
                    result = service.bank_probe()
                elif path in {"/v1/watcher", "/v1/watch-status"}:
                    result = service.watch_status()
                elif path == "/v1/watch-plans":
                    result = {"items": service.watch_plan_items()}
                elif path.startswith("/v1/watch-plans/") and path.count("/") == 3:
                    result = service.watch_plan(path.rsplit("/", 1)[1])
                elif path == "/v1/watch-plan-receipts":
                    result = {
                        "items": service.watch_plan_receipts(
                            query.get("plan_id", [None])[0],
                            limit=int(query.get("limit", ["200"])[0]),
                        )
                    }
                elif path == "/v1/jobs":
                    raw_states = query.get("states", [""])[0]
                    states = [item for item in raw_states.split(",") if item] or None
                    result = service.jobs_status(states=states)
                elif path == "/v1/supervisor":
                    result = service.supervisor_status(
                        receipt_limit=int(query.get("receipt_limit", ["50"])[0])
                    )
                elif path == "/v1/supervisor/receipts":
                    result = {
                        "items": service.supervisor.receipts(
                            limit=int(query.get("limit", ["200"])[0])
                        )
                    }
                elif path == "/v1/telemetry":
                    result = service.telemetry(
                        window_seconds=float(query.get("window_seconds", ["3600"])[0])
                    )
                elif path == "/v1/readiness":
                    result = service.readiness()
                elif path == "/v1/diagnostics":
                    result = service.diagnostics()
                elif path == "/v1/events":
                    after = int(query.get("after", ["0"])[0])
                    limit = int(query.get("limit", ["200"])[0])
                    result = {"items": service.events(after=after, limit=limit)}
                elif path == "/v1/docs":
                    result = {"items": service.docs()}
                elif path.startswith("/v1/docs/") and path.count("/") == 3:
                    result = service.doc(path.rsplit("/", 1)[1])
                elif path == "/v1/smoke":
                    result = service.smoke_status()
                else:
                    self._error(HTTPStatus.NOT_FOUND, "not_found", "Route not found.")
                    return
                self._json(HTTPStatus.OK, result)
            except Exception as exc:  # adapters convert domain errors to narrow HTTP messages
                self._handle_exception(exc)

        def do_POST(self) -> None:  # noqa: N802
            if not self._require_valid_host():
                return
            path = urlsplit(self.path).path
            if not path.startswith("/v1/"):
                self._error(HTTPStatus.NOT_FOUND, "not_found", "Route not found.")
                return
            expected_origin = str(getattr(self.server, "canonical_origin", ""))
            if path == "/v1/session/exchange":
                origin = self.headers.get("Origin", "")
                if not origin or not hmac.compare_digest(origin, expected_origin):
                    self._error(
                        HTTPStatus.UNAUTHORIZED,
                        "origin_required",
                        "The canonical UI Origin is required for session exchange.",
                    )
                    return
                try:
                    body = self._body()
                    credential = session_authority.exchange_bootstrap(
                        str(body.get("bootstrap_token", "")),
                        audience=SESSION_AUDIENCE,
                        origin=expected_origin,
                        ttl_seconds=int(body.get("ttl_seconds", 900)),
                    )
                    self._json(
                        HTTPStatus.OK,
                        {
                            "schema": "hapa.red-team.ui-session.v1",
                            "session_id": credential.session_id,
                            "principal_id": credential.principal_id,
                            "permissions": list(credential.permissions),
                            "expires_at_epoch": credential.expires_at_epoch,
                            "write_authority": any(
                                permission in credential.permissions
                                for permission in MUTATION_PERMISSIONS
                            ),
                        },
                        cookie=credential.token,
                        cookie_max_age=max(60, credential.expires_at_epoch - int(time.time())),
                    )
                except Exception as exc:
                    self._handle_exception(exc)
                return
            if path == "/v1/session/bootstrap":
                if not self._require_bearer():
                    return
                try:
                    body = self._body()
                    requested = body.get("permissions", list(KNOWN_PERMISSIONS))
                    if not isinstance(requested, list) or not requested or not all(
                        isinstance(item, str) for item in requested
                    ):
                        raise ValueError("permissions must be a non-empty string list")
                    if not set(requested) <= set(KNOWN_PERMISSIONS):
                        raise ValueError("requested permissions are not recognized")
                    bootstrap = issue_bootstrap(
                        origin=expected_origin,
                        requested_permissions=requested,
                        ttl_seconds=int(body.get("ttl_seconds", 120)),
                    )
                    self._json(
                        HTTPStatus.OK,
                        {
                            "schema": "hapa.red-team.ui-bootstrap.v1",
                            "bootstrap_token": bootstrap,
                            "permissions": sorted(requested),
                            "expires_in_seconds": int(body.get("ttl_seconds", 120)),
                            "exchange_endpoint": "/v1/session/exchange",
                        },
                    )
                except Exception as exc:
                    self._handle_exception(exc)
                return
            post_permission = self._post_permission(path)
            if not self._require_auth(post_permission, write=True):
                return
            try:
                body = self._body()
                if path == "/v1/bootstrap":
                    result = service.bootstrap()
                elif path == "/v1/scope-grants":
                    result = service.issue_scope(body)
                elif path == "/v1/signed-scope-grants":
                    result = service.register_signed_scope(body)
                elif path.startswith("/v1/signed-scope-grants/") and path.endswith("/actions"):
                    parts = path.strip("/").split("/")
                    if len(parts) != 4:
                        raise NotFound("route not found")
                    result = service.apply_signed_scope_action(parts[2], body)
                elif path == "/v1/targets":
                    result = service.register_target(body)
                elif path == "/v1/runs":
                    actor = self._actor_kwargs(body, post_permission)
                    result = service.run_card(
                        str(body.get("card_id", "")),
                        str(body.get("target_id", "")),
                        mode=str(body.get("mode", "observation")),
                        avatar_id=str(body.get("avatar_id", "avatar-vigil")),
                        request_budget=body.get("request_budget", 1),
                        time_budget_seconds=body.get("time_budget_seconds", 3.0),
                        scope_grant_id=(
                            str(body["scope_grant_id"])
                            if body.get("scope_grant_id") is not None
                            else None
                        ),
                        mission_name=(
                            str(body["name"]) if body.get("name") is not None else None
                        ),
                        **actor,
                    )
                elif path == "/v1/watch-once":
                    actor = self._actor_kwargs(body, post_permission)
                    if actor["actor_action"] is not None:
                        raise ValueError(
                            "watch-once spans multiple resources and accepts Training Range compatibility only"
                        )
                    result = service.watch_once(
                        avatar_id=str(body.get("avatar_id", "avatar-vigil")),
                        training_range_compatibility=actor[
                            "training_range_compatibility"
                        ],
                    )
                elif path == "/v1/watch-plans/challenge":
                    result = service.watch_plan_delegation_challenge(body)
                elif path == "/v1/watch-plans":
                    result = service.configure_watch_plan(body)
                elif path.startswith("/v1/watch-plans/") and path.endswith("/actions"):
                    parts = path.strip("/").split("/")
                    if len(parts) != 4:
                        raise NotFound("route not found")
                    result = service.control_watch_plan(
                        parts[2],
                        action=str(body.get("action", "")),
                        actor_id=(
                            self._authenticated_session_principal_id(post_permission)
                            or "bearer-transport"
                        ),
                    )
                elif path == "/v1/supervisor":
                    result = service.control_supervisor(
                        str(body.get("action", "")),
                        actor_id=(
                            self._authenticated_session_principal_id(post_permission)
                            or "bearer-transport"
                        ),
                        reason=str(body.get("reason", "operator API request")),
                    )
                elif path == "/v1/watcher":
                    if body.get("action") != "once":
                        raise Conflict(
                            "API background scheduling is unavailable; use action=once or the foreground CLI scheduler"
                        )
                    actor = self._actor_kwargs(body, post_permission)
                    if actor["actor_action"] is not None:
                        raise ValueError(
                            "watcher once spans multiple resources and accepts Training Range compatibility only"
                        )
                    result = service.watch_once(
                        avatar_id=str(body.get("avatar_id", "avatar-vigil")),
                        training_range_compatibility=actor[
                            "training_range_compatibility"
                        ],
                    )
                elif path == "/v1/control/kill":
                    action = str(body.get("action", ""))
                    if "killed" in body:
                        if not isinstance(body["killed"], bool):
                            raise ValueError("killed must be a boolean")
                        killed = body["killed"]
                    else:
                        if action not in {"engage", "clear", "release", "disengage"}:
                            raise ValueError("kill action must be engage, clear, release, or disengage")
                        killed = action == "engage"
                    result = service.set_kill_state(killed, reason=str(body.get("reason", "operator request")))
                elif path == "/v1/diagnostics/deep":
                    result = service.run_deep_diagnostic()
                elif path.startswith("/v1/findings/"):
                    parts = path.strip("/").split("/")
                    if len(parts) != 4:
                        raise NotFound("route not found")
                    finding_id, action = parts[2], parts[3]
                    if action == "verify":
                        actor = self._actor_kwargs(body, post_permission)
                        result = service.verify_finding(
                            finding_id,
                            avatar_id=str(body.get("avatar_id", "avatar-vera")),
                            **actor,
                        )
                    elif action == "resolve":
                        effective = body.get("simulated_effective", True)
                        if not isinstance(effective, bool):
                            raise ValueError("simulated_effective must be a boolean")
                        actor = self._actor_kwargs(body, post_permission)
                        result = service.resolve_finding(
                            finding_id,
                            str(body.get("summary", "")),
                            avatar_id=str(body.get("avatar_id", "avatar-patch")),
                            simulated_effective=effective,
                            **actor,
                        )
                    elif action == "retest":
                        actor = self._actor_kwargs(body, post_permission)
                        result = service.retest_finding(
                            finding_id,
                            avatar_id=str(body.get("avatar_id", "avatar-steward")),
                            **actor,
                        )
                    elif action == "reward":
                        result = service.propose_reward(finding_id)
                    else:
                        raise NotFound("route not found")
                elif path == "/v1/reward-proposals":
                    result = service.propose_reward(str(body.get("finding_id", "")))
                elif path.startswith("/v1/reward-proposals/") and path.endswith("/approve"):
                    parts = path.strip("/").split("/")
                    if len(parts) != 4:
                        raise NotFound("route not found")
                    actor = self._actor_kwargs(body, post_permission)
                    result = service.approve_reward(
                        parts[2],
                        avatar_id=str(body.get("avatar_id", "avatar-approver")),
                        **actor,
                    )
                elif path == "/v1/federation/validate-offer":
                    result = service.validate_assessment_offer(body)
                else:
                    raise NotFound("route not found")
                self._json(HTTPStatus.OK, result)
            except Exception as exc:
                self._handle_exception(exc)

        def _handle_exception(self, exc: Exception) -> None:
            if isinstance(exc, NotFound):
                self._error(HTTPStatus.NOT_FOUND, "not_found", str(exc).strip("'"))
            elif isinstance(exc, AuthenticationError):
                self._error(HTTPStatus.UNAUTHORIZED, "authentication_failed", str(exc))
            elif isinstance(exc, AuthorizationError):
                self._error(HTTPStatus.FORBIDDEN, "permission_denied", str(exc))
            elif isinstance(exc, (Conflict, PolicyDenied)):
                self._error(HTTPStatus.CONFLICT, "policy_denied", str(exc))
            elif isinstance(exc, ScanOperationalError):
                self._error(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    "operational_error",
                    "The registered local target was unreachable; no finding was recorded.",
                )
            elif isinstance(exc, (ValueError, json.JSONDecodeError)):
                self._error(HTTPStatus.BAD_REQUEST, "invalid_request", str(exc))
            else:
                self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "internal_error", "The local operation failed safely.")

    Handler.issue_operator_bootstrap = staticmethod(issue_bootstrap)  # type: ignore[attr-defined]
    Handler.session_authority = session_authority  # type: ignore[attr-defined]
    return Handler


def create_server(
    service: RedTeamService,
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost"}:
        raise PolicyDenied("API server may bind to IPv4 loopback only")
    # Port 0 asks the OS for an ephemeral loopback port and is useful for isolated tests.
    if not (0 <= int(port) <= 65535):
        raise ValueError("port is invalid")
    token, token_path = ensure_api_token(service.state_root)
    telemetry_token, telemetry_token_path = ensure_telemetry_token(service.state_root)
    handler = make_handler(service, token, telemetry_token)
    server = ThreadingHTTPServer((host, int(port)), handler)
    server.daemon_threads = True
    actual_port = int(server.server_address[1])
    canonical_name = host.rstrip(".").lower()
    canonical_authority = (
        canonical_name if actual_port == 80 else f"{canonical_name}:{actual_port}"
    )
    server.canonical_host_header = canonical_authority  # type: ignore[attr-defined]
    server.canonical_origin = f"http://{canonical_authority}"  # type: ignore[attr-defined]
    server.api_token_path = token_path  # type: ignore[attr-defined]
    server.telemetry_token_path = telemetry_token_path  # type: ignore[attr-defined]
    server.issue_ui_bootstrap = lambda permissions=KNOWN_PERMISSIONS, ttl_seconds=120: handler.issue_operator_bootstrap(  # type: ignore[attr-defined]
        origin=server.canonical_origin,  # type: ignore[attr-defined]
        requested_permissions=list(permissions),
        ttl_seconds=ttl_seconds,
    )
    return server


def serve(service: RedTeamService, *, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> None:
    server = create_server(service, host=host, port=port)
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
