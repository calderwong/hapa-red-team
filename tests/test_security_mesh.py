"""Sentinel Mesh security-boundary tests.

These tests exercise only the isolated post-MVP primitives.  They do not
silently enable federation, external workers, evidence transfer, or Bank writes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from hapa_red_team.identity import (
    AuthenticationError,
    AuthorizationError,
    HapaKeysCryptoHandleAdapter,
    IdentityError,
    LocalHMACSigner,
    Principal,
    SessionAuthority,
    SignatureEnvelope,
    TrustRegistry,
    canonical_bytes,
    federation_signer_ready,
    sign_payload,
)
from hapa_red_team.evidence_vault import (
    EvidenceError,
    EvidenceIntegrityError,
    EvidenceVault,
    LocalEtMCompatibilityCipher,
    verify_checkpoint,
    verify_proof_bundle,
)
from hapa_red_team.federation import (
    OFFER_SCHEMA,
    CanaryTargetHarness,
    FederationEnvelope,
    FederationError,
    FederationReplay,
    FederationReplayStore,
    FederationValidator,
    TargetPolicyDecision,
    create_envelope,
)
from hapa_red_team.policy import PolicyDenied
from hapa_red_team.security import (
    BudgetExceeded,
    BudgetRequest,
    CampaignBudgetStore,
    CampaignBudgets,
    GrantRevoked,
    GrantSuspended,
    SecurityStateError,
    SignedControlAction,
    SignedScopeGrant,
    build_scope_grant,
    sign_control_action,
    sign_scope_grant,
    sign_scope_revocation,
    sign_scope_status_action,
    verify_control_action,
    verify_signed_scope_grant,
)
from hapa_red_team.worker_runtime import (
    SANDBOX_ASSURANCE,
    SANDBOX_CANARY_RESULT_SCHEMA,
    SANDBOX_DETECTOR_RESULT_SCHEMA,
    SANDBOX_IMAGE_CONTRACT,
    ArtifactRejected,
    DockerSandboxBackend,
    DockerSandboxConfig,
    WorkerPolicy,
    WorkerRejected,
    WorkerRuntime,
    admit_artifact,
    build_artifact_manifest,
    build_sanitized_observation,
    sign_artifact_manifest,
)


UTC = timezone.utc


class _NativeAssuranceTestSigner:
    """Protocol fixture only; production federation requires Hapa Crypto."""

    algorithm = "ed25519"
    assurance = "hapa-crypto-asymmetric-native-owner"

    def __init__(self, key_id: str, secret: bytes):
        self._key_id = key_id
        self._secret = secret

    @property
    def key_id(self) -> str:
        return self._key_id

    def sign_bytes(self, value: bytes) -> bytes:
        return hmac.new(self._secret, value, hashlib.sha256).digest() * 2

    def verify_bytes(self, value: bytes, signature: bytes) -> bool:
        return hmac.compare_digest(self.sign_bytes(value), signature)


def _native_owner_handler(
    *,
    legacy: bool = False,
    leak_key: bool = False,
    portable_mutation: str | None = None,
):
    class Handler(BaseHTTPRequestHandler):
        requests: list[dict] = []
        secret = b"native-owner-test-key-not-production"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _json(self, payload: dict, status: int = 200) -> None:
            raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            return self.headers.get("Authorization") == "Bearer owner-test-token"

        @staticmethod
        def _canonical(value: dict) -> bytes:
            return json.dumps(
                value,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")

        def _portable(self, raw: bytes, handle: str) -> bytes:
            digest = hashlib.sha256(raw).hexdigest()
            native_payload = self._canonical(
                {
                    "content_length": len(raw),
                    "payload_sha256": digest,
                    "schema": HapaKeysCryptoHandleAdapter.DIGEST_ENVELOPE_SCHEMA,
                }
            )
            native_payload_base64 = base64.b64encode(native_payload).decode("ascii")
            identity_id = "principal-native-owner-test"
            request_id = "hrt:" + hashlib.sha256(
                (handle + "\0" + digest).encode("utf-8")
            ).hexdigest()
            issued_at = "2026-07-12T12:00:00.000Z"
            purpose = "hapa-red-team-control"
            signed_envelope = self._canonical(
                {
                    "actor_id": identity_id,
                    "canonical_payload_base64": native_payload_base64,
                    "canonical_schema": HapaKeysCryptoHandleAdapter.NATIVE_CANONICAL_SCHEMA,
                    "expires_at": None,
                    "handle": handle,
                    "identity_id": identity_id,
                    "issued_at": issued_at,
                    "key_version": 1,
                    "purpose": purpose,
                    "request_id": request_id,
                    "schema": HapaKeysCryptoHandleAdapter.NATIVE_SIGNATURE_SCHEMA,
                }
            )
            native_signature = hmac.new(
                self.secret, signed_envelope, hashlib.sha256
            ).digest() * 2
            package = {
                "actor_id": identity_id,
                "content_length": len(raw),
                "handle": handle,
                "identity_id": identity_id,
                "issued_at": issued_at,
                "key_version": 1,
                "native_canonical_payload_base64": native_payload_base64,
                "native_payload_sha256": hashlib.sha256(native_payload).hexdigest(),
                "payload_sha256": digest,
                "purpose": purpose,
                "request_id": request_id,
                "schema": HapaKeysCryptoHandleAdapter.PORTABLE_SIGNATURE_SCHEMA,
                "signature_base64": base64.b64encode(native_signature).decode("ascii"),
                "signed_envelope_base64": base64.b64encode(signed_envelope).decode("ascii"),
            }
            if portable_mutation == "wrong_handle":
                package["handle"] = "hapa-key:" + "f" * 32
            elif portable_mutation == "wrong_length":
                package["content_length"] += 1
            elif portable_mutation == "unknown_field":
                package["unreviewed"] = True
            elif portable_mutation == "signed_envelope_mismatch":
                package["identity_id"] = "principal-other"
            elif portable_mutation == "raw_signature":
                return native_signature
            if portable_mutation == "noncanonical_json":
                return json.dumps(package, indent=2, sort_keys=False).encode("utf-8")
            return self._canonical(package)

        def do_GET(self) -> None:  # noqa: N802
            if not self._authorized():
                self._json({"error": "unauthorized"}, HTTPStatus.UNAUTHORIZED)
                return
            if self.path != "/v1/capabilities":
                self._json({"error": "not_found"}, HTTPStatus.NOT_FOUND)
                return
            if legacy:
                self._json(
                    {
                        "service": "hapa-crypto-node",
                        "signing": True,
                        "request_fields": ["data_base64", "private_key_base64"],
                    }
                )
                return
            self._json(
                {
                    "schema": HapaKeysCryptoHandleAdapter.CAPABILITY_SCHEMA,
                    "opaque_key_handles": True,
                    "canonical_bytes_signing": True,
                    "algorithms": ["ed25519"],
                    "endpoints": {
                        "sign": HapaKeysCryptoHandleAdapter.SIGN_ENDPOINT,
                        "verify": HapaKeysCryptoHandleAdapter.VERIFY_ENDPOINT,
                    },
                }
            )

        def do_POST(self) -> None:  # noqa: N802
            if not self._authorized():
                self._json({"error": "unauthorized"}, HTTPStatus.UNAUTHORIZED)
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length))
            type(self).requests.append(body)
            raw = base64.b64decode(body["canonical_bytes_base64"], validate=True)
            digest = hashlib.sha256(raw).hexdigest()
            if self.path == HapaKeysCryptoHandleAdapter.SIGN_ENDPOINT:
                portable = self._portable(raw, body["key_handle"])
                response = {
                    "schema": HapaKeysCryptoHandleAdapter.SIGNATURE_SCHEMA,
                    "key_handle": body["key_handle"],
                    "algorithm": "ed25519",
                    "payload_sha256": digest,
                    "signature_base64": base64.b64encode(portable).decode(),
                }
                if leak_key:
                    response["private_key_base64"] = "FORBIDDEN"
                self._json(response)
            elif self.path == HapaKeysCryptoHandleAdapter.VERIFY_ENDPOINT:
                supplied = base64.b64decode(body["signature_base64"], validate=True)
                try:
                    package = json.loads(supplied.decode("utf-8"))
                    verified = (
                        package["handle"] == body["key_handle"]
                        and package["payload_sha256"] == digest
                        and package["content_length"] == len(raw)
                    )
                except (KeyError, UnicodeDecodeError, json.JSONDecodeError, TypeError):
                    verified = False
                self._json(
                    {
                        "schema": "hapa.crypto.verification-result.v1",
                        "verified": verified,
                    }
                )
            else:
                self._json({"error": "not_found"}, HTTPStatus.NOT_FOUND)

    return Handler


class _OwnerServer:
    def __init__(
        self,
        *,
        legacy: bool = False,
        leak_key: bool = False,
        portable_mutation: str | None = None,
    ):
        self.handler = _native_owner_handler(
            legacy=legacy,
            leak_key=leak_key,
            portable_mutation=portable_mutation,
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:  # noqa: ANN001
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"


class IdentityAndSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.operator_signer = LocalHMACSigner.generate("key-operator-001")
        self.scope_signer = LocalHMACSigner.generate("key-scope-admin-001")
        self.registry = TrustRegistry()
        self.operator = Principal(
            principal_id="operator-calder",
            kind="human",
            roles=("operator",),
            key_ids=(self.operator_signer.key_id,),
            metadata={"avatar_id": "avatar-vigil"},
        )
        self.scope_admin = Principal(
            principal_id="warden-scope-admin",
            kind="service",
            roles=("scope_admin",),
            key_ids=(self.scope_signer.key_id,),
        )
        self.registry.register(self.operator, [self.operator_signer])
        self.registry.register(self.scope_admin, [self.scope_signer])

    def test_canonical_signature_binds_payload_purpose_and_principal(self) -> None:
        first = {"z": 1, "a": ["safe", 2]}
        second = {"a": ["safe", 2], "z": 1}
        envelope = sign_payload(first, purpose="test.security", signer=self.operator_signer)

        principal = self.registry.verify_payload(
            second, envelope, purpose="test.security", max_age_seconds=60
        )
        self.assertEqual(self.operator.principal_id, principal.principal_id)
        with self.assertRaises(AuthenticationError):
            self.registry.verify_payload(
                {"a": ["changed", 2], "z": 1}, envelope, purpose="test.security"
            )
        with self.assertRaises(AuthenticationError):
            self.registry.verify_payload(second, envelope, purpose="test.other")

    def test_signature_key_revocation_is_immediate(self) -> None:
        payload = {"operation": "watch"}
        envelope = sign_payload(payload, purpose="test.revocation", signer=self.operator_signer)
        self.registry.verify_payload(payload, envelope, purpose="test.revocation")
        self.registry.revoke_key(self.operator_signer.key_id)
        with self.assertRaises(AuthenticationError):
            self.registry.verify_payload(payload, envelope, purpose="test.revocation")

    def test_signing_key_cannot_be_ambiguously_bound_to_two_principals(self) -> None:
        second = Principal(
            principal_id="second-operator",
            kind="service",
            roles=("operator",),
            key_ids=(self.operator_signer.key_id,),
        )
        with self.assertRaises(IdentityError):
            self.registry.register(second, [self.operator_signer])

    def test_signature_parser_rejects_unknown_fields_and_bad_encoding(self) -> None:
        envelope = sign_payload(
            {"value": 1}, purpose="test.schema", signer=self.operator_signer
        ).to_dict()
        with self.assertRaises(Exception):
            SignatureEnvelope.from_dict({**envelope, "unexpected": True})
        with self.assertRaises(AuthenticationError):
            SignatureEnvelope.from_dict({**envelope, "signature": "***"})
        with self.assertRaises(IdentityError):
            sign_payload(
                {"value": float("nan")},
                purpose="test.non-finite",
                signer=self.operator_signer,
            )

    def test_one_time_bootstrap_origin_bound_session_and_rbac(self) -> None:
        authority = SessionAuthority(
            self.registry,
            LocalHMACSigner.generate("key-session-local"),
            max_session_seconds=3600,
        )
        bootstrap = authority.create_bootstrap(
            self.operator.principal_id,
            audience="hapa-red-team-ui",
            origin="http://127.0.0.1:8891",
            requested_permissions=("watch.read", "watch.run"),
            now_epoch=1000,
        )
        with self.assertRaises(AuthenticationError):
            authority.exchange_bootstrap(
                bootstrap,
                audience="hapa-red-team-ui",
                origin="http://127.0.0.1:9999",
                now_epoch=1001,
            )
        credential = authority.exchange_bootstrap(
            bootstrap,
            audience="hapa-red-team-ui",
            origin="http://127.0.0.1:8891",
            ttl_seconds=300,
            now_epoch=1001,
        )
        principal = authority.verify_session(
            credential.token,
            audience="hapa-red-team-ui",
            origin="http://127.0.0.1:8891",
            permission="watch.run",
            now_epoch=1002,
        )
        self.assertEqual(self.operator.principal_id, principal.principal_id)
        with self.assertRaises(AuthorizationError):
            authority.verify_session(
                credential.token,
                audience="hapa-red-team-ui",
                origin="http://127.0.0.1:8891",
                permission="scope.issue",
                now_epoch=1002,
            )
        with self.assertRaises(AuthenticationError):
            authority.exchange_bootstrap(
                bootstrap,
                audience="hapa-red-team-ui",
                origin="http://127.0.0.1:8891",
                now_epoch=1002,
            )
        authority.revoke_session(credential.session_id)
        with self.assertRaises(AuthenticationError):
            authority.verify_session(
                credential.token,
                audience="hapa-red-team-ui",
                origin="http://127.0.0.1:8891",
                permission="watch.read",
                now_epoch=1003,
            )

    def test_telemetry_reader_session_has_one_narrow_permission(self) -> None:
        signer = LocalHMACSigner.generate("key-telemetry-reader")
        principal = Principal(
            principal_id="hapa-telemetry-reader",
            kind="service",
            roles=("telemetry_reader",),
            key_ids=(signer.key_id,),
        )
        self.registry.register(principal, [signer])
        authority = SessionAuthority(
            self.registry,
            LocalHMACSigner.generate("key-session-telemetry"),
        )
        bootstrap = authority.create_bootstrap(
            principal.principal_id,
            audience="hapa-red-team-telemetry",
            origin="http://127.0.0.1:8891",
            requested_permissions=("telemetry.read",),
            now_epoch=1500,
        )
        credential = authority.exchange_bootstrap(
            bootstrap,
            audience="hapa-red-team-telemetry",
            origin="http://127.0.0.1:8891",
            ttl_seconds=60,
            now_epoch=1500,
        )
        self.assertEqual(("telemetry.read",), credential.permissions)
        verified = authority.verify_session(
            credential.token,
            audience="hapa-red-team-telemetry",
            origin="http://127.0.0.1:8891",
            permission="telemetry.read",
            now_epoch=1501,
        )
        self.assertEqual(principal.principal_id, verified.principal_id)
        for forbidden in ("watch.read", "watch.run", "scope.issue", "control.kill"):
            with self.subTest(permission=forbidden), self.assertRaises(AuthorizationError):
                authority.verify_session(
                    credential.token,
                    audience="hapa-red-team-telemetry",
                    origin="http://127.0.0.1:8891",
                    permission=forbidden,
                    now_epoch=1501,
                )

    def test_session_tamper_expiry_and_principal_deactivation_fail_closed(self) -> None:
        authority = SessionAuthority(
            self.registry,
            LocalHMACSigner.generate("key-session-local-2"),
        )
        bootstrap = authority.create_bootstrap(
            self.operator.principal_id,
            audience="ui",
            origin="http://127.0.0.1:8891",
            now_epoch=2000,
        )
        credential = authority.exchange_bootstrap(
            bootstrap,
            audience="ui",
            origin="http://127.0.0.1:8891",
            ttl_seconds=60,
            now_epoch=2000,
        )
        mutated = credential.token[:-1] + ("A" if credential.token[-1] != "A" else "B")
        with self.assertRaises(AuthenticationError):
            authority.verify_session(
                mutated,
                audience="ui",
                origin="http://127.0.0.1:8891",
                permission="watch.read",
                now_epoch=2001,
            )
        with self.assertRaises(AuthenticationError):
            authority.verify_session(
                credential.token,
                audience="ui",
                origin="http://127.0.0.1:8891",
                permission="watch.read",
                now_epoch=2060,
            )

        bootstrap2 = authority.create_bootstrap(
            self.operator.principal_id,
            audience="ui",
            origin="http://127.0.0.1:8891",
            now_epoch=3000,
        )
        credential2 = authority.exchange_bootstrap(
            bootstrap2,
            audience="ui",
            origin="http://127.0.0.1:8891",
            ttl_seconds=60,
            now_epoch=3000,
        )
        self.registry.deactivate_principal(self.operator.principal_id)
        with self.assertRaises(AuthenticationError):
            authority.verify_session(
                credential2.token,
                audience="ui",
                origin="http://127.0.0.1:8891",
                permission="watch.read",
                now_epoch=3001,
            )

    def test_signed_action_binds_operator_permission_resource_and_avatar(self) -> None:
        now = datetime.now(UTC)
        signed = sign_control_action(
            principal_id=self.operator.principal_id,
            avatar_id="avatar-vigil",
            permission="watch.run",
            resource_id="target-training-range",
            signer=self.operator_signer,
            now=now,
        )
        principal = verify_control_action(
            signed,
            registry=self.registry,
            required_permission="watch.run",
            resource_id="target-training-range",
            require_avatar_binding=True,
            now=now + timedelta(seconds=1),
        )
        self.assertEqual(self.operator.principal_id, principal.principal_id)

        with self.assertRaises(AuthorizationError):
            verify_control_action(
                signed,
                registry=self.registry,
                required_permission="watch.run",
                resource_id="different-target",
                now=now + timedelta(seconds=1),
            )
        unbound = sign_control_action(
            principal_id=self.operator.principal_id,
            avatar_id="avatar-vera",
            permission="watch.run",
            resource_id="target-training-range",
            signer=self.operator_signer,
            now=now,
        )
        with self.assertRaises(AuthorizationError):
            verify_control_action(
                unbound,
                registry=self.registry,
                required_permission="watch.run",
                resource_id="target-training-range",
                require_avatar_binding=True,
                now=now + timedelta(seconds=1),
            )

    def test_native_owner_adapter_uses_only_opaque_handles_and_canonical_bytes(self) -> None:
        handle = "hapa-key:11111111111111111111111111111111"
        with _OwnerServer() as owner:
            adapter = HapaKeysCryptoHandleAdapter(
                base_url=owner.url,
                key_handle=handle,
                authorization_provider=lambda: {
                    "Authorization": "Bearer owner-test-token"
                },
            )
            probe = adapter.probe()
            self.assertTrue(probe["available"])
            self.assertTrue(probe["federation_ready"])
            self.assertFalse(probe["private_key_material_accepted"])
            canonical = b'{"a":1,"z":2}'
            signature = adapter.sign_bytes(canonical)
            self.assertGreater(len(signature), 64)
            package = json.loads(signature)
            self.assertEqual(
                HapaKeysCryptoHandleAdapter.PORTABLE_SIGNATURE_SCHEMA,
                package["schema"],
            )
            self.assertEqual(handle, package["handle"])
            self.assertEqual(len(canonical), package["content_length"])
            self.assertEqual(hashlib.sha256(canonical).hexdigest(), package["payload_sha256"])
            self.assertTrue(adapter.verify_bytes(canonical, signature))
            self.assertTrue(federation_signer_ready(adapter))
            self.assertTrue(owner.handler.requests)
            serialized = json.dumps(owner.handler.requests)
            self.assertNotIn("private_key", serialized)
            self.assertNotIn("secret", serialized)
            self.assertIn(handle, serialized)

    def test_native_owner_adapter_rejects_noncanonical_or_unbound_portable_packages(self) -> None:
        handle = "hapa-key:44444444444444444444444444444444"
        for mutation in (
            "raw_signature",
            "noncanonical_json",
            "wrong_handle",
            "wrong_length",
            "unknown_field",
            "signed_envelope_mismatch",
        ):
            with self.subTest(mutation=mutation), _OwnerServer(
                portable_mutation=mutation
            ) as owner:
                adapter = HapaKeysCryptoHandleAdapter(
                    base_url=owner.url,
                    key_handle=handle,
                    authorization_provider=lambda: {
                        "Authorization": "Bearer owner-test-token"
                    },
                )
                with self.assertRaises(AuthenticationError):
                    adapter.sign_bytes(b'{"canonical":true}')

    def test_native_owner_adapter_requires_a_native_handle_shape(self) -> None:
        for invalid in (
            "hapa-key:red-team-node-signing-v1",
            "hapa-key:" + "A" * 32,
            "hapa-key:" + "a" * 31,
            "other:" + "a" * 32,
        ):
            with self.subTest(handle=invalid), self.assertRaises(IdentityError):
                HapaKeysCryptoHandleAdapter(
                    base_url="http://127.0.0.1:1",
                    key_handle=invalid,
                    authorization_provider=lambda: {
                        "Authorization": "Bearer owner-test-token"
                    },
                )

    def test_current_legacy_native_owner_contract_is_truthfully_unavailable(self) -> None:
        with _OwnerServer(legacy=True) as owner:
            adapter = HapaKeysCryptoHandleAdapter(
                base_url=owner.url,
                key_handle="hapa-key:22222222222222222222222222222222",
                authorization_provider=lambda: {
                    "Authorization": "Bearer owner-test-token"
                },
            )
            probe = adapter.probe()
            self.assertFalse(probe["available"])
            self.assertFalse(probe["federation_ready"])
            self.assertEqual("opaque_handle_contract_unavailable", probe["status"])
            self.assertTrue(probe["legacy_raw_key_surface_detected"])
            with self.assertRaises(AuthenticationError):
                adapter.sign_bytes(b"canonical")
        self.assertFalse(federation_signer_ready(self.operator_signer))
        self.assertEqual(
            "local-symmetric-integrity-only", self.operator_signer.assurance
        )

    def test_native_owner_adapter_rejects_any_returned_private_key_material(self) -> None:
        with _OwnerServer(leak_key=True) as owner:
            adapter = HapaKeysCryptoHandleAdapter(
                base_url=owner.url,
                key_handle="hapa-key:33333333333333333333333333333333",
                authorization_provider=lambda: {
                    "Authorization": "Bearer owner-test-token"
                },
            )
            with self.assertRaises(AuthenticationError):
                adapter.sign_bytes(b"canonical")


class SignedScopeAndBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root_context = tempfile.TemporaryDirectory()
        self.root = Path(self.root_context.name)
        self.signer = LocalHMACSigner.generate("key-scope-admin-test")
        self.registry = TrustRegistry()
        self.principal = Principal(
            principal_id="warden-scope-admin",
            kind="service",
            roles=("scope_admin",),
            key_ids=(self.signer.key_id,),
        )
        self.registry.register(self.principal, [self.signer])
        self.now = datetime.now(UTC)
        self.grant = build_scope_grant(
            grant_id="grant-sentinel-mesh-001",
            issuer_principal_id=self.principal.principal_id,
            target_ids=("target-training-range",),
            permitted_destinations=("fixture://training-range/vulnerable",),
            card_digests={"card-header-hygiene-v1": "a" * 64},
            modes=("observation", "validation"),
            methods=("GET",),
            exclusions=("public targets", "arbitrary commands", "credentials"),
            budgets=CampaignBudgets(
                requests=5,
                response_bytes=50_000,
                time_ms=10_000,
                cost_minor=0,
                concurrency=8,
            ),
            starts_at=self.now - timedelta(seconds=10),
            expires_at=self.now + timedelta(hours=1),
            nonce="sentinel-mesh-grant-nonce-0001",
            policy_version="hapa.red-team.scope-policy.v2",
        )
        self.signed = sign_scope_grant(self.grant, signer=self.signer)
        self.store = CampaignBudgetStore(self.root / "security.sqlite3", registry=self.registry)

    def tearDown(self) -> None:
        self.root_context.cleanup()

    def test_signed_scope_verifies_and_tampering_fails(self) -> None:
        principal = verify_signed_scope_grant(self.signed, registry=self.registry)
        self.assertEqual(self.principal.principal_id, principal.principal_id)
        changed = dict(self.signed.grant)
        changed["target_ids"] = ["target-other"]
        with self.assertRaises(AuthenticationError):
            verify_signed_scope_grant(
                SignedScopeGrant(changed, self.signed.signature), registry=self.registry
            )

    def test_scope_requires_authorized_signing_principal(self) -> None:
        other_signer = LocalHMACSigner.generate("key-unprivileged")
        self.registry.register(
            Principal(
                principal_id="ordinary-operator",
                kind="human",
                roles=("operator",),
                key_ids=(other_signer.key_id,),
            ),
            [other_signer],
        )
        changed = dict(self.grant)
        changed["issuer_principal_id"] = "ordinary-operator"
        unprivileged = sign_scope_grant(changed, signer=other_signer)
        with self.assertRaises(AuthorizationError):
            verify_signed_scope_grant(unprivileged, registry=self.registry)

    def test_register_is_idempotent_but_conflicting_grant_id_fails(self) -> None:
        first = self.store.register_grant(self.signed)
        second = self.store.register_grant(self.signed)
        self.assertTrue(first["registered"])
        self.assertFalse(second["registered"])
        changed = dict(self.grant)
        changed["nonce"] = "sentinel-mesh-grant-nonce-9999"
        conflicting = sign_scope_grant(changed, signer=self.signer)
        with self.assertRaises(SecurityStateError):
            self.store.register_grant(conflicting)
        self.assertEqual(0o600, self.store.path.stat().st_mode & 0o777)

    def test_atomic_campaign_budget_has_exact_winners(self) -> None:
        self.store.register_grant(self.signed)
        winners: list[str] = []
        denied: list[str] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(10)
        lock = threading.Lock()

        def reserve(index: int) -> None:
            try:
                barrier.wait(timeout=5)
                # A distinct store instance bypasses the in-process RLock and
                # exercises SQLite's cross-instance transaction boundary.
                contender = CampaignBudgetStore(
                    self.root / "security.sqlite3", registry=self.registry
                )
                lease = contender.reserve(
                    self.grant["grant_id"],
                    BudgetRequest(requests=1, time_ms=10, concurrency=1),
                    idempotency_key=f"run-{index}",
                )
                lease.release()
                with lock:
                    winners.append(lease.reservation_id)
            except BudgetExceeded:
                with lock:
                    denied.append(str(index))
            except BaseException as exc:  # pragma: no cover - reported through assertion
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=reserve, args=(index,)) for index in range(10)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual([], errors)
        self.assertEqual(5, len(winners))
        self.assertEqual(5, len(denied))
        self.assertEqual(5, self.store.usage(self.grant["grant_id"])["used_requests"])
        self.assertEqual(0, self.store.usage(self.grant["grant_id"])["active_concurrency"])

    def test_concurrency_lease_release_expiry_and_idempotency(self) -> None:
        self.store.register_grant(self.signed)
        now_epoch = int(time.time())
        request = BudgetRequest(requests=1, time_ms=10, concurrency=2)
        lease = self.store.reserve(
            self.grant["grant_id"],
            request,
            idempotency_key="same-run",
            lease_seconds=1,
            now_epoch=now_epoch,
        )
        duplicate = self.store.reserve(
            self.grant["grant_id"],
            request,
            idempotency_key="same-run",
            lease_seconds=1,
            now_epoch=now_epoch,
        )
        self.assertEqual(lease.reservation_id, duplicate.reservation_id)
        self.assertEqual(1, self.store.usage(self.grant["grant_id"])["used_requests"])
        self.assertEqual(2, self.store.usage(self.grant["grant_id"])["active_concurrency"])
        with self.assertRaises(SecurityStateError):
            self.store.reserve(
                self.grant["grant_id"],
                BudgetRequest(requests=2, time_ms=10, concurrency=1),
                idempotency_key="same-run",
                now_epoch=now_epoch,
            )
        self.assertEqual(1, self.store.reap_expired(now_epoch=now_epoch + 2))
        self.assertEqual(0, self.store.usage(self.grant["grant_id"])["active_concurrency"])
        self.assertFalse(lease.release())

    def test_signed_revocation_blocks_new_reservations(self) -> None:
        self.store.register_grant(self.signed)
        active_lease = self.store.reserve(
            self.grant["grant_id"],
            BudgetRequest(requests=1, time_ms=10, concurrency=2),
            idempotency_key="active-before-revocation",
        )
        revocation = sign_scope_revocation(
            grant_id=self.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            reason_code="operator kill after policy review",
            signer=self.signer,
        )
        result = self.store.revoke(revocation)
        self.assertTrue(result["changed"])
        self.assertFalse(active_lease.release())
        self.assertEqual(0, self.store.usage(self.grant["grant_id"])["active_concurrency"])
        with self.assertRaises(GrantRevoked):
            self.store.reserve(
                self.grant["grant_id"],
                BudgetRequest(requests=1, time_ms=10, concurrency=1),
                idempotency_key="after-revocation",
            )
        self.assertEqual("revoked", self.store.usage(self.grant["grant_id"])["status"])

    def test_signed_suspend_and_resume_are_replay_safe_and_publish_receipts(self) -> None:
        self.store.register_grant(self.signed)
        suspension = sign_scope_status_action(
            grant_id=self.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            action="suspend",
            reason_code="operator safety pause",
            signer=self.signer,
        )
        receipt = self.store.apply_status_action(suspension)
        self.assertTrue(receipt["changed"])
        self.assertEqual("active", receipt["prior_status"])
        self.assertEqual("suspended", receipt["new_status"])
        replay = self.store.apply_status_action(suspension)
        self.assertFalse(replay["changed"])
        self.assertTrue(replay["replayed"])
        self.assertEqual(receipt["status_action_id"], replay["status_action_id"])
        self.assertEqual("suspended", self.store.status(self.grant["grant_id"])["status"])
        with self.assertRaises(GrantSuspended):
            self.store.reserve(
                self.grant["grant_id"],
                BudgetRequest(requests=1, time_ms=10, concurrency=1),
                idempotency_key="while-suspended",
            )

        resume = sign_scope_status_action(
            grant_id=self.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            action="resume",
            reason_code="operator reviewed and cleared pause",
            signer=self.signer,
        )
        resumed = self.store.apply_status_action(resume)
        self.assertEqual("suspended", resumed["prior_status"])
        self.assertEqual("active", resumed["new_status"])
        lease = self.store.reserve(
            self.grant["grant_id"],
            BudgetRequest(requests=1, time_ms=10, concurrency=1),
            idempotency_key="after-resume",
        )
        self.assertTrue(lease.release())
        receipts = self.store.status_receipts(self.grant["grant_id"])
        self.assertEqual(["suspend", "resume"], [item["action"] for item in receipts])
        self.assertEqual("active", self.store.status(self.grant["grant_id"])["status"])

    def test_scope_control_is_issuer_bound_with_explicit_admin_break_glass(self) -> None:
        self.store.register_grant(self.signed)
        other_signer = LocalHMACSigner.generate("key-other-scope-admin")
        other = Principal(
            principal_id="other-scope-admin",
            kind="service",
            roles=("scope_admin",),
            key_ids=(other_signer.key_id,),
        )
        self.registry.register(other, [other_signer])
        unauthorized_suspend = sign_scope_status_action(
            grant_id=self.grant["grant_id"],
            actor_principal_id=other.principal_id,
            action="suspend",
            reason_code="cross-issuer attempt",
            signer=other_signer,
        )
        with self.assertRaises(AuthorizationError):
            self.store.apply_status_action(unauthorized_suspend)

        ordinary_admin_signer = LocalHMACSigner.generate("key-ordinary-admin")
        ordinary_admin = Principal(
            principal_id="ordinary-admin",
            kind="service",
            roles=("admin",),
            key_ids=(ordinary_admin_signer.key_id,),
        )
        self.registry.register(ordinary_admin, [ordinary_admin_signer])
        ordinary_admin_suspend = sign_scope_status_action(
            grant_id=self.grant["grant_id"],
            actor_principal_id=ordinary_admin.principal_id,
            action="suspend",
            reason_code="admin without break-glass metadata",
            signer=ordinary_admin_signer,
        )
        with self.assertRaises(AuthorizationError):
            self.store.apply_status_action(ordinary_admin_suspend)

        break_glass_signer = LocalHMACSigner.generate("key-break-glass-admin")
        break_glass = Principal(
            principal_id="break-glass-admin",
            kind="service",
            roles=("admin",),
            key_ids=(break_glass_signer.key_id,),
            metadata={"scope_break_glass_authorized": "true"},
        )
        self.registry.register(break_glass, [break_glass_signer])
        suspension = sign_scope_status_action(
            grant_id=self.grant["grant_id"],
            actor_principal_id=break_glass.principal_id,
            action="suspend",
            reason_code="confirmed incident containment",
            signer=break_glass_signer,
        )
        suspended = self.store.apply_status_action(suspension)
        self.assertEqual("admin-break-glass", suspended["authority_mode"])
        resume = sign_scope_status_action(
            grant_id=self.grant["grant_id"],
            actor_principal_id=break_glass.principal_id,
            action="resume",
            reason_code="incident commander cleared scope",
            signer=break_glass_signer,
        )
        self.assertEqual(
            "admin-break-glass", self.store.apply_status_action(resume)["authority_mode"]
        )
        unauthorized_revoke = sign_scope_revocation(
            grant_id=self.grant["grant_id"],
            actor_principal_id=other.principal_id,
            reason_code="cross-issuer revoke attempt",
            signer=other_signer,
        )
        with self.assertRaises(AuthorizationError):
            self.store.revoke(unauthorized_revoke)
        revocation = sign_scope_revocation(
            grant_id=self.grant["grant_id"],
            actor_principal_id=break_glass.principal_id,
            reason_code="emergency terminal revocation",
            signer=break_glass_signer,
        )
        revoked = self.store.revoke(revocation)
        self.assertEqual("admin-break-glass", revoked["receipt"]["authority_mode"])

    def test_authority_outbox_is_ordered_replay_safe_and_receipt_acknowledged(self) -> None:
        self.store.register_grant(self.signed)
        self.store.register_grant(self.signed)
        lease = self.store.reserve(
            self.grant["grant_id"],
            BudgetRequest(requests=1, time_ms=10, concurrency=1),
            idempotency_key="private-idempotency-value",
        )
        duplicate = self.store.reserve(
            self.grant["grant_id"],
            BudgetRequest(requests=1, time_ms=10, concurrency=1),
            idempotency_key="private-idempotency-value",
        )
        self.assertEqual(lease.reservation_id, duplicate.reservation_id)
        self.assertTrue(lease.release())
        self.assertFalse(lease.release())
        suspension = sign_scope_status_action(
            grant_id=self.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            action="suspend",
            reason_code="outbox replay test",
            signer=self.signer,
        )
        self.store.apply_status_action(suspension)
        self.store.apply_status_action(suspension)
        resume = sign_scope_status_action(
            grant_id=self.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            action="resume",
            reason_code="outbox replay resume",
            signer=self.signer,
        )
        self.store.apply_status_action(resume)
        revocation = sign_scope_revocation(
            grant_id=self.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            reason_code="outbox replay revoke",
            signer=self.signer,
        )
        self.store.revoke(revocation)
        self.store.revoke(revocation)

        pending = self.store.pending_authority_events()
        self.assertEqual(
            [
                "scope_grant.registered",
                "campaign_budget.reserved",
                "campaign_budget.released",
                "scope_grant.suspended",
                "scope_grant.resumed",
                "scope_grant.revoked",
            ],
            [item["event_type"] for item in pending],
        )
        self.assertEqual(len(pending), len({item["outbox_id"] for item in pending}))
        self.assertEqual(sorted(item["sequence"] for item in pending), [item["sequence"] for item in pending])
        self.assertNotIn("private-idempotency-value", json.dumps(pending))
        first = pending[0]
        acknowledged = self.store.acknowledge_authority_event(
            first["outbox_id"], receipt_id="evt-authority-001"
        )
        self.assertTrue(acknowledged["acknowledged"])
        replay = self.store.acknowledge_authority_event(
            first["outbox_id"], receipt_id="evt-authority-001"
        )
        self.assertFalse(replay["acknowledged"])
        self.assertTrue(replay["replayed"])
        with self.assertRaises(SecurityStateError):
            self.store.acknowledge_authority_event(
                first["outbox_id"], receipt_id="evt-authority-002"
            )
        self.assertNotIn(
            first["outbox_id"],
            {item["outbox_id"] for item in self.store.pending_authority_events()},
        )

    def test_authority_outbox_failure_rolls_back_authority_transition(self) -> None:
        registration_store = CampaignBudgetStore(
            self.root / "registration-outbox.sqlite3", registry=self.registry
        )
        with sqlite3.connect(registration_store.path) as connection:
            connection.execute(
                """CREATE TRIGGER reject_registration_outbox
                   BEFORE INSERT ON authority_outbox
                   WHEN NEW.event_type = 'scope_grant.registered'
                   BEGIN SELECT RAISE(ABORT, 'injected registration outbox failure'); END"""
            )
        with self.assertRaises(sqlite3.IntegrityError):
            registration_store.register_grant(self.signed)
        with self.assertRaises(SecurityStateError):
            registration_store.status(self.grant["grant_id"])
        self.assertEqual([], registration_store.pending_authority_events())

        self.store.register_grant(self.signed)
        with sqlite3.connect(self.store.path) as connection:
            connection.execute(
                """CREATE TRIGGER reject_budget_outbox
                   BEFORE INSERT ON authority_outbox
                   WHEN NEW.event_type = 'campaign_budget.reserved'
                   BEGIN SELECT RAISE(ABORT, 'injected outbox failure'); END"""
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.reserve(
                self.grant["grant_id"],
                BudgetRequest(requests=1, time_ms=10, concurrency=1),
                idempotency_key="must-roll-back",
            )
        usage = self.store.usage(self.grant["grant_id"])
        self.assertEqual(0, usage["used_requests"])
        self.assertEqual(0, usage["active_concurrency"])
        self.assertEqual([], self.store.active_reservations(self.grant["grant_id"]))

        with sqlite3.connect(self.store.path) as connection:
            connection.execute("DROP TRIGGER reject_budget_outbox")
        lease = self.store.reserve(
            self.grant["grant_id"],
            BudgetRequest(requests=1, time_ms=10, concurrency=1),
            idempotency_key="release-must-roll-back",
        )
        with sqlite3.connect(self.store.path) as connection:
            connection.execute(
                """CREATE TRIGGER reject_release_outbox
                   BEFORE INSERT ON authority_outbox
                   WHEN NEW.event_type = 'campaign_budget.released'
                   BEGIN SELECT RAISE(ABORT, 'injected release outbox failure'); END"""
            )
        with self.assertRaises(sqlite3.IntegrityError):
            lease.release()
        self.assertEqual(1, self.store.usage(self.grant["grant_id"])["active_concurrency"])
        self.assertEqual(1, len(self.store.active_reservations(self.grant["grant_id"])))
        with sqlite3.connect(self.store.path) as connection:
            connection.execute("DROP TRIGGER reject_release_outbox")
        self.assertTrue(lease.release())

        with sqlite3.connect(self.store.path) as connection:
            connection.execute(
                """CREATE TRIGGER reject_status_outbox
                   BEFORE INSERT ON authority_outbox
                   WHEN NEW.event_type = 'scope_grant.suspended'
                   BEGIN SELECT RAISE(ABORT, 'injected status outbox failure'); END"""
            )
        suspension = sign_scope_status_action(
            grant_id=self.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            action="suspend",
            reason_code="must roll back with its outbox",
            signer=self.signer,
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.apply_status_action(suspension)
        self.assertEqual("active", self.store.status(self.grant["grant_id"])["status"])
        self.assertEqual([], self.store.status_receipts(self.grant["grant_id"]))

        with sqlite3.connect(self.store.path) as connection:
            connection.execute("DROP TRIGGER reject_status_outbox")
            connection.execute(
                """CREATE TRIGGER reject_revocation_outbox
                   BEFORE INSERT ON authority_outbox
                   WHEN NEW.event_type = 'scope_grant.revoked'
                   BEGIN SELECT RAISE(ABORT, 'injected revocation outbox failure'); END"""
            )
        revocation = sign_scope_revocation(
            grant_id=self.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            reason_code="revocation must roll back with outbox",
            signer=self.signer,
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.revoke(revocation)
        self.assertEqual("active", self.store.status(self.grant["grant_id"])["status"])

    def test_revocation_is_terminal_after_suspend(self) -> None:
        self.store.register_grant(self.signed)
        suspension = sign_scope_status_action(
            grant_id=self.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            action="suspend",
            reason_code="safety pause",
            signer=self.signer,
        )
        self.store.apply_status_action(suspension)
        revocation = sign_scope_revocation(
            grant_id=self.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            reason_code="scope owner withdrew authorization",
            signer=self.signer,
        )
        revoked = self.store.revoke(revocation)
        self.assertEqual("suspended", revoked["receipt"]["prior_status"])
        replay = self.store.revoke(revocation)
        self.assertFalse(replay["changed"])
        self.assertTrue(replay["receipt"]["replayed"])
        resume = sign_scope_status_action(
            grant_id=self.grant["grant_id"],
            actor_principal_id=self.principal.principal_id,
            action="resume",
            reason_code="attempted reopen",
            signer=self.signer,
        )
        with self.assertRaises(GrantRevoked):
            self.store.apply_status_action(resume)
        status = self.store.status(self.grant["grant_id"])
        self.assertEqual("revoked", status["status"])
        self.assertEqual("revoke", status["revocation_receipt"]["action"])

    def test_grant_stays_passive_loopback_and_raw_body_off(self) -> None:
        with self.assertRaises(PolicyDenied):
            build_scope_grant(
                grant_id="grant-unsafe",
                issuer_principal_id=self.principal.principal_id,
                target_ids=("target-unsafe",),
                permitted_destinations=("https://example.com",),
                card_digests={"card-safe": "b" * 64},
                modes=("observation",),
                methods=("GET",),
                exclusions=("none",),
                budgets=CampaignBudgets(1, 0, 1000, 0, 1),
                starts_at=self.now,
                expires_at=self.now + timedelta(minutes=10),
                nonce="unsafe-grant-nonce-00000001",
                policy_version="v2",
            )
        changed = dict(self.grant)
        changed["evidence_policy"] = dict(changed["evidence_policy"])
        changed["evidence_policy"]["raw_body"] = True
        with self.assertRaises(PolicyDenied):
            sign_scope_grant(changed, signer=self.signer)


class ArtifactAndWorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root_context = tempfile.TemporaryDirectory()
        self.root = Path(self.root_context.name)
        self.artifact_root = self.root / "artifacts"
        self.artifact_root.mkdir(mode=0o700)
        self.artifact = self.artifact_root / "worker.bundle"
        self.artifact.write_bytes(b"reviewed worker artifact fixture\n")
        self.artifact.chmod(0o600)
        self.signer = LocalHMACSigner.generate("key-artifact-signer-test")
        self.registry = TrustRegistry()
        self.principal = Principal(
            principal_id="artifact-release-signer",
            kind="service",
            roles=("artifact_signer",),
            key_ids=(self.signer.key_id,),
        )
        self.registry.register(self.principal, [self.signer])

    def tearDown(self) -> None:
        self.root_context.cleanup()

    def _signed_manifest(self):
        manifest = build_artifact_manifest(
            self.artifact,
            artifact_id="artifact-sentinel-canary-v1",
            signer_principal_id=self.principal.principal_id,
            action_id="sentinel_canary",
            source_commit="a" * 40,
            sbom_sha256="b" * 64,
            provenance_sha256="c" * 64,
        )
        return sign_artifact_manifest(manifest, signer=self.signer)

    def _fake_docker(
        self,
        mode: str = "ready",
    ) -> tuple[Path, Path, str]:
        image_ref = (
            "sha256:" + "e" * 64
            if mode == "image_id_pin"
            else "local/hapa-red-team-sandbox@sha256:" + "d" * 64
        )
        log_path = self.root / f"docker-{mode}.jsonl"
        executable = self.root / f"docker-{mode}"
        metadata = {
            "Id": "sha256:" + "e" * 64,
            "RepoDigests": [image_ref],
            "Os": "linux",
            "Architecture": "arm64",
            "Config": {
                "User": "65532:65532",
                "Entrypoint": ["/opt/hapa-red-team/bin/sandbox-canary"],
                "Cmd": None,
                "WorkingDir": "/tmp",
                "Volumes": None,
                "ExposedPorts": None,
                "Healthcheck": None,
                "Env": [
                    "HOME=/nonexistent",
                    "LANG=C.UTF-8",
                    "LC_ALL=C.UTF-8",
                    "PATH=/usr/bin:/bin",
                    "TMPDIR=/tmp",
                ],
                "Labels": {
                    "org.hapa.red-team.sandbox.contract": SANDBOX_IMAGE_CONTRACT,
                    "org.hapa.red-team.sandbox.actions": "passive_detector,sentinel_canary",
                    "org.opencontainers.image.revision": "a" * 40,
                },
            },
        }
        if mode == "bad_volume":
            metadata["Config"]["Volumes"] = {"/host": {}}
        elif mode == "bad_digest":
            metadata["RepoDigests"] = [
                "local/hapa-red-team-sandbox@sha256:" + "f" * 64
            ]
        elif mode == "bad_environment":
            metadata["Config"]["Env"].append("API_TOKEN=forbidden")
        source = (
            f"#!{sys.executable}\n"
            "import hashlib\n"
            "import json\n"
            "import os\n"
            "import sys\n"
            "import time\n"
            "from pathlib import Path\n"
            f"MODE = {mode!r}\n"
            f"LOG_PATH = Path({str(log_path)!r})\n"
            f"METADATA = json.loads({json.dumps(metadata, sort_keys=True)!r})\n"
            "args = sys.argv[1:]\n"
            "with LOG_PATH.open('a', encoding='utf-8') as stream:\n"
            "    stream.write(json.dumps({'argv': args, 'env': dict(os.environ)}, sort_keys=True) + '\\n')\n"
            "if 'version' in args:\n"
            "    if MODE == 'daemon_timeout':\n"
            "        time.sleep(5)\n"
            "    print(json.dumps({'Os': 'linux', 'Version': '26.1.0'}))\n"
            "    raise SystemExit(0)\n"
            "if 'image' in args and 'inspect' in args:\n"
            "    print(json.dumps(METADATA, sort_keys=True))\n"
            "    raise SystemExit(0)\n"
            "if 'run' in args:\n"
            "    cidfile = Path(args[args.index('--cidfile') + 1])\n"
            "    cidfile.write_text('c' * 64, encoding='ascii')\n"
            "    request = json.loads(sys.stdin.read())\n"
            "    if MODE == 'timeout':\n"
            "        time.sleep(5)\n"
            "    if MODE == 'large_output':\n"
            "        os.write(sys.stdout.fileno(), b'X' * 131072)\n"
            "        raise SystemExit(0)\n"
            "    raw = json.dumps(request, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()\n"
            "    checks = {\n"
            "        'capabilities_empty': True,\n"
            "        'home_absent': True,\n"
            "        'network_denied': True,\n"
            "        'no_new_privileges': True,\n"
            "        'non_root': True,\n"
            "        'rootfs_read_only': True,\n"
            "    }\n"
            "    if MODE == 'bad_checks':\n"
            "        checks['network_denied'] = False\n"
            "    if request['action_id'] == 'passive_detector':\n"
            "        observation = request['payload']\n"
            "        templates = {\n"
            "            'content-security-policy': ('Content Security Policy is missing', 'medium', 'The response does not declare a Content-Security-Policy header.', 'Declare a least-privilege Content-Security-Policy for this surface.'),\n"
            "            'x-content-type-options': ('MIME sniffing protection is missing', 'low', 'The response does not declare X-Content-Type-Options: nosniff.', 'Return X-Content-Type-Options: nosniff.'),\n"
            "            'referrer-policy': ('Referrer policy is missing', 'low', 'The response does not declare a Referrer-Policy header.', 'Declare a restrictive Referrer-Policy appropriate to the app.'),\n"
            "            'anonymous-access-denied': ('Protected path accepted an anonymous request', 'high', 'The registered protected path did not return an authentication denial.', 'Require authentication and authorization before returning protected content.'),\n"
            "        }\n"
            "        candidates = []\n"
            "        if observation['scanner_id'] == 'security_headers':\n"
            "            facts = observation['header_facts']\n"
            "            for check, present in [\n"
            "                ('content-security-policy', facts['content_security_policy_present']),\n"
            "                ('x-content-type-options', facts['x_content_type_options_nosniff']),\n"
            "                ('referrer-policy', facts['referrer_policy_present']),\n"
            "            ]:\n"
            "                if not present:\n"
            "                    candidates.append(check)\n"
            "        elif observation['status'] not in (401, 403):\n"
            "            candidates = ['anonymous-access-denied']\n"
            "        detections = []\n"
            "        for check_id in candidates:\n"
            "            if check_id in observation['resolved_check_ids']:\n"
            "                continue\n"
            "            title, severity, summary, remediation = templates[check_id]\n"
            "            evidence = json.dumps({'check_id': check_id, 'status': observation['status']}, sort_keys=True, separators=(',', ':')).encode()\n"
            "            detections.append({'check_id': check_id, 'title': title, 'severity': severity, 'summary': summary, 'remediation': remediation, 'evidence_summary': f\"Passive check {check_id} observed status {observation['status']}.\", 'evidence_hash': 'sha256:' + hashlib.sha256(evidence).hexdigest()})\n"
            "        output = {'detections': detections, 'input_sha256': request['payload_sha256'], 'remote_execution': False}\n"
            f"        result_schema = {SANDBOX_DETECTOR_RESULT_SCHEMA!r}\n"
            "    else:\n"
            "        output = {'canary': 'passed', 'input_sha256': request['payload_sha256'], 'remote_execution': False}\n"
            f"        result_schema = {SANDBOX_CANARY_RESULT_SCHEMA!r}\n"
            "    result = {\n"
            "        'schema': result_schema,\n"
            "        'request_id': request['request_id'],\n"
            "        'action_id': request['action_id'],\n"
            "        'request_sha256': hashlib.sha256(raw).hexdigest(),\n"
            "        'payload_sha256': request['payload_sha256'],\n"
            "        'checks': checks,\n"
            "        'output': output,\n"
            "    }\n"
            "    if MODE == 'wrong_binding':\n"
            "        result['request_sha256'] = '0' * 64\n"
            "    if MODE == 'forged_detection' and request['action_id'] == 'passive_detector':\n"
            "        result['output']['detections'][0]['title'] = 'forged title'\n"
            "    if MODE == 'missing_detection' and request['action_id'] == 'passive_detector':\n"
            "        result['output']['detections'] = []\n"
            "    print(json.dumps(result, sort_keys=True, separators=(',', ':')))\n"
            "    raise SystemExit(0)\n"
            "if 'container' in args and 'rm' in args:\n"
            "    raise SystemExit(1 if MODE == 'cleanup_fail' else 0)\n"
            "raise SystemExit(2)\n"
        )
        executable.write_text(source, encoding="utf-8")
        executable.chmod(0o700)
        return executable, log_path, image_ref

    def _sandbox_backend(
        self,
        mode: str = "ready",
        *,
        policy: WorkerPolicy | None = None,
        probe_timeout: float = 1.0,
    ) -> tuple[DockerSandboxBackend, Path, str]:
        executable, log_path, image_ref = self._fake_docker(mode)
        resolved_policy = policy or WorkerPolicy()
        backend = DockerSandboxBackend(
            DockerSandboxConfig(
                image_ref=image_ref,
                docker_path=str(executable),
                daemon_socket="/var/run/docker.sock",
                probe_timeout_seconds=probe_timeout,
            ),
            policy=resolved_policy,
            scratch_root=self.root / f"sandbox-{mode}",
        )
        return backend, log_path, image_ref

    @staticmethod
    def _docker_log(log_path: Path) -> list[dict]:
        if not log_path.exists():
            return []
        return [json.loads(line) for line in log_path.read_text().splitlines()]

    def test_signed_artifact_admission_verifies_but_never_authorizes_execution(self) -> None:
        admission = admit_artifact(
            self.artifact,
            self._signed_manifest(),
            registry=self.registry,
            approved_root=self.artifact_root,
            allowed_signer_principals=frozenset({self.principal.principal_id}),
        )
        self.assertTrue(admission.admitted)
        self.assertFalse(admission.ready_for_untrusted_execution)
        self.assertEqual("signature-and-provenance-verified", admission.admission_state)
        self.assertIn("not execution authorization", " ".join(admission.limitations))

    def test_artifact_tamper_permissions_path_and_signer_fail_closed(self) -> None:
        signed = self._signed_manifest()
        self.artifact.write_bytes(b"tampered")
        with self.assertRaises(ArtifactRejected):
            admit_artifact(
                self.artifact,
                signed,
                registry=self.registry,
                approved_root=self.artifact_root,
                allowed_signer_principals=frozenset({self.principal.principal_id}),
            )

        self.artifact.write_bytes(b"reviewed worker artifact fixture\n")
        self.artifact.chmod(0o666)
        signed = self._signed_manifest()
        with self.assertRaises(ArtifactRejected):
            admit_artifact(
                self.artifact,
                signed,
                registry=self.registry,
                approved_root=self.artifact_root,
                allowed_signer_principals=frozenset({self.principal.principal_id}),
            )

        self.artifact.chmod(0o600)
        signed = self._signed_manifest()
        with self.assertRaises(AuthorizationError):
            admit_artifact(
                self.artifact,
                signed,
                registry=self.registry,
                approved_root=self.artifact_root,
                allowed_signer_principals=frozenset(),
            )

    def test_bounded_worker_canary_runs_out_of_process_without_raw_echo(self) -> None:
        runtime = WorkerRuntime(scratch_root=self.root / "scratch")
        result = runtime.run(
            "sentinel_canary",
            {"challenge": "safe-canary", "target": "fixture://training-range/canary"},
            request_id="worker-request-001",
        )
        self.assertEqual("completed", result.status)
        self.assertEqual("passed", result.output["canary"])
        self.assertNotIn("safe-canary", json.dumps(result.output))
        self.assertFalse(result.shell)
        self.assertIn("not-untrusted-sandbox", result.sandbox_assurance)
        self.assertEqual([], list((self.root / "scratch").iterdir()))

    def test_worker_process_guard_blocks_network_creation(self) -> None:
        runtime = WorkerRuntime(scratch_root=self.root / "scratch-network")
        result = runtime.run("network_guard_canary", {})
        self.assertEqual("completed", result.status)
        self.assertEqual("blocked", result.output["network_guard"])

    def test_worker_timeout_terminates_and_cleans_scratch(self) -> None:
        runtime = WorkerRuntime(
            scratch_root=self.root / "scratch-timeout",
            policy=WorkerPolicy(timeout_seconds=0.2, cpu_seconds=1),
        )
        result = runtime.run("deadline_canary", {"milliseconds": 5000})
        self.assertEqual("timed_out", result.status)
        self.assertEqual([], list((self.root / "scratch-timeout").iterdir()))

    def test_worker_rejects_commands_credentials_and_network_destinations(self) -> None:
        runtime = WorkerRuntime(scratch_root=self.root / "scratch-reject")
        for payload in (
            {"command": "whoami"},
            {"api_token": "secret-value"},
            {"target": "https://example.com"},
            {"target": "fixture://training-range/safe https://example.com"},
        ):
            with self.subTest(payload=payload), self.assertRaises(WorkerRejected):
                runtime.run("sentinel_canary", payload)
        with self.assertRaises(WorkerRejected):
            runtime.run("sentinel_canary", {"value": float("inf")})
        with self.assertRaises(WorkerRejected):
            runtime.run("unregistered", {})

    def test_untrusted_lane_never_falls_back_to_process_guard(self) -> None:
        runtime = WorkerRuntime(scratch_root=self.root / "no-sandbox")
        status = runtime.sandbox_status()
        self.assertFalse(status.ready)
        self.assertEqual("sandbox_backend_not_configured", status.reason_code)
        with self.assertRaisesRegex(WorkerRejected, "untrusted execution disabled"):
            runtime.run_untrusted("sentinel_canary", {})

    def test_sandbox_configuration_requires_digest_and_local_unix_daemon(self) -> None:
        for image_ref in (
            "local/hapa-red-team-sandbox:latest",
            "local/hapa-red-team-sandbox:latest@sha256:" + "a" * 64,
            "LOCAL/hapa-red-team-sandbox@sha256:" + "a" * 64,
        ):
            with self.subTest(image_ref=image_ref), self.assertRaises(WorkerRejected):
                DockerSandboxConfig(image_ref=image_ref)
        with self.assertRaises(WorkerRejected):
            DockerSandboxConfig(
                image_ref="local/hapa-red-team-sandbox@sha256:" + "a" * 64,
                daemon_socket="tcp://127.0.0.1:2375",
            )
        for values in (
            {"timeout_seconds": True},
            {"cpu_seconds": True},
            {"cpu_cores": float("nan")},
            {"memory_bytes": True},
            {"process_count": False},
        ):
            with self.subTest(policy=values), self.assertRaises(WorkerRejected):
                WorkerPolicy(**values)

    def test_sandbox_probe_verifies_exact_image_without_pull(self) -> None:
        backend, log_path, image_ref = self._sandbox_backend()
        status = backend.probe()
        self.assertTrue(status.ready)
        self.assertEqual(SANDBOX_ASSURANCE, status.assurance)
        self.assertEqual("sha256:" + "d" * 64, status.image_digest)
        calls = self._docker_log(log_path)
        self.assertEqual(2, len(calls))
        self.assertTrue(any("version" in call["argv"] for call in calls))
        inspect = next(call for call in calls if "image" in call["argv"])
        self.assertEqual(image_ref, inspect["argv"][-1])
        self.assertFalse(any("pull" in call["argv"] for call in calls))

        local_id_backend, _, local_id = self._sandbox_backend("image_id_pin")
        local_status = local_id_backend.probe()
        self.assertTrue(local_status.ready)
        self.assertEqual(local_id, local_status.image_digest)

    def test_sandbox_probe_rejects_adversarial_image_metadata(self) -> None:
        expected = {
            "bad_volume": "sandbox_image_volumes_forbidden",
            "bad_digest": "sandbox_image_digest_mismatch",
            "bad_environment": "sandbox_image_environment_invalid",
        }
        for mode, reason in expected.items():
            with self.subTest(mode=mode):
                backend, _, _ = self._sandbox_backend(mode)
                status = backend.probe()
                self.assertFalse(status.ready)
                self.assertEqual(reason, status.reason_code)

    def test_digest_pinned_sandbox_canary_has_fixed_hardened_launch(self) -> None:
        policy = WorkerPolicy(
            timeout_seconds=2,
            cpu_seconds=1,
            cpu_cores=0.5,
            memory_bytes=256 * 1024 * 1024,
            result_bytes=16 * 1024,
            file_bytes=128 * 1024,
            open_files=32,
            process_count=4,
        )
        backend, log_path, image_ref = self._sandbox_backend(policy=policy)
        runtime = WorkerRuntime(
            scratch_root=self.root / "compatibility-worker",
            policy=policy,
            sandbox_backend=backend,
        )
        result = runtime.run_untrusted(
            "sentinel_canary",
            {"challenge": "never-echo", "target": "fixture://training-range/canary"},
            request_id="sandbox-request-001",
        )
        self.assertEqual("completed", result.status)
        self.assertEqual("passed", result.output["canary"])
        self.assertNotIn("never-echo", json.dumps(result.output))
        self.assertEqual(SANDBOX_ASSURANCE, result.sandbox_assurance)
        self.assertEqual("docker-network-none", result.network_policy)
        self.assertEqual("sha256:" + "d" * 64, result.output["sandbox_image_digest"])
        self.assertTrue(all(result.output["sandbox_checks"].values()))

        calls = self._docker_log(log_path)
        run_call = next(call for call in calls if "run" in call["argv"])
        argv = run_call["argv"]
        run_index = argv.index("run")
        launch = argv[run_index + 1 :]
        self.assertEqual(image_ref, launch[-1])
        for required in (
            "--read-only",
            "--network",
            "none",
            "--user",
            "65532:65532",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            "4",
            "--memory",
            str(256 * 1024 * 1024),
            "--memory-swap",
            "--cpus",
            "0.5",
            "cpu=1:1",
            "--pull",
            "never",
            "--init",
        ):
            self.assertIn(required, launch)
        for forbidden in (
            "--mount",
            "--volume",
            "-v",
            "--device",
            "--privileged",
            "--add-host",
            "host-gateway",
        ):
            self.assertNotIn(forbidden, launch)
        self.assertNotIn("/var/run/docker.sock", launch)
        self.assertFalse(any(item.startswith("DOCKER_") for item in launch))
        self.assertEqual("/nonexistent", run_call["env"]["HOME"])
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", run_call["env"])

        cleanup = next(call for call in calls if "container" in call["argv"])
        self.assertIn("--force", cleanup["argv"])
        self.assertIn("--volumes", cleanup["argv"])
        self.assertEqual([], list((self.root / "sandbox-ready").iterdir()))

    def test_sanitized_model_is_the_only_input_to_isolated_detector(self) -> None:
        observation = build_sanitized_observation(
            scanner_id="security_headers",
            status=200,
            headers={
                "Content-Type": "text/html",
                "Authorization": "Bearer must-never-cross",
                "Set-Cookie": "session=must-never-cross",
                "X-Content-Type-Options": "nosniff",
            },
            resolved_check_ids=("referrer-policy",),
        )
        encoded = json.dumps(observation, sort_keys=True)
        self.assertNotIn("Authorization", encoded)
        self.assertNotIn("must-never-cross", encoded)
        self.assertNotIn("Set-Cookie", encoded)
        self.assertEqual(
            {
                "content_security_policy_present": False,
                "referrer_policy_present": False,
                "x_content_type_options_nosniff": True,
            },
            observation["header_facts"],
        )
        backend, _, _ = self._sandbox_backend()
        result = backend.run(
            "passive_detector",
            observation,
            request_id="sandbox-detector-001",
        )
        self.assertEqual("completed", result.status)
        self.assertEqual(
            ["content-security-policy"],
            [item["check_id"] for item in result.output["detections"]],
        )
        self.assertNotIn("must-never-cross", json.dumps(result.output))
        self.assertTrue(all(result.output["sandbox_checks"].values()))

    def test_detector_rejects_raw_or_forged_observation_contracts(self) -> None:
        backend, _, _ = self._sandbox_backend()
        valid = build_sanitized_observation(
            scanner_id="auth_guard",
            status=200,
            headers={},
        )
        with self.assertRaises(WorkerRejected):
            backend.run("passive_detector", {**valid, "raw_headers": {"token": "x"}})
        with self.assertRaises(WorkerRejected):
            backend.run("passive_detector", {**valid, "status": True})
        with self.assertRaises(WorkerRejected):
            build_sanitized_observation(
                scanner_id="auth_guard",
                status=200,
                headers={"X-Large": "x" * 5000},
            )
        with self.assertRaisesRegex(WorkerRejected, "ambiguous"):
            build_sanitized_observation(
                scanner_id="auth_guard",
                status=200,
                headers={"X-Test": "first", "x-test": "second"},
            )

        forged, log_path, _ = self._sandbox_backend("forged_detection")
        with self.assertRaisesRegex(WorkerRejected, "canonical finding template"):
            forged.run("passive_detector", valid)
        self.assertTrue(
            any("container" in call["argv"] for call in self._docker_log(log_path))
        )
        missing, _, _ = self._sandbox_backend("missing_detection")
        with self.assertRaisesRegex(WorkerRejected, "incomplete or unexpected"):
            missing.run("passive_detector", valid)

    def test_live_sandbox_proof_binds_reproducible_inputs_and_truthful_limits(self) -> None:
        repository = Path(__file__).parents[1]
        fixture = repository / "tests" / "fixtures" / "sandbox_canary"
        proof = json.loads(
            (repository / "docs" / "security" / "sandbox-live-proof.json").read_text()
        )
        provenance_path = fixture / "provenance.json"
        sbom_path = fixture / "build-inputs.cdx.json"
        source_path = fixture / "sandbox-canary"
        dockerfile_path = fixture / "Dockerfile"
        manifest = proof["artifact"]["manifest"]
        signature = SignatureEnvelope.from_dict(proof["artifact"]["signature"])

        self.assertEqual(
            hashlib.sha256(source_path.read_bytes()).hexdigest(),
            manifest["source_commit"],
        )
        self.assertEqual(
            hashlib.sha256(sbom_path.read_bytes()).hexdigest(),
            manifest["sbom_sha256"],
        )
        self.assertEqual(
            hashlib.sha256(provenance_path.read_bytes()).hexdigest(),
            manifest["provenance_sha256"],
        )
        provenance = json.loads(provenance_path.read_text())
        self.assertEqual(proof["image_id"], provenance["result_image_id"])
        self.assertEqual(proof["oci_sha256"], provenance["result_oci_sha256"])
        self.assertTrue(provenance["repeated_build_identical"])
        self.assertIn("--chown=65532:65532", dockerfile_path.read_text())
        self.assertIn(manifest["source_commit"], dockerfile_path.read_text())
        self.assertEqual(
            hashlib.sha256(canonical_bytes(manifest)).hexdigest(),
            signature.payload_sha256,
        )
        public_der = base64.b64decode(proof["build_proof_public_key_der_base64"])
        self.assertTrue(signature.key_id.endswith(hashlib.sha256(public_der).hexdigest()))
        self.assertFalse(proof["release_approved"])
        self.assertFalse(proof["native_owner_signed"])
        self.assertFalse(proof["remote_activation"])
        self.assertTrue(proof["signature_verified_during_build"])
        self.assertNotIn("never-cross", json.dumps(proof))

        public_path = self.root / "build-proof-public.der"
        data_path = self.root / "build-proof-signing-input"
        signature_path = self.root / "build-proof-signature"
        public_path.write_bytes(public_der)
        data_path.write_bytes(signature.signing_input())
        signature_path.write_bytes(
            base64.urlsafe_b64decode(
                signature.signature + "=" * (-len(signature.signature) % 4)
            )
        )
        try:
            verified = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-keyform",
                    "DER",
                    "-inkey",
                    str(public_path),
                    "-rawin",
                    "-in",
                    str(data_path),
                    "-sigfile",
                    str(signature_path),
                ],
                capture_output=True,
                check=False,
            )
        except FileNotFoundError:
            self.skipTest("OpenSSL is unavailable for the local build-proof fixture")
        self.assertEqual(0, verified.returncode, verified.stderr.decode(errors="replace"))

    def test_sandbox_rejects_forged_canary_attestation_and_cleans(self) -> None:
        for mode in ("bad_checks", "wrong_binding"):
            with self.subTest(mode=mode):
                backend, log_path, _ = self._sandbox_backend(mode)
                with self.assertRaises(WorkerRejected):
                    backend.run(
                        "sentinel_canary",
                        {"target": "fixture://training-range/canary"},
                    )
                calls = self._docker_log(log_path)
                self.assertTrue(any("container" in call["argv"] for call in calls))
                self.assertEqual([], list((self.root / f"sandbox-{mode}").iterdir()))

    def test_sandbox_output_limit_and_cleanup_fail_closed(self) -> None:
        policy = WorkerPolicy(result_bytes=16 * 1024)
        backend, log_path, _ = self._sandbox_backend(
            "large_output",
            policy=policy,
        )
        with self.assertRaisesRegex(WorkerRejected, "output exceeded"):
            backend.run("sentinel_canary", {})
        self.assertTrue(
            any("container" in call["argv"] for call in self._docker_log(log_path))
        )

        backend, log_path, _ = self._sandbox_backend("cleanup_fail")
        with self.assertRaisesRegex(WorkerRejected, "cleanup could not be verified"):
            backend.run("sentinel_canary", {})
        self.assertTrue(
            any("container" in call["argv"] for call in self._docker_log(log_path))
        )

    def test_sandbox_timeout_force_removes_container_descendants(self) -> None:
        policy = WorkerPolicy(timeout_seconds=0.2, cpu_seconds=1)
        backend, log_path, _ = self._sandbox_backend(
            "timeout",
            policy=policy,
        )
        result = backend.run("sentinel_canary", {})
        self.assertEqual("timed_out", result.status)
        calls = self._docker_log(log_path)
        cleanup = next(call for call in calls if "container" in call["argv"])
        self.assertIn("--force", cleanup["argv"])
        self.assertIn("c" * 64, cleanup["argv"])
        self.assertEqual([], list((self.root / "sandbox-timeout").iterdir()))

    def test_sandbox_daemon_timeout_reports_unavailable_without_image_pull(self) -> None:
        backend, log_path, _ = self._sandbox_backend(
            "daemon_timeout",
            probe_timeout=0.25,
        )
        status = backend.probe()
        self.assertFalse(status.ready)
        self.assertEqual("docker_daemon_unavailable", status.reason_code)
        calls = self._docker_log(log_path)
        self.assertLessEqual(len(calls), 1)
        self.assertFalse(any("image" in call["argv"] for call in calls))
        with self.assertRaisesRegex(WorkerRejected, "docker_daemon_unavailable"):
            backend.run("sentinel_canary", {})


class EvidenceVaultTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root_context = tempfile.TemporaryDirectory()
        self.root = Path(self.root_context.name)
        self.master_key = hashlib.sha256(b"evidence-test-master-key").digest()
        self.cipher = LocalEtMCompatibilityCipher(
            key_handle="local-evidence-key:test-only",
            master_key=self.master_key,
        )
        self.vault = EvidenceVault(self.root / "vault", cipher=self.cipher)
        self.signer = LocalHMACSigner.generate("key-evidence-checkpoint-test")
        self.registry = TrustRegistry()
        self.principal = Principal(
            principal_id="evidence-checkpoint-signer",
            kind="service",
            roles=("evidence_custodian",),
            key_ids=(self.signer.key_id,),
        )
        self.registry.register(self.principal, [self.signer])

    def tearDown(self) -> None:
        self.root_context.cleanup()

    def test_encrypted_content_addressed_round_trip_and_deduplication(self) -> None:
        plaintext = b"private finding evidence that must not appear in object storage"
        first = self.vault.put(
            plaintext,
            media_type="application/vnd.hapa.red-team.evidence",
            labels=("finding", "private"),
        )
        second = self.vault.put(plaintext, labels=("ignored-on-dedup",))
        self.assertFalse(first.deduplicated)
        self.assertTrue(second.deduplicated)
        self.assertEqual(first.content_id, second.content_id)
        self.assertEqual(plaintext, self.vault.get(first.content_id))
        manifest = self.vault.manifest(first.content_id)
        object_path = self.vault.root / manifest["object_path"]
        self.assertNotIn(plaintext.decode(), object_path.read_text())
        self.assertEqual(0o600, object_path.stat().st_mode & 0o777)
        self.assertFalse(manifest["cipher"]["federation_ready"])
        self.assertIn("not-audited-aead", manifest["cipher"]["assurance"])

    def test_ciphertext_tamper_and_wrong_key_fail_authentication(self) -> None:
        record = self.vault.put(b"tamper-sensitive evidence")
        manifest = self.vault.manifest(record.content_id)
        object_path = self.vault.root / manifest["object_path"]
        envelope = json.loads(object_path.read_text())
        envelope["ciphertext_base64"] = base64.b64encode(b"tampered").decode()
        object_path.write_text(json.dumps(envelope))
        with self.assertRaises(EvidenceIntegrityError):
            self.vault.get(record.content_id)

        other_root = self.root / "other-vault"
        # Recreate a clean object, then use the wrong in-memory key against it.
        clean = EvidenceVault(other_root, cipher=self.cipher)
        clean_record = clean.put(b"wrong-key evidence")
        wrong_cipher = LocalEtMCompatibilityCipher(
            key_handle="local-evidence-key:test-only",
            master_key=hashlib.sha256(b"different-key").digest(),
        )
        wrong_vault = EvidenceVault(other_root, cipher=wrong_cipher)
        with self.assertRaises(EvidenceIntegrityError):
            wrong_vault.get(clean_record.content_id)

    def test_external_signed_checkpoint_and_offline_merkle_proof(self) -> None:
        self.vault.put(b"first private evidence", labels=("first",))
        second = self.vault.put(b"second private evidence", labels=("second",))
        checkpoint, path = self.vault.create_checkpoint(
            signer=self.signer,
            signer_principal_id=self.principal.principal_id,
            external_anchor_root=self.root / "external-anchors",
        )
        self.assertTrue(path.is_file())
        self.assertNotIn(self.vault.root, path.parents)
        principal = verify_checkpoint(checkpoint, registry=self.registry)
        self.assertEqual(self.principal.principal_id, principal.principal_id)
        self.assertFalse(checkpoint.checkpoint["federation_ready"])
        proof = self.vault.build_proof_bundle(second.content_id, checkpoint)
        self.assertTrue(verify_proof_bundle(proof, registry=self.registry))
        self.assertFalse(proof["raw_evidence_included"])
        self.assertNotIn("second private evidence", json.dumps(proof))

        tampered = json.loads(json.dumps(proof))
        tampered["manifest"]["labels"] = ["changed"]
        with self.assertRaises(EvidenceIntegrityError):
            verify_proof_bundle(tampered, registry=self.registry)

    def test_checkpoint_must_be_external_and_deletion_never_claims_crypto_erasure(self) -> None:
        record = self.vault.put(b"retained evidence")
        with self.assertRaises(EvidenceError):
            self.vault.create_checkpoint(
                signer=self.signer,
                signer_principal_id=self.principal.principal_id,
                external_anchor_root=self.vault.root / "anchors",
            )
        tombstone = self.vault.delete(record.content_id, reason="retention policy expired")
        self.assertFalse(tombstone["crypto_erasure_claimed"])
        with self.assertRaises(EvidenceIntegrityError):
            self.vault.get(record.content_id)


class FederationMeshTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root_context = tempfile.TemporaryDirectory()
        self.root = Path(self.root_context.name)
        self.coordinator_signer = _NativeAssuranceTestSigner(
            "hapa-key:" + "coordinator-signing-v1", b"coordinator-test-secret"
        )
        self.target_signer = _NativeAssuranceTestSigner(
            "hapa-key:target-signing-v1", b"target-test-secret"
        )
        self.registry = TrustRegistry()
        self.coordinator_principal = Principal(
            principal_id="coordinator-workload",
            kind="node",
            roles=("node_peer",),
            key_ids=(self.coordinator_signer.key_id,),
            metadata={"node_id": "hapa-red-team-coordinator"},
        )
        self.target_principal = Principal(
            principal_id="target-workload",
            kind="node",
            roles=("node_peer",),
            key_ids=(self.target_signer.key_id,),
            metadata={"node_id": "hapa-red-team-target"},
        )
        self.registry.register(self.coordinator_principal, [self.coordinator_signer])
        self.registry.register(self.target_principal, [self.target_signer])
        self.target_replays = FederationReplayStore(self.root / "target-replay.sqlite3")
        self.target_validator = FederationValidator(
            local_node_id="hapa-red-team-target",
            registry=self.registry,
            replay_store=self.target_replays,
        )

    def tearDown(self) -> None:
        self.root_context.cleanup()

    def _offer_payload(self) -> dict:
        return {
            "schema": OFFER_SCHEMA,
            "offer_id": "offer-training-canary-001",
            "grant_id": "grant-training-canary-001",
            "scope_sha256": "a" * 64,
            "policy_sha256": "b" * 64,
            "card_pack_sha256": "c" * 64,
            "card_ids": ["card-header-hygiene-v1"],
            "target_id": "target-training-range",
            "target_uri": "fixture://training-range/federation-canary",
            "mode": "canary",
            "budgets": {
                "requests": 1,
                "time_ms": 1000,
                "concurrency": 1,
                "cost_minor": 0,
            },
            "exclusions": ["public targets", "commands", "credentials"],
            "worker_artifact_sha256": "d" * 64,
            "evidence_policy": {
                "raw_evidence_transfer": False,
                "visibility": "target-owner",
            },
            "canary_only": True,
        }

    def _offer(self, sequence: int = 1):
        return create_envelope(
            message_type="assessment_offer",
            issuer_node="hapa-red-team-coordinator",
            target_node="hapa-red-team-target",
            issuer_principal_id=self.coordinator_principal.principal_id,
            sequence=sequence,
            payload=self._offer_payload(),
            signer=self.coordinator_signer,
        )

    def test_local_hmac_cannot_activate_federation(self) -> None:
        with self.assertRaises(FederationError):
            create_envelope(
                message_type="assessment_offer",
                issuer_node="hapa-red-team-coordinator",
                target_node="hapa-red-team-target",
                issuer_principal_id=self.coordinator_principal.principal_id,
                sequence=1,
                payload=self._offer_payload(),
                signer=LocalHMACSigner.generate("local-integrity-key"),
            )

    def test_federation_requires_node_peer_role_and_reply_binding(self) -> None:
        unprivileged_signer = _NativeAssuranceTestSigner(
            "hapa-key:" + "unprivileged-signing-v1", b"unprivileged-test-secret"
        )
        unprivileged = Principal(
            principal_id="unprivileged-node-workload",
            kind="node",
            roles=("observer",),
            key_ids=(unprivileged_signer.key_id,),
            metadata={"node_id": "unprivileged-coordinator"},
        )
        self.registry.register(unprivileged, [unprivileged_signer])
        offer = create_envelope(
            message_type="assessment_offer",
            issuer_node="unprivileged-coordinator",
            target_node="hapa-red-team-target",
            issuer_principal_id=unprivileged.principal_id,
            sequence=1,
            payload=self._offer_payload(),
            signer=unprivileged_signer,
        )
        with self.assertRaises(AuthenticationError):
            self.target_validator.validate(offer)
        with self.assertRaises(FederationError):
            create_envelope(
                message_type="acceptance",
                issuer_node="hapa-red-team-target",
                target_node="hapa-red-team-coordinator",
                issuer_principal_id=self.target_principal.principal_id,
                sequence=1,
                payload={"accepted": True},
                signer=self.target_signer,
            )

    def test_signature_is_verified_before_replay_state_mutates(self) -> None:
        first = self._offer(1)
        accepted = self.target_validator.validate(first)
        self.assertEqual("accepted", accepted.replay_state)
        duplicate = self.target_validator.validate(first)
        self.assertEqual("duplicate", duplicate.replay_state)

        second = self._offer(2)
        tampered_message = dict(second.message)
        tampered_payload = dict(tampered_message["payload"])
        tampered_payload["policy_sha256"] = "f" * 64
        tampered_message["payload"] = tampered_payload
        with self.assertRaises(AuthenticationError):
            self.target_validator.validate(
                FederationEnvelope(tampered_message, second.signature)
            )
        self.assertEqual(
            1,
            self.target_replays.highest_sequence(
                "hapa-red-team-coordinator", "hapa-red-team-target"
            ),
        )
        self.assertEqual("accepted", self.target_validator.validate(second).replay_state)
        self.assertEqual(
            2,
            self.target_replays.highest_sequence(
                "hapa-red-team-coordinator", "hapa-red-team-target"
            ),
        )

    def test_sequence_replay_wrong_target_and_command_payload_fail_closed(self) -> None:
        self.target_validator.validate(self._offer(2))
        with self.assertRaises(FederationReplay):
            self.target_validator.validate(self._offer(1))
        wrong_target = create_envelope(
            message_type="assessment_offer",
            issuer_node="hapa-red-team-coordinator",
            target_node="some-other-target",
            issuer_principal_id=self.coordinator_principal.principal_id,
            sequence=3,
            payload=self._offer_payload(),
            signer=self.coordinator_signer,
        )
        with self.assertRaises(FederationError):
            self.target_validator.validate(wrong_target)
        unsafe = self._offer_payload()
        unsafe["command"] = "whoami"
        with self.assertRaises(FederationError):
            create_envelope(
                message_type="assessment_offer",
                issuer_node="hapa-red-team-coordinator",
                target_node="hapa-red-team-target",
                issuer_principal_id=self.coordinator_principal.principal_id,
                sequence=3,
                payload=unsafe,
                signer=self.coordinator_signer,
            )

    def test_target_executed_canary_returns_signed_truthful_receipts(self) -> None:
        def evaluate(payload: Mapping[str, object]) -> TargetPolicyDecision:
            body = {
                "accepted": True,
                "reason_code": "target-local-canary-policy-passed",
                "grant_id": payload["grant_id"],
                "offer_id": payload["offer_id"],
            }
            return TargetPolicyDecision(
                accepted=True,
                reason_code="target-local-canary-policy-passed",
                grant_id=str(payload["grant_id"]),
                decision_sha256=hashlib.sha256(
                    json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest(),
            )

        harness = CanaryTargetHarness(
            local_node_id="hapa-red-team-target",
            target_principal_id=self.target_principal.principal_id,
            signer=self.target_signer,
            validator=self.target_validator,
            worker=WorkerRuntime(scratch_root=self.root / "federation-worker"),
            policy_evaluator=evaluate,
        )
        offer = self._offer(1)
        exchange = harness.handle_offer(offer)
        self.assertEqual("acceptance", exchange.acceptance.message["message_type"])
        self.assertIsNotNone(exchange.run_receipt)
        assert exchange.run_receipt is not None
        receipt_payload = exchange.run_receipt.message["payload"]
        self.assertTrue(receipt_payload["canary_only"])
        self.assertFalse(receipt_payload["remote_execution"])
        self.assertFalse(receipt_payload["raw_evidence_transferred"])
        self.assertIn("not-untrusted-sandbox", receipt_payload["sandbox_assurance"])

        # Exact delivery retry returns the cached signed response and never reruns.
        retried = harness.handle_offer(offer)
        self.assertEqual(exchange.acceptance.to_dict(), retried.acceptance.to_dict())
        self.assertEqual(exchange.run_receipt.to_dict(), retried.run_receipt.to_dict())

        coordinator_validator = FederationValidator(
            local_node_id="hapa-red-team-coordinator",
            registry=self.registry,
            replay_store=FederationReplayStore(self.root / "coordinator-replay.sqlite3"),
        )
        self.assertEqual(
            self.target_principal.principal_id,
            coordinator_validator.validate(exchange.acceptance).principal.principal_id,
        )
        self.assertEqual(
            self.target_principal.principal_id,
            coordinator_validator.validate(exchange.run_receipt).principal.principal_id,
        )


class SecurityContractDocumentationTests(unittest.TestCase):
    def test_security_contracts_are_valid_unique_draft_2020_12_json(self) -> None:
        contract_root = Path(__file__).parents[1] / "docs" / "contracts"
        expected = {
            "authority-outbox-event.schema.json": "hapa.red-team.authority-outbox-event.v1",
            "control-session.schema.json": "hapa.red-team.control-session.v1",
            "signed-scope-grant-v2.schema.json": "hapa.red-team.signed-scope-grant-envelope.v2",
            "scope-status-action.schema.json": "hapa.red-team.scope-status-action-envelope.v1",
            "worker-artifact-manifest.schema.json": "hapa.red-team.signed-worker-artifact-manifest.v1",
            "sandbox-canary-request.schema.json": "hapa.red-team.sandbox-canary-request.v1",
            "sandbox-canary-result.schema.json": "hapa.red-team.sandbox-canary-result.v1",
            "sandbox-passive-detector-request.schema.json": "hapa.red-team.sandbox-passive-detector-request.v1",
            "sandbox-passive-detector-result.schema.json": "hapa.red-team.sandbox-passive-detector-result.v1",
            "evidence-checkpoint.schema.json": "hapa.red-team.signed-evidence-checkpoint.v1",
            "federation-envelope-v2.schema.json": "hapa.red-team.federation-envelope.v2",
        }
        identifiers: set[str] = set()
        for file_name, expected_identifier in expected.items():
            with self.subTest(contract=file_name):
                document = json.loads((contract_root / file_name).read_text())
                self.assertEqual(
                    "https://json-schema.org/draft/2020-12/schema",
                    document["$schema"],
                )
                self.assertEqual(expected_identifier, document["$id"])
                self.assertEqual("object", document["type"])
                self.assertFalse(document["additionalProperties"])
                identifiers.add(document["$id"])
        self.assertEqual(len(expected), len(identifiers))


if __name__ == "__main__":
    unittest.main()
