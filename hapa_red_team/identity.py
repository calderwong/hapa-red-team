"""Local control-plane identity, signatures, sessions, and RBAC primitives.

The production trust owner is Hapa Keys/Crypto.  The HMAC implementation in
this module is deliberately labelled local-only: it is useful for tests,
single-machine integrity, and adapter development, but it is not an asymmetric
node identity and must not be treated as one.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Protocol, Sequence
from urllib.parse import urljoin, urlsplit

from .util import canonical_json, utc_now


LOCAL_HMAC_ALGORITHM = "hmac-sha256-local-v1"
MIN_SECRET_BYTES = 32
HAPA_KEY_HANDLE_PATTERN = re.compile(r"^hapa-key:[a-f0-9]{32}$")
SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")


class IdentityError(ValueError):
    """Identity or signature material is malformed or untrusted."""


class AuthenticationError(IdentityError):
    """A credential could not be authenticated."""


class AuthorizationError(PermissionError):
    """An authenticated principal lacks the required permission."""


def canonical_bytes(value: Any) -> bytes:
    """Return the one canonical UTF-8 representation used for signatures."""
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise IdentityError("signed payload is not finite canonical JSON") from exc


def sha256_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def federation_signer_ready(signer: Signer) -> bool:
    """Return true only for the reviewed asymmetric native-owner assurance."""

    return (
        signer.algorithm == "ed25519"
        and signer.assurance == "hapa-crypto-asymmetric-native-owner"
    )


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise AuthenticationError("encoded credential segment is missing")
    try:
        padding = "=" * (-len(value) % 4)
        decoded = base64.b64decode(
            (value + padding).encode("ascii"), altchars=b"-_", validate=True
        )
        # Reject alternate encodings whose unused trailing bits decode to the
        # same bytes.  Credentials have exactly one accepted wire form.
        if _b64url_encode(decoded) != value:
            raise ValueError("non-canonical base64url encoding")
        return decoded
    except (ValueError, UnicodeEncodeError) as exc:
        raise AuthenticationError("encoded credential segment is invalid") from exc


def _parse_timestamp(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise IdentityError("timestamp is invalid") from exc
    if parsed.tzinfo is None:
        raise IdentityError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


class Signer(Protocol):
    """Opaque signing capability.  Implementations must not expose key bytes."""

    @property
    def key_id(self) -> str: ...

    @property
    def algorithm(self) -> str: ...

    @property
    def assurance(self) -> str: ...

    def sign_bytes(self, value: bytes) -> bytes: ...


class Verifier(Protocol):
    """Verification half of a signing capability."""

    @property
    def key_id(self) -> str: ...

    @property
    def algorithm(self) -> str: ...

    def verify_bytes(self, value: bytes, signature: bytes) -> bool: ...


class LocalHMACSigner:
    """Non-exporting in-memory HMAC signer for local integrity only.

    This is intentionally not named or represented as a Hapa Crypto signature.
    Federation must replace it with an asymmetric Hapa Crypto-backed adapter.
    """

    algorithm = LOCAL_HMAC_ALGORITHM
    assurance = "local-symmetric-integrity-only"

    def __init__(self, key_id: str, secret: bytes):
        if not isinstance(key_id, str) or not key_id.strip():
            raise IdentityError("key_id is required")
        if not isinstance(secret, bytes) or len(secret) < MIN_SECRET_BYTES:
            raise IdentityError("local HMAC secret must contain at least 32 bytes")
        self._key_id = key_id.strip()
        self.__secret = bytes(secret)

    @classmethod
    def generate(cls, key_id: str) -> "LocalHMACSigner":
        return cls(key_id, secrets.token_bytes(MIN_SECRET_BYTES))

    @property
    def key_id(self) -> str:
        return self._key_id

    def sign_bytes(self, value: bytes) -> bytes:
        if not isinstance(value, bytes):
            raise TypeError("signing input must be bytes")
        return hmac.new(self.__secret, value, hashlib.sha256).digest()

    def verify_bytes(self, value: bytes, signature: bytes) -> bool:
        if not isinstance(value, bytes) or not isinstance(signature, bytes):
            return False
        return hmac.compare_digest(self.sign_bytes(value), signature)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class HapaKeysCryptoHandleAdapter:
    """Opaque-handle client for the native Hapa Keys/Crypto owner contract.

    Hapa Keys owns non-exportable Ed25519 material. Hapa Crypto exposes the
    reviewed loopback bridge and returns a portable, owner-bound verification
    package. Red Team validates that package before retaining it; neither raw
    private key material nor an opaque arbitrary-byte "signature" is accepted.
    """

    CAPABILITY_SCHEMA = "hapa.crypto.opaque-handle-capabilities.v1"
    SIGN_REQUEST_SCHEMA = "hapa.crypto.sign-by-handle.v1"
    SIGNATURE_SCHEMA = "hapa.crypto.signature-envelope.v1"
    VERIFY_REQUEST_SCHEMA = "hapa.crypto.verify-by-handle.v1"
    PORTABLE_SIGNATURE_SCHEMA = "hapa.crypto.portable-key-handle-signature.v1"
    DIGEST_ENVELOPE_SCHEMA = "hapa.crypto.canonical-bytes-digest.v1"
    NATIVE_SIGNATURE_SCHEMA = "hapa-key-signature/v1"
    NATIVE_CANONICAL_SCHEMA = "hapa-canonical-json/v1"
    SIGN_ENDPOINT = "/v2/key-handles/sign"
    VERIFY_ENDPOINT = "/v2/key-handles/verify"
    assurance = "hapa-crypto-asymmetric-native-owner"

    def __init__(
        self,
        *,
        base_url: str,
        key_handle: str,
        authorization_provider: Callable[[], Mapping[str, str]],
        timeout_seconds: float = 1.0,
    ) -> None:
        parsed = urlsplit(base_url)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}:
            raise IdentityError("Hapa Crypto owner endpoint must use a literal loopback HTTP URL")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise IdentityError("Hapa Crypto owner URL may not contain credentials or parameters")
        if not isinstance(key_handle, str) or not HAPA_KEY_HANDLE_PATTERN.fullmatch(key_handle):
            raise IdentityError("opaque key handle must match hapa-key:<32 lowercase hex>")
        if not callable(authorization_provider):
            raise IdentityError("an authorization header provider is required")
        if not (0.1 <= float(timeout_seconds) <= 5.0):
            raise IdentityError("Hapa Crypto timeout is outside local policy")
        self._base_url = base_url.rstrip("/") + "/"
        self._key_handle = key_handle
        self._authorization_provider = authorization_provider
        self._timeout = float(timeout_seconds)
        self._algorithm: str | None = None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    @property
    def key_id(self) -> str:
        return self._key_handle

    @property
    def algorithm(self) -> str:
        return self._algorithm or "ed25519"

    def _headers(self) -> dict[str, str]:
        supplied = self._authorization_provider()
        if not isinstance(supplied, Mapping):
            raise AuthenticationError("native owner authorization provider returned an invalid value")
        headers = {str(key): str(value) for key, value in supplied.items()}
        if set(headers) != {"Authorization"} or not headers["Authorization"].startswith("Bearer "):
            raise AuthenticationError("native owner authorization must be a single Bearer header")
        return {**headers, "Accept": "application/json"}

    def _request_json(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if path not in {"/v1/capabilities", self.SIGN_ENDPOINT, self.VERIFY_ENDPOINT}:
            raise IdentityError("native owner endpoint is not allowlisted")
        endpoint = urljoin(self._base_url, path.lstrip("/"))
        base = urlsplit(self._base_url)
        target = urlsplit(endpoint)
        if (target.scheme, target.hostname, target.port) != (base.scheme, base.hostname, base.port):
            raise IdentityError("native owner endpoint changed origin")
        data = None
        headers = self._headers()
        if payload is not None:
            raw = canonical_bytes(payload)
            if len(raw) > 96 * 1024:
                raise IdentityError("native owner request exceeds the signing contract limit")
            data = raw
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(endpoint, data=data, headers=headers, method=method)
        with self._opener.open(request, timeout=self._timeout) as response:
            if int(response.status) != 200:
                raise AuthenticationError("native owner returned a non-success status")
            if response.headers.get_content_type() != "application/json":
                raise AuthenticationError("native owner response is not JSON")
            raw = response.read(96 * 1024 + 1)
            if len(raw) > 96 * 1024:
                raise AuthenticationError("native owner response exceeds the contract limit")
        try:
            result = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthenticationError("native owner response is invalid JSON") from exc
        if not isinstance(result, dict):
            raise AuthenticationError("native owner response must be an object")
        forbidden = {"private_key", "private_key_base64", "symmetric_key", "secret", "key_base64"}

        def contains_forbidden(value: Any) -> bool:
            if isinstance(value, dict):
                return bool(forbidden.intersection(value)) or any(
                    contains_forbidden(item) for item in value.values()
                )
            if isinstance(value, list):
                return any(contains_forbidden(item) for item in value)
            return False

        if contains_forbidden(result):
            raise AuthenticationError("native owner attempted to return forbidden key material")
        return result

    def probe(self) -> dict[str, Any]:
        base = {
            "owner": "hapa-keys-node+hapa-crypto-node",
            "key_handle": self._key_handle,
            "available": False,
            "federation_ready": False,
            "private_key_material_accepted": False,
            "assurance": "unavailable",
        }
        try:
            result = self._request_json("/v1/capabilities")
        except urllib.error.HTTPError as exc:
            return {**base, "status": "native_owner_auth_or_contract_error", "http_status": int(exc.code)}
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError, AuthenticationError):
            return {**base, "status": "native_owner_unavailable"}
        required = {
            "schema",
            "opaque_key_handles",
            "canonical_bytes_signing",
            "algorithms",
            "endpoints",
        }
        endpoints = result.get("endpoints")
        ready = (
            set(result) == required
            and result.get("schema") == self.CAPABILITY_SCHEMA
            and result.get("opaque_key_handles") is True
            and result.get("canonical_bytes_signing") is True
            and result.get("algorithms") == ["ed25519"]
            and isinstance(endpoints, dict)
            and endpoints == {"sign": self.SIGN_ENDPOINT, "verify": self.VERIFY_ENDPOINT}
        )
        if not ready:
            legacy = bool(
                result.get("sign")
                or result.get("signing")
                or "private_key_base64" in canonical_json(result)
            )
            return {
                **base,
                "status": "opaque_handle_contract_unavailable",
                "legacy_raw_key_surface_detected": legacy,
            }
        self._algorithm = "ed25519"
        return {
            **base,
            "available": True,
            "federation_ready": True,
            "status": "native_owner_verified",
            "assurance": self.assurance,
            "algorithm": self._algorithm,
        }

    def sign_bytes(self, value: bytes) -> bytes:
        if not isinstance(value, bytes) or not value or len(value) > 64 * 1024:
            raise IdentityError("canonical signing input is empty or exceeds 64 KiB")
        if not self.probe()["available"]:
            raise AuthenticationError("opaque-handle Hapa Crypto signing is unavailable")
        digest = sha256_hex(value)
        result = self._request_json(
            self.SIGN_ENDPOINT,
            method="POST",
            payload={
                "schema": self.SIGN_REQUEST_SCHEMA,
                "key_handle": self._key_handle,
                "canonical_bytes_base64": base64.b64encode(value).decode("ascii"),
                "payload_sha256": digest,
            },
        )
        required = {"schema", "key_handle", "algorithm", "payload_sha256", "signature_base64"}
        if set(result) != required or result.get("schema") != self.SIGNATURE_SCHEMA:
            raise AuthenticationError("native owner signature envelope is invalid")
        if result.get("key_handle") != self._key_handle or result.get("algorithm") != self.algorithm:
            raise AuthenticationError("native owner signature identity does not match")
        if not hmac.compare_digest(str(result.get("payload_sha256")), digest):
            raise AuthenticationError("native owner signed a different payload")
        try:
            signature = base64.b64decode(str(result["signature_base64"]), validate=True)
        except (ValueError, TypeError) as exc:
            raise AuthenticationError("native owner signature encoding is invalid") from exc
        self._validate_portable_signature(signature, original=value, digest=digest)
        return signature

    @staticmethod
    def _canonical_base64(value: Any, *, label: str, maximum: int) -> bytes:
        if not isinstance(value, str) or not value or len(value) > maximum * 2:
            raise AuthenticationError(f"native {label} encoding is invalid")
        try:
            decoded = base64.b64decode(value, validate=True)
        except (ValueError, TypeError) as exc:
            raise AuthenticationError(f"native {label} encoding is invalid") from exc
        if len(decoded) > maximum or base64.b64encode(decoded).decode("ascii") != value:
            raise AuthenticationError(f"native {label} encoding is non-canonical or oversized")
        return decoded

    @staticmethod
    def _bounded_native_text(value: Any, *, label: str, maximum: int = 160) -> str:
        if not isinstance(value, str) or not value or len(value) > maximum:
            raise AuthenticationError(f"native {label} is invalid")
        if any(ord(character) < 0x20 or ord(character) > 0x7E for character in value):
            raise AuthenticationError(f"native {label} is invalid")
        return value

    def _validate_portable_signature(
        self,
        package_bytes: bytes,
        *,
        original: bytes,
        digest: str,
    ) -> dict[str, Any]:
        """Validate Crypto's restart-safe Keys receipt before accepting it."""

        if not package_bytes or len(package_bytes) > 16 * 1024:
            raise AuthenticationError("native portable signature exceeds the 16 KiB contract")
        try:
            package = json.loads(package_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthenticationError("native portable signature is not canonical JSON") from exc
        if not isinstance(package, dict) or canonical_bytes(package) != package_bytes:
            raise AuthenticationError("native portable signature is not canonical JSON")
        required = {
            "actor_id",
            "content_length",
            "handle",
            "identity_id",
            "issued_at",
            "key_version",
            "native_canonical_payload_base64",
            "native_payload_sha256",
            "payload_sha256",
            "purpose",
            "request_id",
            "schema",
            "signature_base64",
            "signed_envelope_base64",
        }
        if frozenset(package) not in {
            frozenset(required),
            frozenset(required | {"expires_at"}),
        }:
            raise AuthenticationError("native portable signature fields do not match the v1 contract")
        if package.get("schema") != self.PORTABLE_SIGNATURE_SCHEMA:
            raise AuthenticationError("native portable signature schema is unsupported")
        if package.get("handle") != self._key_handle:
            raise AuthenticationError("native portable signature belongs to a different handle")
        if (
            not isinstance(package.get("content_length"), int)
            or isinstance(package.get("content_length"), bool)
            or package["content_length"] != len(original)
        ):
            raise AuthenticationError("native portable signature content length does not match")
        if package.get("payload_sha256") != digest or not SHA256_PATTERN.fullmatch(digest):
            raise AuthenticationError("native portable signature payload digest does not match")
        if (
            not isinstance(package.get("key_version"), int)
            or isinstance(package.get("key_version"), bool)
            or not 1 <= package["key_version"] <= 2**31 - 1
        ):
            raise AuthenticationError("native portable signature key version is invalid")

        identity_id = self._bounded_native_text(package.get("identity_id"), label="identity id")
        actor_id = self._bounded_native_text(package.get("actor_id"), label="actor id")
        purpose = self._bounded_native_text(package.get("purpose"), label="purpose")
        request_id = self._bounded_native_text(package.get("request_id"), label="request id")
        if actor_id != identity_id or not re.fullmatch(r"hrt:[a-f0-9]{64}", request_id):
            raise AuthenticationError("native portable signature actor or request binding is invalid")

        issued_at = _parse_timestamp(
            self._bounded_native_text(package.get("issued_at"), label="issued timestamp")
        )
        expires_at = package.get("expires_at")
        if expires_at is not None:
            expiry = _parse_timestamp(
                self._bounded_native_text(expires_at, label="expiry timestamp")
            )
            if expiry <= issued_at:
                raise AuthenticationError("native portable signature expiry is invalid")

        native_payload = self._canonical_base64(
            package.get("native_canonical_payload_base64"),
            label="canonical payload",
            maximum=1024,
        )
        expected_native_payload = canonical_bytes(
            {
                "content_length": len(original),
                "payload_sha256": digest,
                "schema": self.DIGEST_ENVELOPE_SCHEMA,
            }
        )
        if native_payload != expected_native_payload:
            raise AuthenticationError("native canonical digest envelope does not match the input")
        native_digest = sha256_hex(native_payload)
        if (
            package.get("native_payload_sha256") != native_digest
            or not SHA256_PATTERN.fullmatch(str(package.get("native_payload_sha256", "")))
        ):
            raise AuthenticationError("native canonical payload digest does not match")

        native_signature = self._canonical_base64(
            package.get("signature_base64"),
            label="Ed25519 signature",
            maximum=64,
        )
        if len(native_signature) != 64:
            raise AuthenticationError("native signature is not a 64-byte Ed25519 signature")
        signed_envelope = self._canonical_base64(
            package.get("signed_envelope_base64"),
            label="signed envelope",
            maximum=8 * 1024,
        )
        try:
            envelope = json.loads(signed_envelope.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthenticationError("native signed envelope is invalid") from exc
        if not isinstance(envelope, dict) or canonical_bytes(envelope) != signed_envelope:
            raise AuthenticationError("native signed envelope is not canonical JSON")
        envelope_required = {
            "actor_id",
            "canonical_payload_base64",
            "canonical_schema",
            "expires_at",
            "handle",
            "identity_id",
            "issued_at",
            "key_version",
            "purpose",
            "request_id",
            "schema",
        }
        if set(envelope) != envelope_required:
            raise AuthenticationError("native signed envelope fields do not match the v1 contract")
        expected_envelope = {
            "actor_id": actor_id,
            "canonical_payload_base64": package["native_canonical_payload_base64"],
            "canonical_schema": self.NATIVE_CANONICAL_SCHEMA,
            "expires_at": expires_at,
            "handle": self._key_handle,
            "identity_id": identity_id,
            "issued_at": package["issued_at"],
            "key_version": package["key_version"],
            "purpose": purpose,
            "request_id": request_id,
            "schema": self.NATIVE_SIGNATURE_SCHEMA,
        }
        if envelope != expected_envelope:
            raise AuthenticationError("native signed envelope does not match the portable receipt")
        return package

    def verify_bytes(self, value: bytes, signature: bytes) -> bool:
        if not isinstance(value, bytes) or not isinstance(signature, bytes):
            return False
        if not self.probe()["available"]:
            return False
        try:
            result = self._request_json(
                self.VERIFY_ENDPOINT,
                method="POST",
                payload={
                    "schema": self.VERIFY_REQUEST_SCHEMA,
                    "key_handle": self._key_handle,
                    "canonical_bytes_base64": base64.b64encode(value).decode("ascii"),
                    "payload_sha256": sha256_hex(value),
                    "signature_base64": base64.b64encode(signature).decode("ascii"),
                },
            )
        except (AuthenticationError, urllib.error.URLError, OSError):
            return False
        return set(result) == {"schema", "verified"} and result.get(
            "schema"
        ) == "hapa.crypto.verification-result.v1" and result.get("verified") is True


@dataclass(frozen=True)
class Principal:
    """A Hapa actor or workload identity, independent from display Avatars."""

    principal_id: str
    kind: str
    roles: tuple[str, ...]
    key_ids: tuple[str, ...]
    active: bool = True
    metadata: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.principal_id or not self.kind:
            raise IdentityError("principal_id and kind are required")
        if self.kind not in {"human", "node", "avatar", "service"}:
            raise IdentityError("principal kind is unsupported")
        if not self.roles:
            raise IdentityError("principal must have at least one role")
        if not self.key_ids:
            raise IdentityError("principal must have at least one key id")


@dataclass(frozen=True)
class SignatureEnvelope:
    schema: str
    algorithm: str
    assurance: str
    key_id: str
    purpose: str
    payload_sha256: str
    signed_at: str
    signature: str

    SCHEMA = "hapa.red-team.signature.v1"

    def signing_input(self) -> bytes:
        return canonical_bytes(
            {
                "schema": self.schema,
                "algorithm": self.algorithm,
                "assurance": self.assurance,
                "key_id": self.key_id,
                "purpose": self.purpose,
                "payload_sha256": self.payload_sha256,
                "signed_at": self.signed_at,
            }
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "schema": self.schema,
            "algorithm": self.algorithm,
            "assurance": self.assurance,
            "key_id": self.key_id,
            "purpose": self.purpose,
            "payload_sha256": self.payload_sha256,
            "signed_at": self.signed_at,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignatureEnvelope":
        required = {
            "schema",
            "algorithm",
            "assurance",
            "key_id",
            "purpose",
            "payload_sha256",
            "signed_at",
            "signature",
        }
        if set(value) != required:
            raise IdentityError("signature envelope fields do not match the v1 contract")
        envelope = cls(**{key: str(value[key]) for key in required})
        if envelope.schema != cls.SCHEMA:
            raise IdentityError("signature envelope schema is unsupported")
        if len(envelope.payload_sha256) != 64:
            raise IdentityError("signature payload digest is invalid")
        _parse_timestamp(envelope.signed_at)
        _b64url_decode(envelope.signature)
        return envelope


def sign_payload(
    payload: Any,
    *,
    purpose: str,
    signer: Signer,
    signed_at: str | None = None,
) -> SignatureEnvelope:
    if not purpose or len(purpose) > 160:
        raise IdentityError("signature purpose is required and must be bounded")
    envelope = SignatureEnvelope(
        schema=SignatureEnvelope.SCHEMA,
        algorithm=signer.algorithm,
        assurance=signer.assurance,
        key_id=signer.key_id,
        purpose=purpose,
        payload_sha256=sha256_hex(canonical_bytes(payload)),
        signed_at=signed_at or utc_now(),
        signature="pending",
    )
    signature = _b64url_encode(signer.sign_bytes(envelope.signing_input()))
    return SignatureEnvelope(**{**envelope.to_dict(), "signature": signature})


class TrustRegistry:
    """Thread-safe principal/key registry with explicit revocation."""

    def __init__(self) -> None:
        self._principals: dict[str, Principal] = {}
        self._verifiers: dict[str, Verifier] = {}
        self._revoked_keys: set[str] = set()
        self._lock = threading.RLock()

    def register(self, principal: Principal, verifiers: Sequence[Verifier]) -> None:
        supplied = {item.key_id: item for item in verifiers}
        if set(principal.key_ids) != set(supplied):
            raise IdentityError("principal key ids must exactly match supplied verifiers")
        with self._lock:
            existing = self._principals.get(principal.principal_id)
            if existing is not None and existing != principal:
                raise IdentityError("principal id is already registered differently")
            for key_id, verifier in supplied.items():
                if any(
                    other_id != principal.principal_id and key_id in other.key_ids
                    for other_id, other in self._principals.items()
                ):
                    raise IdentityError("key id is already bound to another principal")
                current = self._verifiers.get(key_id)
                if current is not None and current is not verifier:
                    raise IdentityError("key id is already registered")
            self._principals[principal.principal_id] = principal
            self._verifiers.update(supplied)

    def revoke_key(self, key_id: str) -> None:
        with self._lock:
            if key_id not in self._verifiers:
                raise IdentityError("key id is unknown")
            self._revoked_keys.add(key_id)

    def deactivate_principal(self, principal_id: str) -> None:
        with self._lock:
            principal = self._principals.get(principal_id)
            if principal is None:
                raise IdentityError("principal is unknown")
            self._principals[principal_id] = Principal(
                principal_id=principal.principal_id,
                kind=principal.kind,
                roles=principal.roles,
                key_ids=principal.key_ids,
                active=False,
                metadata=principal.metadata,
            )

    def principal(self, principal_id: str) -> Principal:
        with self._lock:
            principal = self._principals.get(principal_id)
            if principal is None or not principal.active:
                raise AuthenticationError("principal is unknown or inactive")
            return principal

    def principal_for_key(self, key_id: str) -> Principal:
        with self._lock:
            if key_id in self._revoked_keys:
                raise AuthenticationError("signing key is revoked")
            for principal in self._principals.values():
                if principal.active and key_id in principal.key_ids:
                    return principal
        raise AuthenticationError("signing key is not bound to an active principal")

    def verifier(self, key_id: str, algorithm: str) -> Verifier:
        self.principal_for_key(key_id)
        with self._lock:
            verifier = self._verifiers.get(key_id)
            if verifier is None or verifier.algorithm != algorithm:
                raise AuthenticationError("signature key or algorithm is untrusted")
            return verifier

    def verify_payload(
        self,
        payload: Any,
        envelope: SignatureEnvelope | Mapping[str, Any],
        *,
        purpose: str,
        max_age_seconds: float | None = None,
        now: datetime | None = None,
    ) -> Principal:
        if not isinstance(envelope, SignatureEnvelope):
            envelope = SignatureEnvelope.from_dict(envelope)
        if envelope.purpose != purpose:
            raise AuthenticationError("signature purpose does not match")
        expected_hash = sha256_hex(canonical_bytes(payload))
        if not hmac.compare_digest(expected_hash, envelope.payload_sha256):
            raise AuthenticationError("signed payload digest does not match")
        signed_at = _parse_timestamp(envelope.signed_at)
        now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if signed_at > now:
            raise AuthenticationError("signature timestamp is in the future")
        if max_age_seconds is not None and (now - signed_at).total_seconds() > max_age_seconds:
            raise AuthenticationError("signature is older than policy permits")
        verifier = self.verifier(envelope.key_id, envelope.algorithm)
        if not verifier.verify_bytes(envelope.signing_input(), _b64url_decode(envelope.signature)):
            raise AuthenticationError("signature verification failed")
        return self.principal_for_key(envelope.key_id)


DEFAULT_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "observer": frozenset({"health.read", "watch.read"}),
    "operator": frozenset({"health.read", "watch.read", "watch.run"}),
    # Lifecycle duties stay distinct from an Avatar's display role. Service
    # mutations require one of these principal roles in addition to the signed
    # action permission and exact Avatar binding.
    "discoverer": frozenset({"watch.run"}),
    "verifier": frozenset({"evidence.write"}),
    "resolver": frozenset({"evidence.write"}),
    "retester": frozenset({"evidence.write"}),
    "scope_admin": frozenset({"scope.issue", "scope.revoke", "scope.read"}),
    "warden": frozenset({"control.kill", "watch.read", "evidence.read"}),
    "evidence_custodian": frozenset({"evidence.read", "evidence.write"}),
    "reward_proposer": frozenset({"reward.propose"}),
    "reward_approver": frozenset({"reward.approve"}),
    "node_peer": frozenset({"federation.offer", "federation.receipt"}),
    "telemetry_reader": frozenset({"telemetry.read"}),
}
ALL_PERMISSIONS = frozenset().union(*DEFAULT_ROLE_PERMISSIONS.values())
DEFAULT_ROLE_PERMISSIONS["admin"] = ALL_PERMISSIONS


def permissions_for(
    principal: Principal,
    role_permissions: Mapping[str, frozenset[str]] | None = None,
) -> frozenset[str]:
    policy = role_permissions or DEFAULT_ROLE_PERMISSIONS
    permissions: set[str] = set()
    for role in principal.roles:
        permissions.update(policy.get(role, frozenset()))
    return frozenset(permissions)


@dataclass(frozen=True)
class SessionCredential:
    token: str
    session_id: str
    principal_id: str
    permissions: tuple[str, ...]
    expires_at_epoch: int


@dataclass
class _BootstrapRecord:
    principal_id: str
    audience: str
    origin: str
    permissions: frozenset[str]
    expires_at_epoch: int
    used: bool = False


class SessionAuthority:
    """One-time bootstrap and short-lived, origin-bound local sessions.

    Only token hashes and session identifiers are retained.  Callers should
    store the signing key in OS secure storage or Hapa Keys, not beside the app.
    """

    TOKEN_SCHEMA = "hapa.red-team.control-session.v1"

    def __init__(
        self,
        registry: TrustRegistry,
        session_signer: LocalHMACSigner,
        *,
        role_permissions: Mapping[str, frozenset[str]] | None = None,
        max_session_seconds: int = 3600,
    ) -> None:
        if not (60 <= max_session_seconds <= 12 * 60 * 60):
            raise ValueError("max session lifetime must be between one minute and twelve hours")
        self.registry = registry
        self._signer = session_signer
        self._role_permissions = dict(role_permissions or DEFAULT_ROLE_PERMISSIONS)
        self.max_session_seconds = int(max_session_seconds)
        self._bootstraps: dict[str, _BootstrapRecord] = {}
        self._sessions: dict[str, int] = {}
        self._revoked_sessions: set[str] = set()
        self._lock = threading.RLock()

    @staticmethod
    def _token_hash(token: str) -> str:
        return sha256_hex(token.encode("utf-8"))

    def create_bootstrap(
        self,
        principal_id: str,
        *,
        audience: str,
        origin: str,
        requested_permissions: Sequence[str] | None = None,
        ttl_seconds: int = 120,
        now_epoch: int | None = None,
    ) -> str:
        if not audience or not origin:
            raise IdentityError("bootstrap audience and origin are required")
        if not (10 <= ttl_seconds <= 300):
            raise IdentityError("bootstrap lifetime must be between 10 and 300 seconds")
        principal = self.registry.principal(principal_id)
        available = permissions_for(principal, self._role_permissions)
        requested = frozenset(requested_permissions or available)
        if not requested or not requested <= available:
            raise AuthorizationError("bootstrap requested permissions exceed the principal roles")
        token = "hrt_boot_" + secrets.token_urlsafe(32)
        now_epoch = int(time.time() if now_epoch is None else now_epoch)
        record = _BootstrapRecord(
            principal_id=principal_id,
            audience=audience,
            origin=origin,
            permissions=requested,
            expires_at_epoch=now_epoch + int(ttl_seconds),
        )
        with self._lock:
            self._bootstraps[self._token_hash(token)] = record
        return token

    def exchange_bootstrap(
        self,
        bootstrap_token: str,
        *,
        audience: str,
        origin: str,
        ttl_seconds: int = 900,
        now_epoch: int | None = None,
    ) -> SessionCredential:
        now_epoch = int(time.time() if now_epoch is None else now_epoch)
        if not (60 <= ttl_seconds <= self.max_session_seconds):
            raise AuthenticationError("requested session lifetime is outside policy")
        token_hash = self._token_hash(bootstrap_token)
        with self._lock:
            record = self._bootstraps.get(token_hash)
            if record is None or record.used:
                raise AuthenticationError("bootstrap credential is invalid or already used")
            if record.expires_at_epoch <= now_epoch:
                record.used = True
                raise AuthenticationError("bootstrap credential has expired")
            if not hmac.compare_digest(record.audience, audience) or not hmac.compare_digest(
                record.origin, origin
            ):
                raise AuthenticationError("bootstrap audience or origin does not match")
            self.registry.principal(record.principal_id)
            record.used = True
            session_id = "sess-" + secrets.token_hex(16)
            expires = now_epoch + int(ttl_seconds)
            payload = {
                "schema": self.TOKEN_SCHEMA,
                "session_id": session_id,
                "principal_id": record.principal_id,
                "permissions": sorted(record.permissions),
                "audience": audience,
                "origin": origin,
                "issued_at_epoch": now_epoch,
                "expires_at_epoch": expires,
                "nonce": secrets.token_hex(16),
            }
            encoded = _b64url_encode(canonical_bytes(payload))
            signature = _b64url_encode(self._signer.sign_bytes(encoded.encode("ascii")))
            token = f"{encoded}.{signature}"
            self._sessions[session_id] = expires
        return SessionCredential(
            token=token,
            session_id=session_id,
            principal_id=record.principal_id,
            permissions=tuple(sorted(record.permissions)),
            expires_at_epoch=expires,
        )

    def verify_session(
        self,
        token: str,
        *,
        audience: str,
        origin: str,
        permission: str,
        now_epoch: int | None = None,
    ) -> Principal:
        now_epoch = int(time.time() if now_epoch is None else now_epoch)
        try:
            encoded, encoded_signature = token.split(".", 1)
        except ValueError as exc:
            raise AuthenticationError("session credential is malformed") from exc
        if not self._signer.verify_bytes(
            encoded.encode("ascii"), _b64url_decode(encoded_signature)
        ):
            raise AuthenticationError("session credential signature is invalid")
        try:
            payload = json.loads(_b64url_decode(encoded).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthenticationError("session credential payload is invalid") from exc
        required = {
            "schema",
            "session_id",
            "principal_id",
            "permissions",
            "audience",
            "origin",
            "issued_at_epoch",
            "expires_at_epoch",
            "nonce",
        }
        if not isinstance(payload, dict) or set(payload) != required:
            raise AuthenticationError("session credential fields are invalid")
        if payload["schema"] != self.TOKEN_SCHEMA:
            raise AuthenticationError("session credential schema is unsupported")
        session_id = str(payload["session_id"])
        with self._lock:
            stored_expiry = self._sessions.get(session_id)
            if session_id in self._revoked_sessions or stored_expiry is None:
                raise AuthenticationError("session is unknown or revoked")
            if stored_expiry <= now_epoch or int(payload["expires_at_epoch"]) <= now_epoch:
                self._sessions.pop(session_id, None)
                raise AuthenticationError("session has expired")
        if not hmac.compare_digest(str(payload["audience"]), audience) or not hmac.compare_digest(
            str(payload["origin"]), origin
        ):
            raise AuthenticationError("session audience or origin does not match")
        principal = self.registry.principal(str(payload["principal_id"]))
        token_permissions = payload["permissions"]
        if not isinstance(token_permissions, list) or not all(
            isinstance(item, str) for item in token_permissions
        ):
            raise AuthenticationError("session permissions are invalid")
        current_permissions = permissions_for(principal, self._role_permissions)
        if permission not in token_permissions or permission not in current_permissions:
            raise AuthorizationError("session lacks the required permission")
        return principal

    def revoke_session(self, session_id: str) -> None:
        with self._lock:
            self._revoked_sessions.add(session_id)
            self._sessions.pop(session_id, None)

    def purge_expired(self, *, now_epoch: int | None = None) -> dict[str, int]:
        now_epoch = int(time.time() if now_epoch is None else now_epoch)
        with self._lock:
            boot_before = len(self._bootstraps)
            self._bootstraps = {
                key: value
                for key, value in self._bootstraps.items()
                if not value.used and value.expires_at_epoch > now_epoch
            }
            session_before = len(self._sessions)
            self._sessions = {
                key: expiry for key, expiry in self._sessions.items() if expiry > now_epoch
            }
        return {
            "bootstraps_removed": boot_before - len(self._bootstraps),
            "sessions_removed": session_before - len(self._sessions),
        }


__all__ = [
    "ALL_PERMISSIONS",
    "AuthenticationError",
    "AuthorizationError",
    "DEFAULT_ROLE_PERMISSIONS",
    "IdentityError",
    "HapaKeysCryptoHandleAdapter",
    "LOCAL_HMAC_ALGORITHM",
    "LocalHMACSigner",
    "Principal",
    "SessionAuthority",
    "SessionCredential",
    "SignatureEnvelope",
    "Signer",
    "TrustRegistry",
    "Verifier",
    "canonical_bytes",
    "federation_signer_ready",
    "permissions_for",
    "sha256_hex",
    "sign_payload",
]
