"""Encrypted content-addressed evidence and externally anchored proof bundles.

The stdlib compatibility cipher is an encrypt-then-MAC construction built from
HMAC-SHA256 with independent derived keys and a random nonce.  It provides a
useful local confidentiality/integrity boundary, but it is not an audited AEAD,
is not FIPS validated, and is never federation-ready.  High-assurance evidence
must migrate to Hapa Crypto AES-GCM using opaque key handles.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence
from urllib.parse import urljoin, urlsplit

from .identity import (
    Principal,
    SignatureEnvelope,
    Signer,
    TrustRegistry,
    canonical_bytes,
    federation_signer_ready,
    sha256_hex,
    sign_payload,
)
from .util import sanitize_text, utc_now


EVIDENCE_SCHEMA = "hapa.red-team.evidence-object.v1"
MANIFEST_SCHEMA = "hapa.red-team.evidence-manifest.v1"
CHECKPOINT_SCHEMA = "hapa.red-team.evidence-checkpoint.v1"
PROOF_SCHEMA = "hapa.red-team.evidence-proof-bundle.v1"
CHECKPOINT_SIGNATURE_PURPOSE = "hapa.red-team.evidence-checkpoint.v1"
MANIFEST_SIGNATURE_PURPOSE = "hapa.red-team.evidence-manifest.v1"
PROVENANCE_SCHEMA = "hapa.red-team.evidence-provenance.v1"
HOLD_SCHEMA = "hapa.red-team.evidence-hold-action.v1"
HOLD_SIGNATURE_PURPOSE = "hapa.red-team.evidence-hold-action.v1"
LOCAL_CIPHER_ALGORITHM = "hmac-sha256-stream-etm-local-v1"
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
NATIVE_EVIDENCE_OPERATION_BYTES = 8 * 1024 * 1024


class EvidenceError(ValueError):
    """Evidence could not be stored or verified safely."""


class EvidenceIntegrityError(EvidenceError):
    """Encrypted evidence, a manifest, or a proof was tampered with."""


class EvidenceCipher(Protocol):
    @property
    def algorithm(self) -> str: ...

    @property
    def key_handle(self) -> str: ...

    @property
    def assurance(self) -> str: ...

    @property
    def federation_ready(self) -> bool: ...

    def encrypt(self, plaintext: bytes, *, content_sha256: str) -> Mapping[str, Any]: ...

    def decrypt(self, envelope: Mapping[str, Any], *, content_sha256: str) -> bytes: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class HapaCryptoDataKeyCipher:
    """Opaque per-run AES-GCM adapter owned by Hapa Keys via Hapa Crypto."""

    algorithm = "aes-256-gcm"
    assurance = "hapa-crypto-native-owner-aes256-gcm"
    federation_ready = True
    CAPABILITY_SCHEMA = "hapa.crypto.opaque-data-key-capabilities.v1"
    ENCRYPTION_SCHEMA = "hapa-data-key-encryption/v1"
    AAD_SCHEMA = "hapa.evidence.aad.v1"
    _ENDPOINTS = {
        "create": "/v2/data-key-handles/create",
        "public": "/v2/data-key-handles/public",
        "encrypt": "/v2/data-key-handles/encrypt",
        "decrypt": "/v2/data-key-handles/decrypt",
        "destroy": "/v2/data-key-handles/destroy",
    }

    def __init__(
        self,
        *,
        base_url: str,
        key_handle: str,
        authorization_provider: Callable[[], Mapping[str, str]],
        run_id: str,
        principal_id: str,
        scope_grant_id: str,
        classification: str,
        artifact_id: str,
        timeout_seconds: float = 3.0,
    ) -> None:
        parsed = urlsplit(base_url)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}:
            raise EvidenceError("Hapa Crypto evidence endpoint must use literal loopback HTTP")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise EvidenceError("Hapa Crypto evidence URL contains forbidden authority fields")
        if not isinstance(key_handle, str) or not key_handle.startswith("hapa-data-key:"):
            raise EvidenceError("opaque evidence key handle is invalid")
        suffix = key_handle.split(":", 1)[1]
        if len(suffix) != 32 or any(char not in "0123456789abcdef" for char in suffix):
            raise EvidenceError("opaque evidence key handle is invalid")
        for name, value in {
            "run_id": run_id,
            "principal_id": principal_id,
            "scope_grant_id": scope_grant_id,
            "artifact_id": artifact_id,
        }.items():
            if not isinstance(value, str) or not value or len(value) > 128:
                raise EvidenceError(f"{name} is invalid")
        if classification not in {"internal", "confidential", "restricted"}:
            raise EvidenceError("evidence classification is invalid")
        if not callable(authorization_provider):
            raise EvidenceError("native evidence authorization provider is required")
        if not (0.25 <= float(timeout_seconds) <= 10.0):
            raise EvidenceError("native evidence timeout is outside policy")
        self._base_url = base_url.rstrip("/") + "/"
        self._key_handle = key_handle
        self._authorization_provider = authorization_provider
        self.run_id = run_id
        self.principal_id = principal_id
        self.scope_grant_id = scope_grant_id
        self.classification = classification
        self.artifact_id = artifact_id
        self._timeout = float(timeout_seconds)
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect()
        )

    @classmethod
    def create(
        cls,
        *,
        base_url: str,
        authorization_provider: Callable[[], Mapping[str, str]],
        run_id: str,
        principal_id: str,
        scope_grant_id: str,
        classification: str,
        artifact_id: str,
        purpose: str = "red-team.evidence",
        retention_days: int = 30,
        label: str = "Hapa Red Team run evidence",
        timeout_seconds: float = 3.0,
    ) -> "HapaCryptoDataKeyCipher":
        if not isinstance(retention_days, int) or isinstance(retention_days, bool):
            raise EvidenceError("native evidence retention must be an integer")
        if not 1 <= retention_days <= 3650:
            raise EvidenceError("native evidence retention is outside policy")
        if not isinstance(purpose, str) or not purpose or len(purpose) > 128:
            raise EvidenceError("native evidence purpose is invalid")
        temporary = cls(
            base_url=base_url,
            key_handle="hapa-data-key:" + ("0" * 32),
            authorization_provider=authorization_provider,
            run_id=run_id,
            principal_id=principal_id,
            scope_grant_id=scope_grant_id,
            classification=classification,
            artifact_id=artifact_id,
            timeout_seconds=timeout_seconds,
        )
        if not temporary.probe()["available"]:
            raise EvidenceError("native evidence custody is unavailable")
        request_id = "create:" + hashlib.sha256(
            canonical_bytes(
                {
                    "classification": classification,
                    "principal_id": principal_id,
                    "purpose": purpose,
                    "retention_days": retention_days,
                    "run_id": run_id,
                }
            )
        ).hexdigest()
        result = temporary._request_json(
            cls._ENDPOINTS["create"],
            method="POST",
            payload={
                "request_id": request_id,
                "run_id": run_id,
                "principal_id": principal_id,
                "purpose": purpose,
                "classification": classification,
                "retention_days": retention_days,
                "label": sanitize_text(label, limit=128),
            },
        )
        required = {
            "algorithm",
            "classification",
            "created_at",
            "custody",
            "destroyed_at",
            "destruction_reason",
            "expires_at",
            "exportable",
            "handle",
            "label",
            "material_destroyed",
            "principal_id",
            "purpose",
            "retention_days",
            "run_id",
            "status",
        }
        if set(result) != required:
            raise EvidenceError("native evidence custody response is invalid")
        if (
            result.get("algorithm") != cls.algorithm
            or result.get("classification") != classification
            or result.get("custody") != "hapa-keys-node"
            or result.get("exportable") is not False
            or result.get("material_destroyed") is not False
            or result.get("principal_id") != principal_id
            or result.get("purpose") != purpose
            or result.get("retention_days") != retention_days
            or result.get("run_id") != run_id
            or result.get("status") != "active"
        ):
            raise EvidenceError("native evidence custody identity does not match")
        return cls(
            base_url=base_url,
            key_handle=str(result["handle"]),
            authorization_provider=authorization_provider,
            run_id=run_id,
            principal_id=principal_id,
            scope_grant_id=scope_grant_id,
            classification=classification,
            artifact_id=artifact_id,
            timeout_seconds=timeout_seconds,
        )

    @property
    def key_handle(self) -> str:
        return self._key_handle

    def _headers(self) -> dict[str, str]:
        supplied = self._authorization_provider()
        if not isinstance(supplied, Mapping):
            raise EvidenceError("native evidence authorization provider is invalid")
        headers = {str(key): str(value) for key, value in supplied.items()}
        if set(headers) != {"Authorization"} or not headers["Authorization"].startswith(
            "Bearer "
        ):
            raise EvidenceError("native evidence authorization must be one Bearer header")
        return {**headers, "Accept": "application/json"}

    def _request_json(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        allowlist = {"/v1/data-key-capabilities", *self._ENDPOINTS.values()}
        if path not in allowlist:
            raise EvidenceError("native evidence endpoint is not allowlisted")
        endpoint = urljoin(self._base_url, path.lstrip("/"))
        base = urlsplit(self._base_url)
        target = urlsplit(endpoint)
        if (target.scheme, target.hostname, target.port) != (
            base.scheme,
            base.hostname,
            base.port,
        ):
            raise EvidenceError("native evidence endpoint changed origin")
        headers = self._headers()
        data = None
        if payload is not None:
            data = canonical_bytes(payload)
            if len(data) > 12 * 1024 * 1024:
                raise EvidenceError("native evidence request exceeds the operation limit")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(endpoint, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                if int(response.status) != 200 or response.headers.get_content_type() != "application/json":
                    raise EvidenceError("native evidence owner returned an invalid response")
                raw = response.read(12 * 1024 * 1024 + 1)
        except (urllib.error.HTTPError, urllib.error.URLError, socket.timeout, OSError) as exc:
            raise EvidenceError("native evidence owner is unavailable or denied the operation") from exc
        if len(raw) > 12 * 1024 * 1024:
            raise EvidenceError("native evidence response exceeds the operation limit")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EvidenceError("native evidence response is invalid JSON") from exc
        if not isinstance(value, dict):
            raise EvidenceError("native evidence response must be an object")
        forbidden = {"key_base64", "private_key", "raw_key", "secret", "token"}
        if forbidden.intersection(value):
            raise EvidenceError("native evidence owner attempted to return key material")
        return value

    def probe(self) -> dict[str, Any]:
        base = {
            "owner": "hapa-keys-node+hapa-crypto-node",
            "available": False,
            "key_handle": self.key_handle,
            "assurance": "unavailable",
            "private_key_material_accepted": False,
        }
        try:
            result = self._request_json("/v1/data-key-capabilities")
        except EvidenceError:
            return {**base, "status": "native_owner_unavailable"}
        ready = (
            set(result)
            == {
                "schema",
                "opaque_data_key_handles",
                "algorithm",
                "aad_schema",
                "max_plaintext_bytes",
                "terminal_destroy",
                "endpoints",
            }
            and result.get("schema") == self.CAPABILITY_SCHEMA
            and result.get("opaque_data_key_handles") is True
            and result.get("algorithm") == self.algorithm
            and result.get("aad_schema") == self.AAD_SCHEMA
            and result.get("max_plaintext_bytes") == NATIVE_EVIDENCE_OPERATION_BYTES
            and result.get("terminal_destroy") is True
            and result.get("endpoints") == self._ENDPOINTS
        )
        return {
            **base,
            "available": ready,
            "status": "native_owner_verified" if ready else "native_owner_contract_mismatch",
            "assurance": self.assurance if ready else "unavailable",
        }

    def _aad(self, content_sha256: str) -> bytes:
        return canonical_bytes(
            {
                "artifact_id": self.artifact_id,
                "classification": self.classification,
                "content_sha256": content_sha256,
                "principal_id": self.principal_id,
                "run_id": self.run_id,
                "schema": self.AAD_SCHEMA,
                "scope_grant_id": self.scope_grant_id,
            }
        )

    def encrypt(self, plaintext: bytes, *, content_sha256: str) -> Mapping[str, Any]:
        if not isinstance(plaintext, bytes) or not plaintext:
            raise EvidenceError("native evidence plaintext must be non-empty bytes")
        if len(plaintext) > NATIVE_EVIDENCE_OPERATION_BYTES:
            raise EvidenceError("native evidence plaintext exceeds 8 MiB")
        if not hmac.compare_digest(hashlib.sha256(plaintext).hexdigest(), content_sha256):
            raise EvidenceError("native evidence plaintext digest does not match")
        if not self.probe()["available"]:
            raise EvidenceError("native evidence custody is unavailable")
        request_id = "encrypt:" + hashlib.sha256(
            canonical_bytes(
                {
                    "artifact_id": self.artifact_id,
                    "content_sha256": content_sha256,
                    "handle": self.key_handle,
                    "run_id": self.run_id,
                }
            )
        ).hexdigest()
        aad = self._aad(content_sha256)
        result = self._request_json(
            self._ENDPOINTS["encrypt"],
            method="POST",
            payload={
                "handle": self.key_handle,
                "request_id": request_id,
                "principal_id": self.principal_id,
                "plaintext_base64": _b64(plaintext),
                "plaintext_sha256": content_sha256,
                "aad_base64": _b64(aad),
            },
        )
        required = {
            "schema",
            "aad_sha256",
            "algorithm",
            "ciphertext_base64",
            "handle",
            "issued_at",
            "nonce_base64",
            "plaintext_sha256",
            "principal_id",
            "request_id",
            "run_id",
            "tag_base64",
        }
        if set(result) != required or result.get("schema") != self.ENCRYPTION_SCHEMA:
            raise EvidenceError("native evidence encryption envelope is invalid")
        if (
            result.get("handle") != self.key_handle
            or result.get("algorithm") != self.algorithm
            or result.get("principal_id") != self.principal_id
            or result.get("run_id") != self.run_id
            or result.get("request_id") != request_id
            or not hmac.compare_digest(str(result.get("plaintext_sha256")), content_sha256)
            or not hmac.compare_digest(str(result.get("aad_sha256")), hashlib.sha256(aad).hexdigest())
        ):
            raise EvidenceError("native evidence encryption identity does not match")
        ciphertext = _unb64(result["ciphertext_base64"])
        nonce = _unb64(result["nonce_base64"])
        tag = _unb64(result["tag_base64"])
        if len(ciphertext) != len(plaintext) or len(nonce) != 12 or len(tag) != 16:
            raise EvidenceError("native evidence encryption lengths are invalid")
        return {**result, "aad_base64": _b64(aad)}

    def decrypt(self, envelope: Mapping[str, Any], *, content_sha256: str) -> bytes:
        required = {
            "schema",
            "aad_sha256",
            "algorithm",
            "ciphertext_base64",
            "handle",
            "issued_at",
            "nonce_base64",
            "plaintext_sha256",
            "principal_id",
            "request_id",
            "run_id",
            "tag_base64",
            "aad_base64",
        }
        if set(envelope) != required or envelope.get("schema") != self.ENCRYPTION_SCHEMA:
            raise EvidenceIntegrityError("native evidence envelope fields are invalid")
        aad = self._aad(content_sha256)
        if (
            envelope.get("handle") != self.key_handle
            or envelope.get("algorithm") != self.algorithm
            or envelope.get("principal_id") != self.principal_id
            or envelope.get("run_id") != self.run_id
            or envelope.get("plaintext_sha256") != content_sha256
            or envelope.get("aad_base64") != _b64(aad)
            or envelope.get("aad_sha256") != hashlib.sha256(aad).hexdigest()
        ):
            raise EvidenceIntegrityError("native evidence envelope identity does not match")
        ciphertext = _unb64(envelope["ciphertext_base64"])
        nonce = _unb64(envelope["nonce_base64"])
        tag = _unb64(envelope["tag_base64"])
        if len(ciphertext) > NATIVE_EVIDENCE_OPERATION_BYTES or len(nonce) != 12 or len(tag) != 16:
            raise EvidenceIntegrityError("native evidence envelope lengths are invalid")
        request_id = "decrypt:" + hashlib.sha256(canonical_bytes(dict(envelope))).hexdigest()
        result = self._request_json(
            self._ENDPOINTS["decrypt"],
            method="POST",
            payload={
                "handle": self.key_handle,
                "request_id": request_id,
                "principal_id": self.principal_id,
                "ciphertext_base64": envelope["ciphertext_base64"],
                "nonce_base64": envelope["nonce_base64"],
                "tag_base64": envelope["tag_base64"],
                "plaintext_sha256": content_sha256,
                "aad_base64": envelope["aad_base64"],
            },
        )
        if set(result) != {
            "schema",
            "accessed_at",
            "handle",
            "plaintext_base64",
            "plaintext_sha256",
            "request_id",
        } or result.get("schema") != "hapa-data-key-decryption/v1":
            raise EvidenceIntegrityError("native evidence decryption response is invalid")
        if (
            result.get("handle") != self.key_handle
            or result.get("request_id") != request_id
            or result.get("plaintext_sha256") != content_sha256
        ):
            raise EvidenceIntegrityError("native evidence decryption response identity does not match")
        plaintext = _unb64(result["plaintext_base64"])
        if not hmac.compare_digest(hashlib.sha256(plaintext).hexdigest(), content_sha256):
            raise EvidenceIntegrityError("native evidence plaintext digest does not match")
        return plaintext

    def destroy(self, *, reason: str) -> dict[str, Any]:
        safe_reason = sanitize_text(reason, limit=160)
        if not safe_reason:
            raise EvidenceError("native evidence destruction reason is required")
        request_id = "destroy:" + hashlib.sha256(
            canonical_bytes(
                {
                    "handle": self.key_handle,
                    "principal_id": self.principal_id,
                    "reason": safe_reason,
                    "run_id": self.run_id,
                }
            )
        ).hexdigest()
        result = self._request_json(
            self._ENDPOINTS["destroy"],
            method="POST",
            payload={
                "handle": self.key_handle,
                "principal_id": self.principal_id,
                "request_id": request_id,
                "reason": safe_reason,
            },
        )
        allowed = {
            "algorithm",
            "classification",
            "created_at",
            "custody",
            "destroyed_at",
            "destruction_reason",
            "expires_at",
            "exportable",
            "handle",
            "label",
            "material_destroyed",
            "principal_id",
            "purpose",
            "retention_days",
            "run_id",
            "status",
        }
        if set(result) != allowed:
            raise EvidenceError("native evidence destruction receipt is invalid")
        if (
            result.get("handle") != self.key_handle
            or result.get("principal_id") != self.principal_id
            or result.get("run_id") != self.run_id
            or result.get("status") != "destroyed"
            or result.get("material_destroyed") is not True
            or result.get("exportable") is not False
        ):
            raise EvidenceError("native evidence destruction was not confirmed")
        return result


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: object) -> bytes:
    try:
        return base64.b64decode(str(value), validate=True)
    except (ValueError, TypeError) as exc:
        raise EvidenceIntegrityError("evidence encoding is invalid") from exc


class LocalEtMCompatibilityCipher:
    """Local-only compatibility cipher; replace with Hapa Crypto AES-GCM."""

    algorithm = LOCAL_CIPHER_ALGORITHM
    assurance = "local-stdlib-compatibility-not-audited-aead"
    federation_ready = False

    def __init__(self, *, key_handle: str, master_key: bytes):
        if not isinstance(key_handle, str) or not key_handle.startswith("local-evidence-key:"):
            raise EvidenceError("local evidence key handle is invalid")
        if not isinstance(master_key, bytes) or len(master_key) < 32:
            raise EvidenceError("local evidence master key must contain at least 32 bytes")
        self._key_handle = key_handle
        self.__master_key = bytes(master_key)

    @classmethod
    def generate(cls, key_handle: str = "local-evidence-key:ephemeral") -> "LocalEtMCompatibilityCipher":
        return cls(key_handle=key_handle, master_key=secrets.token_bytes(32))

    @property
    def key_handle(self) -> str:
        return self._key_handle

    def _derive(self, nonce: bytes, digest: bytes) -> tuple[bytes, bytes]:
        root = hmac.new(
            self.__master_key,
            b"HapaRedTeam evidence local compatibility v1",
            hashlib.sha256,
        ).digest()
        encryption_key = hmac.new(root, b"encrypt\x00" + nonce + digest, hashlib.sha256).digest()
        authentication_key = hmac.new(root, b"authenticate\x00" + nonce + digest, hashlib.sha256).digest()
        return encryption_key, authentication_key

    @staticmethod
    def _stream(key: bytes, nonce: bytes, length: int) -> bytes:
        output = bytearray()
        counter = 0
        while len(output) < length:
            output.extend(
                hmac.new(key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
            )
            counter += 1
        return bytes(output[:length])

    def encrypt(self, plaintext: bytes, *, content_sha256: str) -> Mapping[str, Any]:
        if not isinstance(plaintext, bytes):
            raise TypeError("evidence plaintext must be bytes")
        digest = bytes.fromhex(content_sha256)
        nonce = secrets.token_bytes(24)
        encryption_key, authentication_key = self._derive(nonce, digest)
        stream = self._stream(encryption_key, nonce, len(plaintext))
        ciphertext = bytes(left ^ right for left, right in zip(plaintext, stream))
        associated = canonical_bytes(
            {
                "schema": EVIDENCE_SCHEMA,
                "algorithm": self.algorithm,
                "key_handle": self.key_handle,
                "content_sha256": content_sha256,
                "nonce_base64": _b64(nonce),
            }
        )
        tag = hmac.new(authentication_key, associated + ciphertext, hashlib.sha256).digest()
        return {
            "schema": EVIDENCE_SCHEMA,
            "algorithm": self.algorithm,
            "key_handle": self.key_handle,
            "content_sha256": content_sha256,
            "nonce_base64": _b64(nonce),
            "ciphertext_base64": _b64(ciphertext),
            "tag_base64": _b64(tag),
        }

    def decrypt(self, envelope: Mapping[str, Any], *, content_sha256: str) -> bytes:
        required = {
            "schema",
            "algorithm",
            "key_handle",
            "content_sha256",
            "nonce_base64",
            "ciphertext_base64",
            "tag_base64",
        }
        if set(envelope) != required:
            raise EvidenceIntegrityError("encrypted evidence fields are invalid")
        if (
            envelope.get("schema") != EVIDENCE_SCHEMA
            or envelope.get("algorithm") != self.algorithm
            or envelope.get("key_handle") != self.key_handle
            or envelope.get("content_sha256") != content_sha256
        ):
            raise EvidenceIntegrityError("encrypted evidence identity does not match")
        try:
            digest = bytes.fromhex(content_sha256)
        except ValueError as exc:
            raise EvidenceIntegrityError("evidence content digest is invalid") from exc
        nonce = _unb64(envelope["nonce_base64"])
        ciphertext = _unb64(envelope["ciphertext_base64"])
        tag = _unb64(envelope["tag_base64"])
        if len(nonce) != 24 or len(tag) != 32:
            raise EvidenceIntegrityError("encrypted evidence nonce or tag is invalid")
        encryption_key, authentication_key = self._derive(nonce, digest)
        associated = canonical_bytes(
            {
                "schema": EVIDENCE_SCHEMA,
                "algorithm": self.algorithm,
                "key_handle": self.key_handle,
                "content_sha256": content_sha256,
                "nonce_base64": envelope["nonce_base64"],
            }
        )
        expected = hmac.new(authentication_key, associated + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, tag):
            raise EvidenceIntegrityError("encrypted evidence authentication failed")
        stream = self._stream(encryption_key, nonce, len(ciphertext))
        plaintext = bytes(left ^ right for left, right in zip(ciphertext, stream))
        if not hmac.compare_digest(hashlib.sha256(plaintext).hexdigest(), content_sha256):
            raise EvidenceIntegrityError("decrypted evidence digest does not match")
        return plaintext


@dataclass(frozen=True)
class EvidenceRecord:
    content_id: str
    manifest: Mapping[str, Any]
    deduplicated: bool


@dataclass(frozen=True)
class SignedEvidenceCheckpoint:
    checkpoint: Mapping[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"checkpoint": dict(self.checkpoint), "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedEvidenceCheckpoint":
        if set(value) != {"checkpoint", "signature"} or not isinstance(
            value["checkpoint"], dict
        ):
            raise EvidenceIntegrityError("checkpoint envelope is invalid")
        return cls(
            checkpoint=dict(value["checkpoint"]),
            signature=SignatureEnvelope.from_dict(value["signature"]),
        )


@dataclass(frozen=True)
class SignedEvidenceHoldAction:
    action: Mapping[str, Any]
    signature: SignatureEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {"action": dict(self.action), "signature": self.signature.to_dict()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedEvidenceHoldAction":
        if set(value) != {"action", "signature"} or not isinstance(value["action"], dict):
            raise EvidenceError("signed evidence hold envelope is invalid")
        return cls(
            action=dict(value["action"]),
            signature=SignatureEnvelope.from_dict(value["signature"]),
        )


def sign_evidence_hold_action(
    *,
    content_id: str,
    enabled: bool,
    reason: str,
    principal_id: str,
    signer: Signer,
) -> SignedEvidenceHoldAction:
    if not isinstance(enabled, bool):
        raise EvidenceError("legal hold state must be boolean")
    safe_reason = sanitize_text(reason, limit=160)
    if not safe_reason:
        raise EvidenceError("legal hold reason is required")
    if not isinstance(content_id, str) or not content_id.startswith("sha256:"):
        raise EvidenceError("legal hold content id is invalid")
    action = {
        "schema": HOLD_SCHEMA,
        "action_id": f"hold-{uuid.uuid4().hex}",
        "content_id": content_id,
        "enabled": enabled,
        "reason": safe_reason,
        "principal_id": sanitize_text(principal_id, limit=128),
        "issued_at": utc_now(),
        "nonce": uuid.uuid4().hex,
    }
    return SignedEvidenceHoldAction(
        action=action,
        signature=sign_payload(action, purpose=HOLD_SIGNATURE_PURPOSE, signer=signer),
    )


def verify_evidence_hold_action(
    signed: SignedEvidenceHoldAction | Mapping[str, Any],
    *,
    registry: TrustRegistry,
) -> Principal:
    signed = (
        signed
        if isinstance(signed, SignedEvidenceHoldAction)
        else SignedEvidenceHoldAction.from_dict(signed)
    )
    required = {
        "schema",
        "action_id",
        "content_id",
        "enabled",
        "reason",
        "principal_id",
        "issued_at",
        "nonce",
    }
    action = signed.action
    if set(action) != required or action.get("schema") != HOLD_SCHEMA:
        raise EvidenceError("evidence hold action fields are invalid")
    if not isinstance(action.get("enabled"), bool):
        raise EvidenceError("evidence hold state is invalid")
    principal = registry.verify_payload(
        action,
        signed.signature,
        purpose=HOLD_SIGNATURE_PURPOSE,
    )
    if principal.principal_id != action.get("principal_id"):
        raise EvidenceError("evidence hold signer identity does not match")
    if not ({"evidence_custodian", "admin"} & set(principal.roles)):
        raise EvidenceError("evidence hold signer lacks custody authority")
    return principal


def _atomic_create(path: Path, data: bytes) -> bool:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
            created = True
        except FileExistsError:
            created = False
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    if created:
        try:
            path.chmod(0o600)
        except OSError:
            pass
    return created


def _atomic_replace(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        try:
            path.chmod(0o600)
        except OSError:
            pass
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _read_json(path: Path, *, limit: int = 128 * 1024 * 1024) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise EvidenceIntegrityError("evidence path is missing or unsafe")
    if path.stat().st_size > limit:
        raise EvidenceIntegrityError("evidence object exceeds its storage limit")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceIntegrityError("evidence object is unreadable") from exc
    if not isinstance(value, dict):
        raise EvidenceIntegrityError("evidence object must be a JSON object")
    return value


def _leaf_hash(manifest: Mapping[str, Any]) -> str:
    return sha256_hex(b"\x00" + canonical_bytes(manifest))


def _parent_hash(left: str, right: str) -> str:
    return sha256_hex(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right))


def _merkle_root(leaves: Sequence[str]) -> str:
    if not leaves:
        return sha256_hex(b"HAPA_RED_TEAM_EMPTY_EVIDENCE_CHECKPOINT")
    layer = list(leaves)
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [_parent_hash(layer[index], layer[index + 1]) for index in range(0, len(layer), 2)]
    return layer[0]


def _merkle_proof(leaves: Sequence[str], index: int) -> list[dict[str, str]]:
    if not 0 <= index < len(leaves):
        raise EvidenceIntegrityError("Merkle proof index is invalid")
    proof: list[dict[str, str]] = []
    layer = list(leaves)
    cursor = index
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        sibling = cursor - 1 if cursor % 2 else cursor + 1
        proof.append(
            {
                "side": "left" if cursor % 2 else "right",
                "sha256": layer[sibling],
            }
        )
        layer = [_parent_hash(layer[position], layer[position + 1]) for position in range(0, len(layer), 2)]
        cursor //= 2
    return proof


class EvidenceVault:
    """Private local evidence store with signed external checkpoint support."""

    def __init__(
        self,
        root: str | os.PathLike[str],
        *,
        cipher: EvidenceCipher,
        vault_id: str = "hapa-red-team-local-evidence",
        trust_registry: TrustRegistry | None = None,
    ) -> None:
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.root.chmod(0o700)
        except OSError:
            pass
        self.cipher = cipher
        self.vault_id = vault_id
        self.trust_registry = trust_registry
        self.objects_root = self.root / "objects" / "sha256"
        self.manifests_root = self.root / "manifests"
        self.tombstones_root = self.root / "tombstones"
        self.holds_root = self.root / "holds"
        self.access_log_path = self.root / "access.ndjson"
        for directory in (
            self.objects_root,
            self.manifests_root,
            self.tombstones_root,
            self.holds_root,
        ):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)

    def _audit(
        self,
        action: str,
        content_id: str,
        *,
        actor_principal_id: str,
        reason: str,
        outcome: str,
    ) -> None:
        record = {
            "schema": "hapa.red-team.evidence-access.v1",
            "access_id": f"access-{uuid.uuid4().hex}",
            "vault_id": self.vault_id,
            "content_id": sanitize_text(content_id, limit=80),
            "action": sanitize_text(action, limit=40),
            "actor_principal_id": sanitize_text(actor_principal_id, limit=128),
            "reason": sanitize_text(reason, limit=160),
            "outcome": outcome,
            "recorded_at": utc_now(),
        }
        raw = canonical_bytes(record) + b"\n"
        descriptor = os.open(
            self.access_log_path,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600,
        )
        with os.fdopen(descriptor, "ab") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())

    @staticmethod
    def _validate_provenance(value: Mapping[str, Any]) -> dict[str, Any]:
        required = {
            "schema",
            "artifact_id",
            "principal_id",
            "scope_grant_id",
            "policy_digest",
            "card_digest",
            "worker_digest",
            "target_id",
            "run_id",
            "result_digest",
            "sanitizer_version",
            "started_at",
            "completed_at",
        }
        if set(value) != required or value.get("schema") != PROVENANCE_SCHEMA:
            raise EvidenceError("evidence provenance fields do not match the v1 contract")
        result = dict(value)
        for field in {
            "artifact_id",
            "principal_id",
            "scope_grant_id",
            "target_id",
            "run_id",
            "sanitizer_version",
        }:
            text = str(result[field])
            if not text or len(text) > 128:
                raise EvidenceError(f"evidence provenance {field} is invalid")
            result[field] = text
        for field in {"policy_digest", "card_digest", "worker_digest", "result_digest"}:
            text = str(result[field])
            if text.startswith("sha256:"):
                text = text.split(":", 1)[1]
            if len(text) != 64 or any(char not in "0123456789abcdef" for char in text):
                raise EvidenceError(f"evidence provenance {field} is invalid")
            result[field] = f"sha256:{text}"
        for field in {"started_at", "completed_at"}:
            try:
                parsed = datetime.datetime.fromisoformat(
                    str(result[field]).replace("Z", "+00:00")
                )
            except ValueError as exc:
                raise EvidenceError(f"evidence provenance {field} is invalid") from exc
            if parsed.tzinfo is None:
                raise EvidenceError(f"evidence provenance {field} lacks a timezone")
            result[field] = parsed.astimezone(datetime.timezone.utc).isoformat()
        if result["completed_at"] < result["started_at"]:
            raise EvidenceError("evidence provenance time range is invalid")
        return result

    @staticmethod
    def _detected_export_categories(data: bytes) -> set[str]:
        sample = data[: 1024 * 1024].lower()
        categories: set[str] = set()
        if any(
            marker in sample
            for marker in (
                b"-----begin private key-----",
                b"api_key=",
                b"secret=",
                b"client_secret",
            )
        ):
            categories.add("secret")
        if any(marker in sample for marker in (b"authorization: bearer ", b"password=")):
            categories.add("credentials")
        if any(
            marker in sample
            for marker in (b"reverse shell", b"shellcode", b"exploit payload", b"meterpreter")
        ):
            categories.add("exploit_material")
        if re.search(rb"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", sample):
            categories.add("pii")
        return categories

    @staticmethod
    def _digest_from_id(content_id: str) -> str:
        if not isinstance(content_id, str) or not content_id.startswith("sha256:"):
            raise EvidenceError("evidence content id is invalid")
        digest = content_id.split(":", 1)[1]
        if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
            raise EvidenceError("evidence content id is invalid")
        return digest

    def _object_path(self, digest: str) -> Path:
        return self.objects_root / digest[:2] / f"{digest}.json"

    def _manifest_path(self, digest: str) -> Path:
        return self.manifests_root / f"{digest}.json"

    def put(
        self,
        data: bytes,
        *,
        media_type: str = "application/octet-stream",
        labels: Sequence[str] = (),
        retention_days: int = 30,
        classification: str = "restricted",
        blocked_export_categories: Sequence[str] = (),
        sanitized_summary: str = "",
        provenance: Mapping[str, Any] | None = None,
        manifest_signer: Signer | None = None,
        actor_principal_id: str = "local-compatibility",
    ) -> EvidenceRecord:
        if not isinstance(data, bytes) or not data:
            raise EvidenceError("evidence must be non-empty bytes")
        if len(data) > MAX_EVIDENCE_BYTES:
            raise EvidenceError("evidence exceeds the 64 MiB local vault limit")
        if not (1 <= retention_days <= 3650):
            raise EvidenceError("evidence retention is outside policy")
        if classification not in {"internal", "confidential", "restricted"}:
            raise EvidenceError("evidence classification is invalid")
        blocked = sorted(
            set(blocked_export_categories) | self._detected_export_categories(data)
        )
        if not set(blocked) <= {"secret", "credentials", "pii", "exploit_material"}:
            raise EvidenceError("evidence export category is invalid")
        summary = sanitize_text(sanitized_summary, limit=1000)
        if (provenance is None) != (manifest_signer is None):
            raise EvidenceError("signed evidence requires both provenance and a manifest signer")
        verified_provenance = (
            self._validate_provenance(provenance) if provenance is not None else None
        )
        if verified_provenance is not None:
            if self.trust_registry is None:
                raise EvidenceError("signed evidence requires an injected trust registry")
            if (
                isinstance(self.cipher, HapaCryptoDataKeyCipher)
                and (
                    verified_provenance["run_id"] != self.cipher.run_id
                    or verified_provenance["principal_id"] != self.cipher.principal_id
                    or verified_provenance["scope_grant_id"] != self.cipher.scope_grant_id
                    or verified_provenance["artifact_id"] != self.cipher.artifact_id
                    or classification != self.cipher.classification
                )
            ):
                raise EvidenceError("evidence provenance does not match native key custody")
            if manifest_signer is None:
                raise EvidenceError("evidence manifest signer is unavailable")
            principal = self.trust_registry.principal_for_key(manifest_signer.key_id)
            if principal.principal_id != verified_provenance["principal_id"]:
                raise EvidenceError("evidence manifest signer does not match provenance principal")
        digest = hashlib.sha256(data).hexdigest()
        content_id = f"sha256:{digest}"
        object_path = self._object_path(digest)
        manifest_path = self._manifest_path(digest)
        if object_path.exists() or manifest_path.exists():
            if not (object_path.exists() and manifest_path.exists()):
                raise EvidenceIntegrityError("deduplicated evidence storage is incomplete")
            self.get(content_id)
            return EvidenceRecord(content_id, _read_json(manifest_path), True)
        envelope = dict(self.cipher.encrypt(data, content_sha256=digest))
        envelope_bytes = canonical_bytes(envelope)
        created = datetime.datetime.now(datetime.timezone.utc)
        manifest_body = {
            "schema": MANIFEST_SCHEMA,
            "vault_id": self.vault_id,
            "content_id": content_id,
            "plaintext_sha256": digest,
            "ciphertext_sha256": sha256_hex(envelope_bytes),
            "size_bytes": len(data),
            "media_type": sanitize_text(media_type, limit=120),
            "labels": sorted(
                {sanitize_text(label, limit=80) for label in labels if sanitize_text(label, limit=80)}
            ),
            "classification": classification,
            "blocked_export_categories": blocked,
            "retention_days": int(retention_days),
            "retention_until": (
                created + datetime.timedelta(days=int(retention_days))
            ).isoformat(),
            "legal_hold": False,
            "cipher": {
                "algorithm": self.cipher.algorithm,
                "key_handle": self.cipher.key_handle,
                "assurance": self.cipher.assurance,
                "federation_ready": self.cipher.federation_ready,
            },
            "object_path": str(object_path.relative_to(self.root)),
            "created_at": created.isoformat(),
            "provenance": verified_provenance,
            "sanitized_summary_sha256": sha256_hex(summary.encode("utf-8")),
            "raw_evidence_exported": False,
        }
        signature = (
            sign_payload(
                manifest_body,
                purpose=MANIFEST_SIGNATURE_PURPOSE,
                signer=manifest_signer,
            ).to_dict()
            if manifest_signer is not None
            else None
        )
        manifest = {**manifest_body, "manifest_signature": signature}
        object_created = _atomic_create(object_path, envelope_bytes)
        if not object_created:
            self.get(content_id)
            return EvidenceRecord(content_id, _read_json(manifest_path), True)
        try:
            if not _atomic_create(manifest_path, canonical_bytes(manifest)):
                existing = _read_json(manifest_path)
                if existing != manifest:
                    raise EvidenceIntegrityError("evidence manifest race produced different metadata")
        except Exception:
            try:
                object_path.unlink()
            except FileNotFoundError:
                pass
            raise
        self._audit(
            "put",
            content_id,
            actor_principal_id=actor_principal_id,
            reason="evidence ingested",
            outcome="stored",
        )
        return EvidenceRecord(content_id, manifest, False)

    def manifest(self, content_id: str) -> dict[str, Any]:
        digest = self._digest_from_id(content_id)
        manifest = _read_json(self._manifest_path(digest))
        required = {
            "schema",
            "vault_id",
            "content_id",
            "plaintext_sha256",
            "ciphertext_sha256",
            "size_bytes",
            "media_type",
            "labels",
            "classification",
            "blocked_export_categories",
            "retention_days",
            "retention_until",
            "legal_hold",
            "cipher",
            "object_path",
            "created_at",
            "provenance",
            "sanitized_summary_sha256",
            "raw_evidence_exported",
            "manifest_signature",
        }
        if set(manifest) != required or manifest.get("schema") != MANIFEST_SCHEMA:
            raise EvidenceIntegrityError("evidence manifest fields are invalid")
        if manifest.get("content_id") != content_id or manifest.get("vault_id") != self.vault_id:
            raise EvidenceIntegrityError("evidence manifest identity does not match")
        signature = manifest.get("manifest_signature")
        provenance = manifest.get("provenance")
        if (signature is None) != (provenance is None):
            raise EvidenceIntegrityError("evidence manifest signature state is inconsistent")
        if signature is not None:
            if self.trust_registry is None or not isinstance(provenance, dict):
                raise EvidenceIntegrityError("evidence manifest verifier is unavailable")
            body = {key: value for key, value in manifest.items() if key != "manifest_signature"}
            try:
                principal = self.trust_registry.verify_payload(
                    body,
                    SignatureEnvelope.from_dict(signature),
                    purpose=MANIFEST_SIGNATURE_PURPOSE,
                )
            except Exception as exc:
                raise EvidenceIntegrityError("evidence manifest signature is invalid") from exc
            if principal.principal_id != provenance.get("principal_id"):
                raise EvidenceIntegrityError("evidence manifest principal does not match")
        return manifest

    def get(
        self,
        content_id: str,
        *,
        actor_principal_id: str = "local-compatibility",
        reason: str = "evidence read",
    ) -> bytes:
        digest = self._digest_from_id(content_id)
        manifest = self.manifest(content_id)
        object_path = (self.root / str(manifest["object_path"])).resolve()
        if self.root not in object_path.parents:
            raise EvidenceIntegrityError("evidence manifest points outside the vault")
        envelope = _read_json(object_path)
        envelope_bytes = canonical_bytes(envelope)
        if not hmac.compare_digest(
            sha256_hex(envelope_bytes), str(manifest["ciphertext_sha256"])
        ):
            raise EvidenceIntegrityError("encrypted evidence object digest does not match")
        plaintext = self.cipher.decrypt(envelope, content_sha256=digest)
        if len(plaintext) != manifest["size_bytes"]:
            raise EvidenceIntegrityError("evidence plaintext size does not match")
        self._audit(
            "get",
            content_id,
            actor_principal_id=actor_principal_id,
            reason=reason,
            outcome="allowed",
        )
        return plaintext

    def verify(self, content_id: str) -> dict[str, Any]:
        plaintext = self.get(content_id)
        return {
            "content_id": content_id,
            "ok": True,
            "size_bytes": len(plaintext),
            "cipher_assurance": self.cipher.assurance,
            "federation_ready": self.cipher.federation_ready,
        }

    def list_manifests(self) -> list[dict[str, Any]]:
        manifests = [
            self.manifest(f"sha256:{path.stem}")
            for path in sorted(self.manifests_root.glob("*.json"))
        ]
        return sorted(manifests, key=lambda item: str(item.get("content_id", "")))

    def set_legal_hold(
        self,
        content_id: str,
        *,
        enabled: bool,
        actor_principal_id: str,
        reason: str,
        signed_action: SignedEvidenceHoldAction | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise EvidenceError("legal hold state must be boolean")
        safe_reason = sanitize_text(reason, limit=160)
        if not safe_reason:
            raise EvidenceError("legal hold reason is required")
        manifest = self.manifest(content_id)
        digest = self._digest_from_id(content_id)
        signed_envelope = None
        if manifest.get("manifest_signature") is not None:
            if signed_action is None or self.trust_registry is None:
                raise EvidenceError("signed evidence requires a signed custodian hold action")
            signed = (
                signed_action
                if isinstance(signed_action, SignedEvidenceHoldAction)
                else SignedEvidenceHoldAction.from_dict(signed_action)
            )
            principal = verify_evidence_hold_action(signed, registry=self.trust_registry)
            action = signed.action
            if (
                action.get("content_id") != content_id
                or action.get("enabled") is not enabled
                or action.get("reason") != safe_reason
                or principal.principal_id != actor_principal_id
            ):
                raise EvidenceError("signed evidence hold action does not match the request")
            signed_envelope = signed.to_dict()
            action_id = str(action["action_id"])
        else:
            action_id = f"hold-local-{uuid.uuid4().hex}"
        receipt = {
            "schema": "hapa.red-team.evidence-hold-receipt.v1",
            "action_id": action_id,
            "content_id": content_id,
            "legal_hold": enabled,
            "actor_principal_id": sanitize_text(actor_principal_id, limit=128),
            "reason": safe_reason,
            "recorded_at": utc_now(),
            "signed_action": signed_envelope,
        }
        hold_directory = self.holds_root / digest
        hold_path = hold_directory / f"{action_id}.json"
        if not _atomic_create(hold_path, canonical_bytes(receipt)):
            existing = _read_json(hold_path)
            if existing != receipt:
                raise EvidenceError("evidence hold action replay conflicts with its receipt")
        self._audit(
            "legal_hold",
            content_id,
            actor_principal_id=actor_principal_id,
            reason=safe_reason,
            outcome="enabled" if enabled else "released",
        )
        return receipt

    def hold_status(self, content_id: str) -> dict[str, Any]:
        digest = self._digest_from_id(content_id)
        self.manifest(content_id)
        directory = self.holds_root / digest
        receipts = [_read_json(path) for path in sorted(directory.glob("*.json"))]
        if not receipts:
            return {
                "content_id": content_id,
                "legal_hold": False,
                "latest_receipt": None,
            }
        for receipt in receipts:
            required = {
                "schema",
                "action_id",
                "content_id",
                "legal_hold",
                "actor_principal_id",
                "reason",
                "recorded_at",
                "signed_action",
            }
            if set(receipt) != required or receipt.get("content_id") != content_id:
                raise EvidenceIntegrityError("evidence hold receipt is invalid")
            signed = receipt.get("signed_action")
            if signed is not None:
                if self.trust_registry is None:
                    raise EvidenceIntegrityError("evidence hold verifier is unavailable")
                try:
                    principal = verify_evidence_hold_action(signed, registry=self.trust_registry)
                except Exception as exc:
                    raise EvidenceIntegrityError("evidence hold signature is invalid") from exc
                action = SignedEvidenceHoldAction.from_dict(signed).action
                if (
                    principal.principal_id != receipt.get("actor_principal_id")
                    or action.get("action_id") != receipt.get("action_id")
                    or action.get("enabled") is not receipt.get("legal_hold")
                    or action.get("reason") != receipt.get("reason")
                ):
                    raise EvidenceIntegrityError("evidence hold receipt does not match its signature")
        latest = max(receipts, key=lambda item: (str(item["recorded_at"]), str(item["action_id"])))
        return {
            "content_id": content_id,
            "legal_hold": bool(latest["legal_hold"]),
            "latest_receipt": latest,
        }

    @staticmethod
    def _summary_has_sensitive_material(summary: str) -> bool:
        lowered = summary.lower()
        patterns = (
            "-----begin private key-----",
            "authorization: bearer ",
            "password=",
            "secret=",
            "api_key=",
            "shellcode",
            "reverse shell",
            "exploit payload",
        )
        return any(pattern in lowered for pattern in patterns)

    def export_sanitized_record(
        self,
        content_id: str,
        *,
        sanitized_summary: str,
        destination: str,
        actor_principal_id: str,
    ) -> dict[str, Any]:
        manifest = self.manifest(content_id)
        summary = sanitize_text(sanitized_summary, limit=1000)
        destination = sanitize_text(destination, limit=120)
        if not summary or not destination:
            raise EvidenceError("sanitized export summary and destination are required")
        if manifest.get("blocked_export_categories"):
            self._audit(
                "export",
                content_id,
                actor_principal_id=actor_principal_id,
                reason="classification blocks export",
                outcome="denied",
            )
            raise EvidenceError("classification blocks secret, PII, credential, or exploit export")
        if self._summary_has_sensitive_material(summary):
            self._audit(
                "export",
                content_id,
                actor_principal_id=actor_principal_id,
                reason="sanitizer detected sensitive material",
                outcome="denied",
            )
            raise EvidenceError("sanitized summary still contains sensitive material")
        receipt = {
            "schema": "hapa.red-team.sanitized-evidence-export.v1",
            "content_id": content_id,
            "manifest_sha256": sha256_hex(canonical_bytes(manifest)),
            "classification": manifest["classification"],
            "destination": destination,
            "summary": summary,
            "summary_sha256": sha256_hex(summary.encode("utf-8")),
            "raw_evidence_included": False,
            "actor_principal_id": sanitize_text(actor_principal_id, limit=128),
            "recorded_at": utc_now(),
        }
        self._audit(
            "export",
            content_id,
            actor_principal_id=actor_principal_id,
            reason=f"sanitized summary to {destination}",
            outcome="allowed",
        )
        return receipt

    def delete(
        self,
        content_id: str,
        *,
        reason: str,
        actor_principal_id: str = "local-compatibility",
    ) -> dict[str, Any]:
        digest = self._digest_from_id(content_id)
        safe_reason = sanitize_text(reason, limit=160)
        if not safe_reason:
            raise EvidenceError("evidence deletion reason is required")
        safe_actor = sanitize_text(actor_principal_id, limit=128)
        object_path = self._object_path(digest)
        manifest_path = self._manifest_path(digest)
        tombstone_path = self.tombstones_root / f"{digest}.json"

        # Deletion is a resumable two-phase operation.  A process may die after
        # key destruction or file removal, so the durable tombstone must be
        # inspected before requiring the (possibly already removed) manifest.
        manifest = self.manifest(content_id) if manifest_path.exists() else None
        if manifest is None and not tombstone_path.exists():
            raise EvidenceError("evidence does not exist and has no deletion receipt")
        if manifest is not None and (
            manifest.get("legal_hold") is True or self.hold_status(content_id)["legal_hold"]
        ):
            self._audit(
                "delete",
                content_id,
                actor_principal_id=safe_actor,
                reason=safe_reason,
                outcome="denied_legal_hold",
            )
            raise EvidenceError("evidence is under legal hold")

        if tombstone_path.exists():
            existing = _read_json(tombstone_path)
            required = {
                "schema",
                "content_id",
                "manifest_sha256",
                "reason",
                "actor_principal_id",
                "state",
                "deleted_at",
                "crypto_erasure_claimed",
                "key_destruction_receipt",
            }
            if (
                set(existing) != required
                or existing.get("schema") != "hapa.red-team.evidence-tombstone.v1"
                or existing.get("content_id") != content_id
                or existing.get("reason") != safe_reason
                or existing.get("actor_principal_id") != safe_actor
                or existing.get("state") not in {"destroy_pending", "deleted"}
                or not isinstance(existing.get("crypto_erasure_claimed"), bool)
                or (
                    manifest is not None
                    and not hmac.compare_digest(
                        str(existing.get("manifest_sha256")),
                        sha256_hex(canonical_bytes(manifest)),
                    )
                )
            ):
                raise EvidenceError("evidence deletion replay conflicts with its tombstone")
            tombstone = existing
            if tombstone["state"] == "deleted":
                if tombstone.get("deleted_at") is None:
                    raise EvidenceIntegrityError("completed evidence tombstone lacks a timestamp")
                object_path.unlink(missing_ok=True)
                manifest_path.unlink(missing_ok=True)
                self._audit(
                    "delete",
                    content_id,
                    actor_principal_id=safe_actor,
                    reason=safe_reason,
                    outcome="idempotent_replay",
                )
                return tombstone
        else:
            if manifest is None:
                raise EvidenceIntegrityError("pending evidence deletion lost its tombstone")
            tombstone = {
                "schema": "hapa.red-team.evidence-tombstone.v1",
                "content_id": content_id,
                "manifest_sha256": sha256_hex(canonical_bytes(manifest)),
                "reason": safe_reason,
                "actor_principal_id": safe_actor,
                "state": "destroy_pending",
                "deleted_at": None,
                "crypto_erasure_claimed": False,
                "key_destruction_receipt": None,
            }
            _atomic_create(tombstone_path, canonical_bytes(tombstone))
        destroy = getattr(self.cipher, "destroy", None)
        if (
            isinstance(self.cipher, HapaCryptoDataKeyCipher)
            and callable(destroy)
            and not tombstone["crypto_erasure_claimed"]
        ):
            receipt = destroy(reason=safe_reason)
            if receipt.get("status") != "destroyed" or receipt.get("material_destroyed") is not True:
                raise EvidenceError("native key owner did not confirm cryptographic erasure")
            tombstone = {
                **tombstone,
                "crypto_erasure_claimed": True,
                "key_destruction_receipt": {
                    "handle": receipt.get("handle"),
                    "status": receipt.get("status"),
                    "material_destroyed": receipt.get("material_destroyed"),
                    "destroyed_at": receipt.get("destroyed_at"),
                    "custody": receipt.get("custody"),
                },
            }
            _atomic_replace(tombstone_path, canonical_bytes(tombstone))
        object_path.unlink(missing_ok=True)
        manifest_path.unlink(missing_ok=True)
        tombstone = {**tombstone, "state": "deleted", "deleted_at": utc_now()}
        _atomic_replace(tombstone_path, canonical_bytes(tombstone))
        self._audit(
            "delete",
            content_id,
            actor_principal_id=safe_actor,
            reason=safe_reason,
            outcome=(
                "crypto_erased" if tombstone["crypto_erasure_claimed"] else "deleted_no_crypto_claim"
            ),
        )
        return tombstone

    def create_checkpoint(
        self,
        *,
        signer: Signer,
        signer_principal_id: str,
        external_anchor_root: str | os.PathLike[str],
        prior_checkpoint_sha256: str | None = None,
        ledger_anchor: Mapping[str, Any] | None = None,
    ) -> tuple[SignedEvidenceCheckpoint, Path]:
        external_root = Path(external_anchor_root).expanduser().resolve()
        if external_root == self.root or self.root in external_root.parents or external_root in self.root.parents:
            raise EvidenceError("checkpoint anchor must be outside the evidence vault tree")
        external_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        normalized_ledger_anchor = None
        if ledger_anchor is not None:
            if set(ledger_anchor) != {
                "schema",
                "event_count",
                "chain_head_sha256",
                "observed_at",
            } or ledger_anchor.get("schema") != "hapa.red-team.ledger-anchor.v1":
                raise EvidenceError("ledger anchor fields do not match the v1 contract")
            count = ledger_anchor.get("event_count")
            head = ledger_anchor.get("chain_head_sha256")
            if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                raise EvidenceError("ledger anchor event count is invalid")
            if head != "GENESIS" and (
                not isinstance(head, str)
                or len(head) != 64
                or any(char not in "0123456789abcdef" for char in head)
            ):
                raise EvidenceError("ledger anchor chain head is invalid")
            try:
                observed = datetime.datetime.fromisoformat(
                    str(ledger_anchor["observed_at"]).replace("Z", "+00:00")
                )
            except ValueError as exc:
                raise EvidenceError("ledger anchor observation time is invalid") from exc
            if observed.tzinfo is None:
                raise EvidenceError("ledger anchor observation time lacks timezone")
            normalized_ledger_anchor = {
                "schema": "hapa.red-team.ledger-anchor.v1",
                "event_count": count,
                "chain_head_sha256": head,
                "observed_at": observed.astimezone(datetime.timezone.utc).isoformat(),
            }
        manifests = self.list_manifests()
        manifest_ids = [str(item["content_id"]) for item in manifests]
        leaves = [_leaf_hash(item) for item in manifests]
        checkpoint = {
            "schema": CHECKPOINT_SCHEMA,
            "checkpoint_id": f"checkpoint-{uuid.uuid4().hex}",
            "vault_id": self.vault_id,
            "signer_principal_id": signer_principal_id,
            "manifest_ids": manifest_ids,
            "entry_count": len(manifests),
            "merkle_root_sha256": _merkle_root(leaves),
            "prior_checkpoint_sha256": prior_checkpoint_sha256,
            "ledger_anchor": normalized_ledger_anchor,
            "created_at": utc_now(),
            "external_anchor": True,
            "signature_assurance": signer.assurance,
            "federation_ready": federation_signer_ready(signer),
        }
        signed = SignedEvidenceCheckpoint(
            checkpoint=checkpoint,
            signature=sign_payload(
                checkpoint,
                purpose=CHECKPOINT_SIGNATURE_PURPOSE,
                signer=signer,
            ),
        )
        raw = canonical_bytes(signed.to_dict())
        path = external_root / f"{checkpoint['checkpoint_id']}.json"
        if not _atomic_create(path, raw):
            raise EvidenceError("checkpoint id already exists")
        return signed, path

    def build_proof_bundle(
        self,
        content_id: str,
        checkpoint: SignedEvidenceCheckpoint,
    ) -> dict[str, Any]:
        manifest = self.manifest(content_id)
        manifest_ids = checkpoint.checkpoint.get("manifest_ids")
        if not isinstance(manifest_ids, list) or content_id not in manifest_ids:
            raise EvidenceIntegrityError("checkpoint does not include this evidence manifest")
        manifests = [self.manifest(item) for item in manifest_ids]
        leaves = [_leaf_hash(item) for item in manifests]
        index = manifest_ids.index(content_id)
        return {
            "schema": PROOF_SCHEMA,
            "content_id": content_id,
            "manifest": manifest,
            "leaf_sha256": leaves[index],
            "leaf_index": index,
            "siblings": _merkle_proof(leaves, index),
            "checkpoint": checkpoint.to_dict(),
            "raw_evidence_included": False,
        }


def verify_checkpoint(
    checkpoint: SignedEvidenceCheckpoint | Mapping[str, Any],
    *,
    registry: TrustRegistry,
) -> Principal:
    checkpoint = (
        checkpoint
        if isinstance(checkpoint, SignedEvidenceCheckpoint)
        else SignedEvidenceCheckpoint.from_dict(checkpoint)
    )
    body = checkpoint.checkpoint
    required = {
        "schema",
        "checkpoint_id",
        "vault_id",
        "signer_principal_id",
        "manifest_ids",
        "entry_count",
        "merkle_root_sha256",
        "prior_checkpoint_sha256",
        "ledger_anchor",
        "created_at",
        "external_anchor",
        "signature_assurance",
        "federation_ready",
    }
    if set(body) != required or body.get("schema") != CHECKPOINT_SCHEMA:
        raise EvidenceIntegrityError("checkpoint fields are invalid")
    if body.get("external_anchor") is not True:
        raise EvidenceIntegrityError("checkpoint is not marked as externally anchored")
    ids = body.get("manifest_ids")
    if not isinstance(ids, list) or body.get("entry_count") != len(ids) or len(ids) != len(set(ids)):
        raise EvidenceIntegrityError("checkpoint manifest index is invalid")
    ledger_anchor = body.get("ledger_anchor")
    if ledger_anchor is not None:
        if not isinstance(ledger_anchor, dict) or set(ledger_anchor) != {
            "schema",
            "event_count",
            "chain_head_sha256",
            "observed_at",
        } or ledger_anchor.get("schema") != "hapa.red-team.ledger-anchor.v1":
            raise EvidenceIntegrityError("checkpoint ledger anchor is invalid")
        count = ledger_anchor.get("event_count")
        head = ledger_anchor.get("chain_head_sha256")
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise EvidenceIntegrityError("checkpoint ledger count is invalid")
        if head != "GENESIS" and (
            not isinstance(head, str)
            or len(head) != 64
            or any(char not in "0123456789abcdef" for char in head)
        ):
            raise EvidenceIntegrityError("checkpoint ledger head is invalid")
    principal = registry.verify_payload(
        body,
        checkpoint.signature,
        purpose=CHECKPOINT_SIGNATURE_PURPOSE,
    )
    if principal.principal_id != body.get("signer_principal_id"):
        raise EvidenceIntegrityError("checkpoint signer identity does not match")
    return principal


def verify_proof_bundle(bundle: Mapping[str, Any], *, registry: TrustRegistry) -> bool:
    required = {
        "schema",
        "content_id",
        "manifest",
        "leaf_sha256",
        "leaf_index",
        "siblings",
        "checkpoint",
        "raw_evidence_included",
    }
    if set(bundle) != required or bundle.get("schema") != PROOF_SCHEMA:
        raise EvidenceIntegrityError("proof bundle fields are invalid")
    if bundle.get("raw_evidence_included") is not False:
        raise EvidenceIntegrityError("proof bundle must not include raw evidence")
    manifest = bundle.get("manifest")
    if not isinstance(manifest, dict) or manifest.get("content_id") != bundle.get("content_id"):
        raise EvidenceIntegrityError("proof manifest identity is invalid")
    leaf = _leaf_hash(manifest)
    if not hmac.compare_digest(leaf, str(bundle.get("leaf_sha256"))):
        raise EvidenceIntegrityError("proof leaf digest does not match")
    checkpoint = SignedEvidenceCheckpoint.from_dict(bundle["checkpoint"])
    verify_checkpoint(checkpoint, registry=registry)
    index = bundle.get("leaf_index")
    siblings = bundle.get("siblings")
    if not isinstance(index, int) or isinstance(index, bool) or not isinstance(siblings, list):
        raise EvidenceIntegrityError("proof path is invalid")
    current = leaf
    cursor = index
    for step in siblings:
        if not isinstance(step, dict) or set(step) != {"side", "sha256"}:
            raise EvidenceIntegrityError("proof sibling is invalid")
        sibling = str(step["sha256"])
        if len(sibling) != 64:
            raise EvidenceIntegrityError("proof sibling digest is invalid")
        if step["side"] == "left" and cursor % 2 == 1:
            current = _parent_hash(sibling, current)
        elif step["side"] == "right" and cursor % 2 == 0:
            current = _parent_hash(current, sibling)
        else:
            raise EvidenceIntegrityError("proof sibling orientation is invalid")
        cursor //= 2
    if not hmac.compare_digest(
        current, str(checkpoint.checkpoint.get("merkle_root_sha256"))
    ):
        raise EvidenceIntegrityError("proof does not reach the checkpoint Merkle root")
    ids = checkpoint.checkpoint.get("manifest_ids", [])
    if not (0 <= index < len(ids)) or ids[index] != bundle["content_id"]:
        raise EvidenceIntegrityError("proof index does not match the checkpoint manifest index")
    return True


__all__ = [
    "CHECKPOINT_SCHEMA",
    "EVIDENCE_SCHEMA",
    "EvidenceCipher",
    "EvidenceError",
    "EvidenceIntegrityError",
    "EvidenceRecord",
    "EvidenceVault",
    "LOCAL_CIPHER_ALGORITHM",
    "LocalEtMCompatibilityCipher",
    "MANIFEST_SCHEMA",
    "PROOF_SCHEMA",
    "SignedEvidenceCheckpoint",
    "verify_checkpoint",
    "verify_proof_bundle",
]
