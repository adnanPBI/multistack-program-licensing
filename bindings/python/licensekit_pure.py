"""Pure-Python verifier for the LicenseKit ``LK1`` wire format.

Drop-in counterpart to ``bindings/python/licensekit.py`` for environments that
cannot load the native library. It implements the same request/status contract
as ``crates/core/src/lib.rs``:

    token   = "LK1." kid "." b64url(payload) "." b64url(signature)
    message = b"LicenseKit/v1\\0" + kid + "." + b64url(payload)

Only the public key is needed; signing is provided for tests and mirrors the
issuer CLI. Trust pins are supplied by the application, never by the token.

Known divergence from the Rust core: ``ed25519-dalek`` rejects small-order
("weak") public keys through ``VerifyingKey::is_weak``. ``cryptography`` does
not expose that check, so a small-order trusted key is not rejected here.
Pin only keys you generated, and prefer the Rust core in production where the
native library is available.
"""

from __future__ import annotations

import base64
import binascii
import json
import time
from enum import IntEnum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ABI_VERSION = 1
MAX_TOKEN = 65_536
MAX_REQUEST = 131_072
MAX_TIME = 253_402_300_799
DOMAIN = b"LicenseKit/v1\0"

_CLAIM_FIELDS = {
    "schema",
    "license_id",
    "product",
    "tier",
    "features",
    "issued_at",
    "not_before",
    "expires_at",
    "device_id",
}
_REQUIRED_CLAIMS = tuple(_CLAIM_FIELDS)
_REQUEST_FIELDS = {
    "token",
    "trusted_keys",
    "product",
    "device_id",
    "feature",
    "last_seen_unix",
    "lease_max_seconds",
}
_CLAIM_ORDER = (
    "schema",
    "license_id",
    "product",
    "tier",
    "features",
    "issued_at",
    "not_before",
    "expires_at",
    "device_id",
)


class Status(IntEnum):
    VALID = 0
    INVALID_INPUT = 1
    INVALID_TOKEN = 2
    UNKNOWN_KEY = 3
    INVALID_SIGNATURE = 4
    WRONG_PRODUCT = 5
    WRONG_DEVICE = 6
    NOT_YET_VALID = 7
    EXPIRED = 8
    FEATURE_DENIED = 9
    CLOCK_INVALID = 10
    CLOCK_ROLLBACK = 11
    UNSUPPORTED_SCHEMA = 12
    INTERNAL = 99


class LicenseError(Exception):
    """Carries the LicenseKit status that caused verification to fail."""

    def __init__(self, status: Status):
        super().__init__(status.name)
        self.status = status


# ------------------------------------------------------------------ helpers

def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_id(value: object) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= 128
        and all(c.isascii() and (c.isalnum() or c in "-_:") for c in value)
    )


def _is_scoped(value: object) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= 128
        and all(c.isascii() and (c.isalnum() or c in "-_:.") for c in value)
    )


def _time_ok(value: object) -> bool:
    return _is_int(value) and 0 <= value <= MAX_TIME


def _decode(text: object) -> bytes:
    """Strict urlsafe base64 decode: reject non-canonical input."""
    if not isinstance(text, str):
        raise LicenseError(Status.INVALID_TOKEN)
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise LicenseError(Status.INVALID_TOKEN) from None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != text:
        raise LicenseError(Status.INVALID_TOKEN)
    return raw


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _load_key(text: object) -> Ed25519PublicKey:
    if not isinstance(text, str) or len(text) != 43:
        raise LicenseError(Status.INVALID_INPUT)
    try:
        raw = _decode(text)
    except LicenseError:
        raise LicenseError(Status.INVALID_INPUT) from None
    if len(raw) != 32:
        raise LicenseError(Status.INVALID_INPUT)
    if raw == b"\x00" * 32 or raw == b"\x01" + b"\x00" * 31:
        raise LicenseError(Status.INVALID_INPUT)
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError:
        raise LicenseError(Status.INVALID_INPUT) from None


def _validate_claims(claims: object) -> None:
    if not isinstance(claims, dict):
        raise LicenseError(Status.INVALID_TOKEN)
    if set(claims) - _CLAIM_FIELDS:
        raise LicenseError(Status.INVALID_TOKEN)
    if any(name not in claims for name in _REQUIRED_CLAIMS):
        raise LicenseError(Status.INVALID_TOKEN)

    if not _is_int(claims["schema"]):
        raise LicenseError(Status.INVALID_TOKEN)
    if claims["schema"] != 1:
        raise LicenseError(Status.UNSUPPORTED_SCHEMA)

    for name in ("license_id", "product", "tier"):
        if not _is_scoped(claims[name]):
            raise LicenseError(Status.INVALID_TOKEN)

    device = claims["device_id"]
    if device is not None and not _is_scoped(device):
        raise LicenseError(Status.INVALID_TOKEN)

    features = claims["features"]
    if not isinstance(features, list) or len(features) > 128:
        raise LicenseError(Status.INVALID_TOKEN)
    seen: set[str] = set()
    for feature in features:
        if not _is_scoped(feature) or feature in seen:
            raise LicenseError(Status.INVALID_TOKEN)
        seen.add(feature)

    issued, not_before, expires = (
        claims["issued_at"],
        claims["not_before"],
        claims["expires_at"],
    )
    if not _time_ok(issued) or not _time_ok(not_before):
        raise LicenseError(Status.INVALID_TOKEN)
    if issued > not_before:
        raise LicenseError(Status.INVALID_TOKEN)
    if expires is not None and (
        not _time_ok(expires) or expires <= not_before
    ):
        raise LicenseError(Status.INVALID_TOKEN)


def _parse_token(token: object) -> tuple[str, str, str]:
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN:
        raise LicenseError(Status.INVALID_TOKEN)
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != "LK1":
        raise LicenseError(Status.INVALID_TOKEN)
    _, kid, payload, signature = parts
    if not _is_id(kid) or not payload or len(signature) != 86:
        raise LicenseError(Status.INVALID_TOKEN)
    return kid, payload, signature


# --------------------------------------------------------------- verification

def verify_at(request: dict, now: int) -> dict:
    """Verify a request against an explicit clock; return claims or raise."""
    if not isinstance(request, dict):
        raise LicenseError(Status.INVALID_INPUT)
    if set(request) - _REQUEST_FIELDS:
        raise LicenseError(Status.INVALID_INPUT)
    if any(name not in request for name in ("token", "trusted_keys", "product")):
        raise LicenseError(Status.INVALID_INPUT)

    if not _time_ok(now):
        raise LicenseError(Status.CLOCK_INVALID)
    last_seen = request.get("last_seen_unix")
    if last_seen is not None and not _time_ok(last_seen):
        raise LicenseError(Status.CLOCK_INVALID)
    if last_seen is not None and last_seen - now > 120:
        raise LicenseError(Status.CLOCK_ROLLBACK)
    effective = max(now, last_seen if last_seen is not None else now)

    product = request.get("product")
    device = request.get("device_id")
    feature = request.get("feature")
    lease = request.get("lease_max_seconds")
    if not _is_scoped(product):
        raise LicenseError(Status.INVALID_INPUT)
    if device is not None and not _is_scoped(device):
        raise LicenseError(Status.INVALID_INPUT)
    if feature is not None and not _is_scoped(feature):
        raise LicenseError(Status.INVALID_INPUT)

    keys = request.get("trusted_keys")
    if not isinstance(keys, list) or not 1 <= len(keys) <= 16:
        raise LicenseError(Status.INVALID_INPUT)
    seen_kids: set[str] = set()
    loaded: dict[str, Ed25519PublicKey] = {}
    for entry in keys:
        if not isinstance(entry, dict) or set(entry) != {"kid", "public_key"}:
            raise LicenseError(Status.INVALID_INPUT)
        kid = entry["kid"]
        if not _is_id(kid) or kid in seen_kids:
            raise LicenseError(Status.INVALID_INPUT)
        seen_kids.add(kid)
        loaded[kid] = _load_key(entry["public_key"])

    kid, payload, signature = _parse_token(request["token"])
    pinned = loaded.get(kid)
    if pinned is None:
        raise LicenseError(Status.UNKNOWN_KEY)

    try:
        raw_signature = _decode(signature)
    except LicenseError:
        raise LicenseError(Status.INVALID_TOKEN) from None
    if len(raw_signature) != 64:
        raise LicenseError(Status.INVALID_TOKEN)
    try:
        pinned.verify(
            raw_signature, DOMAIN + f"{kid}.{payload}".encode("ascii")
        )
    except InvalidSignature:
        raise LicenseError(Status.INVALID_SIGNATURE) from None
    except Exception:
        raise LicenseError(Status.INVALID_SIGNATURE) from None

    try:
        claims = json.loads(_decode(payload))
    except (LicenseError, ValueError):
        raise LicenseError(Status.INVALID_TOKEN) from None
    _validate_claims(claims)

    if claims["product"] != product:
        raise LicenseError(Status.WRONG_PRODUCT)
    if claims["device_id"] is not None and claims["device_id"] != device:
        raise LicenseError(Status.WRONG_DEVICE)

    if lease is not None:
        if not _is_int(lease) or not 1 <= lease <= 86_400:
            raise LicenseError(Status.INVALID_INPUT)
        if (
            device is None
            or claims["device_id"] is None
            or claims["issued_at"] != claims["not_before"]
            or claims["expires_at"] is None
            or claims["expires_at"] - claims["issued_at"] > lease
        ):
            raise LicenseError(Status.INVALID_TOKEN)

    if effective < claims["not_before"]:
        raise LicenseError(Status.NOT_YET_VALID)
    if claims["expires_at"] is not None and effective >= claims["expires_at"]:
        raise LicenseError(Status.EXPIRED)
    if feature is not None and feature not in claims["features"]:
        raise LicenseError(Status.FEATURE_DENIED)
    return claims


def verify(request: dict, now: int | None = None) -> dict:
    return verify_at(request, int(time.time()) if now is None else now)


def status_for(request: dict, now: int | None = None) -> Status:
    """Return a Status code, never raising; only VALID authorizes."""
    try:
        verify(request, now)
        return Status.VALID
    except LicenseError as exc:
        return exc.status
    except Exception:  # noqa: BLE001 - any unexpected failure denies
        return Status.INTERNAL


def verify_json_at(data: bytes, now: int) -> Status:
    if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_REQUEST:
        return Status.INVALID_INPUT
    try:
        request = json.loads(bytes(data).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return Status.INVALID_INPUT
    return status_for(request, now)


def verify_json(data: bytes) -> Status:
    return verify_json_at(data, int(time.time()))


# ------------------------------------------------------------------ issuance

def generate_keypair() -> tuple[Ed25519PrivateKey, str]:
    """Return an Ed25519 private key and its base64url public key string."""
    private = Ed25519PrivateKey.generate()
    return private, public_key_string(private.public_key())


def public_key_string(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _encode(raw)


def private_key_bytes(private: Ed25519PrivateKey) -> bytes:
    return private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def issue(
    kid: str, signing_key: Ed25519PrivateKey, claims: dict
) -> str:
    """Sign claims into an ``LK1`` token, mirroring the Rust issuer."""
    if not _is_id(kid):
        raise LicenseError(Status.INVALID_INPUT)
    _validate_claims(claims)
    ordered = {name: claims[name] for name in _CLAIM_ORDER}
    payload = _encode(
        json.dumps(ordered, separators=(",", ":"), ensure_ascii=True).encode(
            "utf-8"
        )
    )
    signature = signing_key.sign(DOMAIN + f"{kid}.{payload}".encode("ascii"))
    token = f"LK1.{kid}.{payload}.{_encode(signature)}"
    if len(token) > MAX_TOKEN:
        raise LicenseError(Status.INVALID_TOKEN)
    return token


class LicenseKit:
    """Offline drop-in for the ctypes binding.

    Accepts an optional library path for call-site compatibility and ignores
    it; verification is performed in-process with ``cryptography``.
    """

    def __init__(self, library: object | None = None):
        self.library = library
        self.abi_version = ABI_VERSION

    def check(
        self,
        token: str,
        trusted_keys: list[dict],
        product: str,
        device_id: str | None = None,
        feature: str | None = None,
        last_seen_unix: int | None = None,
        lease_max_seconds: int | None = None,
    ) -> Status:
        request = {
            "token": token,
            "trusted_keys": trusted_keys,
            "product": product,
            "device_id": device_id,
            "feature": feature,
            "last_seen_unix": last_seen_unix,
            "lease_max_seconds": lease_max_seconds,
        }
        return status_for(request)
