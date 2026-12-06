"""Explicit Python engine; no LicenseKit native library, signing or implicit fallback."""
from __future__ import annotations

import base64
import binascii
import json
import time

from nacl.bindings import (crypto_core_ed25519_add, crypto_core_ed25519_is_valid_point,
                           crypto_scalarmult_ed25519_noclamp)
from nacl.exceptions import BadSignatureError, RuntimeError as NaClRuntimeError
from nacl.signing import VerifyKey
from licensekit import Status

ABI_VERSION = 1
MAX_TOKEN = 65_536
MAX_REQUEST = 131_072
MAX_TIME = 253_402_300_799
DOMAIN = b"LicenseKit/v1\0"
_ORDER = 2**252 + 27742317777372353535851937790883648493
_IDENTITY = b"\x01" + b"\x00" * 31
_CLAIM_FIELDS = {"schema", "license_id", "product", "tier", "features",
                 "issued_at", "not_before", "expires_at", "device_id"}
_REQUEST_FIELDS = {"token", "trusted_keys", "product", "device_id", "feature",
                   "last_seen_unix", "lease_max_seconds"}


class LicenseError(Exception):
    def __init__(self, status: Status):
        super().__init__(status.name)
        self.status = status


def _is_int(value):
    return type(value) is int


def _i64(value):
    return _is_int(value) and -(2**63) <= value < 2**63


def _text(value):
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8", "strict")
        return True
    except UnicodeError:
        return False


def _is_id(value):
    return _is_scoped(value) and "." not in value


def _is_scoped(value):
    return (isinstance(value, str) and 0 < len(value) <= 128
            and all(c.isascii() and (c.isalnum() or c in "-_:.") for c in value))


def _time_ok(value):
    return _is_int(value) and 0 <= value <= MAX_TIME


def _decode(text):
    if not isinstance(text, str):
        raise LicenseError(Status.INVALID_TOKEN)
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise LicenseError(Status.INVALID_TOKEN) from None
    if _encode(raw) != text:
        raise LicenseError(Status.INVALID_TOKEN)
    return raw


def _encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _strict_point(raw):
    # Vetted libsodium primitives. Explicit [L-1]P + P == identity also
    # protects against historical is_valid_point mixed-order behavior.
    if len(raw) != 32 or not crypto_core_ed25519_is_valid_point(raw):
        return False
    try:
        t = crypto_scalarmult_ed25519_noclamp((_ORDER - 1).to_bytes(32, "little"), raw)
        return crypto_core_ed25519_add(t, raw) == _IDENTITY
    except (NaClRuntimeError, ValueError):
        return False


def _load_key(text):
    if not isinstance(text, str) or len(text) != 43:
        raise LicenseError(Status.INVALID_INPUT)
    try:
        raw = _decode(text)
    except LicenseError:
        raise LicenseError(Status.INVALID_INPUT) from None
    if not _strict_point(raw):
        raise LicenseError(Status.INVALID_INPUT)
    return VerifyKey(raw)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _constant(_):
    raise ValueError("non-JSON constant")


def strict_json(data):
    return json.loads(data.decode("utf-8", "strict"),
                      object_pairs_hook=_pairs, parse_constant=_constant)


def _validate_claims(claims):
    # Match serde typed deserialization before business/schema validation.
    if (not isinstance(claims, dict) or set(claims) != _CLAIM_FIELDS
        or not _is_int(claims["schema"]) or not 0 <= claims["schema"] < 2**32
        or any(not _text(claims[k]) for k in ("license_id", "product", "tier"))
        or not isinstance(claims["features"], list)
        or any(not _text(f) for f in claims["features"])
        or not _i64(claims["issued_at"]) or not _i64(claims["not_before"])
        or (claims["expires_at"] is not None and not _i64(claims["expires_at"]))
        or (claims["device_id"] is not None and not _text(claims["device_id"]))):
        raise LicenseError(Status.INVALID_TOKEN)
    if claims["schema"] != 1:
        raise LicenseError(Status.UNSUPPORTED_SCHEMA)
    if any(not _is_scoped(claims[k]) for k in ("license_id", "product", "tier")):
        raise LicenseError(Status.INVALID_TOKEN)
    if claims["device_id"] is not None and not _is_scoped(claims["device_id"]):
        raise LicenseError(Status.INVALID_TOKEN)
    features = claims["features"]
    if (len(features) > 128 or any(not _is_scoped(f) for f in features)
        or len(set(features)) != len(features)):
        raise LicenseError(Status.INVALID_TOKEN)
    issued, start, end = claims["issued_at"], claims["not_before"], claims["expires_at"]
    if (not _time_ok(issued) or not _time_ok(start) or issued > start
        or (end is not None and (not _time_ok(end) or end <= start))):
        raise LicenseError(Status.INVALID_TOKEN)


def _request_types(request):
    if (not isinstance(request, dict) or set(request) - _REQUEST_FIELDS
        or not _text(request.get("token")) or not _text(request.get("product"))
        or not isinstance(request.get("trusted_keys"), list)):
        raise LicenseError(Status.INVALID_INPUT)
    for field in ("device_id", "feature"):
        if request.get(field) is not None and not _text(request[field]):
            raise LicenseError(Status.INVALID_INPUT)
    for field in ("last_seen_unix", "lease_max_seconds"):
        if request.get(field) is not None and not _i64(request[field]):
            raise LicenseError(Status.INVALID_INPUT)
    for key in request["trusted_keys"]:
        if (not isinstance(key, dict) or set(key) != {"kid", "public_key"}
            or not _text(key["kid"]) or not _text(key["public_key"])):
            raise LicenseError(Status.INVALID_INPUT)


def verify_at(request, now):
    _request_types(request)
    seen = request.get("last_seen_unix")
    if not _time_ok(now) or (seen is not None and not _time_ok(seen)):
        raise LicenseError(Status.CLOCK_INVALID)
    if seen is not None and seen - now > 120:
        raise LicenseError(Status.CLOCK_ROLLBACK)
    effective = max(now, seen if seen is not None else now)
    product, device, feature = request["product"], request.get("device_id"), request.get("feature")
    lease = request.get("lease_max_seconds")
    keys = request["trusted_keys"]
    if (not _is_scoped(product) or (device is not None and not _is_scoped(device))
        or (feature is not None and not _is_scoped(feature)) or not 1 <= len(keys) <= 16):
        raise LicenseError(Status.INVALID_INPUT)
    loaded = {}
    for entry in keys:
        kid = entry["kid"]
        if not _is_id(kid) or kid in loaded:
            raise LicenseError(Status.INVALID_INPUT)
        loaded[kid] = _load_key(entry["public_key"])
    token = request["token"]
    if not token or len(token.encode("utf-8")) > MAX_TOKEN:
        raise LicenseError(Status.INVALID_TOKEN)
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != "LK1":
        raise LicenseError(Status.INVALID_TOKEN)
    _, kid, payload, signature = parts
    if not _is_id(kid) or not payload or len(signature.encode("utf-8")) != 86:
        raise LicenseError(Status.INVALID_TOKEN)
    if kid not in loaded:
        raise LicenseError(Status.UNKNOWN_KEY)
    raw_sig = _decode(signature)
    if len(raw_sig) != 64:
        raise LicenseError(Status.INVALID_TOKEN)
    if not _strict_point(raw_sig[:32]) or int.from_bytes(raw_sig[32:], "little") >= _ORDER:
        raise LicenseError(Status.INVALID_SIGNATURE)
    try:
        loaded[kid].verify(DOMAIN + (kid + "." + payload).encode("utf-8"), raw_sig)
    except BadSignatureError:
        raise LicenseError(Status.INVALID_SIGNATURE) from None
    try:
        claims = strict_json(_decode(payload))
    except (LicenseError, ValueError, RecursionError):
        raise LicenseError(Status.INVALID_TOKEN) from None
    _validate_claims(claims)
    if claims["product"] != product:
        raise LicenseError(Status.WRONG_PRODUCT)
    if claims["device_id"] is not None and claims["device_id"] != device:
        raise LicenseError(Status.WRONG_DEVICE)
    if lease is not None:
        if not 1 <= lease <= 86_400:
            raise LicenseError(Status.INVALID_INPUT)
        if (device is None or claims["device_id"] is None
            or claims["issued_at"] != claims["not_before"] or claims["expires_at"] is None
            or claims["expires_at"] - claims["issued_at"] > lease):
            raise LicenseError(Status.INVALID_TOKEN)
    if effective < claims["not_before"]:
        raise LicenseError(Status.NOT_YET_VALID)
    if claims["expires_at"] is not None and effective >= claims["expires_at"]:
        raise LicenseError(Status.EXPIRED)
    if feature is not None and feature not in claims["features"]:
        raise LicenseError(Status.FEATURE_DENIED)
    return claims


def verify(request, now=None):
    return verify_at(request, int(time.time()) if now is None else now)


def status_for(request, now=None):
    try:
        verify(request, now)
        return Status.VALID
    except LicenseError as exc:
        return exc.status
    except Exception:
        return Status.INTERNAL


def verify_json_at(data, now):
    if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_REQUEST:
        return Status.INVALID_INPUT
    try:
        request = strict_json(bytes(data))
    except (ValueError, RecursionError):
        return Status.INVALID_INPUT
    return status_for(request, now)


def verify_json(data):
    return verify_json_at(data, int(time.time()))


class LicenseKit:
    """Explicit Python implementation; supplying a native library is an error."""
    def __init__(self, library=None):
        if library is not None:
            raise ValueError("select the Rust engine to load a native library")
        self.abi_version = ABI_VERSION

    def check(self, token, trusted_keys, product, device_id=None, feature=None,
              last_seen_unix=None, lease_max_seconds=None):
        try:
            body = json.dumps(dict(token=token, trusted_keys=trusted_keys, product=product,
                device_id=device_id, feature=feature, last_seen_unix=last_seen_unix,
                lease_max_seconds=lease_max_seconds), separators=(",", ":"),
                ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (ValueError, TypeError, RecursionError):
            return Status.INVALID_INPUT
        return verify_json(body)
