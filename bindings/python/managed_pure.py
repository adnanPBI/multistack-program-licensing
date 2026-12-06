"""Pure-Python managed activation client for the ``server/`` WSGI service.

Mirrors the lifecycle decisions in ``crates/core/src/managed.rs`` without the
native library, using ``licensekit_pure`` to verify every lease. The host
supplies transport, persistence and installation identity; this module owns
the phase machine (empty -> activating -> active -> refreshing/blocked ->
releasing -> empty) and the clock/lease rules.

Public surface matches ``bindings/python/managed.py``: ``activate(refresh,
check, deactivate`` return a ``Status``; only ``Status.VALID`` authorizes.
"""

from __future__ import annotations

import copy
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import licensekit_pure as lk
from licensekit_pure import LicenseError, Status

LIMIT = 262_144
MAX_TIME = 253_402_300_799
_PHASES = {"activating", "active", "refreshing", "blocked", "releasing"}


# ------------------------------------------------------------------ transport

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class HttpTransport:
    """TLS-only JSON POST transport; loopback HTTP is opt-in for development."""

    def __init__(self, base: str, allow_loopback_http: bool = False, timeout: int = 10):
        parsed = urllib.parse.urlsplit(base)
        self.base = base.rstrip("/")
        self.timeout = timeout
        loopback = parsed.hostname in ("localhost", "127.0.0.1", "::1")
        if (
            parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or not parsed.hostname
            or not (
                parsed.scheme == "https"
                or (allow_loopback_http and parsed.scheme == "http" and loopback)
            )
        ):
            raise ValueError("HTTPS required")
        self.opener = urllib.request.build_opener(NoRedirect())

    def post(self, route: str, body: dict) -> dict:
        if route not in ("activate", "refresh", "deactivate"):
            raise ValueError("invalid route")
        request = urllib.request.Request(
            self.base + "/v1/" + route,
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                raw = response.read(LIMIT + 1)
                if len(raw) > LIMIT:
                    return {"ok": False}
                return {"ok": True, "data": json.loads(raw)}
        except urllib.error.HTTPError as exc:
            return {"ok": False, "transient": exc.code >= 500 or exc.code in (408, 429)}
        except (urllib.error.URLError, TimeoutError, OSError):
            return {"ok": False, "transient": True}
        except (ValueError, UnicodeError):
            return {"ok": False}


class MemoryStore:
    """Reference store; production hosts must persist confidentially and atomically."""

    def __init__(self):
        self._state = None

    def load(self):
        return copy.deepcopy(self._state)

    def save(self, state):
        self._state = copy.deepcopy(state)


# -------------------------------------------------------------------- helpers

def _is_id(value) -> bool:
    return lk._is_scoped(value)


def _is_secret(value) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 43
        and all(c.isascii() and (c.isalnum() or c in "-_") for c in value)
    )


def _time(value) -> int:
    if not (isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_TIME):
        raise LicenseError(Status.CLOCK_INVALID)
    return value


def _empty(product: str, seen: int) -> dict:
    return {
        "version": 1,
        "product": product,
        "phase": "empty",
        "last_seen_unix": seen,
    }


def _validate_state(product: str, state: dict) -> None:
    if (
        state.get("version") != 1
        or state.get("version") is True
        or state.get("product") != product
    ):
        raise LicenseError(Status.INVALID_INPUT)
    _time(state.get("last_seen_unix"))
    phase = state.get("phase")
    if phase == "empty":
        return
    if (
        phase not in _PHASES
        or not _is_id(state.get("device_id"))
        or not _is_secret(state.get("device_secret"))
    ):
        raise LicenseError(Status.INVALID_INPUT)
    if phase == "activating":
        if not _is_secret(state.get("activation_code")):
            raise LicenseError(Status.INVALID_INPUT)
    elif not _is_id(state.get("license_id")):
        raise LicenseError(Status.INVALID_INPUT)
    if phase == "active":
        token = state.get("token")
        if not isinstance(token, str) or not token or len(token) > lk.MAX_TOKEN:
            raise LicenseError(Status.INVALID_TOKEN)


# --------------------------------------------------------------------- client

class ManagedLicense:
    """One instance owns one exclusive storage namespace.

    ``store`` implements ``load() -> dict|None`` and ``save(dict)``.
    ``transport`` implements ``post(route, body) -> {"ok": ...}``.
    ``identity`` returns ``(device_id, device_secret)``.
    """

    def __init__(
        self,
        product: str,
        trusted_keys: list[dict],
        store,
        transport,
        lease_max_seconds: int = 3600,
        identity=None,
        clock=time.time,
    ):
        if (
            not _is_id(product)
            or not isinstance(lease_max_seconds, int)
            or isinstance(lease_max_seconds, bool)
            or not 60 <= lease_max_seconds <= 86_400
            or not isinstance(trusted_keys, list)
            or not 1 <= len(trusted_keys) <= 16
        ):
            raise ValueError("invalid client configuration")
        seen: set[str] = set()
        for entry in trusted_keys:
            if (
                not isinstance(entry, dict)
                or set(entry) != {"kid", "public_key"}
                or not lk._is_id(entry["kid"])
                or entry["kid"] in seen
            ):
                raise ValueError("invalid trusted key")
            seen.add(entry["kid"])
            lk._load_key(entry["public_key"])
        self.product = product
        self.trusted_keys = json.loads(json.dumps(trusted_keys))
        self.store = store
        self.transport = transport
        self.lease_max_seconds = lease_max_seconds
        self.identity = identity or (
            lambda: (str(uuid.uuid4()), secrets.token_urlsafe(32))
        )
        self.clock = clock

    # -- clock and verification ------------------------------------------------

    def _now(self, state: dict) -> int:
        current = int(self.clock())
        _time(current)
        if _time(state["last_seen_unix"]) - current > 120:
            raise LicenseError(Status.CLOCK_ROLLBACK)
        return current

    def _verified(self, state: dict, feature: str | None) -> dict:
        request = {
            "token": state["token"],
            "trusted_keys": self.trusted_keys,
            "product": self.product,
            "device_id": state["device_id"],
            "feature": feature,
            "last_seen_unix": state["last_seen_unix"],
            "lease_max_seconds": self.lease_max_seconds,
        }
        claims = lk.verify_at(request, self._now(state))
        if claims["license_id"] != state["license_id"]:
            raise LicenseError(Status.INVALID_TOKEN)
        return claims

    # -- persistence helpers ---------------------------------------------------

    def _load(self) -> dict:
        state = self.store.load()
        if state is None:
            return _empty(self.product, 0)
        return state

    def _commit(self, state: dict, data: dict) -> dict:
        license_id = data["license_id"]
        if not _is_id(license_id) or (
            state.get("license_id") is not None and state["license_id"] != license_id
        ):
            raise LicenseError(Status.INVALID_TOKEN)
        token = data["token"]
        if not isinstance(token, str) or len(token) > lk.MAX_TOKEN:
            raise LicenseError(Status.INVALID_TOKEN)
        current = self._now(state)
        next_state = {
            "version": 1,
            "product": self.product,
            "phase": "active",
            "last_seen_unix": max(_time(state["last_seen_unix"]), current),
            "device_id": state["device_id"],
            "device_secret": state["device_secret"],
            "license_id": license_id,
            "token": token,
        }
        claims = self._verified(next_state, None)
        if claims["expires_at"] != _time(data["expires_at"]) or claims[
            "issued_at"
        ] != _time(data["server_time"]):
            raise LicenseError(Status.INVALID_TOKEN)
        next_state["last_seen_unix"] = max(
            next_state["last_seen_unix"], claims["issued_at"]
        )
        self.store.save(next_state)
        self._verified(next_state, None)
        return next_state

    def _auth(self, state: dict) -> dict:
        return {
            "product": self.product,
            "license_id": state["license_id"],
            "device_id": state["device_id"],
            "device_secret": state["device_secret"],
        }

    # -- operations ------------------------------------------------------------

    def _dispatch(self, op: str, activation_code=None, feature=None) -> None:
        state = self._load()
        _validate_state(self.product, state)
        phase = state["phase"]
        current = self._now(state)

        if op == "check":
            if phase != "active":
                raise LicenseError(Status.INVALID_TOKEN)
            self._verified(state, feature)
            state["last_seen_unix"] = max(
                _time(state["last_seen_unix"]), current
            )
            self.store.save(state)
            self._verified(state, feature)
            return

        if op == "activate":
            if phase == "empty":
                if not _is_secret(activation_code):
                    raise LicenseError(Status.INVALID_INPUT)
                device_id, device_secret = self.identity()
                if not _is_id(device_id) or not _is_secret(device_secret):
                    raise LicenseError(Status.INVALID_INPUT)
                state = {
                    "version": 1,
                    "product": self.product,
                    "phase": "activating",
                    "last_seen_unix": max(
                        _time(state["last_seen_unix"]), current
                    ),
                    "device_id": device_id,
                    "device_secret": device_secret,
                    "activation_code": activation_code,
                }
                self.store.save(state)
            elif phase != "activating" or (
                activation_code is not None
                and activation_code != state.get("activation_code")
            ):
                raise LicenseError(Status.INVALID_INPUT)
            response = self.transport.post(
                "activate",
                {
                    "product": self.product,
                    "activation_code": state["activation_code"],
                    "device_id": state["device_id"],
                    "device_secret": state["device_secret"],
                },
            )
            if response.get("ok") is not True:
                raise LicenseError(Status.INTERNAL)
            self._commit(state, response["data"])
            return

        if op == "refresh":
            if phase not in ("active", "refreshing", "blocked"):
                raise LicenseError(Status.INVALID_TOKEN)
            previous = copy.deepcopy(state)
            state["phase"] = "refreshing"
            state["last_seen_unix"] = max(
                _time(state["last_seen_unix"]), current
            )
            self.store.save(state)
            response = self.transport.post("refresh", self._auth(state))
            if response.get("ok") is True:
                self._commit(state, response["data"])
                return
            if response.get("transient") is True and phase == "active":
                next_state = previous
                next_state["last_seen_unix"] = state["last_seen_unix"]
                self._verified(next_state, None)
                self.store.save(next_state)
                self._verified(next_state, None)
                return
            state["phase"] = "blocked"
            state.pop("token", None)
            self.store.save(state)
            raise LicenseError(Status.INVALID_TOKEN)

        if op == "deactivate":
            if phase == "empty":
                return
            if phase == "activating":
                raise LicenseError(Status.INVALID_INPUT)
            state["phase"] = "releasing"
            state.pop("token", None)
            self.store.save(state)
            response = self.transport.post("deactivate", self._auth(state))
            if (
                response.get("ok") is not True
                or response.get("data", {}).get("released") is not True
            ):
                raise LicenseError(Status.INTERNAL)
            self.store.save(
                _empty(
                    self.product,
                    max(_time(state["last_seen_unix"]), current),
                )
            )
            return

        raise LicenseError(Status.INVALID_INPUT)

    def execute(self, op: str, activation_code=None, feature=None) -> Status:
        try:
            self._dispatch(op, activation_code, feature)
            return Status.VALID
        except LicenseError as exc:
            return exc.status
        except Exception:  # noqa: BLE001 - deny by default
            return Status.INTERNAL

    def activate(self, code=None) -> Status:
        return self.execute("activate", activation_code=code)

    def refresh(self) -> Status:
        return self.execute("refresh")

    def check(self, feature=None) -> Status:
        return self.execute("check", feature=feature)

    def deactivate(self) -> Status:
        return self.execute("deactivate")
