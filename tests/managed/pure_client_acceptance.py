"""End-to-end: pure-Python client -> real server/ service -> pure verifier.

Run from the repository root:  python tests/managed/pure_client_acceptance.py
"""

import io
import json
import pathlib
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bindings" / "python"))

import licensekit_pure as lk  # noqa: E402
from managed_pure import ManagedLicense, MemoryStore  # noqa: E402
from server.license_service import Service, secret  # noqa: E402


class WsgiTransport:
    """Drive the WSGI service in-process; same dict contract as HttpTransport."""

    def __init__(self, service):
        self.service = service

    def post(self, route, body):
        raw = json.dumps(body).encode()
        environ = {
            "PATH_INFO": "/v1/" + route,
            "REQUEST_METHOD": "POST",
            "CONTENT_TYPE": "application/json",
            "CONTENT_LENGTH": str(len(raw)),
            "wsgi.input": io.BytesIO(raw),
        }
        status = []
        data = b"".join(
            self.service(environ, lambda line, _headers: status.append(int(line.split()[0])))
        )
        code = status[0]
        if code == 200:
            return {"ok": True, "data": json.loads(data)}
        return {"ok": False, "transient": code >= 500 or code in (408, 429)}


class PureManagedAcceptance(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = 1_800_000_000
        self.key = Ed25519PrivateKey.generate()
        self.admin = secret()
        self.db = pathlib.Path(self.tmp.name) / "lk.db"
        self.service = Service(
            self.db, self.key, "managed-v1", self.admin, 3600, lambda: self.now
        )
        self.spec = dict(
            product="com.example",
            tier="pro",
            features=["export", "automation"],
            seat_limit=2,
            expires_at=None,
        )
        self.created = self.service.create(self.spec)
        self.kit = self.client()
        self.kit2 = self.client()

    def client(self, product="com.example"):
        return ManagedLicense(
            product=product,
            trusted_keys=[self.service.public()],
            store=MemoryStore(),
            transport=WsgiTransport(self.service),
            lease_max_seconds=3600,
            clock=lambda: self.now,
        )

    def test_happy_lifecycle(self):
        code = self.created["activation_code"]
        self.assertEqual(self.kit.activate(code), lk.Status.VALID)
        state = self.kit.store.load()
        self.assertEqual(state["phase"], "active")
        self.assertTrue(state["token"].startswith("LK1."))
        self.assertEqual(self.kit.check("export"), lk.Status.VALID)
        self.now += 30
        self.assertEqual(self.kit.refresh(), lk.Status.VALID)
        self.assertEqual(self.kit.check("automation"), lk.Status.VALID)
        self.assertEqual(self.kit.deactivate(), lk.Status.VALID)
        self.assertEqual(self.kit.store.load()["phase"], "empty")
        self.assertEqual(self.kit.check(), lk.Status.INVALID_TOKEN)

    def test_lease_verifies_offline(self):
        self.assertEqual(self.kit.activate(self.created["activation_code"]), lk.Status.VALID)
        token = self.kit.store.load()["token"]
        claims = lk.verify_at(
            {
                "token": token,
                "trusted_keys": [self.service.public()],
                "product": "com.example",
                "device_id": self.kit.store.load()["device_id"],
                "feature": "export",
                "last_seen_unix": self.kit.store.load()["last_seen_unix"],
                "lease_max_seconds": 3600,
            },
            self.now,
        )
        self.assertEqual(claims["license_id"], self.created["license_id"])
        self.assertEqual(claims["product"], "com.example")

    def test_feature_denial(self):
        self.assertEqual(self.kit.activate(self.created["activation_code"]), lk.Status.VALID)
        self.assertEqual(self.kit.check("premium"), lk.Status.FEATURE_DENIED)
        self.assertEqual(self.kit.check("export"), lk.Status.VALID)

    def test_wrong_product_activation_denied(self):
        other = self.client(product="com.other")
        self.assertEqual(
            other.activate(self.created["activation_code"]), lk.Status.INTERNAL
        )

    def test_seat_limit_denied(self):
        self.assertEqual(self.kit.activate(self.created["activation_code"]), lk.Status.VALID)
        self.assertEqual(self.kit2.activate(self.created["activation_code"]), lk.Status.VALID)
        third = self.client()
        self.assertEqual(third.activate(self.created["activation_code"]), lk.Status.INTERNAL)

    def test_revocation_blocks_refresh(self):
        self.assertEqual(self.kit.activate(self.created["activation_code"]), lk.Status.VALID)
        self.now += 60
        self.service.revoke({"license_id": self.created["license_id"]})
        self.assertEqual(self.kit.refresh(), lk.Status.INVALID_TOKEN)
        self.assertEqual(self.kit.store.load()["phase"], "blocked")

    def test_clock_rollback_detected(self):
        self.assertEqual(self.kit.activate(self.created["activation_code"]), lk.Status.VALID)
        self.now -= 200
        self.assertEqual(self.kit.check("export"), lk.Status.CLOCK_ROLLBACK)


if __name__ == "__main__":
    unittest.main(verbosity=2)
