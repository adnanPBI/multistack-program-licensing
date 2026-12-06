"""Parity tests for the pure-Python LK1 verifier (no native build needed).

Run from the repository root:  python tests/pure_python_verify.py
"""

import json
import pathlib
import sys
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bindings" / "python"))
sys.path.insert(0, str(ROOT / "tests"))

import licensekit_pure as lk  # noqa: E402
from licensekit_pure import Status  # noqa: E402
import reference_vector  # noqa: E402
from pure_signing import generate_keypair, issue

BASE = ROOT / "tests"
REQ = json.loads((BASE / "fixture-request.json").read_text())
CLAIMS = json.loads((BASE / "fixture-claims.json").read_text())
NOW = 1_800_000_000


def clone(value):
    return json.loads(json.dumps(value))


def request(**overrides):
    req = clone(REQ)
    req.update(overrides)
    return req


def mint(signing_key, kid, claims):
    """Sign arbitrary claims, bypassing issuer-side validation for bad-input tests."""
    payload = lk._encode(json.dumps(claims, separators=(",", ":")).encode())
    signature = signing_key.sign(lk.DOMAIN + f"{kid}.{payload}".encode())
    return f"LK1.{kid}.{payload}.{lk._encode(signature)}"


class FixtureTests(unittest.TestCase):
    def test_signed_fixture_is_valid(self):
        self.assertEqual(lk.status_for(REQ, NOW), Status.VALID)
        self.assertEqual(lk.verify_at(REQ, NOW), CLAIMS)

    def test_time_boundaries(self):
        self.assertEqual(lk.status_for(REQ, NOW - 1), Status.NOT_YET_VALID)
        self.assertEqual(lk.status_for(REQ, NOW + 59), Status.VALID)
        self.assertEqual(lk.status_for(REQ, NOW + 60), Status.EXPIRED)

    def test_scope_mismatches(self):
        self.assertEqual(
            lk.status_for(request(product="other"), NOW), Status.WRONG_PRODUCT
        )
        self.assertEqual(
            lk.status_for(request(device_id=None), NOW), Status.WRONG_DEVICE
        )
        self.assertEqual(
            lk.status_for(request(feature="missing"), NOW), Status.FEATURE_DENIED
        )

    def test_tampering(self):
        parts = REQ["token"].split(".")
        parts[2] = "A" + parts[2][1:]
        self.assertEqual(
            lk.status_for(request(token=".".join(parts)), NOW),
            Status.INVALID_SIGNATURE,
        )
        parts = REQ["token"].split(".")
        parts[3] = ("A" if parts[3][0] != "A" else "B") + parts[3][1:]
        self.assertEqual(
            lk.status_for(request(token=".".join(parts)), NOW),
            Status.INVALID_SIGNATURE,
        )

    def test_unknown_and_duplicate_keys(self):
        self.assertEqual(
            lk.status_for(request(trusted_keys=[dict(kid="other",
                public_key=REQ["trusted_keys"][0]["public_key"])]), NOW),
            Status.UNKNOWN_KEY,
        )
        duplicated = [REQ["trusted_keys"][0], REQ["trusted_keys"][0]]
        self.assertEqual(
            lk.status_for(request(trusted_keys=duplicated), NOW),
            Status.INVALID_INPUT,
        )
        self.assertEqual(
            lk.status_for(request(trusted_keys=[]), NOW), Status.INVALID_INPUT
        )

    def test_clock_rules(self):
        self.assertEqual(
            lk.status_for(request(last_seen_unix=NOW + 121), NOW),
            Status.CLOCK_ROLLBACK,
        )
        self.assertEqual(
            lk.status_for(request(last_seen_unix=NOW + 60), NOW), Status.EXPIRED
        )
        self.assertEqual(lk.status_for(REQ, -1), Status.CLOCK_INVALID)

    def test_lease_policy(self):
        self.assertEqual(lk.status_for(request(lease_max_seconds=60), NOW),
                         Status.VALID)
        self.assertEqual(
            lk.status_for(request(lease_max_seconds=59), NOW),
            Status.INVALID_TOKEN,
        )
        self.assertEqual(
            lk.status_for(request(lease_max_seconds=0), NOW),
            Status.INVALID_INPUT,
        )

    def test_malformed_input(self):
        self.assertEqual(lk.status_for(request(token="garbage"), NOW),
                         Status.INVALID_TOKEN)
        self.assertEqual(lk.status_for(request(token="a.b.c.d.e"), NOW),
                         Status.INVALID_TOKEN)
        self.assertEqual(lk.status_for({"token": REQ["token"]}, NOW),
                         Status.INVALID_INPUT)
        self.assertEqual(
            lk.status_for(request(unexpected_field=1), NOW), Status.INVALID_INPUT
        )

    def test_verify_json_entry_points(self):
        body = json.dumps(REQ).encode()
        self.assertEqual(lk.verify_json_at(body, NOW), Status.VALID)
        self.assertEqual(lk.verify_json_at(b"{}", NOW), Status.INVALID_INPUT)
        self.assertEqual(lk.verify_json_at(b"not json", NOW), Status.INVALID_INPUT)
        self.assertEqual(lk.verify_json_at(b"", NOW), Status.INVALID_INPUT)


class ClaimsValidationTests(unittest.TestCase):
    def setUp(self):
        self.private, self.public = generate_keypair()
        self.kid = "test-1"
        self.keys = [dict(kid=self.kid, public_key=self.public)]

    def check(self, claims):
        token = mint(self.private, self.kid, claims)
        return lk.status_for(
            dict(token=token, trusted_keys=self.keys, product=claims["product"],
                 device_id=claims["device_id"]),
            NOW,
        )

    def test_missing_nullable_field_rejected(self):
        claims = clone(CLAIMS)
        del claims["expires_at"]
        self.assertEqual(self.check(claims), Status.INVALID_TOKEN)

    def test_explicit_null_perpetual(self):
        claims = clone(CLAIMS)
        claims["expires_at"] = None
        self.assertEqual(self.check(claims), Status.VALID)

    def test_unknown_claim_field_rejected(self):
        claims = clone(CLAIMS)
        claims["extra"] = 1
        self.assertEqual(self.check(claims), Status.INVALID_TOKEN)

    def test_bad_schema(self):
        claims = clone(CLAIMS)
        claims["schema"] = 2
        self.assertEqual(self.check(claims), Status.UNSUPPORTED_SCHEMA)

    def test_issued_after_not_before(self):
        claims = clone(CLAIMS)
        claims["issued_at"] = claims["not_before"] + 1
        self.assertEqual(self.check(claims), Status.INVALID_TOKEN)


class IssuerRoundTripTests(unittest.TestCase):
    def test_python_issue_verifies_and_matches_reference(self):
        private, public = generate_keypair()
        claims = dict(
            schema=1,
            license_id="roundtrip",
            product="com.example.app",
            tier="pro",
            features=["export", "automation"],
            issued_at=NOW,
            not_before=NOW,
            expires_at=NOW + 3600,
            device_id="device-9",
        )
        token = issue("kid-1", private, claims)
        req = dict(
            token=token,
            trusted_keys=[dict(kid="kid-1", public_key=public)],
            product=claims["product"],
            device_id=claims["device_id"],
            feature="export",
        )
        self.assertEqual(lk.status_for(req, NOW), Status.VALID)
        self.assertEqual(
            reference_vector.verify_signature(token, public), claims
        )

    def test_issue_rejects_invalid_kid(self):
        private, _ = generate_keypair()
        claims = clone(CLAIMS)
        with self.assertRaises(lk.LicenseError):
            issue("bad.kid", private, claims)


class DropInTests(unittest.TestCase):
    def test_ctypes_compatible_check(self):
        private, public = generate_keypair()
        now = int(time.time())
        claims = dict(
            schema=1,
            license_id="dropin",
            product="com.example.app",
            tier="pro",
            features=["export"],
            issued_at=now - 10,
            not_before=now - 10,
            expires_at=now + 300,
            device_id="dev-1",
        )
        token = issue("kid-1", private, claims)
        keys = [dict(kid="kid-1", public_key=public)]
        kit = lk.LicenseKit()
        with self.assertRaises(ValueError):
            lk.LicenseKit("ignored/path.dll")
        self.assertEqual(kit.abi_version, lk.ABI_VERSION)
        self.assertEqual(
            kit.check(token, keys, "com.example.app", "dev-1", "export"),
            Status.VALID,
        )
        self.assertEqual(
            kit.check(token, keys, "wrong"), Status.WRONG_PRODUCT
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
