"""Differential LK1 tests against the actual compiled Rust FFI (no mock)."""
import ctypes
import json
import os
import pathlib
import random
import sys
import time
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bindings/python"), str(ROOT / "tests")]
import licensekit_pure as lk
from licensekit_hybrid import offline, Status
from pure_signing import generate_keypair, mint_raw
from nacl.bindings import crypto_core_ed25519_add

LIB = ROOT / "target/release" / ("licensekit.dll" if os.name == "nt" else
    "liblicensekit.dylib" if sys.platform == "darwin" else "liblicensekit.so")


class Conformance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = offline(library=LIB)
        cls.pure = offline(engine="python")
        cls.key, cls.public = generate_keypair()
        cls.now = int(time.time())
        cls.claims = dict(schema=1, license_id="hybrid", product="com.example",
            tier="pro", features=["export"], issued_at=cls.now-10,
            not_before=cls.now-10, expires_at=cls.now+1800, device_id="device")
        cls.keys = [{"kid":"conformance", "public_key":cls.public}]
        cls.request = dict(token=cls.mint(cls.claims), trusted_keys=cls.keys,
            product="com.example", device_id="device", feature="export",
            lease_max_seconds=3600)

    @classmethod
    def mint(cls, claims):
        return mint_raw(cls.key, "conformance", json.dumps(claims, separators=(",", ":")).encode())

    def compare(self, data, expected=None):
        raw = data if isinstance(data, bytes) else json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        buf = ctypes.create_string_buffer(raw)
        native = Status(self.native.lib.lk_verify_json(buf, len(raw)))
        fallback = lk.verify_json(raw)
        self.assertEqual(native, fallback)
        if expected is not None:
            self.assertEqual(native, expected)

    def test_scope_time_and_lease(self):
        for name, changes, want in [
            ("valid", {}, Status.VALID),
            ("product", {"product":"other"}, Status.WRONG_PRODUCT),
            ("device", {"device_id":"other"}, Status.WRONG_DEVICE),
            ("missing device", {"device_id":None}, Status.WRONG_DEVICE),
            ("feature", {"feature":"other"}, Status.FEATURE_DENIED),
            ("expired", {"token":self.mint(self.claims | {"issued_at":self.now-100,"not_before":self.now-100,"expires_at":self.now-20})}, Status.EXPIRED),
            ("future", {"token":self.mint(self.claims | {"issued_at":self.now+300,"not_before":self.now+300})}, Status.NOT_YET_VALID),
            ("rollback", {"last_seen_unix":self.now+600}, Status.CLOCK_ROLLBACK),
            ("clock", {"last_seen_unix":-1}, Status.CLOCK_INVALID),
            ("lease", {"lease_max_seconds":59}, Status.INVALID_TOKEN),
            ("lease zero", {"lease_max_seconds":0}, Status.INVALID_INPUT),
            ("unknown key", {"trusted_keys":[{"kid":"other","public_key":self.public}]}, Status.UNKNOWN_KEY),
            ("perpetual managed", {"token":self.mint(self.claims | {"expires_at":None})}, Status.INVALID_TOKEN),
            ("perpetual offline", {"token":self.mint(self.claims | {"expires_at":None}),"lease_max_seconds":None}, Status.VALID),
        ]:
            with self.subTest(case=name):
                self.compare(self.request | changes, want)

    def test_json_strict_and_numeric(self):
        original = json.dumps(self.request, separators=(",", ":"))
        claims = json.dumps(self.claims, separators=(",", ":"))
        for label, raw, want in [
            ("duplicate request", ('{"product":"other",'+original[1:]).encode(), Status.INVALID_INPUT),
            ("duplicate key object", original.replace('"kid":"conformance"', '"kid":"x","kid":"conformance"').encode(), Status.INVALID_INPUT),
            ("utf16 request", original.encode("utf-16"), Status.INVALID_INPUT),
            ("malformed utf8", b"\xff", Status.INVALID_INPUT),
            ("oversize request", b" "*131073, Status.INVALID_INPUT),
            ("NaN", b'{"token":NaN}', Status.INVALID_INPUT),
            ("nonobject", b"[]", Status.INVALID_INPUT),
        ]:
            with self.subTest(case=label):
                self.compare(raw, want)
        for label, data in [
            ("duplicate claims", ('{"schema":1,'+claims[1:]).encode()),
            ("utf16 claims", claims.encode("utf-16")),
            ("lone surrogate", claims.replace('"pro"', '"\\ud800"').encode()),
            ("wrong root", b"[]"),
            ("missing expiry", json.dumps({k:v for k,v in self.claims.items() if k!="expires_at"}).encode()),
        ]:
            with self.subTest(case=label):
                self.compare(self.request | {"token":mint_raw(self.key,"conformance",data)}, Status.INVALID_TOKEN)
        for name, value, want in [
            ("schema", 2, Status.UNSUPPORTED_SCHEMA), ("schema", -1, Status.INVALID_TOKEN),
            ("schema", 2**32, Status.INVALID_TOKEN), ("schema", True, Status.INVALID_TOKEN),
            ("schema", 1.0, Status.INVALID_TOKEN), ("issued_at", 2**63, Status.INVALID_TOKEN),
            ("issued_at", True, Status.INVALID_TOKEN), ("features", ["export","export"], Status.INVALID_TOKEN),
            ("product", "é"*128, Status.INVALID_TOKEN),
        ]:
            with self.subTest(field=name,value=value):
                self.compare(self.request | {"token":self.mint(self.claims | {name:value})}, want)
        for field, value in [("token",None),("token",123),("last_seen_unix",True),
                             ("last_seen_unix",2**63),("lease_max_seconds",1.0),
                             ("feature",123),("trusted_keys",[["conformance",self.public]])]:
            with self.subTest(field=field,value=value):
                self.compare(self.request | {field:value}, Status.INVALID_INPUT)
        self.compare(self.request | {"token":"é"*33000}, Status.INVALID_TOKEN)
        self.compare(json.dumps(self.request | {"token":"é"*33000}).encode(), Status.INVALID_INPUT)

    def test_strict_curve_and_signature(self):
        raw_key = lk._decode(self.public)
        # Canonical small-order, noncanonical and mixed-order point fixtures.
        torsion = (2**255-20).to_bytes(32,"little")
        points = [bytes(32), bytes([1])+bytes(31), torsion,
                  (2**255-19).to_bytes(32,"little"),
                  bytes([1])+bytes(30)+bytes([128]),
                  crypto_core_ed25519_add(raw_key,torsion)]
        for i, raw in enumerate(points):
            with self.subTest(key=i):
                self.compare(self.request | {"trusted_keys":[{"kid":"conformance","public_key":lk._encode(raw)}]}, Status.INVALID_INPUT)
        prefix, kid, payload, sig = self.request["token"].split(".")
        sig = lk._decode(sig)
        order = (2**252 + 27742317777372353535851937790883648493).to_bytes(32,"little")
        for i, raw in enumerate(points + [sig[:32]]):
            with self.subTest(signature_point=i):
                bad = raw+sig[32:] if i<len(points) else raw+order
                token = ".".join([prefix,kid,payload,lk._encode(bad)])
                self.compare(self.request | {"token":token}, Status.INVALID_SIGNATURE)
        # Deterministic mutations are denial cases; no valid-signature oracle is faked.
        rng = random.Random(20261206)
        for i in range(40):
            mutated = bytearray(sig)
            mutated[rng.randrange(64)] ^= 1 << rng.randrange(8)
            token = ".".join([prefix,kid,payload,lk._encode(bytes(mutated))])
            with self.subTest(mutation=i):
                self.compare(self.request | {"token":token}, Status.INVALID_SIGNATURE)

    def test_generated_signatures_and_rotation(self):
        for i in range(12):
            private, public = generate_keypair()
            claims = self.claims | {"license_id":"generated-"+str(i)}
            tok = mint_raw(private,"rotation",json.dumps(claims).encode())
            keys = self.keys + [{"kid":"rotation","public_key":public}]
            with self.subTest(key=i):
                self.compare(self.request | {"token":tok,"trusted_keys":keys}, Status.VALID)

    def test_explicit_selection_no_fallback(self):
        with patch("licensekit_hybrid.NativeLicenseKit", side_effect=OSError("missing native")), \
             patch("licensekit_pure.LicenseKit") as fallback:
            with self.assertRaises(OSError):
                offline(library=LIB)
            fallback.assert_not_called()
        with patch("licensekit_pure.LicenseKit") as fallback:
            self.assertEqual(self.native.check("garbage",self.keys,"com.example"), Status.INVALID_TOKEN)
            fallback.assert_not_called()
        with self.assertRaises(ValueError):
            offline(engine="python", library=LIB)
        with self.assertRaises(ValueError):
            offline(engine="auto")
        self.assertFalse(hasattr(lk, "issue"))
        self.assertFalse(hasattr(lk, "generate_keypair"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
