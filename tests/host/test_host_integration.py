"""Offline-only host integration tests.

Run from the repository root:  python tests/host/test_host_integration.py
The Python engine tests always run; Rust parity runs only when a built
library is found under target/release or named by LK_TEST_LIBRARY.
"""

import contextlib
import io
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bindings" / "python"))
sys.path.insert(0, str(ROOT / "examples" / "host-python"))
sys.path.insert(0, str(ROOT / "tests"))

import licensekit_pure as lk  # noqa: E402
import app  # noqa: E402
import licensing  # noqa: E402
import pure_signing  # noqa: E402
from licensing import LicenseConfig, Status  # noqa: E402

NOW = 1_800_000_000


def mint(private, kid, *, product="com.example.app", features=("export",),
         device="dev-1", issued=None, not_before=None, expires=None):
    now = int(time.time())
    claims = dict(
        schema=1,
        license_id="host-test",
        product=product,
        tier="pro",
        features=list(features),
        issued_at=now - 10 if issued is None else issued,
        not_before=now - 10 if not_before is None else not_before,
        expires_at=now + 300 if expires is None else expires,
        device_id=device,
    )
    return pure_signing.issue(kid, private, claims)


def find_native_library():
    override = os.environ.get("LK_TEST_LIBRARY")
    if override:
        return override
    for name in ("licensekit.dll", "liblicensekit.so", "liblicensekit.dylib"):
        candidate = ROOT / "target" / "release" / name
        if candidate.is_file():
            return str(candidate)
    return None


NATIVE_LIBRARY = find_native_library()


class EngineSelectionTests(unittest.TestCase):
    def test_rust_engine_requires_library(self):
        with self.assertRaises(ValueError):
            licensing.build_verifier(LicenseConfig("p", [], "rust", None))

    def test_python_engine_builds(self):
        verifier = licensing.build_verifier(LicenseConfig("p", [], "python", None))
        self.assertEqual(verifier.abi_version, 1)

    def test_python_engine_rejects_library(self):
        with self.assertRaises(ValueError):
            licensing.build_verifier(LicenseConfig("p", [], "python", "x.dll"))

    def test_unknown_engine_rejected(self):
        with self.assertRaises(ValueError):
            licensing.build_verifier(LicenseConfig("p", [], "go", None))

    def test_bad_rust_library_does_not_fall_back(self):
        with self.assertRaises(OSError):
            licensing.build_verifier(
                LicenseConfig("p", [], "rust", str(ROOT / "missing-library.dll"))
            )


class CliTests(unittest.TestCase):
    def setUp(self):
        self.private, self.public = pure_signing.generate_keypair()
        self.kid = "k1"
        self.config = LicenseConfig(
            "com.example.app",
            [{"kid": self.kid, "public_key": self.public}],
            "python",
            None,
        )
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)

    def write(self, token):
        path = self.dir / "license.lk"
        path.write_text(token, encoding="ascii")
        return str(path)

    def run_cli(self, *args, config=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = app.main(["verify", *args], config=config or self.config)
        return code, out.getvalue().strip()

    def test_valid_license_allows_action(self):
        token = mint(self.private, self.kid)
        code, out = self.run_cli(
            "--license", self.write(token), "--device", "dev-1", "--feature", "export"
        )
        self.assertEqual((code, out), (0, "VALID"))

    def test_feature_denied(self):
        token = mint(self.private, self.kid)
        code, out = self.run_cli(
            "--license", self.write(token), "--device", "dev-1", "--feature", "premium"
        )
        self.assertEqual((code, out), (1, "FEATURE_DENIED"))

    def test_wrong_product(self):
        token = mint(self.private, self.kid)
        other = LicenseConfig("com.other", self.config.trusted_keys, "python", None)
        code, out = self.run_cli("--license", self.write(token), config=other)
        self.assertEqual((code, out), (1, "WRONG_PRODUCT"))

    def test_device_mismatch(self):
        token = mint(self.private, self.kid, device="dev-1")
        code, out = self.run_cli("--license", self.write(token), "--device", "dev-2")
        self.assertEqual((code, out), (1, "WRONG_DEVICE"))

    def test_tampered_token_rejected(self):
        token = mint(self.private, self.kid)
        parts = token.split(".")
        parts[2] = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
        code, out = self.run_cli(
            "--license", self.write(".".join(parts)), "--device", "dev-1"
        )
        self.assertEqual((code, out), (1, "INVALID_SIGNATURE"))

    def test_missing_file_is_input_error(self):
        code, _ = self.run_cli("--license", str(self.dir / "absent.lk"))
        self.assertEqual(code, 2)

    def test_untrusted_key_id(self):
        token = mint(self.private, "other-kid")
        code, out = self.run_cli("--license", self.write(token), "--device", "dev-1")
        self.assertEqual((code, out), (1, "UNKNOWN_KEY"))


class BoundaryTests(unittest.TestCase):
    def test_fixture_request_boundaries(self):
        request = json.loads((ROOT / "tests" / "fixture-request.json").read_text())
        self.assertEqual(lk.status_for(request, NOW - 1), Status.NOT_YET_VALID)
        self.assertEqual(lk.status_for(request, NOW), Status.VALID)
        self.assertEqual(lk.status_for(request, NOW + 59), Status.VALID)
        self.assertEqual(lk.status_for(request, NOW + 60), Status.EXPIRED)

    def test_clock_rollback(self):
        request = json.loads((ROOT / "tests" / "fixture-request.json").read_text())
        request["last_seen_unix"] = NOW + 121
        self.assertEqual(lk.status_for(request, NOW), Status.CLOCK_ROLLBACK)


@unittest.skipUnless(NATIVE_LIBRARY, "built native library not available")
class RustParityTests(unittest.TestCase):
    def test_same_token_accepted_by_rust_engine(self):
        private, public = pure_signing.generate_keypair()
        kid = "k1"
        token = mint(private, kid)
        config = LicenseConfig(
            "com.example.app",
            [{"kid": kid, "public_key": public}],
            "rust",
            NATIVE_LIBRARY,
        )
        status = licensing.check(config, token, device_id="dev-1", feature="export")
        self.assertEqual(status, Status.VALID)


if __name__ == "__main__":
    unittest.main(verbosity=2)
