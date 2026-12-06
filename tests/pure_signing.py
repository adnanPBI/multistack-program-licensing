"""Test-only issuer helpers; exclude from client runtime distributions."""
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import licensekit_pure as lk


def generate_keypair():
    private = Ed25519PrivateKey.generate()
    return private, lk._encode(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def mint_raw(private, kid, raw):
    payload = lk._encode(raw)
    signature = private.sign(lk.DOMAIN + (kid + "." + payload).encode("ascii"))
    return "LK1." + kid + "." + payload + "." + lk._encode(signature)


def issue(kid, private, claims):
    if not lk._is_id(kid):
        raise lk.LicenseError(lk.Status.INVALID_INPUT)
    lk._validate_claims(claims)
    return mint_raw(private, kid, json.dumps(claims, separators=(",", ":")).encode("utf-8"))
