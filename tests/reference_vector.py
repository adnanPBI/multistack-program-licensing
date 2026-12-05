"""Independent wire-format check with Python cryptography; not a production verifier."""
import base64, json, pathlib, unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
BASE=pathlib.Path(__file__).resolve().parent
REQ=json.loads((BASE/'fixture-request.json').read_text())

def dec(s): return base64.urlsafe_b64decode(s+'='*((-len(s))%4))
def verify_signature(token, pub):
    prefix,kid,payload,sig=token.split('.')
    assert prefix=='LK1'
    Ed25519PublicKey.from_public_bytes(dec(pub)).verify(dec(sig),b'LicenseKit/v1\0'+f'{kid}.{payload}'.encode())
    return json.loads(dec(payload))

class WireTests(unittest.TestCase):
    def test_vector(self):
        claims=verify_signature(REQ['token'],REQ['trusted_keys'][0]['public_key'])
        self.assertEqual(claims,json.loads((BASE/'fixture-claims.json').read_text()))
    def test_payload_tamper(self):
        p=REQ['token'].split('.'); p[2]='A'+p[2][1:]
        with self.assertRaises(InvalidSignature): verify_signature('.'.join(p),REQ['trusted_keys'][0]['public_key'])
    def test_key_id_tamper(self):
        p=REQ['token'].split('.'); p[1]='other'
        with self.assertRaises(InvalidSignature): verify_signature('.'.join(p),REQ['trusted_keys'][0]['public_key'])
    def test_wrong_public_key(self):
        wrong=base64.urlsafe_b64encode(bytes([1])*32).decode().rstrip('=')
        with self.assertRaises(InvalidSignature): verify_signature(REQ['token'],wrong)
    def test_signature_tamper(self):
        p=REQ['token'].split('.'); p[3]=('A' if p[3][0]!='A' else 'B')+p[3][1:]
        with self.assertRaises(InvalidSignature): verify_signature('.'.join(p),REQ['trusted_keys'][0]['public_key'])
if __name__=='__main__': unittest.main(verbosity=2)
