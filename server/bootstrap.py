"""Create dedicated managed signing and admin credentials without overwriting files."""
import os,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption,PublicFormat
from .license_service import b64,secret

def write_new(path,value):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w',encoding='ascii') as f: f.write(value+'\n'); f.flush(); os.fsync(f.fileno())
if __name__=='__main__':
    if len(sys.argv)!=2: raise SystemExit('python -m server.bootstrap NEW_PRIVATE_DIRECTORY')
    d=Path(sys.argv[1]).absolute(); d.mkdir(mode=0o700,parents=False,exist_ok=False)
    sk=Ed25519PrivateKey.generate()
    write_new(d/'lease.secret',b64(sk.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())))
    write_new(d/'admin.secret',secret())
    print('Public verification key:',b64(sk.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)))
    print('Secret files created. Pin this key in managed SDK consumers; do not ship secrets.')
