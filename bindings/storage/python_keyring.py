"""Explicit OS keyring backend, no fallback to plaintext or an insecure keyring."""
import json
import sys
from pathlib import Path
from _namespace_lock import namespace_lock
class KeyringStore:
    def __init__(self,service,account,lock_path=None):
        self.lock_path = None if lock_path is None else Path(lock_path)
        if self.lock_path is not None and not self.lock_path.is_absolute():
            raise ValueError('absolute lock path required')
        if sys.platform=='win32':
            from keyring.backends.Windows import WinVaultKeyring as Backend
        elif sys.platform=='darwin':
            from keyring.backends.macOS import Keyring as Backend
        elif sys.platform.startswith('linux'):
            from keyring.backends.SecretService import Keyring as Backend
        else: raise RuntimeError('unsupported secure storage platform')
        self.backend=Backend(); self.service=service; self.account=account
        if self.backend.priority<=0: raise RuntimeError('OS secure storage unavailable')
    def operation_lock(self):
        if self.lock_path is None:
            raise ValueError('managed keyring requires a private shared lock_path')
        return namespace_lock(self.lock_path.resolve())
    def load(self):
        raw=self.backend.get_password(self.service,self.account)
        if raw is None:return None
        if not raw or len(raw.encode())>131072:raise ValueError('invalid stored record')
        return json.loads(raw)
    def save(self,record):
        raw=json.dumps(record,separators=(',',':'),allow_nan=False)
        if len(raw.encode())>131072:raise ValueError('record too large')
        self.backend.set_password(self.service,self.account,raw)
