"""Load only the app-bundled library from a trusted absolute path."""
import ctypes
import json
from pathlib import Path
from enum import IntEnum

class Status(IntEnum):
    VALID=0; INVALID_INPUT=1; INVALID_TOKEN=2; UNKNOWN_KEY=3; INVALID_SIGNATURE=4
    WRONG_PRODUCT=5; WRONG_DEVICE=6; NOT_YET_VALID=7; EXPIRED=8; FEATURE_DENIED=9
    CLOCK_INVALID=10; CLOCK_ROLLBACK=11; UNSUPPORTED_SCHEMA=12; INTERNAL=99

class LicenseKit:
    def __init__(self, library):
        path = Path(library)
        if not path.is_absolute():
            raise ValueError('Use a trusted absolute library path')
        self.lib = ctypes.CDLL(str(path))
        self.lib.lk_abi_version.argtypes = []
        self.lib.lk_abi_version.restype = ctypes.c_uint32
        if self.lib.lk_abi_version() != 1:
            raise RuntimeError('LicenseKit ABI mismatch')
        self.lib.lk_verify_json.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self.lib.lk_verify_json.restype = ctypes.c_int32

    def check(self, token, trusted_keys, product, device_id=None, feature=None, last_seen_unix=None, lease_max_seconds=None):
        try:
            request = json.dumps(dict(token=token, trusted_keys=trusted_keys, product=product,
                device_id=device_id, feature=feature, last_seen_unix=last_seen_unix, lease_max_seconds=lease_max_seconds),
                separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')
        except (ValueError, TypeError, RecursionError):
            return Status.INVALID_INPUT
        if len(request) > 131072: return Status.INVALID_INPUT
        buf = ctypes.create_string_buffer(request)
        result = self.lib.lk_verify_json(buf, len(request))
        try: return Status(result)
        except ValueError: return Status.INTERNAL
