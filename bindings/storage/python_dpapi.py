"""Windows current-user DPAPI store, one exclusive owner per private path."""
import ctypes, ctypes.wintypes as w, hashlib, json, os, pathlib, tempfile
from _namespace_lock import namespace_lock
class Blob(ctypes.Structure):
    _fields_=[('cbData',w.DWORD),('pbData',ctypes.POINTER(ctypes.c_ubyte))]
class DpapiStore:
    def __init__(self,path,namespace):
        self.path=pathlib.Path(path)
        if not self.path.is_absolute(): raise ValueError('absolute private path required')
        self.path=self.path.resolve()
        if os.name!='nt' or not self.path.is_absolute() or not self.path.parent.is_dir(): raise ValueError('Windows private absolute directory required')
        self.entropy=hashlib.sha256(('LicenseKit/v2/'+namespace).encode()).digest()
        self.crypt=ctypes.WinDLL('crypt32',use_last_error=True); self.kernel=ctypes.WinDLL('kernel32',use_last_error=True)
        for name in ('CryptProtectData','CryptUnprotectData'):
            fn=getattr(self.crypt,name);fn.argtypes=[ctypes.POINTER(Blob),ctypes.c_void_p,ctypes.POINTER(Blob),ctypes.c_void_p,ctypes.c_void_p,w.DWORD,ctypes.POINTER(Blob)];fn.restype=w.BOOL
        self.kernel.LocalFree.argtypes=[ctypes.c_void_p]; self.kernel.LocalFree.restype=ctypes.c_void_p
    def operation_lock(self):
        return namespace_lock(self.path.with_name(self.path.name + '.lock'))
    def _crypt(self,data,protect):
        def blob(b):
            a=(ctypes.c_ubyte*len(b)).from_buffer_copy(b);return Blob(len(b),a),a
        inp,keep=blob(data);ent,keep_ent=blob(self.entropy);out=Blob();fn=self.crypt.CryptProtectData if protect else self.crypt.CryptUnprotectData
        if not fn(ctypes.byref(inp),None,ctypes.byref(ent),None,None,1,ctypes.byref(out)):raise ctypes.WinError(ctypes.get_last_error())
        try:return ctypes.string_at(out.pbData,out.cbData)
        finally:self.kernel.LocalFree(out.pbData)
    def load(self):
        try:
            with self.path.open('rb') as f: raw=f.read(262145)
        except FileNotFoundError:return None
        if not 0<len(raw)<=262144:raise ValueError('invalid ciphertext')
        plain=self._crypt(raw,False)
        if not 0<len(plain)<=131072:raise ValueError('invalid plaintext size')
        return json.loads(plain)
    def save(self,record):
        raw=json.dumps(record,separators=(',',':'),allow_nan=False).encode()
        if not 0<len(raw)<=131072:raise ValueError('invalid record size')
        enc=self._crypt(raw,True);tmp=None
        try:
            with tempfile.NamedTemporaryFile(dir=self.path.parent,delete=False) as f:
                tmp=f.name;f.write(enc);f.flush();os.fsync(f.fileno())
            os.replace(tmp,self.path);tmp=None
        finally:
            if tmp is not None:os.unlink(tmp)
