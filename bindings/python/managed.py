"""Native managed lifecycle: Rust owns decisions, host supplies confidential effects."""
import ctypes, json, secrets, threading, uuid, urllib.request, urllib.error, urllib.parse
from contextlib import nullcontext

def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out: raise ValueError("duplicate JSON field")
        out[key] = value
    return out

def _constant(_): raise ValueError("non-JSON constant")
from licensekit import LicenseKit, Status
LIMIT=262144
EXCHANGE=ctypes.CFUNCTYPE(ctypes.c_size_t,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
class HttpTransport:
    def __init__(self,base,allow_loopback_http=False,timeout=10):
        p=urllib.parse.urlsplit(base)
        if p.username or p.password or p.query or p.fragment or not p.hostname or not (p.scheme=='https' or (allow_loopback_http and p.scheme=='http' and p.hostname in ('localhost','127.0.0.1','::1'))): raise ValueError('HTTPS required')
        self.base=base.rstrip('/');self.timeout=timeout;self.opener=urllib.request.build_opener(NoRedirect())
    def post(self,route,body):
        if route not in ('activate','refresh','deactivate'): raise ValueError('invalid route')
        req=urllib.request.Request(self.base+'/v1/'+route,data=json.dumps(body).encode(),headers={'Content-Type':'application/json'},method='POST')
        try:
            with self.opener.open(req,timeout=self.timeout) as response:
                raw=response.read(LIMIT+1)
                if len(raw)>LIMIT: return {'ok':False}
                return {'ok':True,'data':json.loads(raw.decode('utf-8'),object_pairs_hook=_pairs,parse_constant=_constant)}
        except urllib.error.HTTPError as e: return {'ok':False,'transient':e.code in (408,429) or e.code>=500}
        except (urllib.error.URLError,TimeoutError,OSError): return {'ok':False,'transient':True}
        except (ValueError,UnicodeError,RecursionError): return {'ok':False}
class ManagedLicense:
    """One instance/one exclusive namespace owner. Store.load/save deal in JSON values."""
    def __init__(self,library,product,trusted_keys,store,transport,lease_max_seconds=3600):
        self.kit=LicenseKit(library);self.lib=self.kit.lib
        self.lib.lk_managed_version.argtypes=[];self.lib.lk_managed_version.restype=ctypes.c_uint32
        if self.lib.lk_managed_version()!=1: raise RuntimeError('managed ABI mismatch')
        self.lib.lk_managed_execute.argtypes=[ctypes.c_void_p,ctypes.c_size_t,EXCHANGE,ctypes.c_void_p];self.lib.lk_managed_execute.restype=ctypes.c_int32
        self.policy={'product':product,'trusted_keys':json.loads(json.dumps(trusted_keys)),'lease_max_seconds':lease_max_seconds}
        self.store=store;self.transport=transport;self.lock=threading.Lock()
    def _exchange(self,effect):
        kind=effect['kind']
        if kind=='load': return {'ok':True,'state':self.store.load()}
        if kind=='save': self.store.save(effect['state']);return {'ok':True}
        if kind=='identity': return {'ok':True,'device_id':str(uuid.uuid4()),'device_secret':secrets.token_urlsafe(32)}
        if kind=='post': return self.transport.post(effect['route'],effect['body'])
        return {'ok':False}
    def execute(self,op,activation_code=None,feature=None):
        try:
            guard = getattr(self.store, "operation_lock", nullcontext)
            with self.lock, guard():
                return self._execute_locked(op, activation_code, feature)
        except Exception:
            return Status.INTERNAL
    def _execute_locked(self,op,activation_code,feature):
        @EXCHANGE
        def cb(_ctx,src,n,dst,cap):
            try:
                if n>LIMIT:return 0
                out=json.dumps(self._exchange(json.loads(ctypes.string_at(src,n))),separators=(',',':'),allow_nan=False).encode()
                if not out or len(out)>cap:return 0
                ctypes.memmove(dst,out,len(out));return len(out)
            except Exception:return 0
        try:
            raw=json.dumps(dict(self.policy,op=op,activation_code=activation_code,feature=feature)).encode();buf=ctypes.create_string_buffer(raw)
            return Status(self.lib.lk_managed_execute(buf,len(raw),cb,None))
        except (ValueError,TypeError):return Status.INTERNAL
    def activate(self,code=None):return self.execute('activate',activation_code=code)
    def refresh(self):return self.execute('refresh')
    def check(self,feature=None):return self.execute('check',feature=feature)
    def deactivate(self):return self.execute('deactivate')
