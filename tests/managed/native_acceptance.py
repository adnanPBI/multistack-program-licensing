"""Actual Rust DLL + WSGI service + HTTP + host persistence. No mock verifier."""
import copy,json,os,sys,tempfile,threading,unittest,urllib.request
from pathlib import Path
from wsgiref.simple_server import make_server,WSGIRequestHandler
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from server.license_service import Service,secret
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT/'bindings/python'),str(ROOT/'bindings/storage')]
from managed import ManagedLicense,HttpTransport
from licensekit import Status
class Quiet(WSGIRequestHandler):
    def log_message(self,*a):pass
class Memory:
    def __init__(self):self.state=None;self.fail=None
    def load(self):return copy.deepcopy(self.state)
    def save(self,s):
        if s['phase']==self.fail:raise OSError('injected persistence failure')
        self.state=copy.deepcopy(s)
class Loss:
    def __init__(self,transport):self.transport=transport
    def post(self,route,body):self.transport.post(route,body);return {'ok':False,'transient':True}
class Offline:
    def post(self,*a):return {'ok':False,'transient':True}
class Acceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.admin=secret();cls.svc=Service(Path(cls.tmp.name)/'test.db',Ed25519PrivateKey.generate(),'managed-test',cls.admin,60)
        cls.http=make_server('127.0.0.1',0,cls.svc,handler_class=Quiet);cls.thread=threading.Thread(target=cls.http.serve_forever,daemon=True);cls.thread.start()
        cls.base=f'http://127.0.0.1:{cls.http.server_port}';cls.transport=HttpTransport(cls.base,True)
        cls.lib=ROOT/'target/release'/('licensekit.dll' if os.name=='nt' else 'liblicensekit.dylib' if sys.platform=='darwin' else 'liblicensekit.so')
    @classmethod
    def tearDownClass(cls):cls.http.shutdown();cls.thread.join();cls.http.server_close();cls.tmp.cleanup()
    def call(self,route,body):
        req=urllib.request.Request(self.base+'/v1/admin/'+route,data=json.dumps(body).encode(),headers={'Content-Type':'application/json','Authorization':'Bearer '+self.admin},method='POST')
        with urllib.request.urlopen(req) as r:return json.load(r)
    def issue(self):return self.call('licenses',dict(product='com.example',tier='pro',features=['export'],seat_limit=1,expires_at=None))
    def client(self,store,transport=None):return ManagedLicense(self.lib,'com.example',[self.svc.public()],store,transport or self.transport,60)
    def assert_one(self,l):self.assertEqual(len(self.call('devices',{'license_id':l['license_id']})['devices']),1)
    def test_activation_restart_feature_release(self):
        l=self.issue();s=Memory();a=self.client(s);self.assertNotEqual(a.check(),0);self.assertEqual(a.activate(l['activation_code']),0);self.assertEqual(self.client(s).check('export'),0);self.assertEqual(a.check('no'),Status.FEATURE_DENIED);self.assertEqual(a.refresh(),0);self.assertEqual(self.client(s,Offline()).refresh(),0);self.assertEqual(a.deactivate(),0);self.assertNotEqual(a.check(),0);self.assert_one(l)
    def test_activation_response_loss(self):
        l=self.issue();s=Memory();a=self.client(s,Loss(self.transport));self.assertNotEqual(a.activate(l['activation_code']),0);p=s.load();self.assertEqual(p['phase'],'activating');self.assertNotEqual(a.check(),0);self.assertEqual(self.client(s).activate(),0);self.assertEqual(s.load()['device_id'],p['device_id']);self.assert_one(l)
    def test_activation_save_failure(self):
        l=self.issue();s=Memory();s.fail='active';a=self.client(s);self.assertNotEqual(a.activate(l['activation_code']),0);self.assertNotEqual(a.check(),0);self.assertEqual(s.load()['phase'],'activating');s.fail=None;self.assertEqual(self.client(s).activate(),0);self.assert_one(l)
    def test_revoked_and_blocked_restart(self):
        l=self.issue();s=Memory();a=self.client(s);self.assertEqual(a.activate(l['activation_code']),0);self.call('revoke',{'license_id':l['license_id']});self.assertNotEqual(a.refresh(),0);self.assertNotEqual(self.client(s,Offline()).refresh(),0);self.assertNotEqual(a.check(),0)
    def test_denial_save_failure(self):
        l=self.issue();s=Memory();a=self.client(s);self.assertEqual(a.activate(l['activation_code']),0);self.call('revoke',{'license_id':l['license_id']});s.fail='blocked';self.assertNotEqual(a.refresh(),0);self.assertEqual(s.load()['phase'],'refreshing');self.assertNotEqual(self.client(s,Offline()).refresh(),0);self.assertNotEqual(a.check(),0)
    def test_release_loss(self):
        l=self.issue();s=Memory();a=self.client(s);self.assertEqual(a.activate(l['activation_code']),0);self.assertNotEqual(self.client(s,Loss(self.transport)).deactivate(),0);self.assertEqual(s.load()['phase'],'releasing');self.assertNotEqual(a.check(),0);self.assertEqual(a.deactivate(),0)
    def test_invalid_clock_and_record(self):
        l=self.issue();s=Memory();a=self.client(s);self.assertEqual(a.activate(l['activation_code']),0);s.state['last_seen_unix']+=600;self.assertEqual(a.check(),Status.CLOCK_ROLLBACK);s.state={'version':42};self.assertNotEqual(a.check(),0)
    @unittest.skipUnless(os.name=='nt','actual Windows DPAPI test')
    def test_dpapi_restart_and_corruption(self):
        from python_dpapi import DpapiStore
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'record.bin';s=DpapiStore(p,'com.example.test');l=self.issue();a=self.client(s);self.assertEqual(a.activate(l['activation_code']),0);self.assertNotIn(l['activation_code'].encode(),p.read_bytes());self.assertEqual(self.client(DpapiStore(p,'com.example.test')).check('export'),0);self.assertNotEqual(self.client(DpapiStore(p,'other')).check(),0);raw=p.read_bytes();p.write_bytes(raw[:-1]+bytes([raw[-1]^1]));self.assertNotEqual(a.check(),0)
if __name__=='__main__':unittest.main(verbosity=2)
