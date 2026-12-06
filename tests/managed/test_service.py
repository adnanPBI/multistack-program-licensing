import base64, concurrent.futures, io, json, sqlite3, tempfile, time, unittest
from pathlib import Path
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from server.license_service import Service, secret, digest

def request(service,route,body=None,auth=None,method='POST'):
    raw=json.dumps(body).encode() if not isinstance(body,bytes) else body
    env={'PATH_INFO':route,'REQUEST_METHOD':method,'CONTENT_TYPE':'application/json','CONTENT_LENGTH':str(len(raw)),'wsgi.input':io.BytesIO(raw),'HTTP_AUTHORIZATION':('Bearer '+auth) if auth else ''}
    status=[]
    result=b''.join(service(env,lambda s,h:status.append(int(s.split()[0]))))
    return status[0],json.loads(result)

def claims(token,public):
    a,k,p,s=token.split('.'); assert a=='LK1'
    dec=lambda x:base64.urlsafe_b64decode(x+'='*((-len(x))%4))
    public.verify(dec(s),b'LicenseKit/v1\0'+k.encode()+b'.'+p.encode())
    return json.loads(dec(p))

class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.now=1800000000;self.key=Ed25519PrivateKey.generate();self.admin=secret();self.db=Path(self.tmp.name)/'lk.db'
        self.s=Service(self.db,self.key,'managed-v1',self.admin,60,lambda:self.now)
        self.spec=dict(product='com.example',tier='pro',features=['export'],seat_limit=1,expires_at=None)
        self.l=self.admin_call('licenses',self.spec)[1]
        self.a=dict(activation_code=self.l['activation_code'],product='com.example',device_id='one',device_secret=secret())
    def admin_call(self,route,b):return request(self.s,'/v1/admin/'+route,b,self.admin)
    def call(self,route,b):return request(self.s,'/v1/'+route,b)
    def auth(self,a=None):
        a=a or self.a;return {k:a[k] for k in ('product','device_id','device_secret')}|{'license_id':self.l['license_id']}
    def test_activation_lease_signature_replay_and_seat(self):
        status,r=self.call('activate',self.a);self.assertEqual(status,200)
        c=claims(r['token'],self.key.public_key());self.assertEqual(c['device_id'],'one');self.assertEqual(c['expires_at'],self.now+60);self.assertEqual(c['features'],['export']);self.assertEqual(c['license_id'],self.l['license_id']);self.assertEqual(c['issued_at'],c['not_before'])
        self.assertEqual(self.call('activate',self.a),(status,r));self.assertEqual(self.call('activate',self.a|{'device_id':'two'})[0],409)
        self.assertEqual(self.call('activate',self.a|{'device_secret':secret()})[0],403)
        self.assertEqual(len(self.admin_call('devices',{'license_id':self.l['license_id']})[1]['devices']),1)
        with self.assertRaises(InvalidSignature):claims(r['token'],Ed25519PrivateKey.generate().public_key())
    def test_wrong_product_invalid_code(self):
        self.assertEqual(self.call('activate',self.a|{'product':'other'})[0],403)
        self.assertEqual(self.call('activate',self.a|{'activation_code':secret()})[0],403)
    def test_refresh_and_revocation(self):
        self.call('activate',self.a);self.now+=30
        status,r=self.call('refresh',self.auth());self.assertEqual(status,200);self.assertEqual(claims(r['token'],self.key.public_key())['expires_at'],self.now+60)
        self.assertEqual(self.call('refresh',self.auth()|{'device_secret':secret()})[0],403)
        self.admin_call('revoke',{'license_id':self.l['license_id']});self.assertEqual(self.call('refresh',self.auth())[0],403);self.assertEqual(self.call('activate',self.a)[0],403)
        self.assertEqual(self.call('deactivate',self.auth()),(200,{'released':True}))
    def test_release_idempotence_and_tombstone(self):
        self.call('activate',self.a)
        self.assertEqual(self.call('deactivate',self.auth()),(200,{'released':True}));self.assertEqual(self.call('deactivate',self.auth()),(200,{'released':True}))
        self.assertEqual(self.call('activate',self.a)[0],403);self.assertEqual(self.call('refresh',self.auth())[0],403)
        self.assertEqual(self.call('activate',self.a|{'device_id':'two','device_secret':secret()})[0],200)
    def test_device_revocation(self):
        self.call('activate',self.a);b={'license_id':self.l['license_id'],'device_id':'one'}
        self.assertEqual(self.admin_call('revoke-device',b)[0],200);self.assertEqual(self.admin_call('revoke-device',b)[0],200)
        self.assertEqual(self.call('refresh',self.auth())[0],403);self.assertEqual(self.call('activate',self.a)[0],403)
        self.assertEqual(self.call('activate',self.a|{'device_id':'two'})[0],200)
    def test_expiry_caps_lease(self):
        l=self.admin_call('licenses',self.spec|{'expires_at':self.now+10})[1];a=self.a|{'activation_code':l['activation_code']}
        _,r=self.call('activate',a);self.assertEqual(r['expires_at'],self.now+10)
        self.now+=10;self.assertEqual(self.call('activate',a)[0],403)
    def test_concurrent_seat_limit(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            status=list(ex.map(lambda i:self.call('activate',self.a|{'device_id':str(i),'device_secret':secret()})[0],range(12)))
        self.assertEqual(status.count(200),1);self.assertEqual(status.count(409),11)
    def test_concurrent_same_device(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex: status=list(ex.map(lambda _:self.call('activate',self.a)[0],range(12)))
        self.assertEqual(status,[200]*12)
        with closing(sqlite3.connect(self.db)) as c:self.assertEqual(c.execute("select count(*) from audit where action='device_activated'").fetchone()[0],1)
    def test_auth_and_bad_inputs(self):
        self.assertEqual(request(self.s,'/v1/admin/licenses',self.spec)[0],401)
        self.assertEqual(request(self.s,'/v1/admin/licenses',self.spec,secret())[0],401)
        self.assertEqual(self.call('activate',b'{"x":1,"x":2}')[0],400)
        self.assertEqual(self.call('activate',b'{"x":NaN}')[0],400)
        self.assertEqual(self.call('activate',b'x'*65537)[0],413)
        self.assertEqual(self.admin_call('licenses',self.spec|{'seat_limit':True})[0],400)
        self.assertEqual(self.admin_call('licenses',self.spec|{'features':['a','a']})[0],400)
        self.assertEqual(self.call('activate',self.a|{'extra':1})[0],400)
    def test_persistence_and_secrets(self):
        self.call('activate',self.a)
        self.s=Service(self.db,self.key,'managed-v1',self.admin,60,lambda:self.now)
        self.assertEqual(self.call('refresh',self.auth())[0],200)
        with closing(sqlite3.connect(self.db)) as c:
            data='\n'.join(c.iterdump());self.assertIn(digest(self.a['device_secret']),data)
            self.assertNotIn(self.a['device_secret'],data);self.assertNotIn(self.a['activation_code'],data);self.assertNotIn(self.admin,data)
        _,d=self.admin_call('devices',{'license_id':self.l['license_id']});self.assertNotIn('secret_hash',json.dumps(d))
    def test_transaction_rollback_on_sign_failure(self):
        class Broken:
            def sign(self,_):raise RuntimeError()
        old=self.s.sk;self.s.sk=Broken();self.assertEqual(self.call('activate',self.a)[0],500);self.s.sk=old
        self.assertEqual(self.call('activate',self.a|{'device_id':'two'})[0],200)
    def test_admin_duplicate_id(self):
        self.assertEqual(self.admin_call('licenses',self.spec|{'license_id':'fixed'})[0],200)
        self.assertEqual(self.admin_call('licenses',self.spec|{'license_id':'fixed'})[0],409)
if __name__=='__main__':unittest.main(verbosity=2)
