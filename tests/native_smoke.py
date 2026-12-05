"""Run only with the actual compiled Rust issuer and shared library."""
import json, os, sys, time, tempfile, subprocess, pathlib, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'bindings/python'))
from licensekit import LicenseKit,Status
TARGET=ROOT/'target/release'
ISSUER=TARGET/('licensekit-issuer.exe' if os.name=='nt' else 'licensekit-issuer')
LIB=TARGET/('licensekit.dll' if os.name=='nt' else 'liblicensekit.dylib' if sys.platform=='darwin' else 'liblicensekit.so')

def command(*args): return subprocess.check_output([str(ISSUER),*map(str,args)],text=True).strip()
class Smoke(unittest.TestCase):
    def test_issuer_and_native_abi(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=pathlib.Path(tmp); private=d/'issuer.secret'; pub=command('keygen',private)
            self.assertEqual(pub,command('public-key',private))
            original=private.read_bytes()
            result=subprocess.run([str(ISSUER),'keygen',str(private)],capture_output=True)
            self.assertNotEqual(result.returncode,0); self.assertEqual(private.read_bytes(),original)
            now=int(time.time()); c=dict(schema=1,license_id='smoke',product='com.example.test',tier='pro',features=['export'],issued_at=now-10,not_before=now-10,expires_at=now+300,device_id='device-1')
            path=d/'claims.json'
            def issue(**changes):
                path.write_text(json.dumps(c|changes),encoding='utf-8'); return command('issue',private,'live-test',path)
            token=issue(); keys=[dict(kid='live-test',public_key=pub)]; kit=LicenseKit(LIB)
            def check(t=token,k=keys,p=c['product'],device='device-1',feature='export',seen=None): return kit.check(t,k,p,device,feature,seen)
            self.assertEqual(check(),Status.VALID)
            self.assertEqual(check(p='wrong'),Status.WRONG_PRODUCT)
            self.assertEqual(check(device='wrong'),Status.WRONG_DEVICE)
            self.assertEqual(check(feature='premium'),Status.FEATURE_DENIED)
            self.assertEqual(check(t=issue(expires_at=now-1)),Status.EXPIRED)
            self.assertEqual(check(t=issue(not_before=now+100)),Status.NOT_YET_VALID)
            self.assertEqual(check(t=issue(expires_at=None)),Status.VALID)
            self.assertEqual(check(k=[dict(kid='other',public_key=pub)]),Status.UNKNOWN_KEY)
            self.assertEqual(check(seen=now+600),Status.CLOCK_ROLLBACK)
            parts=token.split('.'); parts[2]='A'+parts[2][1:]
            self.assertEqual(check(t='.'.join(parts)),Status.INVALID_SIGNATURE)
            self.assertEqual(check(t='garbage'),Status.INVALID_TOKEN)
            self.assertEqual(check(k=[]),Status.INVALID_INPUT)
            # Optional independent compiled C/C++ consumers.
            req=json.dumps(dict(token=token,trusted_keys=keys,product=c['product'],device_id='device-1',feature='export'))
            for name in ('LK_C_CHECK','LK_CPP_CHECK','LK_SWIFT_CHECK'):
                if os.environ.get(name):
                    result=subprocess.run([os.environ[name]],input=req,text=True,capture_output=True,check=True)
                    self.assertEqual(result.stdout.strip(),'0')
            if os.environ.get('LK_REQUEST_OUT'):
                pathlib.Path(os.environ['LK_REQUEST_OUT']).write_text(req,encoding='utf-8')
if __name__=='__main__': unittest.main(verbosity=2)
