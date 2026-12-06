"""Both explicit engines, real loopback HTTP service, shared lifecycle and locks."""
import concurrent.futures
import copy
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from wsgiref.simple_server import make_server, WSGIRequestHandler

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT/"bindings/python"), str(ROOT/"bindings/storage")]
from licensekit_hybrid import managed, Status
from managed import HttpTransport
from managed_pure import MemoryStore
from _namespace_lock import namespace_lock
from server.license_service import Service, secret
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

LIB = ROOT/"target/release"/("licensekit.dll" if os.name=="nt" else
    "liblicensekit.dylib" if sys.platform=="darwin" else "liblicensekit.so")


class Quiet(WSGIRequestHandler):
    def log_message(self,*args):
        pass


class Store(MemoryStore):
    def __init__(self):
        super().__init__()
        self.fail_phase = None
        self.entered = threading.Event()
        self.resume = threading.Event()
        self.pause_thread = None

    def save(self,state):
        if state["phase"] == self.fail_phase:
            raise OSError("injected persistence failure")
        super().save(state)

    def load(self):
        state = super().load()
        if threading.current_thread().name == self.pause_thread:
            self.entered.set()
            if not self.resume.wait(8):
                raise OSError("test gate timeout")
        return state


class Loss:
    def __init__(self, transport):
        self.transport=transport

    def post(self,route,body):
        self.transport.post(route,body)
        return {"ok":False,"transient":True}


class Offline:
    def post(self,*args):
        return {"ok":False,"transient":True}


class Recovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.service=Service(pathlib.Path(cls.tmp.name)/"licenses.db",
            Ed25519PrivateKey.generate(),"hybrid-test",secret(),3600)
        cls.http=make_server("127.0.0.1",0,cls.service,handler_class=Quiet)
        cls.thread=threading.Thread(target=cls.http.serve_forever,daemon=True)
        cls.thread.start()
        cls.transport=HttpTransport("http://127.0.0.1:"+str(cls.http.server_port),True)

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.thread.join()
        cls.http.server_close()
        cls.tmp.cleanup()

    def issue(self):
        return self.service.create(dict(product="com.example",tier="pro",
            features=["export"],seat_limit=2,expires_at=None))

    def client(self,engine,store,transport=None):
        return managed(engine=engine, library=LIB if engine=="rust" else None,
            product="com.example",trusted_keys=[self.service.public()],store=store,
            transport=transport or self.transport,lease_max_seconds=3600)

    def one_seat(self,license):
        self.assertEqual(len(self.service.devices({"license_id":license["license_id"]})["devices"]),1)

    def test_both_engine_recovery_and_switch(self):
        for first, second in (("python","rust"),("rust","python")):
            with self.subTest(first=first):
                l=self.issue(); s=Store()
                a=self.client(first,s,Loss(self.transport))
                self.assertNotEqual(a.activate(l["activation_code"]),Status.VALID)
                self.assertEqual(s.load()["phase"],"activating")
                identity=s.load()["device_id"]
                b=self.client(second,s)
                self.assertNotEqual(b.check(),Status.VALID)
                self.assertEqual(b.activate(),Status.VALID)
                self.assertEqual(s.load()["device_id"],identity)
                self.one_seat(l)
                self.assertEqual(self.client(first,s).check("export"),Status.VALID)
                self.assertEqual(b.check("missing"),Status.FEATURE_DENIED)
                self.assertEqual(self.client(first,s,Offline()).refresh(),Status.VALID)
                self.assertNotEqual(self.client(second,s,Loss(self.transport)).deactivate(),Status.VALID)
                self.assertEqual(s.load()["phase"],"releasing")
                self.assertNotEqual(self.client(first,s).check(),Status.VALID)
                self.assertEqual(self.client(first,s).deactivate(),Status.VALID)
                self.assertEqual(s.load()["phase"],"empty")
                self.one_seat(l)

    def test_failed_persistence_and_revocation(self):
        for first, second in (("python","rust"),("rust","python")):
            with self.subTest(first=first):
                l=self.issue(); s=Store(); s.fail_phase="active"
                a=self.client(first,s)
                self.assertNotEqual(a.activate(l["activation_code"]),Status.VALID)
                self.assertNotEqual(a.check(),Status.VALID)
                self.assertEqual(s.load()["phase"],"activating")
                s.fail_phase=None
                b=self.client(second,s); self.assertEqual(b.activate(),Status.VALID)
                self.one_seat(l)
                self.service.revoke({"license_id":l["license_id"]})
                s.fail_phase="blocked"
                self.assertNotEqual(b.refresh(),Status.VALID)
                self.assertEqual(s.load()["phase"],"refreshing")
                self.assertNotEqual(self.client(first,s,Offline()).refresh(),Status.VALID)
                self.assertNotEqual(self.client(first,s).check(),Status.VALID)

    def test_check_release_serialized_across_engines(self):
        for first, second in (("python","rust"),("rust","python")):
            with self.subTest(first=first):
                l=self.issue(); s=Store()
                a=self.client(first,s); b=self.client(second,s)
                self.assertEqual(a.activate(l["activation_code"]),Status.VALID)
                results={}; errors=[]; release_started=threading.Event(); release_done=threading.Event()
                def check():
                    try: results["check"]=a.check("export")
                    except BaseException as e: errors.append(e)
                def release():
                    release_started.set()
                    try: results["release"]=b.deactivate()
                    except BaseException as e: errors.append(e)
                    finally: release_done.set()
                ta=threading.Thread(target=check,name="gated-check")
                tb=threading.Thread(target=release,name="release")
                s.pause_thread=ta.name
                ta.start()
                try:
                    self.assertTrue(s.entered.wait(5))
                    tb.start()
                    self.assertTrue(release_started.wait(5))
                    self.assertFalse(release_done.wait(0.2),"release bypassed namespace lock")
                finally:
                    s.resume.set()
                    ta.join(8)
                    if tb.ident is not None: tb.join(8)
                self.assertFalse(ta.is_alive() or tb.is_alive())
                self.assertFalse(errors)
                self.assertEqual(results,{"check":Status.VALID,"release":Status.VALID})
                self.assertEqual(s.load()["phase"],"empty")
                self.assertNotEqual(a.check(),Status.VALID)

    def test_concurrent_activation_single_identity(self):
        l=self.issue(); s=Store()
        clients=[self.client("python" if i%2==0 else "rust",s) for i in range(8)]
        barrier=threading.Barrier(len(clients))
        def activate(client):
            barrier.wait(8)
            return client.activate(l["activation_code"])
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(activate,clients))
        self.assertEqual(results.count(Status.VALID),1)
        self.one_seat(l)
        self.assertEqual(clients[-1].check("export"),Status.VALID)

    def test_offline_and_clock_rollback_after_switch(self):
        l=self.issue(); s=Store(); a=self.client("python",s)
        self.assertEqual(a.activate(l["activation_code"]),Status.VALID)
        state=s.load(); state["last_seen_unix"]+=600; s.save(state)
        for engine in ("python","rust"):
            self.assertEqual(self.client(engine,s).check(),Status.CLOCK_ROLLBACK)

    def test_file_namespace_lock_across_processes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/"namespace.lock"
            program=("import sys;sys.path.insert(0,sys.argv[1]);from _namespace_lock import namespace_lock;"
                     "\ntry:\n with namespace_lock(sys.argv[2],0.15): print('acquired')"
                     "\nexcept OSError: print('blocked')")
            def child():
                return subprocess.check_output([sys.executable,"-c",program,
                    str(ROOT/"bindings/storage"),str(path)],text=True,timeout=10).strip()
            with namespace_lock(path):
                self.assertEqual(child(),"blocked")
            self.assertEqual(child(),"acquired")

    @unittest.skipUnless(os.name=="nt","actual Windows DPAPI required")
    def test_dpapi_cross_engine_restart_and_corruption(self):
        from python_dpapi import DpapiStore
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/"record.bin"
            s=DpapiStore(path,"hybrid"); l=self.issue()
            self.assertEqual(self.client("python",s).activate(l["activation_code"]),Status.VALID)
            self.assertNotIn(l["activation_code"].encode(),path.read_bytes())
            native=self.client("rust",DpapiStore(path,"hybrid"))
            self.assertEqual(native.check("export"),Status.VALID)
            self.assertEqual(native.refresh(),Status.VALID)
            self.assertEqual(self.client("python",DpapiStore(path,"hybrid")).check(),Status.VALID)
            self.assertNotEqual(self.client("python",DpapiStore(path,"wrong")).check(),Status.VALID)
            raw=path.read_bytes(); path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
            for engine in ("python","rust"):
                self.assertNotEqual(self.client(engine,DpapiStore(path,"hybrid")).check(),Status.VALID)

    def test_require_namespace_guard(self):
        for engine in ("python","rust"):
            with self.assertRaises(ValueError):
                self.client(engine,object())


if __name__=="__main__":
    unittest.main(verbosity=2)
