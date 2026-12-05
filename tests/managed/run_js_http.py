"""Start a real loopback HTTP server in an isolated temp directory for Node tests."""
import json,os,subprocess,tempfile,threading
from pathlib import Path
from wsgiref.simple_server import make_server,WSGIRequestHandler
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from server.license_service import Service,secret
class Quiet(WSGIRequestHandler):
    def log_message(self,*args):pass
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d:
        admin=secret();svc=Service(Path(d)/'test.db',Ed25519PrivateKey.generate(),'managed-test',admin,60)
        with make_server('127.0.0.1',0,svc,handler_class=Quiet) as srv:
            t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
            try:subprocess.run(['node','--test','tests/managed/js_http_test.mjs'],env=os.environ|{'LK_TEST_CONFIG':json.dumps({'base':f'http://127.0.0.1:{srv.server_port}','key':svc.public(),'admin':admin})},check=True)
            finally:srv.shutdown();t.join()
