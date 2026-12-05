"""Production WSGI worker, loopback only. Use TLS/reverse proxy on the public edge."""
from waitress import serve
from .license_service import from_env
if __name__=='__main__':
    serve(from_env(),host='127.0.0.1',port=8765,threads=8,max_request_body_size=65536,channel_timeout=20,clear_untrusted_proxy_headers=True)
