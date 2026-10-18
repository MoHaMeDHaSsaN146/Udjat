"""Shared deterministic loopback fixtures for Phase 17 and adapter contracts."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import urllib.parse


@contextmanager
def otp_server(status=403, body="Forbidden", headers=None):
    """Simulate an OTP handler, requiring the GET form's cookie and CSRF token."""
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            data = b'<form><input type="hidden" name="csrf_token" value="fixture-csrf"></form>'
            self.send_response(200)
            self.send_header('Set-Cookie', 'sid=fixture-session; Path=/; HttpOnly')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            payload = self.rfile.read(int(self.headers.get('Content-Length', 0))).decode()
            form = urllib.parse.parse_qs(payload)
            valid = (form.get('csrf_token') == ['fixture-csrf']
                     and 'sid=fixture-session' in self.headers.get('Cookie', ''))
            requests.append({'csrf_and_cookie': valid, 'method': 'POST'})
            data = (body if valid else 'CSRF token missing').encode()
            self.send_response(status if valid else 403)
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}/otp', requests
    finally:
        server.shutdown()
        thread.join(3)
        server.server_close()


@contextmanager
def authz_server(scenario='horizontal'):
    """Canary-only authorization service; no real identities or target traffic."""
    import json
    visits=[]
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            cookie=self.headers.get('Cookie','')
            session='A' if cookie=='session=alice' else 'B' if cookie=='session=bob' else 'anonymous'
            visits.append(session)
            control=self.path.startswith('/control/')
            leak=(not control and (scenario in ('horizontal','vertical','tenant') and session=='B'
                                  or scenario=='anonymous' and session=='anonymous'))
            object_owner='B' if self.path.startswith('/control/b') else 'A'
            allowed=session==object_owner or leak or scenario=='bad-control'
            status=200 if allowed else 403
            payload={'owner':'bob' if object_owner=='B' else 'alice',
                     'tenant':'two' if scenario=='tenant' and object_owner=='B' else 'one',
                     'canary':'fixture-canary-'+str(2 if object_owner=='B' else int(control))} if allowed else {'error':'denied'}
            if scenario=='login':
                status,payload=200,{'page':'login'}
            if scenario=='csrf':
                status,payload=403,{'error':'CSRF token missing'}
            if scenario=='redirect':
                status,payload=302,{}
            raw=json.dumps(payload).encode()
            self.send_response(status)
            if scenario=='redirect':
                self.send_header('Location','http://127.0.0.1:1/never')
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def do_POST(self):
            self.rfile.read(int(self.headers.get('Content-Length', '0')))
            self.do_GET()  # This fixture's POST is a read-only query.
        def log_message(self,*args):
            pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}',visits
    finally:
        server.shutdown()
        thread.join(3)
        server.server_close()


@contextmanager
def oast_server():
    """Local interactsh wire fixture: real RSA-OAEP/AES-CTR poll encryption."""
    import base64
    import json
    import secrets
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    records, sessions, queued = [], {}, []
    class Handler(BaseHTTPRequestHandler):
        def reply(self,payload,status=200):
            raw=json.dumps(payload).encode()
            self.send_response(status)
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def do_POST(self):
            payload=json.loads(self.rfile.read(int(self.headers.get('Content-Length','0'))))
            records.append({'path':self.path,'payload':payload})
            sid=payload['correlation-id']
            if self.path=='/register':
                pem=base64.b64decode(payload['public-key']).replace(b'RSA PUBLIC KEY',b'PUBLIC KEY')
                sessions[sid]=(payload['secret-key'],serialization.load_pem_public_key(pem))
                self.reply({'message':'registration successful'})
            elif self.path=='/deregister' and sid in sessions and sessions[sid][0]==payload['secret-key']:
                del sessions[sid]
                self.reply({'message':'deregistration successful'})
            else:
                self.reply({'message':'denied'},403)
        def do_GET(self):
            params=urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            records.append({'path':'/poll','params':params})
            sid=params.get('id',[''])[0]
            if sid not in sessions or sessions[sid][0]!=params.get('secret',[''])[0]:
                self.reply({'error':'denied'},403)
                return
            key=secrets.token_bytes(32)
            wrapped=sessions[sid][1].encrypt(key,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
            encrypted=[]
            for event in queued:
                iv=secrets.token_bytes(16)
                encryptor=Cipher(algorithms.AES(key),modes.CTR(iv)).encryptor()
                encrypted.append(base64.b64encode(iv+encryptor.update(json.dumps(event).encode())+encryptor.finalize()).decode())
            queued.clear()
            self.reply({'data':encrypted,'aes_key':base64.b64encode(wrapped).decode()})
        def log_message(self,*args):
            pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}',records,queued
    finally:
        server.shutdown()
        thread.join(3)
        server.server_close()
