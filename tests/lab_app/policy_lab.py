"""Disposable policy lab: canary sessions, virtual key store and private cache."""
import base64
from contextlib import contextmanager
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import padding,rsa


def decode(value):
    return base64.urlsafe_b64decode(value+'='*(-len(value)%4))


def accepts(value, state, mode):
    try:
        head,body,signature=value.split('.')
        header,claims=json.loads(decode(head)),json.loads(decode(body))
        if claims.get('sub')!=state['namespace'] or claims.get('aud')!='udjat-policy-fixture' or claims.get('exp',0)<time.time():
            return False
        message=(head+'.'+body).encode()
        key=serialization.load_pem_public_key(state['public_key'].encode())
        if header['alg']=='RS256':
            if mode=='vulnerable' and 'jwk' in header:
                jwk=header['jwk']
                key=rsa.RSAPublicNumbers(int.from_bytes(decode(jwk['e']),'big'),int.from_bytes(decode(jwk['n']),'big')).public_key()
            key.verify(decode(signature),message,padding.PKCS1v15(),hashes.SHA256())
            return True
        if mode=='vulnerable' and header['alg']=='HS256':
            secret=decode(state['kid_secret']) if header.get('kid')=='../canary-key' else state['public_key'].encode()
            return hmac.compare_digest(decode(signature),hmac.new(secret,message,hashlib.sha256).digest())
    except (ValueError,KeyError,TypeError,InvalidSignature):
        return False
    return False


@contextmanager
def policy_server(mode='vulnerable'):
    states,seen={},[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def reply(self,status,data,headers=None):
            raw=json.dumps(data).encode()
            self.send_response(status)
            for key,value in (headers or {}).items():
                self.send_header(key,value)
            self.send_header('Content-Length',str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def dispatch(self):
            parts=self.path.strip('/').split('/')
            namespace=parts[1] if len(parts)>1 else ''
            tail='/'.join(parts[2:])
            seen.append((self.command,tail))
            if self.command=='POST' and not tail:
                data=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                states[namespace]=dict(data,cache={})
                return self.reply(201,{'contract':'udjat-policy-v1','namespace':namespace})
            if self.command=='DELETE':
                states.pop(namespace,None)
                return self.reply(200,{'deleted':True})
            state=states.get(namespace)
            if state is None:
                return self.reply(404,{})
            if tail=='cors':
                origin=self.headers.get('Origin','')
                headers={'Access-Control-Allow-Origin':origin if mode=='vulnerable' else ('*' if mode=='wildcard' else 'https://trusted.invalid'),
                    'Access-Control-Allow-Credentials':'true','Access-Control-Allow-Methods':'GET','Access-Control-Allow-Headers':'x-udjat-canary'}
                if self.command=='OPTIONS':
                    return self.reply(200,{},headers)
                authenticated=self.headers.get('Cookie')==state['cookie']
                return self.reply(200 if authenticated else 401,{'marker':state['marker']} if authenticated else {},headers)
            if tail=='csp':
                header=('Content-Security-Policy-Report-Only' if mode=='vulnerable' else 'Content-Security-Policy')
                return self.reply(200,{}, {header:"default-src 'none'; script-src 'none'"})
            if tail=='jwt':
                accepted=accepts(self.headers.get('Authorization','').removeprefix('Bearer '),state,mode)
                return self.reply(200 if accepted else 401,{'accepted':accepted,'namespace':namespace})
            if tail.startswith('cache/'):
                if tail in state['cache']:
                    return self.reply(200,state['cache'][tail],{'X-Cache':'HIT','Age':'5'})
                data={'marker':state['marker']} if (self.headers.get('Cookie')==state['cookie'] or self.headers.get('X-Udjat-Marker')==state['marker']) else {'public':True}
                state['cache'][tail]=data if mode=='vulnerable' else {'public':True}
                return self.reply(200,data,{'X-Cache':'MISS','Age':'0'})
            return self.reply(404,{})
        do_GET=dispatch
        do_POST=dispatch
        do_OPTIONS=dispatch
        do_DELETE=dispatch
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_port}/udjat-policy/{{namespace}}',states,seen
        finally:
            server.shutdown()
            thread.join()
