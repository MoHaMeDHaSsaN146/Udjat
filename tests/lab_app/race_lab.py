"""Disposable single-use counters with vulnerable, locked and slow controls."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import threading
import time


@contextmanager
def race_server(mode='vulnerable'):
    state={}
    log=[]
    lock=threading.Lock()
    active=0
    maximum=0
    class Handler(BaseHTTPRequestHandler):
        def reply(self,status,payload):
            raw=json.dumps(payload).encode()
            self.send_response(status)
            self.send_header('Content-Length',str(len(raw)))
            self.send_header('Content-Type','application/json')
            self.end_headers()
            self.wfile.write(raw)
        def do_POST(self):
            nonlocal active,maximum
            namespace=self.path.rsplit('/',1)[-1]
            self.rfile.read(int(self.headers.get('Content-Length','0')))
            with lock:
                active+=1;maximum=max(maximum,active)
                log.append(('POST',namespace,time.monotonic()))
            if mode=='vulnerable':
                previous=state.get(namespace,0)
                time.sleep(.12)
                accepted=previous==0
                with lock:
                    if accepted:
                        state[namespace]=state.get(namespace,0)+1
            else:
                with lock:
                    accepted=state.get(namespace,0)==0
                    if accepted:
                        state[namespace]=1
                time.sleep(.15 if mode=='slow' else .01)
            self.reply(200,{'canary':namespace,'accepted':accepted})
            with lock:
                active-=1
        def do_GET(self):
            namespace=self.path.rsplit('/',1)[-1]
            with lock:
                log.append(('GET',namespace,time.monotonic()))
            self.reply(200,{'canary':namespace,'count':state.get(namespace,0)})
        def do_DELETE(self):
            namespace=self.path.rsplit('/',1)[-1]
            with lock:
                log.append(('DELETE',namespace,time.monotonic()))
                state.pop(namespace,None)
            self.reply(200,{'deleted':True})
        def log_message(self,*args):
            pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}/canary/{{namespace}}',log,state,lambda:maximum
    finally:
        server.shutdown();thread.join(3);server.server_close()
