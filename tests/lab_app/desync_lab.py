"""Inert framing fixture with separately evaluated front/back parser models."""
from contextlib import contextmanager
import json
import socketserver
import socket
import threading
import time


def consumed(headers, body, policy):
    if policy=='zero':
        return 0
    if policy=='te' and headers.get('transfer-encoding')=='chunked':
        cursor = 0
        while True:
            end = body.index(b'\r\n',cursor)
            count = int(body[cursor:end],16)
            cursor = end+2
            if count==0:
                return cursor+2
            cursor += count+2
    return int(headers.get('content-length','0'))


@contextmanager
def desync_server(classification='CL.TE',mode='vulnerable'):
    seen = []
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(2)
            if classification=='H2-downgrade':
                return self.handle_h2()
            data = b''
            while b'\r\n\r\n' not in data:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                data += chunk
            head,body = data.split(b'\r\n\r\n',1)
            lines = head.decode().split('\r\n')
            headers = dict((k.lower(),v.strip()) for k,v in (line.split(':',1) for line in lines[1:]))
            while len(body)<int(headers['content-length']):
                body += self.request.recv(4096)
            phase = lines[0].split()[1].rsplit('/',1)[-1]
            seen.append({'peer':self.client_address,'phase':phase,'body':body,'headers':headers})
            if mode=='slow':
                time.sleep(.03 if phase=='probe' else .01)
            front,back = ('cl','cl')
            if mode=='vulnerable' and phase=='probe':
                front,back = {'CL.TE':('cl','te'),'TE.CL':('te','cl'),
                    'CL.0':('cl','zero'),'0.CL':('zero','cl')}[classification]
            result = {'contract':'udjat-framing-v1','classification':classification,
                'canary':headers['x-udjat-canary'],'front_consumed':consumed(headers,body,front),
                'back_consumed':consumed(headers,body,back)}
            if mode=='no-evidence':
                result.pop('back_consumed')
            payload = json.dumps(result).encode()
            status = 503 if mode=='disturbed' else 200
            self.request.sendall(f'HTTP/1.1 {status} Test\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n'.encode()+payload)
        def handle_h2(self):
            from h2.connection import H2Connection
            from h2.config import H2Configuration
            from h2 import events
            protocol=H2Connection(config=H2Configuration(client_side=False,header_encoding='utf-8'))
            protocol.initiate_connection()
            self.request.sendall(protocol.data_to_send())
            headers,body={},bytearray()
            while True:
                block=self.request.recv(4096)
                if not block:
                    return
                for event in protocol.receive_data(block):
                    if isinstance(event,events.RequestReceived):
                        headers=dict(event.headers)
                    elif isinstance(event,events.DataReceived):
                        body.extend(event.data)
                        protocol.acknowledge_received_data(event.flow_controlled_length,event.stream_id)
                    elif isinstance(event,events.StreamEnded):
                        phase=headers[':path'].rsplit('/',1)[-1]
                        seen.append({'peer':self.client_address,'phase':phase,'body':bytes(body),'headers':headers})
                        if mode=='slow':
                            time.sleep(.03 if phase=='probe' else .01)
                        # HTTP/2 frontend consumes DATA; HTTP/1 backend parser model
                        # ignores the translated length only in the vulnerable twin.
                        backend=consumed(headers,body,'zero' if mode=='vulnerable' and phase=='probe' else 'cl')
                        result={'contract':'udjat-framing-v1','classification':classification,
                            'canary':headers['x-udjat-canary'],'front_consumed':len(body),'back_consumed':backend}
                        if mode=='no-evidence':
                            result.pop('back_consumed')
                        payload=json.dumps(result).encode()
                        protocol.send_headers(1,[(':status','503' if mode=='disturbed' else '200'),('content-length',str(len(payload)))])
                        protocol.send_data(1,payload,end_stream=True)
                        self.request.sendall(protocol.data_to_send())
                        # Half-close output, then drain SETTINGS/flow-control ACKs.
                        # Closing with unread client frames can RST the final response.
                        self.request.shutdown(socket.SHUT_WR)
                        try:
                            while self.request.recv(4096):
                                pass
                        except (OSError,TimeoutError):
                            pass
                        return
                self.request.sendall(protocol.data_to_send())
    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True
    with Server(('127.0.0.1',0),Handler) as server:
        thread = threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_address[1]}/udjat-desync/{classification}',seen
        finally:
            server.shutdown()
            thread.join()
