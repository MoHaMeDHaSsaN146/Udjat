"""Inert framing fixture with separately evaluated front/back parser models."""
from contextlib import contextmanager
import json
import socketserver
import socket
import threading
import time


def _lengths(lines):
    return [int(value) for key,value in lines
            if key=='content-length' and value.isdigit()]


def consumed(lines, body, policy):
    """Bytes one parser model reads; ``lines`` keeps duplicates on purpose."""
    lines = [(str(key).lower(), str(value).strip()) for key,value in lines]
    if policy in ('zero','split'):
        return 0
    if policy in ('cl-first','cl-last','cl'):
        values = _lengths(lines)
        if not values:
            return 0
        return min(values[-1] if policy=='cl-last' else values[0], len(body))
    if policy in ('te','te-raw'):
        if ('transfer-encoding','chunked') not in lines:
            return 0
        cursor = 0
        while True:
            end = body.index(b'\r\n',cursor)
            size_field = body[cursor:end]
            if policy=='te-raw' and b';' in size_field:
                return 0          # cannot read the size past an extension
            try:
                count = int(size_field.split(b';')[0],16)
            except ValueError:
                return 0
            cursor = end+2
            if count==0:
                return cursor+2
            cursor += count+2
    return 0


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
            header_lines = [(k.lower(),v.strip()) for k,v in (line.split(':',1) for line in lines[1:])]
            headers = {}
            for key,value in header_lines:
                headers.setdefault(key,value)
            wanted = max(_lengths(header_lines) or [0])
            chunked = ('transfer-encoding','chunked') in header_lines
            while len(body)<512:
                if chunked and b'0\r\n\r\n' in body:
                    break
                if not chunked and len(body)>=wanted:
                    break
                body += self.request.recv(4096)
            phase = lines[0].split()[1].rsplit('/',1)[-1]
            seen.append({'peer':self.client_address,'phase':phase,'body':body,
                         'headers':headers,'lines':header_lines})
            if mode=='slow':
                time.sleep(.03 if phase=='probe' else .01)
            front,back = ('cl-first','cl-first')
            if mode=='vulnerable' and phase=='probe':
                front,back = {'CL.TE':('cl-first','te'),'TE.CL':('te','cl-first'),
                    'CL.0':('cl-first','zero'),'0.CL':('zero','cl-first'),
                    'TE.TE':('te','zero'),'CL.CL':('cl-first','cl-last'),
                    'TE.CL-ext':('te','te-raw')}[classification]
            result = {'contract':'udjat-framing-v1','classification':classification,
                'canary':headers['x-udjat-canary'],'front_consumed':consumed(header_lines,body,front),
                'back_consumed':consumed(header_lines,body,back)}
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
                        seen.append({'peer':self.client_address,'phase':phase,'body':bytes(body),
                                     'headers':headers,'lines':list(headers.items())})
                        if mode=='slow':
                            time.sleep(.03 if phase=='probe' else .01)
                        # HTTP/2 frontend consumes DATA; HTTP/1 backend parser model
                        # ignores the translated length only in the vulnerable twin.
                        backend=consumed(list(headers.items()),body,
                            'zero' if mode=='vulnerable' and phase=='probe' else 'cl-first')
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
