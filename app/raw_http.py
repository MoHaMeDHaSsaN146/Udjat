"""One bounded HTTP/1 probe per connection, without environment proxies."""
import socket
import ssl
import time
from urllib.parse import urlsplit

from app import budget, runtime, scope, services

MAX_RESPONSE = 65536


def exchange(url, headers, body, *, timeout=5, http2=False, extra_lines=None):
    """Send one inert POST; charge admission before opening the socket.

    ``extra_lines`` appends header lines after the mapping, which is the only
    way to express a duplicate `Content-Length` or a second, obfuscated
    `Transfer-Encoding` — the framing classes a proxy and its backend can read
    differently.
    """
    ctx = runtime.current.get()
    if ctx is None or ctx.get('request_cap') != 12:
        raise PermissionError('raw HTTP requires an audited 12-probe context')
    scope.check_or_raise(url, ctx['project'].project_dir)
    parts = urlsplit(url)
    host, port, scheme = services.identity(url)
    path = parts.path or '/'
    if parts.query:
        path += '?' + parts.query
    if not path.isascii() or any(ord(c) < 33 for c in path):
        raise ValueError('raw path must be encoded ASCII')
    if not 0 < timeout <= 5 or len(body) > 256:
        raise ValueError('raw probe bounds exceeded')
    allowed = {'Content-Length', 'Transfer-Encoding', 'X-Udjat-Canary'}
    lines = list(headers.items()) + list(extra_lines or [])
    if len(lines) > 8:
        raise ValueError('too many raw probe header lines')
    for k, v in lines:
        if k not in allowed or not isinstance(v, str):
            raise ValueError('invalid raw probe header')
        if '\r' in v or '\n' in v:
            raise ValueError('invalid raw probe header')
    authority = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
    wire = (f'POST {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n' +
            ''.join(f'{k}: {v}\r\n' for k,v in lines) + '\r\n').encode('ascii') + body
    h2_connection = None
    if http2:
        from h2.connection import H2Connection
        from h2.config import H2Configuration
        h2_connection = H2Connection(config=H2Configuration(header_encoding='utf-8'))
        h2_connection.initiate_connection()
        h2_connection.send_headers(1,[(':method','POST'),(':scheme',scheme),(':authority',authority),(':path',path)]+
            [(k.lower(),v) for k,v in lines])
        h2_connection.send_data(1,body,end_stream=True)
        wire = h2_connection.data_to_send()
    import threading
    with ctx.setdefault('request_count_lock', threading.Lock()):
        if ctx.get('request_count', 0) >= 12:
            raise PermissionError('12-probe cap exhausted')
        ctx['request_count'] = ctx.get('request_count', 0) + 1
    manager = budget.Budget()
    _, source = budget.identity(url)
    token = manager.acquire(host, source, {'project':ctx['project'].name, 'scan_id':ctx['scan_id']}, max_wait=5)
    failed, status, response_headers, payload = True, None, {}, b''
    started = time.monotonic()
    try:
        with socket.create_connection((host,port), timeout=timeout) as plain:
            context = ssl.create_default_context()
            if http2:
                context.set_alpn_protocols(['h2'])
            plain.settimeout(max(.001,timeout-(time.monotonic()-started)))
            connection = context.wrap_socket(plain,server_hostname=host) if scheme=='https' else plain
            with connection:
                if http2 and scheme=='https' and connection.selected_alpn_protocol()!='h2':
                    raise OSError('HTTP/2 ALPN unavailable; no downgrade fallback')
                connection.settimeout(max(.001, timeout-(time.monotonic()-started)))
                connection.sendall(wire)
                if http2:
                    status,response_headers,payload = receive_h2(connection,h2_connection,started,timeout)
                    ctx.setdefault('observed_services',set()).add((host,port,scheme))
                    from app.evidence_store import capture
                    capture(ctx,url,headers,response_headers,payload)
                    failed = False
                    return status,response_headers,payload,time.monotonic()-started
                data = bytearray()
                while True:
                    remaining = timeout-(time.monotonic()-started)
                    if remaining <= 0:
                        raise TimeoutError('probe deadline exceeded')
                    connection.settimeout(remaining)
                    block = connection.recv(min(4096, MAX_RESPONSE+1-len(data)))
                    if not block:
                        break
                    data.extend(block)
                    if len(data) > MAX_RESPONSE:
                        raise OSError('probe response exceeds cap')
        head, separator, payload = bytes(data).partition(b'\r\n\r\n')
        if not separator:
            raise OSError('incomplete HTTP response')
        lines = head.decode('iso-8859-1').split('\r\n')
        status_line = lines[0].split()
        if len(status_line)<2 or not status_line[0].startswith('HTTP/1.') or not status_line[1].isdigit():
            raise OSError('invalid HTTP status line')
        status = int(status_line[1])
        for line in lines[1:]:
            key, sep, value = line.partition(':')
            if not sep or key.lower() in response_headers:
                raise OSError('ambiguous response headers')
            response_headers[key.lower()] = value.strip()
        if 'transfer-encoding' in response_headers or int(response_headers.get('content-length',len(payload))) != len(payload):
            raise OSError('unsupported or incomplete response framing')
        ctx.setdefault('observed_services',set()).add((host,port,scheme))
        from app.evidence_store import capture
        capture(ctx,url,headers,response_headers,payload)
        failed = False
        return status, response_headers, payload, time.monotonic()-started
    finally:
        manager.finish(token,status,response_headers,payload,error=failed)


def receive_h2(connection, protocol, started, timeout):
    """Read one bounded stream; never admit pushes or another application stream."""
    from h2 import events
    headers, payload, received = {}, bytearray(), 0
    while True:
        remaining = timeout-(time.monotonic()-started)
        if remaining <= 0:
            raise TimeoutError('HTTP/2 deadline exceeded')
        connection.settimeout(remaining)
        block = connection.recv(4096)
        received += len(block)
        if not block or received>MAX_RESPONSE:
            raise OSError('HTTP/2 response missing or exceeds cap')
        for event in protocol.receive_data(block):
            if isinstance(event,(events.StreamReset,events.ConnectionTerminated,events.PushedStreamReceived)):
                raise OSError('HTTP/2 stream refused or unexpected push')
            if isinstance(event,events.ResponseReceived):
                for key,value in event.headers:
                    headers[key]=headers[key]+'; '+value if key in headers else value
            elif isinstance(event,events.DataReceived):
                if event.stream_id!=1:
                    raise OSError('unexpected HTTP/2 stream')
                payload.extend(event.data)
                protocol.acknowledge_received_data(event.flow_controlled_length,event.stream_id)
            elif isinstance(event,events.StreamEnded):
                if event.stream_id!=1 or ':status' not in headers:
                    raise OSError('incomplete HTTP/2 response')
                return int(headers.pop(':status')),headers,bytes(payload)
        pending = protocol.data_to_send()
        if pending:
            connection.sendall(pending)
