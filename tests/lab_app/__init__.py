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
