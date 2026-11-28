"""SSE: a stream the page subscribes to is judged by what arrives anonymously."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import sse_stream_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "open"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if self.path == "/events":
            if Handler.mode != "closed":
                raw = b"data: {\"user\": \"demo\"}\n\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
            else:
                raw = b"forbidden"
                self.send_response(403)
                self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if Handler.mode == "no-stream":
            body = "<html><p>static page</p></html>"
        elif Handler.mode == "link":
            body = ('<html><link rel="alternate" type="text/event-stream"'
                    ' href="/events"></html>')
        else:
            body = ('<html><script>const s = new EventSource("/events");'
                    '</script></html>')
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class SseStreamTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode):
        Handler.mode = mode
        return module.run(Context(self.base, opener=urllib.request.urlopen))[0]

    def test_an_anonymous_stream_is_a_candidate(self):
        result = self._run("open")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["events"], 1)

    def test_a_link_element_is_found_too(self):
        self.assertEqual(self._run("link").verdict, "candidate")

    def test_a_refused_stream_is_negative(self):
        self.assertEqual(self._run("closed").verdict, "negative")

    def test_a_page_without_a_stream_is_negative(self):
        self.assertEqual(self._run("no-stream").verdict, "negative")

    def test_two_requests_at_most(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        Handler.mode = "open"
        module.run(ctx)
        self.assertEqual(ctx.requests, 2)


if __name__ == "__main__":
    unittest.main()
