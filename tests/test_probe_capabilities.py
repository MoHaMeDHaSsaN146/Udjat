"""Generic probe engine, WebSocket probe and ZIP builder tests."""

from __future__ import annotations

import base64
import http.server
import json
import threading
import unittest
import zipfile
import io

from app import probe_http, ws_probe, zip_builder


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list[dict] = []

    def log_message(self, *args):  # silence the test server
        pass

    def _reply(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.seen.append({"method": self.command,
                          "path": self.path,
                          "headers": dict(self.headers),
                          "body": body})
        payload = json.dumps({"method": self.command,
                              "len": len(body),
                              "x-test": self.headers.get("X-Test", "")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _reply
    do_POST = _reply
    do_PUT = _reply
    do_PATCH = _reply
    do_DELETE = _reply
    do_HEAD = _reply
    do_OPTIONS = _reply


class ProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_custom_headers_and_delete(self):
        result = probe_http.request_once(
            self.base + "/x", "DELETE", b"body",
            {"X-Test": "hello", "Content-Type": "text/plain"}, 5)
        self.assertEqual(result["status"], 200)
        self.assertIn('"x-test": "hello"', result["body"])
        self.assertEqual(_Handler.seen[-1]["method"], "DELETE")

    def test_blocked_header_is_refused(self):
        with self.assertRaises(probe_http.ProbeInputError):
            probe_http.parse_headers({"Host": "evil"})
        with self.assertRaises(probe_http.ProbeInputError):
            probe_http.parse_headers("not json")

    def test_large_and_base64_bodies(self):
        data = b"A" * 120_000
        self.assertEqual(len(probe_http.decode_body("", base64.b64encode(data).decode())), 120_000)
        self.assertEqual(len(probe_http.decode_body("x" * 120_000)), 120_000)
        with self.assertRaises(probe_http.ProbeInputError):
            probe_http.decode_body("x" * (probe_http.MAX_BODY + 1))

    def test_concurrent_burst(self):
        burst = probe_http.request_burst(
            self.base + "/race", "POST", b"1", {"X-Test": "race"}, 10, 5)
        self.assertEqual(burst["count"], 5)
        self.assertEqual([r["status"] for r in burst["results"]], [200] * 5)
        self.assertEqual(sum(1 for r in _Handler.seen
                             if r["path"] == "/race"), 5)

    def test_permit_refusal_is_reported_per_slot(self):
        burst = probe_http.request_burst(
            self.base + "/denied", "DELETE", None, {}, 5, 2,
            permit=lambda: (_ for _ in ()).throw(PermissionError("no")))
        self.assertEqual(len(burst["results"]), 2)
        self.assertTrue(all(r["error"] == "no" for r in burst["results"]))


class WsTests(unittest.TestCase):
    def test_socketio_frames(self):
        frames = ws_probe.parse_messages(
            '[{"event": "verifyX", "data": ["a"]}, "40"]')
        self.assertEqual(frames, ['42["verifyX",["a"]]', "40"])

    def test_bad_messages(self):
        with self.assertRaises(ws_probe.WsProbeError):
            ws_probe.parse_messages('{"event": "x"}')
        with self.assertRaises(ws_probe.WsProbeError):
            ws_probe.parse_messages("[42]")


class ZipTests(unittest.TestCase):
    def test_stored_zip_preserves_traversal_name_and_crc(self):
        payload = b"WEBVTT\n\n</script><script>alert(`xss`)</script>"
        data = zip_builder.build_stored_zip(
            [("../../videos/owasp_promo.vtt", payload)])
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            info = archive.infolist()[0]
            self.assertEqual(info.filename, "../../videos/owasp_promo.vtt")
            self.assertEqual(info.compress_type, zipfile.ZIP_STORED)
            self.assertEqual(archive.read(info), payload)


if __name__ == "__main__":
    unittest.main()
