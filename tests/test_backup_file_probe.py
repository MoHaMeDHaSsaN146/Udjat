"""Backup files: a real archive, a clean 404, and a soft-404 that answers HTML."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import backup_file_probe as module
from app.capabilities.base import Context

ZIP = b"PK\x03\x04" + b"lab-archive" * 8
SQL = b"-- MySQL dump 10.13\nCREATE TABLE `users` (id int);\n"
MDB = b"\x00\x01\x00\x00Standard Jet DB\x00" + b"\x00" * 32
SQLITE = b"SQLite format 3\x00" + b"\x00" * 32
GZIP = b"\x1f\x8b\x08\x00" + b"lab-gzip" * 4


def _handler(files: dict[str, tuple[bytes, int, str]], soft: bool = False):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):  # noqa: N802 - http.server contract
            path = self.path.split("?")[0]
            if path in files:
                body, status, ctype = files[path]
            elif soft:
                body, status, ctype = b"<html>app</html>", 200, "text/html"
            else:
                body, status, ctype = b"<html>not found</html>", 404, "text/html"
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def _serve(handler) -> tuple[http.server.ThreadingHTTPServer, str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


class BackupFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers = []
        cls.hit, cls.hit_base = _serve(_handler({
            "/backup.zip": (ZIP, 200, "application/zip"),
            "/db.sql": (SQL, 200, "text/plain")}))
        cls.servers.append(cls.hit)
        cls.clean, cls.clean_base = _serve(_handler({}))
        cls.servers.append(cls.clean)
        cls.soft, cls.soft_base = _serve(_handler({}, soft=True))
        cls.servers.append(cls.soft)

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.shutdown()
            server.server_close()

    def test_a_profile_declared_backup_name_is_read(self):
        server, base = _serve(_handler({
            "/pve-host-backup.tar.gz": (GZIP, 200, "application/gzip")}))
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        ctx = Context(base, profile={"settings": {
            "backup_names": ["/pve-host-backup.tar.gz"]}},
            opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertEqual(result.raw["kind"], "gzip")

    def verdict(self, base):
        ctx = Context(base, opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_served_zip_is_confirmed(self):
        result = self.verdict(self.hit_base)
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("zip", result.evidence)

    def test_a_clean_404_is_negative(self):
        result = self.verdict(self.clean_base)
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("control 404", result.evidence)

    def test_a_soft_404_is_not_a_hit(self):
        result = self.verdict(self.soft_base)
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("soft-404", result.evidence)

    def test_the_signatures_are_read_from_the_bytes(self):
        self.assertEqual(module._kind(ZIP), "zip")
        self.assertEqual(module._kind(SQL), "sql-dump")
        self.assertEqual(module._kind(MDB), "access-db")
        self.assertEqual(module._kind(SQLITE), "sqlite")
        self.assertEqual(module._kind(b"Rar!\x1a\x07\x00"), "rar")
        self.assertEqual(module._kind(b"7z\xbc\xaf\x27\x1c"), "7z")
        self.assertEqual(module._kind(b"<html>"), "")

    def test_a_served_access_database_is_confirmed(self):
        server, base = _serve(_handler({"/database.mdb": (MDB, 200, "application/x-msaccess")}))
        try:
            result = self.verdict(base)
            self.assertEqual(result.verdict, "confirmed", result.evidence)
            self.assertIn("access-db", result.evidence)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
