"""Four VCS surfaces: git, svn, hg, and a soft-404 catch-all."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import vcs_exposure_probe as module
from app.capabilities.base import Context

SOFT_PAGE = "<html><body>" + "welcome " * 20 + "</body></html>"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        status, body = 404, "not found"
        if path == "/.git/HEAD":
            status, body = 200, "ref: refs/heads/main\n"
        elif path == "/.git/config":
            status, body = 200, ("[core]\n\trepositoryformatversion = 0\n"
                                 "\tbare = false\n")
        elif path == "/.svn/entries":
            status, body = 200, "12\n\ndir\n1234\n"
        elif path == "/.hg/requires":
            status, body = 200, "revlogv1\nstore\nfncache\n"
        elif path == "/soft/.git/HEAD" or path.startswith("/soft/"):
            status, body = 200, SOFT_PAGE
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class VcsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def run_at(self, base):
        return module.run(Context(base, opener=urllib.request.urlopen))

    def test_git_head_is_confirmed(self):
        result = self.run_at(self.base)[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("git HEAD", result.title)

    def test_a_soft_404_is_inconclusive(self):
        result = self.run_at(self.base + "/soft")[0]
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_a_clean_host_is_negative(self):
        result = self.run_at(self.base + "/nowhere")[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("control", result.evidence)

    def test_every_candidate_is_probed(self):
        result = self.run_at(self.base + "/nowhere")[0]
        for path in ("/.git/HEAD", "/.git/config", "/.svn/entries",
                     "/.hg/requires"):
            self.assertIn(path, result.evidence)


if __name__ == "__main__":
    unittest.main()
