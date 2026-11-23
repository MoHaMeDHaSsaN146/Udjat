"""Eight VCS/artifact surfaces, a 403-where-404 case, and a soft-404 catch-all."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request
from unittest.mock import patch

from app.capabilities import vcs_exposure_probe as module
from app.capabilities.base import Context

SOFT_PAGE = "<html><body>" + "welcome " * 20 + "</body></html>"
WEB_XML = ("<web-app><servlet><servlet-name>a</servlet-name></servlet>"
           "<servlet-mapping><url-pattern>/a</url-pattern>"
           "</servlet-mapping></web-app>")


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
        elif path == "/svnwc/.svn/wc.db":
            status, body = 200, "SQLite format 3\x00" + "\x00" * 40
        elif path == "/bzr/.bzr/README":
            status, body = 200, "Bazaar-NG branch format 7\n"
        elif path == "/cvs/CVS/Entries":
            status, body = 200, "/index.php/1.3/2026.01.01.00.00.00//\n"
        elif path == "/webxml/WEB-INF/web.xml":
            status, body = 200, WEB_XML
        elif path.startswith("/denied/.git"):
            status, body = 403, "forbidden"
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
                     "/.svn/wc.db", "/.hg/requires", "/.bzr/README",
                     "/CVS/Entries", "/WEB-INF/web.xml"):
            self.assertIn(path, result.evidence)

    def test_svn_working_copy_database_is_confirmed(self):
        result = self.run_at(self.base + "/svnwc")[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("working-copy database", result.title)

    def test_bazaar_branch_metadata_is_confirmed(self):
        result = self.run_at(self.base + "/bzr")[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("Bazaar", result.title)

    def test_cvs_entries_is_confirmed(self):
        result = self.run_at(self.base + "/cvs")[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("CVS", result.title)

    def test_servlet_descriptor_is_confirmed(self):
        result = self.run_at(self.base + "/webxml")[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("servlet deployment descriptor", result.title)

    def test_a_403_where_the_control_is_404_is_a_candidate(self):
        result = self.run_at(self.base + "/denied")[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("denied instead of missing", result.title)
        self.assertIn("/.git/HEAD=403", result.evidence)
        self.assertIn("covers every VCS", result.evidence)

    def test_legacy_four_candidates_catch_one_of_five_surfaces(self):
        # The four that shipped before the writeup review; wc.db came later.
        legacy_paths = {"/.git/HEAD", "/.git/config", "/.svn/entries",
                        "/.hg/requires"}
        legacy = tuple(c for c in module.CANDIDATES if c[0] in legacy_paths)
        self.assertEqual(len(legacy), 4)
        caught = 0
        with patch.object(module, "CANDIDATES", legacy):
            for path in ("", "/svnwc", "/bzr", "/cvs", "/webxml"):
                if self.run_at(self.base + path)[0].verdict == "confirmed":
                    caught += 1
        self.assertEqual(caught, 1)

    def test_full_table_catches_all_five_surfaces(self):
        caught = 0
        for path in ("", "/svnwc", "/bzr", "/cvs", "/webxml"):
            if self.run_at(self.base + path)[0].verdict == "confirmed":
                caught += 1
        self.assertEqual(caught, 5)


if __name__ == "__main__":
    unittest.main()
