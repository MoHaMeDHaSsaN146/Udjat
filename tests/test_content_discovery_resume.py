"""content_discovery budget-safe resume (2026-12-15).

Covers the 300s timeout losing partial results on a 1 req/s target, the
wordlist never being finished across scans, and wasted budget on hosts whose
unknown path answers 200 (SPA) or 403 (WAF).
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from app.collectors import content_discovery as cd


class ChunkMathTests(unittest.TestCase):
    def test_chunk_size_scales_with_rate_and_is_bounded(self):
        self.assertEqual(cd.chunk_size(1),
                         max(cd.CHUNK_MIN, min(cd.CHUNK_MAX, cd.CHUNK_SECONDS)))
        self.assertGreater(cd.chunk_size(5), cd.chunk_size(1))
        self.assertLessEqual(cd.chunk_size(100), cd.CHUNK_MAX)
        self.assertEqual(cd.chunk_size(5, total=3), 3)

    def test_chunk_timeout_has_slack_and_stays_bounded(self):
        self.assertGreaterEqual(cd._chunk_timeout(50, 5), 60)
        self.assertLessEqual(cd._chunk_timeout(500, 1), cd.TIMEOUT)


class WordlistTests(unittest.TestCase):
    def test_comments_and_blank_lines_are_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "w.txt"
            path.write_text("# comment\n\nadmin\napi/\n  login  \n",
                            encoding="utf-8")
            self.assertEqual(cd._read_words(path), ["admin", "api/", "login"])

    def test_env_path_overrides_the_bundled_wordlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "w.txt"
            path.write_text("x\n", encoding="utf-8")
            with mock.patch.dict(os.environ,
                                 {"UDJAT_CONTENT_WORDLIST": str(path)}):
                self.assertEqual(cd._wordlist(), path)


class BaselineTests(unittest.TestCase):
    def test_soft_200_spa_fallback_is_rejected(self):
        self.assertTrue(cd.baseline_rejects(200, "text/html"))
        self.assertTrue(cd.baseline_rejects(204, "application/json"))

    def test_waf_403_and_429_are_rejected(self):
        self.assertTrue(cd.baseline_rejects(403, "text/html"))
        self.assertTrue(cd.baseline_rejects(429, "application/json"))
        self.assertTrue(cd.baseline_rejects(503, "text/html"))

    def test_clean_404_and_401_are_usable(self):
        self.assertFalse(cd.baseline_rejects(404, "application/json"))
        self.assertFalse(cd.baseline_rejects(401, "application/json"))


class UsableBaseTests(unittest.TestCase):
    @staticmethod
    def _response(status, ctype):
        class Resp:
            headers = {"content-type": ctype}

            def __init__(self):
                self.status = status

            def read(self, _n=None):
                return b""

            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

        return Resp()

    def test_spa_200_baseline_is_skipped(self):
        with mock.patch.object(cd, "target_urlopen",
                               return_value=self._response(200, "text/html")):
            self.assertIsNone(cd._usable_base("spa.test"))

    def test_cloudflare_403_baseline_is_skipped(self):
        err = urllib.error.HTTPError("https://waf.test/x", 403, "Forbidden",
                                     {"content-type": "text/html"}, None)
        with mock.patch.object(cd, "target_urlopen", side_effect=err):
            self.assertIsNone(cd._usable_base("waf.test"))

    def test_clean_404_baseline_returns_the_base(self):
        err = urllib.error.HTTPError("https://api.test/x", 404, "Not Found",
                                     {"content-type": "application/json"}, None)
        with mock.patch.object(cd, "target_urlopen", side_effect=err):
            self.assertEqual(cd._usable_base("api.test"), "https://api.test")


class ResumeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.work = self.root / "run"
        self.work.mkdir()
        self.words = self.root / "words.txt"
        self.words.write_text("\n".join(f"p{i}" for i in range(10)) + "\n",
                              encoding="utf-8")
        self.project = SimpleNamespace(name="p", root_target="h.test",
                                       project_dir=self.root,
                                       db_path=self.root / "project.db",
                                       scope_path=self.root / ".scope")

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, *, timed_out=False, env=None, hosts=("h.test",),
             usable=None, chunk=4, status=200):
        calls = []

        def fake_run(argv, timeout=None, **kwargs):
            calls.append({"argv": list(argv), "timeout": timeout})
            base = argv[argv.index("-u") + 1]
            word = Path(argv[argv.index("-w") + 1]).read_text(
                encoding="utf-8").splitlines()[0]
            out = Path(argv[argv.index("-o") + 1])
            row = {"type": "response", "url": f"{base}/{word}",
                   "status": status}
            out.write_text(json.dumps(row) + "\n", encoding="utf-8")
            return SimpleNamespace(returncode=124 if timed_out else 0,
                                   stdout="", stderr="", timed_out=timed_out)

        usable = usable or (lambda host: f"https://{host}")
        extra = {"UDJAT_CONTENT_WORDLIST": str(self.words),
                 **{k: v for k, v in (env or {}).items()}}
        with mock.patch.dict(os.environ, extra, clear=False), \
                mock.patch.object(cd, "_alive_hosts",
                                  return_value=list(hosts)), \
                mock.patch.object(cd, "_usable_base",
                                  side_effect=lambda host: usable(host)), \
                mock.patch.object(cd, "_limits", return_value=(10, 5)), \
                mock.patch.object(cd, "chunk_size", return_value=chunk), \
                mock.patch.object(cd.scope, "check_or_raise",
                                  return_value=None), \
                mock.patch.object(cd._shell, "which",
                                  side_effect=lambda b: b == "feroxbuster"), \
                mock.patch.object(cd._shell, "run", side_effect=fake_run):
            findings = cd.run(self.project, self.work)
        return findings, calls

    def _state(self):
        return json.loads((self.root / cd.STATE_NAME).read_text(
            encoding="utf-8"))

    def test_partial_results_are_kept_on_timeout_and_cursor_does_not_move(self):
        findings, calls = self._run(timed_out=True)
        self.assertEqual(len(calls), 1)
        self.assertEqual([f.endpoint_path for f in findings], ["/p0"])
        self.assertEqual(self._state()["hosts"]["h.test"]["offset"], 0)
        self.assertTrue(self._state()["hosts"]["h.test"]["last_timed_out"])

    def test_cursor_resumes_from_the_next_chunk(self):
        findings, _ = self._run()
        self.assertEqual([f.endpoint_path for f in findings], ["/p0"])
        self.assertEqual(self._state()["hosts"]["h.test"]["offset"], 4)

        findings2, calls2 = self._run()
        words = Path(calls2[0]["argv"][calls2[0]["argv"].index("-w") + 1]
                     ).read_text(encoding="utf-8").splitlines()
        self.assertEqual(words, ["p4", "p5", "p6", "p7"])
        self.assertEqual([f.endpoint_path for f in findings2], ["/p4"])
        self.assertEqual(self._state()["hosts"]["h.test"]["offset"], 8)

        findings3, _ = self._run()
        self.assertEqual([f.endpoint_path for f in findings3], ["/p8"])
        self.assertEqual(self._state()["hosts"]["h.test"]["offset"], 10)
        self.assertTrue(self._state()["hosts"]["h.test"]["done"])

        findings4, calls4 = self._run()
        self.assertEqual(findings4, [])
        self.assertEqual(calls4, [])

    def test_403_rows_are_dropped_without_blocking_the_cursor(self):
        findings, calls = self._run(status=403)
        self.assertEqual(len(calls), 1)
        self.assertEqual(findings, [])
        self.assertEqual(self._state()["hosts"]["h.test"]["offset"], 4)

    def test_changed_wordlist_resets_the_old_cursor(self):
        self._run()
        self.assertEqual(self._state()["hosts"]["h.test"]["offset"], 4)
        self.words.write_text("a\nb\nc\n", encoding="utf-8")
        _, calls = self._run()
        self.assertEqual(
            Path(calls[0]["argv"][calls[0]["argv"].index("-w") + 1]
                 ).read_text(encoding="utf-8").splitlines(), ["a", "b", "c"])

    def test_env_host_override_is_used_instead_of_alive_hosts(self):
        _, calls = self._run(env={"UDJAT_CONTENT_HOSTS": "a.test,b.test"})
        bases = [c["argv"][c["argv"].index("-u") + 1] for c in calls]
        self.assertEqual(bases, ["https://a.test", "https://b.test"])

    def test_rejected_baseline_host_is_skipped(self):
        findings, calls = self._run(
            hosts=("spa.test", "waf.test", "api.test"),
            usable=lambda host: None if host != "api.test" else
            "https://api.test")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["argv"][calls[0]["argv"].index("-u") + 1],
                         "https://api.test")
        self.assertEqual(len(findings), 1)
        self.assertIn("api.test", self._state()["hosts"])
        self.assertNotIn("spa.test", self._state()["hosts"])

    def test_chunks_per_host_env_loops_within_one_run(self):
        findings, calls = self._run(
            env={"UDJAT_CONTENT_CHUNKS_PER_HOST": "2"})
        self.assertEqual(len(calls), 2)
        self.assertEqual([f.endpoint_path for f in findings], ["/p0", "/p4"])
        self.assertEqual(self._state()["hosts"]["h.test"]["offset"], 8)


if __name__ == "__main__":
    unittest.main()
