"""The harness may not record a success it cannot show.

Measured on the 2026-11-14 evidence file: three IDOR attempts were written as
``passed`` with ``requests: []``. They really did pass — the lesson returned
``lessonCompleted: true`` — but the requests lived on a second client that was
never merged, so the file contained a claim with no evidence. A reader cannot
tell that apart from an invented pass.

Two fixes, both pinned here:

* ``_idor_client(parent)`` shares the parent's log list, so a secondary session
  writes into the attempt's one evidence trail;
* ``run_attempts`` fails closed when an attempt reports success with an empty
  log, and the run exits non-zero.

This is lab tooling, not part of ``app/``: it is excluded from
``unittest discover -s tests`` and must be run explicitly:

    python -m unittest labs.webgoat.test_harness_evidence
"""

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

MODULE_PATH = Path(__file__).with_name("solve_webgoat.py")
_spec = importlib.util.spec_from_file_location("solve_webgoat_under_test", MODULE_PATH)
wg = importlib.util.module_from_spec(_spec)
# dataclasses resolves annotations through sys.modules[cls.__module__], so the
# module must be registered before it is executed.
sys.modules[_spec.name] = wg
_spec.loader.exec_module(wg)


def _fake_client(log=None):
    return SimpleNamespace(
        log=[] if log is None else log,
        post=lambda *a, **k: SimpleNamespace(lesson_completed=True),
    )


class EvidenceGuardTests(unittest.TestCase):
    def test_a_pass_without_a_request_is_an_error(self):
        attempt = wg.Attempt("fake", "Lesson", "Assignment",
                             lambda client: wg.Outcome(True))
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"WEBGOAT_PASSWORD": "test"}), \
                    patch.object(wg, "login", return_value=_fake_client()), \
                    patch.object(wg, "ATTEMPTS", [attempt]), \
                    patch.object(wg, "EVIDENCE_DIR", Path(tmp)):
                code = wg.run_attempts([])
            written = list(Path(tmp).glob("solve-*.json"))
            self.assertEqual(1, len(written), "no evidence file was written")
            data = json.loads(written[0].read_text(encoding="utf-8"))
        self.assertEqual(1, code, "an unsupported pass must not exit 0")
        self.assertEqual("error", data["results"][0]["status"])
        self.assertIn("evidence guard", data["results"][0]["error"])
        self.assertEqual(0, data["passed"])
        self.assertEqual(1, data["errors"])


class IdoEvidenceTests(unittest.TestCase):
    def test_the_secondary_client_writes_into_the_attempt_log(self):
        parent = SimpleNamespace(log=[])
        child = _fake_client()
        with patch.dict(os.environ, {"WEBGOAT_PASSWORD": "test"}), \
                patch.object(wg, "login", return_value=child):
            got = wg._idor_client(parent)
        self.assertIs(got.log, parent.log,
                      "the IDOR client must share the attempt's evidence trail")

    def test_without_a_parent_the_client_keeps_its_own_log(self):
        child = _fake_client()
        with patch.dict(os.environ, {"WEBGOAT_PASSWORD": "test"}), \
                patch.object(wg, "login", return_value=child):
            got = wg._idor_client()
        self.assertIs(got.log, child.log)

    def test_the_own_profile_attempt_does_not_duplicate_its_log(self):
        """A shared list plus a manual extend would double every request."""

        class _Recorder:
            def __init__(self):
                self.log = []

            def post(self, *a, **k):
                self.log.append({"step": "post"})
                return SimpleNamespace(lesson_completed=True, json={})

            def get(self, *a, **k):
                self.log.append({"step": "get"})
                return SimpleNamespace(lesson_completed=True, json={"userId": "1"})

        recorder = _Recorder()
        parent = SimpleNamespace(log=recorder.log)
        with patch.dict(os.environ, {"WEBGOAT_PASSWORD": "test"}), \
                patch.object(wg, "login", return_value=recorder):
            outcome = wg.idor_own_profile(parent)
        self.assertTrue(outcome.success)
        self.assertEqual(2, len(parent.log),
                         f"expected one login and one profile GET, got {parent.log}")


class CsrfEvidenceTests(unittest.TestCase):
    """A failed attempt still has to show what it sent.

    `csrf_login` created its own client for registration, made the request, and
    returned `Outcome(False)` on a non-redirect status *before* merging the log.
    The row was then written as `failed` with `requests: []` — the same defect
    class as the IDOR rows, on the failure path where nobody was looking.
    """

    def test_a_failed_registration_still_records_its_request(self):
        class _Failing:
            def __init__(self):
                self.log = []

            def post(self, path, data=None, **kw):
                self.log.append({"method": "POST", "path": path, "status": 500})
                return SimpleNamespace(status=500, lesson_completed=False)

        failing = _Failing()
        parent = SimpleNamespace(log=[])
        with patch.object(wg, "Client", return_value=failing):
            outcome = wg.csrf_login(parent)
        self.assertFalse(outcome.success)
        self.assertEqual(1, len(parent.log),
                         "the failed registration must still be evidence")
        self.assertEqual("/WebGoat/register.mvc", parent.log[0]["path"])

    def test_the_success_path_records_both_requests_once(self):
        class _Ok:
            def __init__(self):
                self.log = []

            def post(self, path, data=None, **kw):
                code = 302 if "register" in path else 200
                self.log.append({"method": "POST", "path": path, "status": code})
                return SimpleNamespace(status=code,
                                       lesson_completed="csrf/login" in path)

        ok = _Ok()
        parent = SimpleNamespace(log=[])
        with patch.object(wg, "Client", return_value=ok):
            outcome = wg.csrf_login(parent)
        self.assertTrue(outcome.success)
        self.assertEqual(["/WebGoat/register.mvc", "/WebGoat/csrf/login"],
                         [e["path"] for e in parent.log])


if __name__ == "__main__":
    unittest.main()
