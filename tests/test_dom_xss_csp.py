"""A CSP refusal is evidence; a guess between "CSP or inert sink" is not.

dom_xss reported ``canary reached innerHTML but no script executed (CSP or an
inert sink)`` — two different facts behind one sentence, and neither proven.
The page-side instrumentation now records ``securitypolicyviolation`` events,
which the browser fires only when it actually refused to execute something, so
the note names the directive that blocked the probe instead of offering a
choice.

That distinction matters for the verdict: a probe behind a strict CSP cannot
tell a safe page from a vulnerable one, so "nothing ran" must not read as clean.
"""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from app.browser.config import Instrumentation
from app.browser.detectors.base import Probe
from app.browser.detectors.dom_xss import DETECTOR as DOM_XSS
from app.browser.detectors.dom_xss import csp_blocked
from app.browser.instrumentation import SNAPSHOT_JS, build_init_script
from app.browser.manager import Observation

TOKEN = "udjatxssabc123"


def _probe(vector="markup"):
    return Probe(detector=DOM_XSS.name, candidate_url="https://shop.test/search",
                 url=f"https://shop.test/search?q={TOKEN}", token=TOKEN, param="q",
                 payload=f"<img src=x onerror=window.__UDJAT__.hit('dom_xss','{TOKEN}')>",
                 extra={"vector": vector, "client_fragment": False})


def _obs(csp=None, html=None):
    return Observation(probe_url=f"https://shop.test/search?q={TOKEN}", ok=True,
                       snapshot={
                           "text": "",
                           "html": html if html is not None else f"<div>{TOKEN}</div>",
                           "events": [{"sink": "innerHTML", "kind": "sink",
                                       "detail": f"<img src=x onerror=...{TOKEN}...>",
                                       "stack": "at render"}],
                           "hits": [],
                           "csp": csp or [],
                       })


class CspViolationTests(unittest.TestCase):
    def test_a_blocked_inline_handler_names_the_directive(self):
        obs = _obs(csp=[{"directive": "script-src-attr", "blocked": "inline",
                         "sample": ""}])
        self.assertIsNone(DOM_XSS.evaluate(_probe(), obs))
        note = DOM_XSS.inconclusive(_probe(), obs)
        self.assertIn("script-src-attr", note)
        self.assertIn("blocked its execution", note)
        self.assertIn("cannot distinguish a safe page from a vulnerable one", note)
        self.assertNotIn("or an inert sink", note)

    def test_without_a_violation_csp_is_not_blamed(self):
        note = DOM_XSS.inconclusive(_probe(), _obs())
        self.assertIn("no CSP violation was recorded", note)
        self.assertNotIn("script-src", note)

    def test_a_violation_for_another_token_is_not_attributed(self):
        obs = _obs(csp=[{"directive": "script-src", "blocked": "inline",
                         "sample": "someOtherToken"}],
                   html="<div>no canary here</div>")
        self.assertIsNone(csp_blocked(obs, TOKEN))
        self.assertIn("no CSP violation was recorded",
                      DOM_XSS.inconclusive(_probe(), obs))

    def test_a_non_script_directive_is_not_a_blocked_probe(self):
        # img-src blocking an image says nothing about whether a handler ran.
        obs = _obs(csp=[{"directive": "img-src", "blocked": "https://x.test/a.png",
                         "sample": ""}])
        self.assertIsNone(csp_blocked(obs, TOKEN))


class InstrumentationRecordsViolationsTests(unittest.TestCase):
    def setUp(self):
        self.script = build_init_script(Instrumentation(), TOKEN)

    def test_the_listener_is_installed_and_exposed(self):
        self.assertIn("securitypolicyviolation", self.script)
        self.assertIn("csp: csp", self.script)
        self.assertIn("csp: U.csp", SNAPSHOT_JS)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_the_generated_script_is_valid_javascript(self):
        with tempfile.NamedTemporaryFile("w", suffix=".js",
                                         delete=False, encoding="utf-8") as fh:
            fh.write(self.script)
            path = fh.name
        try:
            result = subprocess.run(["node", "--check", path], text=True,
                                    capture_output=True, timeout=30)
        finally:
            Path(path).unlink(missing_ok=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
