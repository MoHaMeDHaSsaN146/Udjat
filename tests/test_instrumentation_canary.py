"""The canary must be recognised after the page escapes it.

`has(v)` was `v.indexOf(TOKEN)`. A sink is usually fed markup, not plain text:
an app that escapes the payload hands `innerHTML` `&#117;djat…`, the browser
decodes it and the script runs — while a raw indexOf sees nothing. That is a
silent false negative in the one place the canary exists.

The generated script now decodes entities (detached textarea) and URI
components before giving up. These tests pin the script's shape and that it is
valid JavaScript; the decoding itself is exercised end-to-end by the live
browser tests, which need Chromium.
"""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from app.browser.config import Instrumentation
from app.browser.instrumentation import build_init_script


class CanaryDecodingTests(unittest.TestCase):
    def setUp(self):
        self.script = build_init_script(Instrumentation(), "udjatabc123")

    def test_the_matcher_decodes_entities_and_uri_components(self):
        self.assertIn("const decode", self.script)
        self.assertIn("createElement('textarea')", self.script)
        self.assertIn("decode(v).indexOf(TOKEN)", self.script)
        self.assertIn("decodeURIComponent(v).indexOf(TOKEN)", self.script)

    def test_the_raw_match_is_still_tried_first(self):
        self.assertIn("v.indexOf(TOKEN)", self.script)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_the_generated_script_is_valid_javascript(self):
        # Syntax only: node has no DOM, so the decode path cannot execute here.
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
