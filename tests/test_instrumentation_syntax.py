"""The instrumentation module must import without a SyntaxWarning.

`CLICK_LOCATION_ANCHOR_JS` carried a JS regex with ``\\s`` inside a normal
triple-quoted string. Python keeps the backslash, so the click helper works
today, but it emits ``SyntaxWarning: invalid escape sequence`` on every compile
— visible in every test run — and a future Python turns that warning into an
error at import, which would take the whole browser layer down.

The check runs in a subprocess so the warning is raised from a fresh compile
rather than from an already-imported module, and with bytecode writing off so a
cached .pyc cannot hide it.
"""

import os
import subprocess
import sys
import unittest

from app.config import ROOT


class InstrumentationSyntaxTests(unittest.TestCase):
    def test_the_module_imports_with_warnings_as_errors(self):
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env.pop("PYTHONWARNINGS", None)
        result = subprocess.run(
            [sys.executable, "-W", "error::SyntaxWarning", "-c",
             "import app.browser.instrumentation"],
            cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr[-800:])

    def test_the_click_helper_kept_its_regex(self):
        from app.browser.instrumentation import CLICK_LOCATION_ANCHOR_JS

        # The raw prefix must not have eaten the escape: the JS engine needs \s.
        self.assertIn(r"location\s*", CLICK_LOCATION_ANCHOR_JS)


if __name__ == "__main__":
    unittest.main()
