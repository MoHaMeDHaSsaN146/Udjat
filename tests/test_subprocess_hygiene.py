"""Static hygiene rules for the test suite (2026-11-07).

A single test hung the full suite for up to an hour on a host that has ffuf
installed: `test_post_dedup_keeps_variants_get_merges` let the ENGINE be a host
fact (`ffuf_available()`), so on a box without ffuf it took the Python fallback
it had mocked, and on a box with ffuf it shelled out for real with
`timeout=3600` against `http://example.test`, which never resolves. The same
test passed in one environment and blocked the other, which is the worst kind
of test: it looks green until it is not.

These rules are enforced by scanning the test sources with `ast`, so the next
test cannot repeat the pattern:

1. a direct `subprocess.*` call must carry an explicit `timeout=`;
2. a test that calls `run_job(` must pin the engine (`ffuf_available` or
   `_ffuf_fuzz` patched in the same module), because the engine depends on the
   host, not on the test;
3. `timeout=None` is never acceptable;
4. the shell spine itself must clamp: no shell-out can run unbounded.
"""

import ast
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
SUBPROCESS_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}


def _calls(node: ast.AST):
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            yield child


def _dotted(func: ast.AST) -> str:
    parts: list[str] = []
    node = func
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _kwarg(call: ast.Call, name: str):
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def violations(source: str, filename: str = "<test>") -> list[str]:
    """Every rule break in one module's source, as readable strings.

    The engine rule is checked PER FUNCTION, not per module: a module that pins
    `ffuf_available` in one test says nothing about the test next to it. The
    module-level version of this rule passed on the exact file that hung,
    because a sibling test patched `_ffuf_fuzz`.
    """
    tree = ast.parse(source)
    out: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func)
        if name.startswith("subprocess.") and name.split(".")[-1] in SUBPROCESS_FUNCS:
            timeout = _kwarg(node, "timeout")
            if timeout is None:
                out.append(f"{filename}:{node.lineno}: {name}() has no timeout=")
            elif isinstance(timeout, ast.Constant) and timeout.value is None:
                out.append(f"{filename}:{node.lineno}: {name}(timeout=None)")
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        calls_run_job = any(_dotted(c.func).endswith("run_job")
                            for c in _calls(fn))
        if not calls_run_job:
            continue
        # Patching the executor itself (`_run_job`) is a stronger pin than
        # pinning the engine: no engine can be reached at all.
        dump = ast.dump(fn)
        pinned = any(token in dump for token in
                     ("ffuf_available", "_ffuf_fuzz", "_run_job"))
        if not pinned:
            out.append(f"{filename}:{fn.lineno}: {fn.name}() calls run_job() "
                       "without pinning ffuf_available — the engine is a host "
                       "fact, so the test passes on one box and hangs on another")
    return out


class SubprocessHygieneTests(unittest.TestCase):
    def test_no_unbounded_subprocess_in_the_suite(self):
        problems: list[str] = []
        for path in sorted(TESTS.glob("test_*.py")):
            problems.extend(violations(path.read_text(encoding="utf-8"), path.name))
        self.assertEqual(problems, [], "\n".join(problems))

    def test_the_rule_actually_catches_the_reported_pattern(self):
        # A scanner that never fires is decoration. This is the shape that hung:
        bad = (
            "import subprocess\n"
            "def test_x():\n"
            "    subprocess.run(['ffuf'], capture_output=True)\n"
        )
        found = violations(bad, "synthetic.py")
        self.assertTrue(any("no timeout" in f for f in found), found)

    def test_the_rule_catches_an_engine_left_to_the_host(self):
        bad = (
            "def test_y(runner):\n"
            "    runner.run_job(project, 1)\n"
        )
        found = violations(bad, "synthetic.py")
        self.assertTrue(any("pinning" in f for f in found), found)

    def test_a_pinned_engine_is_accepted(self):
        for pin in ("patch.object(runner, 'ffuf_available', return_value=False)",
                    "patch.object(runner, '_ffuf_fuzz')",
                    "patch.object(runner, '_run_job')"):
            good = (
                "from unittest.mock import patch\n"
                "def test_z(runner):\n"
                f"    with {pin}:\n"
                "        runner.run_job(project, 1)\n"
            )
            self.assertEqual(violations(good, "synthetic.py"), [], pin)


class ShellClampTests(unittest.TestCase):
    def test_no_shell_out_can_run_unbounded(self):
        from app.collectors import _shell
        self.assertEqual(_shell._clamp_timeout(None), _shell.DEFAULT_SHELL_TIMEOUT)
        self.assertEqual(_shell._clamp_timeout(0), _shell.DEFAULT_SHELL_TIMEOUT)
        self.assertEqual(_shell._clamp_timeout("junk"), _shell.DEFAULT_SHELL_TIMEOUT)
        self.assertEqual(_shell._clamp_timeout(10 ** 9), _shell.MAX_SHELL_TIMEOUT)
        # A legitimate long run keeps its value; the clamp is a ceiling only.
        self.assertEqual(_shell._clamp_timeout(3600), 3600)


if __name__ == "__main__":
    unittest.main()
