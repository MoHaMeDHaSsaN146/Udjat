"""Collector preflight: the tool's own help flag, and what a probe failure means.

G-24 was measured on 2026-10-30: the crawler asked every engine for ``-h``.
hakrawler defines ``-h`` as "custom headers", so Go's flag package exited 2 and
every scan recorded ``crawler partial: tool exited 2: Usage of hakrawler`` while
the crawler was working. Two things were wrong, so both are pinned here: the
flag must come from the adapter contract, and a local introspection probe's
exit code must never be reported as lost target coverage.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import adapters  # noqa: E402
from app.collectors import _shell, crawler, param_discovery  # noqa: E402
from app.collectors._shell import ShellResult  # noqa: E402


class CrawlerPreflightFlagTests(unittest.TestCase):
    """The preflight asks each engine with its contract's flag, not a guess."""

    def test_preflight_asks_the_contract_help_flag(self):
        seen = []

        def fake_run(cmd, **kwargs):
            seen.append(list(cmd))
            return ShellResult(0, '', '', None)   # no -dr -> the -dr gate stops here

        for engine, expected in (('hakrawler', '-help'), ('katana', '-h')):
            self.assertEqual(adapters.CONTRACTS[engine].probe, (expected,), engine)
            with patch.object(_shell, 'run', side_effect=fake_run):
                # Empty help text fails the -dr gate, so no project or network
                # is touched: this asserts the argv and nothing else.
                self.assertIsNone(crawler._external(engine, 'example.test', None, None))
        self.assertEqual(seen, [['hakrawler', '-help'], ['katana', '-h']])

    def test_an_unregistered_engine_still_probes_with_h(self):
        """No contract means no claim: fall back to the old flag, once."""
        seen = []

        def fake_run(cmd, **kwargs):
            seen.append(list(cmd))
            return ShellResult(0, '', '', None)

        with patch.object(_shell, 'run', side_effect=fake_run):
            self.assertIsNone(crawler._external('not-a-tool', 'example.test', None, None))
        self.assertEqual(seen, [['not-a-tool', '-h']])


class IntrospectionExitCodeTests(unittest.TestCase):
    """A help probe that exits non-zero is not a coverage regression."""

    def _record(self, **kwargs):
        calls = []
        with patch('app.runtime.mark_outcome',
                   side_effect=lambda state, note: calls.append((state, note))):
            result = ShellResult(**kwargs)
        return result, calls

    def test_probe_exit_two_is_not_recorded_as_partial(self):
        _, calls = self._record(returncode=2, stdout='',
                                stderr='flag needs an argument: -h\nUsage of hakrawler',
                                introspection=True)
        self.assertEqual(calls, [])

    def test_target_command_exit_two_still_marks_partial(self):
        """The exemption is narrow: real target commands keep their signal."""
        _, calls = self._record(returncode=2, stdout='', stderr='dial tcp: refused',
                                introspection=False)
        self.assertEqual(calls, [('partial', 'tool exited 2: dial tcp: refused')])

    def test_probe_timeout_still_marks_partial(self):
        """A hung help probe is a real problem, not a bad flag spelling."""
        _, calls = self._record(returncode=124, stdout='', stderr='', timed_out=True,
                                introspection=True)
        self.assertEqual(calls, [('partial', 'tool exited 124: ')])

    def test_run_sets_introspection_for_the_probe_argv(self):
        calls = []
        fake = SimpleNamespace(returncode=2, stdout='', stderr='Usage of hakrawler:',
                               pid=4242,
                               communicate=lambda input=None, timeout=None: (
                                   '', 'Usage of hakrawler:'))
        with patch.object(_shell, 'which', return_value='/fake/bin/hakrawler'), \
                patch.object(adapters, 'blocked_by_contract', return_value=None), \
                patch.object(_shell, 'budget_blocked', return_value=None), \
                patch.object(_shell.subprocess, 'Popen', return_value=fake), \
                patch('app.runtime.mark_outcome',
                      side_effect=lambda state, note: calls.append(note)):
            res = _shell.run(['hakrawler', '-help'])
        self.assertTrue(res.introspection)
        self.assertEqual(calls, [])

    def test_run_leaves_a_target_command_unmarked(self):
        calls = []
        fake = SimpleNamespace(returncode=2, stdout='', stderr='boom', pid=4242,
                               communicate=lambda input=None, timeout=None: ('', 'boom'))
        with patch.object(_shell, 'which', return_value='/fake/bin/katana'), \
                patch.object(adapters, 'blocked_by_contract', return_value=None), \
                patch.object(_shell, 'budget_blocked', return_value=None), \
                patch.object(_shell.subprocess, 'Popen', return_value=fake), \
                patch('app.runtime.mark_outcome',
                      side_effect=lambda state, note: calls.append(note)):
            res = _shell.run(['katana', '-u', 'http://example.test/'])
        self.assertFalse(res.introspection)
        self.assertEqual(calls, ['tool exited 2: boom'])


class UnmeteredAdapterTests(unittest.TestCase):
    """A tool that cannot be metered is skipped once, not once per endpoint.

    arjun has no proxy flag, so it can never be forced through the metering
    gateway. Firing it per endpoint produced five "coverage incomplete" marks
    per scan for work the built-in miner already does (measured 2026-10-30).
    """

    def test_arjun_is_not_spawned_when_it_cannot_be_metered(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return ShellResult(0, '', '', None)

        with patch.object(_shell, 'budget_blocked', return_value=True), \
                patch.object(_shell, 'run', side_effect=fake_run):
            result = param_discovery._arjun('https://example.test/a.aspx', Path('.'), 'x')
        self.assertIsNone(result)
        self.assertEqual(calls, [])

    def test_arjun_is_spawned_when_it_can_be_metered(self):
        seen = []

        def fake_run(cmd, **kwargs):
            seen.append(list(cmd))
            return ShellResult(1, '', 'rc=1', None)   # no output file -> None

        with patch.object(_shell, 'budget_blocked', return_value=False), \
                patch.object(_shell, 'run', side_effect=fake_run):
            result = param_discovery._arjun('https://example.test/a.aspx', Path('.'), 'y')
        self.assertIsNone(result)
        self.assertEqual(seen[0][:6],
                         ['arjun', '-u', 'https://example.test/a.aspx', '-m', 'GET', '--stable'])


if __name__ == '__main__':
    unittest.main()
