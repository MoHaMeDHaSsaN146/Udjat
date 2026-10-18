"""Local diagnostics and operator tool-layout regression tests."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from app import adapters, checks, cli, config
from app.collectors import _shell


class OperationsTests(unittest.TestCase):
    def test_doctor_uses_verbatim_probe_not_generic_help(self):
        seen=[]
        def run(argv, **kwargs):
            seen.append(argv)
            return _shell.ShellResult(2, '', 'fixture help unavailable')
        with tempfile.TemporaryDirectory() as directory, patch.object(adapters,'snapshot_path',return_value=Path(directory)/'snapshots.json'), patch.object(_shell,'which',side_effect=lambda name:'/fixture/'+name), patch.object(_shell,'run',side_effect=run), patch.object(cli,'run_scan') as scan, contextlib.redirect_stdout(io.StringIO()):
            adapters.reset()
            result=cli.main(['--doctor'])
            adapters.reset()
        scan.assert_not_called()
        self.assertEqual(result,1)
        self.assertEqual(len(seen),len(adapters.CONTRACTS))
        for argv, contract in zip(seen,adapters.CONTRACTS.values()):
            self.assertEqual(argv[1:],list(contract.probe))
        self.assertIn('-help',seen[list(adapters.CONTRACTS).index('hakoriginfinder')])

    def test_configured_smuggler_root_and_path_priority_and_hint(self):
        with tempfile.TemporaryDirectory(prefix='udjat tools ') as directory:
            root=Path(directory)
            script=root/'smuggler'/'smuggler.py'
            script.parent.mkdir()
            script.write_text('# inert fixture',encoding='utf-8')
            with patch.object(config,'TOOLS_ROOT',root),patch('shutil.which',return_value=None):
                self.assertEqual(checks._smuggler_entry(),str(script))
                self.assertIn(str(script.parent),checks._smuggler_install_hint())
                self.assertNotIn('~/tools',checks._smuggler_install_hint())
            with patch.object(config,'TOOLS_ROOT',root),patch('shutil.which',return_value='/preferred/smuggler'):
                self.assertEqual(checks._smuggler_entry(),'/preferred/smuggler')

    def test_missing_smuggler_hint_uses_configured_location(self):
        with patch.object(config,'TOOLS_ROOT',Path('/custom/tools')),patch.object(checks,'_smuggler_entry',return_value=None):
            result=checks.check_smuggling_probe({'hostname':'example.test'},{'url':'https://example.test/'},None)
        self.assertEqual(result.verdict,'error')
        self.assertIn(str(Path('/custom/tools/smuggler')),result.summary)
