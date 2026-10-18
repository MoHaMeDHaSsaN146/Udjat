"""A-41: actual cross-process persistence, corruption and recovery admission."""
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch
from app import adapters
from app.collectors import _shell
from app.collectors._shell import ShellResult
from lab_app import tool_outputs
from test_regressions import ProjectCase


class AdapterPersistenceTests(ProjectCase):
    def setUp(self):
        super().setUp()
        adapters.reset()
        self.addCleanup(adapters.reset)
        fixture = patch.object(adapters, 'snapshot_path', return_value=self.root/'adapter_snapshots.json')
        fixture.start()
        self.addCleanup(fixture.stop)

    def disable(self, name='sqlmap'):
        with patch.object(adapters, 'probe', return_value={'status':'incompatible','detail':'fixture identity mismatch'}):
            adapters.ensure([name], force=True)

    def test_restart_and_actual_fresh_interpreter_stay_blocked(self):
        self.disable()
        adapters.reset()
        self.assertIn('sqlmap', adapters.disabled_names())
        self.assertEqual(adapters.contract_disabled(['sqlmap']), {'sqlmap':'sqlmap'})
        code = "from pathlib import Path; import sys; from app import adapters; adapters.snapshot_path=lambda:Path(sys.argv[1]); print(adapters.blocked_by_contract(['sqlmap','-u','http://example.test/']))"
        result = subprocess.run([sys.executable,'-c',code,str(adapters.snapshot_path())],
            cwd=Path(__file__).resolve().parents[1],capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.strip(),'sqlmap')
        with patch.object(_shell,'which') as locate:
            refused = _shell.run(['sqlmap','-u','http://example.test/'])
        locate.assert_not_called()
        self.assertIn('ADAPTER CONTRACT',refused.stderr)

    def test_corrupt_state_blocks_and_does_not_silently_reset(self):
        adapters.disabled_path().write_bytes(b'not sqlite')
        self.assertIn('sqlmap',adapters.disabled_names())
        self.assertEqual(adapters.blocked_by_contract(['smuggler','-u','http://example.test/']),'smuggler')
        self.assertIsNone(adapters.blocked_by_contract(['sqlmap','--help']))
        with self.assertRaises(RuntimeError):
            adapters._persist_disable('sqlmap',False)
        self.assertEqual(adapters.disabled_path().read_bytes(),b'not sqlite')

    def test_safe_preflight_clears_only_the_reverified_adapter(self):
        self.disable('sqlmap')
        self.disable('ffuf')
        with patch.object(_shell,'which',return_value='/fake/ffuf'),patch.object(_shell,'run',return_value=ShellResult(0,tool_outputs.FFUF_HELP,'')):
            adapters.ensure(['ffuf'],force=True)
        adapters.reset()
        self.assertEqual(adapters.disabled_names(),['sqlmap'])

    def test_live_acceptance_does_not_clear_disable(self):
        self.disable()
        adapters.record_live_acceptance(['sqlmap'],'fixture operator note, no real target traffic')
        adapters.reset()
        self.assertTrue(adapters.live_verified('sqlmap'))
        self.assertEqual(adapters.blocked_by_contract(['sqlmap','-u','http://example.test/']),'sqlmap')

    def test_approving_unsafe_snapshot_cannot_bless_missing_required_flags(self):
        text='sqlmap fixture help with no required safety flags'
        with patch.object(_shell,'which',return_value='/fake/sqlmap'),patch.object(_shell,'run',return_value=ShellResult(0,text,'')):
            verdict=adapters.ensure(['sqlmap'],force=True)
            self.assertEqual(verdict['sqlmap']['verdict'],'drift-unsafe')
            adapters.approve('sqlmap')
            adapters.reset()
            verdict=adapters.ensure(['sqlmap'],force=True)
        self.assertEqual(verdict['sqlmap']['verdict'],'drift-unsafe')
        self.assertIn('sqlmap',adapters.disabled_names())

    def test_writers_do_not_lose_other_process_decisions(self):
        self.disable('sqlmap')
        code="from pathlib import Path; import sys; from app import adapters; adapters.snapshot_path=lambda:Path(sys.argv[1]); adapters._persist_disable('ffuf',True,'fixture child decision')"
        result=subprocess.run([sys.executable,'-c',code,str(adapters.snapshot_path())],
            cwd=Path(__file__).resolve().parents[1],capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(adapters.disabled_names(),['ffuf','sqlmap'])
