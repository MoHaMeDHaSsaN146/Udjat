"""Phase 17 decision 6 — adapter contracts: bounded local probes, pinned
snapshots, explicit drift policy, and wiring into scan/checks/fuzzer.

CI honesty: external live probes are Linux-only and surface as skips (or as
"tool not installed" skips) — never reported as passes. No test claims an
adapter was tested live without record_live_acceptance evidence.
"""

import importlib
import json
import sys
import unittest
from unittest.mock import patch

from app import adapters
from app.collectors import _shell
from app.collectors._shell import ShellResult
from lab_app import tool_outputs
from test_regressions import ProjectCase


def _ffuf_flag_gone() -> str:
    text = '\n'.join(line for line in tool_outputs.FFUF_HELP.splitlines()
                     if '-rate' not in line)
    return text.replace('v2.1.0', 'v2.1.2') + '\n'


# Named CI tests that pin each adapter's output/flags contract. Adapters that
# have no dedicated parser test yet must appear in KNOWN_PARSER_GAPS with an
# honest reason — the pair must cover the registry EXACTLY (no silent gap).
PARSED_SURFACES = {
    'sqlmap': [('test_phase14', 'Test142InpvalChecks',
                'test_sqlmap_detection_only_flags_and_caps'),
               ('test_phase14', 'Test142InpvalChecks',
                'test_sqlmap_negative_and_missing_and_timeout')],
    'dalfox': [('test_phase14', 'Test142InpvalChecks',
                'test_dalfox_confirmed_and_negative'),
               ('test_phase14', 'TestToolCookieCarriage',
                'test_dalfox_flag_drift_retries_with_v2_cookie')],
    'commix': [('test_phase14', 'Test142InpvalChecks',
                'test_commix_and_smuggler_parse')],
    'smuggler.py': [('test_phase14', 'Test142InpvalChecks',
                     'test_commix_and_smuggler_parse')],
    'ffuf': [('test_phase14', 'Test144FuzzerDepth', 'test_ffuf_cmd_flags')],
    'nuclei': [('test_phase14', 'Test146NucleiPorts',
                'test_nuclei_rate_default_and_meta')],
    'naabu': [('test_phase14', 'Test146NucleiPorts',
               'test_naabu_top1000_default_and_full_opt_in')],
    'nmap': [('test_phase14', 'Test146NucleiPorts',
              'test_nmap_scripts_default_and_vuln_opt_in')],
    'httpx': [('test_phase14', 'Test147HttpxTd', 'test_td_parsing')],
    'whatweb': [('test_tech_fusion', 'WhatwebParserTests',
                 'test_plugin_versions_and_noise')],
    'trufflehog': [('test_github_recon', 'TrufflehogParserTests',
                    'test_ndjson_hit_keeps_raw_secret_for_redaction')],
    'wpscan': [('test_wpscan_collector', 'WpscanParserTests',
                'test_version_user_and_interesting_finding')],
    'katana': [('test_phase14', 'Test141JSEndpoints',
                'test_katana_output_filtered_by_scope')],
    'x8': [('test_x8_jsluice_wiring', 'X8ParserTests',
            'test_json_array_found_params')],
    'jsluice': [('test_x8_jsluice_wiring', 'JsluiceParserTests',
                 'test_urls_are_deduped_in_first_seen_order')],
    'graphql-cop': [('test_graphql_tls_collectors', 'GraphqlCopParserTests',
                     'test_only_true_results_survive_and_dedupe')],
    'testssl.sh': [('test_graphql_tls_collectors', 'TestsslParserTests',
                    'test_actionable_severities_only')],
    'sslyze': [('test_graphql_tls_collectors', 'SslyzeFallbackTests',
                'test_protocol_and_vulnerability_rows')],
    'paramspider': [('test_content_nikto_collectors', 'ParamspiderParserTests',
                     'test_only_same_host_query_urls_survive')],
    'feroxbuster': [('test_content_nikto_collectors',
                     'ContentDiscoveryParserTests',
                     'test_feroxbuster_ndjson_keeps_only_responses')],
    'dirsearch': [('test_content_nikto_collectors',
                   'ContentDiscoveryParserTests',
                   'test_dirsearch_json_results')],
    'nikto': [('test_content_nikto_collectors', 'NiktoParserTests',
               'test_items_and_server_banner')],
    'droopescan': [('test_cms_scan', 'CmsScanParserTests',
                    'test_version_url_and_note')],
}

KNOWN_PARSER_GAPS = {
    'subfinder': 'line-split only; enum behavior covered with mocked shell',
    'dnsx': 'line-split only; resolver wrappers covered with mocked shell',
    'hakrawler': 'URL line-split; ranking/fallback covered via crawler tests',
    'arjun': 'JSON parse pending; built-in miner fallback is the covered path',
    'theHarvester': 'optional tier; free-core behavior covered where mocked',
    'waymore': 'URL line-split; archive fallback covered',
    'waybackurls': 'URL line-split; archive fallback covered',
    'wafw00f': 'header-heuristic fallback covered; tool output parse pending',
    'gowitness': 'no output parsing (screenshot artifact only)',
    'asnmap': 'JSON shape covered via mocked dns_recon tests',
    'hakoriginfinder': 'crt.sh fallback covered; tool output parse pending',
    'gato': 'token-gated optional tier; skipped when absent',
    'searchsploit': 'JSON shape covered via mocked watchlist tests',
    'gitleaks': 'JSON shape covered via mocked github_recon tests',
    'noseyparker': 'JSONL shape covered via mocked github_recon tests',
    'alterx': 'generator; no output parsing beyond line-split',
    'gotator': 'generator; no output parsing beyond line-split',
    'exiftool': 'metadata parse; pypdf fallback is the covered path',
    'git': 'clone fetch; no output parsing',
    'ghauri': 'critical INPVAL tool; manual operator use only, no auto parser',
}


class AdapterRegistryTests(ProjectCase):
    def test_inventory_matches_collector_bins(self):
        from app import scan

        def tokens(entries):
            names = set()
            for entry in entries:
                token = entry.strip().split(' ')[0]
                if token and not token.startswith('py:'):
                    names.add(token)
            return names

        for collector, entries in scan.COLLECTOR_BINS.items():
            self.assertEqual(tokens(entries),
                             set(adapters.COLLECTOR_ADAPTERS.get(collector, ())),
                             collector)
        referenced = {b for bins in adapters.COLLECTOR_ADAPTERS.values() for b in bins}
        referenced |= {b for bins in adapters.CHECK_ADAPTERS.values() for b in bins}
        referenced |= {'ffuf', 'searchsploit'}
        self.assertLessEqual(referenced, set(adapters.CONTRACTS))

    def test_budget_kind_matches_shell_policy(self):
        # PASSIVE_EXEMPT is the one list that decides this: a binary that never
        # sends a request to the target needs no metered transport, so the
        # gateway rule does not apply to it (subfinder, 2026-12-13).
        for name, contract in adapters.CONTRACTS.items():
            if name in _shell.PASSIVE_EXEMPT:
                self.assertFalse(_shell.budget_blocked([name, '-x']), name)
                continue
            self.assertEqual(_shell.budget_blocked([name, '-x']),
                             contract.budget == 'gateway', name)

    def test_probes_are_local_introspection(self):
        for name, contract in adapters.CONTRACTS.items():
            self.assertEqual(len(contract.probe), 1, name)
            self.assertNotIn('http', ' '.join(contract.probe).lower(), name)
            self.assertFalse(_shell.budget_blocked([name, *contract.probe]), name)
        # hakoriginfinder -h means a host value, never help
        self.assertEqual(adapters.CONTRACTS['hakoriginfinder'].probe, ('-help',))

    def test_every_contract_is_satisfiable_by_synthetic_help(self):
        for name in adapters.CONTRACTS:
            text = tool_outputs.synthetic_help(name)
            with patch.object(_shell, 'which', return_value=f'/fake/bin/{name}'), \
                    patch.object(_shell, 'run',
                                 return_value=ShellResult(0, text, '', None)):
                result = adapters.probe(adapters.CONTRACTS[name])
            self.assertEqual(result['status'], 'ok', f'{name}: {result}')
            self.assertEqual(result['missing'], [], name)
            self.assertTrue(result['snapshot']['digest'], name)

    def test_parser_contract_coverage_map(self):
        covered = set(PARSED_SURFACES)
        gaps = set(KNOWN_PARSER_GAPS)
        self.assertEqual(covered & gaps, set(),
                         'adapter listed as both covered and a declared gap')
        self.assertEqual(covered | gaps, set(adapters.CONTRACTS),
                         'every contract must map to a CI test or a declared gap')
        for name, refs in PARSED_SURFACES.items():
            for module, cls, method in refs:
                mod = importlib.import_module(module)
                self.assertTrue(hasattr(getattr(mod, cls), method),
                                f'{module}.{cls}.{method} missing for {name}')


class BudgetAdmissionTests(ProjectCase):
    """A-42: bounded profile AND recorded live acceptance -> pass; else blocked."""

    BOUNDED_SQLMAP = ['sqlmap', '-u', 'http://example.test/s?id=1', '-p', 'id',
                      '--batch', '--level=1', '--risk=1', '--threads=1',
                      '--proxy', 'http://127.0.0.1:9000']

    def setUp(self):
        super().setUp()
        self.snap = patch.object(adapters, 'snapshot_path',
                                 return_value=self.root / 'adapter_snapshots.json')
        self.snap.start()
        self.addCleanup(self.snap.stop)

    def test_bounded_sqlmap_is_admitted_by_its_metered_transport(self):
        # sqlmap carries the transport in a flag, so the gateway is the
        # proof: no live-acceptance note is involved in this shape.
        self.assertFalse(_shell.budget_blocked(self.BOUNDED_SQLMAP))

    def test_without_the_gateway_the_bounded_shape_stays_blocked(self):
        self.assertTrue(_shell.budget_blocked(self.BOUNDED_SQLMAP[:-2]))

    def test_acceptance_alone_never_admits_unbounded_commands(self):
        adapters.record_live_acceptance(['sqlmap'], 'PracticeA low (local) 2026-10-17')
        base = list(self.BOUNDED_SQLMAP)
        for cmd in (['sqlmap', '-u', 'http://example.test/', '--dump'],
                    ['sqlmap', '-u', 'http://example.test/', '--batch',
                     '--level=1', '--risk=1'],  # no --threads=1
                    base + ['--level=6'],
                    base + ['--risk=3'],
                    base + ['--dump-all']):
            self.assertTrue(_shell.budget_blocked(cmd), cmd)

    def test_dalfox_needs_both_gateway_and_acceptance(self):
        adapters.reset()
        self.addCleanup(adapters.reset)
        gateway = ['--proxy', 'http://127.0.0.1:9000']
        cmd = ['dalfox', 'scan', 'http://example.test/', '-p', 'q']
        self.assertTrue(_shell.budget_blocked(cmd))
        self.assertTrue(_shell.budget_blocked(cmd + gateway))
        adapters.record_live_acceptance(
            ['dalfox'], 'kali 2026-11-08: bounded dalfox test through the gateway')
        self.assertFalse(_shell.budget_blocked(cmd + gateway))
        self.assertTrue(_shell.budget_blocked(cmd))
        with patch.object(_shell, '_run_ctx',
                          return_value={'gateway_proxy': 'http://127.0.0.1:9000'}):
            self.assertFalse(_shell.budget_blocked(cmd + gateway))
            self.assertTrue(_shell.budget_blocked(
                ['dalfox', 'scan', 'http://example.test/', '-p', 'q',
                 '--proxy', 'http://127.0.0.1:9001']))
        with patch.object(_shell, '_run_ctx', return_value={}):
            self.assertTrue(_shell.budget_blocked(cmd + gateway))

    def test_other_bounded_profiles(self):
        adapters.record_live_acceptance(
            ['dalfox', 'commix', 'smuggler.py'], 'all three live-verified 2026-10-17')
        gateway = ['--proxy', 'http://127.0.0.1:9000']
        self.assertFalse(_shell.budget_blocked(['dalfox', 'scan', 'http://example.test/',
                                                '-p', 'q', *gateway]))
        self.assertFalse(_shell.budget_blocked(['dalfox', 'url', 'http://example.test/',
                                                '-p', 'q', *gateway]))
        self.assertFalse(_shell.budget_blocked(
            ['commix', '--url=http://example.test/', '-p', 'ip', '--batch',
             '--level=1', '--technique=rt']))
        self.assertFalse(_shell.budget_blocked(
            ['/opt/tools/smuggler/smuggler.py', '-u', 'http://example.test/']))
        # subcommand missing / dangerous flags keep them blocked even accepted
        self.assertTrue(_shell.budget_blocked(
            ['dalfox', 'http://example.test/', '-p', 'q', *gateway]))
        self.assertTrue(_shell.budget_blocked(
            ['commix', '--url=http://example.test/', '-p', 'ip', '--batch',
             '--level=1', '--technique=rt', '--os-shell']))

    def test_local_and_introspection_paths_unaffected(self):
        self.assertFalse(_shell.budget_blocked(['exiftool', '-ver', 'x']))
        self.assertFalse(_shell.budget_blocked(['sqlmap', '--help']))
        self.assertTrue(_shell.budget_blocked(['git', 'clone', 'http://example.test/r.git']))

    def test_live_verified_resolves_binary_stems_to_contracts(self):
        self.assertFalse(adapters.live_verified('smuggler'))
        adapters.record_live_acceptance(['smuggler.py'], 'live-verified 2026-10-17')
        self.assertTrue(adapters.live_verified('smuggler'))
        self.assertFalse(adapters.live_verified('no-such-tool'))


class AdapterSnapshotTests(ProjectCase):
    def setUp(self):
        super().setUp()
        adapters.reset()
        self.addCleanup(adapters.reset)
        self.snap = patch.object(adapters, 'snapshot_path',
                                 return_value=self.root / 'adapter_snapshots.json')
        self.snap.start()
        self.addCleanup(self.snap.stop)

    def _snap(self) -> dict:
        return json.loads(adapters.snapshot_path().read_text(encoding='utf-8'))

    def test_missing_binary(self):
        with patch.object(_shell, 'which', return_value=None):
            result = adapters.probe(adapters.CONTRACTS['ffuf'])
        self.assertEqual(result['status'], 'missing')
        self.assertIn('ffuf', result['detail'])

    def test_probe_nonzero_exit_is_probe_failed(self):
        with patch.object(_shell, 'which', return_value='/fake/bin/ffuf'), \
                patch.object(_shell, 'run', return_value=ShellResult(
                    2, '', 'flag provided but not defined', None)):
            verdict = adapters.ensure(['ffuf'], force=True)['ffuf']
        self.assertEqual(verdict['verdict'], 'probe-failed')
        self.assertIn('ffuf', adapters.disabled_names())

    # --- G-25: a failed probe keeps the tool's own error -------------------
    # Measured 2026-10-30: arjun probed as "probe exited 1; help output is not
    # trustworthy" while its stderr held a python2 SyntaxError. The reason is
    # what an operator reads and what the disable row stores, so it must name
    # the cause instead of sending someone to a shell to find it.

    def test_probe_failure_reason_keeps_the_tool_error(self):
        stderr = ('Traceback (most recent call last):\n'
                  '  File "/home/kali/.local/lib/python2.7/site-packages/arjun/__main__.py"\n'
                  '    print = nullify\n'
                  'SyntaxError: invalid syntax\n')
        with patch.object(_shell, 'which', return_value='/fake/bin/arjun'), \
                patch.object(_shell, 'run', return_value=ShellResult(1, '', stderr, None)):
            verdict = adapters.ensure(['arjun'], force=True)['arjun']
        self.assertEqual(verdict['verdict'], 'probe-failed')
        self.assertIn('probe exited 1', verdict['detail'])
        self.assertIn('SyntaxError: invalid syntax', verdict['detail'])
        # The reason is displayed and stored: one bounded line, no traceback.
        self.assertNotIn('\n', verdict['detail'])
        self.assertLess(len(verdict['detail']), 400)

    def test_probe_failure_without_stderr_keeps_the_plain_reason(self):
        with patch.object(_shell, 'which', return_value='/fake/bin/ffuf'), \
                patch.object(_shell, 'run', return_value=ShellResult(3, '', '   ', None)):
            verdict = adapters.ensure(['ffuf'], force=True)['ffuf']
        self.assertTrue(verdict['detail'].endswith('help output is not trustworthy'))

    def test_probe_failure_tail_is_bounded(self):
        tail = adapters._failure_tail('x' * 5000)
        self.assertLessEqual(len(tail), adapters.PROBE_TAIL_CHARS + 2)

    def test_probe_timeout_disables(self):
        with patch.object(_shell, 'which', return_value='/fake/bin/ffuf'), \
                patch.object(_shell, 'run',
                             return_value=ShellResult(124, '', '', True)):
            verdict = adapters.ensure(['ffuf'], force=True)['ffuf']
        self.assertEqual(verdict['verdict'], 'timeout')
        self.assertIn('ffuf', adapters.disabled_names())

    # --- G-20: tools that print usage and then exit non-zero ---------------
    # Go's flag package exits 2 for an undefined help flag. hakrawler also
    # defines -h as "custom headers", so probing it with -h reported
    # "flag needs an argument: -h" and disabled the binary on every scan.

    HAKRAWLER_USAGE = ('flag provided but not defined: -help\n'
                       'Usage of hakrawler:\n'
                       '  -d int\n\tDepth to crawl. (default 2)\n'
                       '  -dr\n\tDisable following HTTP redirects.\n')

    def test_help_exit_ok_accepts_usage_after_a_nonzero_exit(self):
        with patch.object(_shell, 'which', return_value='/fake/bin/hakrawler'), \
                patch.object(_shell, 'run',
                             return_value=ShellResult(2, '', self.HAKRAWLER_USAGE, None)):
            result = adapters.probe(adapters.CONTRACTS['hakrawler'])
            adapters.ensure(['hakrawler'], force=True)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['missing'], [])
        self.assertNotIn('hakrawler', adapters.disabled_names())

    def test_help_exit_ok_still_requires_identity(self):
        # The exit code is not the security property; the identity regex is.
        with patch.object(_shell, 'which', return_value='/fake/bin/hakrawler'), \
                patch.object(_shell, 'run', return_value=ShellResult(
                    2, '', 'Usage of something-else:\n  -dr\n', None)):
            result = adapters.probe(adapters.CONTRACTS['hakrawler'])
        self.assertEqual(result['status'], 'incompatible')

    def test_help_exit_ok_still_requires_every_required_flag(self):
        usage = 'Usage of hakrawler:\n  -d int\n\tDepth to crawl.\n'
        with patch.object(_shell, 'which', return_value='/fake/bin/hakrawler'), \
                patch.object(_shell, 'run', return_value=ShellResult(2, '', usage, None)):
            result = adapters.probe(adapters.CONTRACTS['hakrawler'])
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['missing'], ['-dr'])

    def test_other_contracts_still_reject_a_nonzero_exit(self):
        # The opt-in is per contract: no other tool's verdict may move.
        self.assertFalse(adapters.CONTRACTS['ffuf'].help_exit_ok)
        self.assertFalse(adapters.CONTRACTS['katana'].help_exit_ok)


    def test_foreign_httpx_cli_is_explicit_failure(self):
        with patch.object(_shell, 'which', return_value='/usr/bin/httpx'), \
                patch.object(_shell, 'run', return_value=ShellResult(
                    0, tool_outputs.PYTHON_HTTPX_HELP, '', None)):
            result = adapters.probe(adapters.CONTRACTS['httpx'])
            verdict = adapters.ensure(['httpx'], force=True)['httpx']
        self.assertEqual(result['status'], 'incompatible')
        self.assertEqual(verdict['verdict'], 'incompatible')
        self.assertIn('httpx', adapters.disabled_names())

    def test_version_probe_overrides_a_decimal_from_help_text(self):
        # Measured on katana 1.8.0: `-h` carries no banner, so the first
        # decimal in it is a flag default (0.85) and the snapshot claimed
        # "0.85". The tool's own -version output names the real one.
        help_text = ("Katana is a next-generation crawling and spidering framework.\n"
                     "-u, -proxy -dr -cs -rl\n"
                     "-pcst, -page-content-similar-threshold string  "
                     "tfidf/bm25 min score 0-1 (default 0.85)\n"
                     "\tprojectdiscovery.io\n")
        with patch.object(_shell, 'which', return_value='/fake/bin/katana'), \
                patch.object(_shell, 'run', side_effect=[
                    ShellResult(0, '-u, -proxy -dr -cs -rl\n' + help_text, '', None),
                    ShellResult(0, '\n[INF] Current version: v1.8.0\n', '', None)]):
            result = adapters.probe(adapters.CONTRACTS['katana'])
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['snapshot']['version'], '1.8.0')

    def test_version_probe_failure_keeps_the_help_derived_version(self):
        help_text = tool_outputs.KATANA_HELP + ('  -pcst string  min score '
                                                '(default 0.85)\n')
        with patch.object(_shell, 'which', return_value='/fake/bin/katana'), \
                patch.object(_shell, 'run', side_effect=[
                    ShellResult(0, help_text, '', None),
                    ShellResult(0, '', '', True)]):
            result = adapters.probe(adapters.CONTRACTS['katana'])
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['snapshot']['version'], '0.85')

    def test_first_probe_with_missing_flag_is_refused(self):
        with patch.object(_shell, 'which', return_value='/fake/bin/sqlmap'), \
                patch.object(_shell, 'run', return_value=ShellResult(
                    0, tool_outputs.SQLMAP_FLAG_GONE, '', None)):
            verdict = adapters.ensure(['sqlmap'], force=True)['sqlmap']
        self.assertEqual(verdict['verdict'], 'drift-unsafe')
        entry = self._snap()['tools']['sqlmap']
        self.assertIsNone(entry['approved'])
        self.assertTrue(entry['pending_review'])

    def test_first_seen_then_ok_against_pinned_snapshot(self):
        env = (patch.object(_shell, 'which', return_value='/fake/bin/ffuf'),
               patch.object(_shell, 'run', return_value=ShellResult(
                   0, tool_outputs.FFUF_HELP, '', None)))
        with env[0], env[1]:
            first = adapters.ensure(['ffuf'], force=True)['ffuf']
        self.assertEqual(first['verdict'], 'first-seen')
        entry = self._snap()['tools']['ffuf']
        self.assertEqual(entry['approved']['digest'],
                         adapters._digest(tool_outputs.FFUF_HELP))
        self.assertFalse(entry['pending_review'])
        self.assertEqual(adapters.disabled_names(), [])
        with env[0], env[1]:
            second = adapters.ensure(['ffuf'], force=True)['ffuf']
        self.assertEqual(second['verdict'], 'ok')

    def test_drift_warn_keeps_pinned_caps_then_approve_promotes(self):
        with patch.object(_shell, 'which', return_value='/fake/bin/ffuf'), \
                patch.object(_shell, 'run', return_value=ShellResult(
                    0, tool_outputs.FFUF_HELP, '', None)):
            adapters.ensure(['ffuf'], force=True)
        with patch.object(_shell, 'which', return_value='/fake/bin/ffuf'), \
                patch.object(_shell, 'run', return_value=ShellResult(
                    0, tool_outputs.FFUF_NEWER, '', None)):
            verdict = adapters.ensure(['ffuf'], force=True)['ffuf']
        self.assertEqual(verdict['verdict'], 'drift-warn')
        entry = self._snap()['tools']['ffuf']
        self.assertEqual(entry['approved']['digest'],
                         adapters._digest(tool_outputs.FFUF_HELP))
        self.assertEqual(entry['observed']['digest'],
                         adapters._digest(tool_outputs.FFUF_NEWER))
        self.assertTrue(entry['pending_review'])
        self.assertNotIn('ffuf', adapters.disabled_names())
        rows = {r['name']: r for r in adapters.report()}
        self.assertTrue(rows['ffuf']['pending_review'])
        adapters.approve('ffuf')
        entry = self._snap()['tools']['ffuf']
        self.assertEqual(entry['approved']['digest'],
                         adapters._digest(tool_outputs.FFUF_NEWER))
        self.assertFalse(entry['pending_review'])
        self.assertIsNone(entry['observed'])
        with patch.object(_shell, 'which', return_value='/fake/bin/ffuf'), \
                patch.object(_shell, 'run', return_value=ShellResult(
                    0, tool_outputs.FFUF_NEWER, '', None)):
            self.assertEqual(adapters.ensure(['ffuf'], force=True)['ffuf']['verdict'],
                             'ok')

    def test_drift_unsafe_disables_adapter_and_shell_refuses(self):
        with patch.object(_shell, 'which', return_value='/fake/bin/hakrawler'), \
                patch.object(_shell, 'run', return_value=ShellResult(
                    0, tool_outputs.HAKRAWLER_HELP, '', None)):
            adapters.ensure(['hakrawler'], force=True)
        with patch.object(_shell, 'which', return_value='/fake/bin/hakrawler'), \
                patch.object(_shell, 'run', return_value=ShellResult(
                    0, tool_outputs.HAKRAWLER_DRIFT, '', None)):
            verdict = adapters.ensure(['hakrawler'], force=True)['hakrawler']
        self.assertEqual(verdict['verdict'], 'drift-unsafe')
        self.assertEqual(adapters.disabled_names(), ['hakrawler'])
        entry = self._snap()['tools']['hakrawler']
        self.assertEqual(entry['approved']['digest'],
                         adapters._digest(tool_outputs.HAKRAWLER_HELP))
        self.assertTrue(entry['pending_review'])
        # a scope/rate flag is never silently dropped: the seam refuses
        res = _shell.run(['hakrawler', '-d', '2', '-dr'])
        self.assertEqual(res.returncode, 126)
        self.assertIn('ADAPTER CONTRACT', res.stderr)
        other = _shell.run(['ffuf', '-u', 'http://example.test/FUZZ'])
        self.assertEqual(other.returncode, 126)
        self.assertIn('BUDGET BLOCKED', other.stderr)
        self.assertNotIn('ADAPTER CONTRACT', other.stderr)
        # introspection still reaches the binary (missing here -> 127)
        with patch.object(_shell, 'which', return_value=None):
            probe_res = _shell.run(['hakrawler', '-h'])
        self.assertEqual(probe_res.missing_binary, 'hakrawler')
        adapters.reset()
        self.assertEqual(adapters.disabled_names(), ['hakrawler'])  # A-41 survives restart

    def test_probe_cache_avoids_repeated_spawns(self):
        calls = []

        def fake_run(cmd, timeout=None):
            calls.append(list(cmd))
            return ShellResult(0, tool_outputs.FFUF_HELP, '', None)

        with patch.object(_shell, 'which', return_value='/fake/bin/ffuf'), \
                patch.object(_shell, 'run', side_effect=fake_run):
            adapters.verify(['ffuf'])
            adapters.verify(['ffuf'])
            self.assertEqual(len(calls), 1)
            adapters.verify(['ffuf'], force=True)
            self.assertEqual(len(calls), 2)

    def test_real_bounded_process_probe(self):
        contract = adapters.Contract('fixturepy', ('-h',), r'(?i)python', ('-c',))
        with patch.object(_shell, 'which', return_value=sys.executable):
            result = adapters.probe(contract)
        self.assertEqual(result['status'], 'ok')
        self.assertIn('-c', result['output'])
        self.assertTrue(result['snapshot']['digest'])
        self.assertFalse(_shell.budget_blocked([sys.executable, '-h']))

    def test_ensure_collectors_probes_unique_binaries(self):
        seen = {}

        def fake_verify(names, force=False):
            seen['names'] = list(names)
            return {n: {'verdict': 'ok', 'detail': 'fixture'} for n in names}

        with patch.object(adapters, 'verify', side_effect=fake_verify):
            out = adapters.ensure_collectors(['crawler', 'port_scan', 'crawler'])
        self.assertEqual(seen['names'], ['hakrawler', 'katana', 'naabu', 'nmap'])
        self.assertEqual(set(out), {'hakrawler', 'katana', 'naabu', 'nmap'})


class AdapterWiringTests(ProjectCase):
    def setUp(self):
        super().setUp()
        adapters.reset()
        self.addCleanup(adapters.reset)
        self.snap = patch.object(adapters, 'snapshot_path',
                                 return_value=self.root / 'adapter_snapshots.json')
        self.snap.start()
        self.addCleanup(self.snap.stop)

    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/s",
                "category": "INPVAL", "kind": "endpoint",
                "value": "example.test/s", "raw_json": "{}"}

    def _match(self, playbook_id, status="suggested"):
        from app import db
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, "example.test", "example.test", sid)
        fid = db.add_finding(self.project.db_path, sid, hid, None,
                             "INPVAL", "endpoint", "example.test/s", "{}")
        return db.add_match(self.project.db_path, fid, playbook_id, status)

    def test_run_check_refuses_when_adapter_disabled(self):
        from app import checks, runtime
        with patch.object(_shell, 'which', return_value='/fake/bin/sqlmap'), \
                patch.object(_shell, 'run', return_value=ShellResult(
                    0, tool_outputs.SQLMAP_FLAG_GONE, '', None)):
            verdict = adapters.ensure(['sqlmap'], force=True)['sqlmap']
        self.assertEqual(verdict['verdict'], 'drift-unsafe')
        mid = self._match("sqlmap-injection-probe")
        with patch.object(_shell, 'run',
                          side_effect=AssertionError('must not spawn a disabled adapter')):
            with runtime.run_context(self.project):
                result = checks.run_check(
                    self.project, mid, "sqlmap-injection-probe", self._finding(),
                    {"url": "http://example.test/s?id=1", "param": "id",
                     "confirm": "on"}, "tester")
        self.assertEqual(result.verdict, "error")
        self.assertIn("adapter contract refusal", result.summary)

    def test_ffuf_job_refuses_when_ffuf_disabled(self):
        from app.fuzzer import runner
        with patch.object(_shell, 'which', return_value='/fake/bin/ffuf'), \
                patch.object(_shell, 'run', return_value=ShellResult(
                    0, _ffuf_flag_gone(), '', None)):
            verdict = adapters.ensure(['ffuf'], force=True)['ffuf']
        self.assertEqual(verdict['verdict'], 'drift-unsafe')
        job_dir = self.root / 'job'
        job_dir.mkdir()
        with patch.object(_shell, 'run',
                          side_effect=AssertionError('must not spawn a disabled adapter')):
            with self.assertRaisesRegex(ValueError, 'disabled by its help-probe contract'):
                runner._ffuf_fuzz('http://example.test/FUZZ',
                                  [(job_dir / 'w.txt', 'FUZZ')],
                                  5.0, job_dir, None)


class LiveAcceptanceTests(ProjectCase):
    def setUp(self):
        super().setUp()
        adapters.reset()
        self.addCleanup(adapters.reset)
        self.snap = patch.object(adapters, 'snapshot_path',
                                 return_value=self.root / 'adapter_snapshots.json')
        self.snap.start()
        self.addCleanup(self.snap.stop)

    def test_default_claim_admits_no_live_coverage(self):
        self.assertIn('no adapter is live-verified', adapters.live_claim())

    def test_live_acceptance_is_explicit_and_evidenced(self):
        with self.assertRaises(ValueError):
            adapters.record_live_acceptance(['ffuf'], '   ')
        with self.assertRaises(ValueError):
            adapters.record_live_acceptance(['nope'], 'evidence')
        adapters.record_live_acceptance(
            ['ffuf'], 'PracticeA lab run, Kali, 2026-10-16, manual JSON match')
        claim = adapters.live_claim()
        self.assertIn('ffuf (PracticeA lab run', claim)
        rows = {r['name']: r for r in adapters.report()}
        self.assertTrue(rows['ffuf']['live_verified'])
        self.assertFalse(rows['sqlmap']['live_verified'])

    def test_contract_probe_passing_never_claims_live(self):
        with patch.object(_shell, 'which', return_value='/fake/bin/ffuf'), \
                patch.object(_shell, 'run', return_value=ShellResult(
                    0, tool_outputs.FFUF_HELP, '', None)):
            adapters.ensure(['ffuf'], force=True)
        rows = {r['name']: r for r in adapters.report()}
        self.assertEqual(rows['ffuf']['live_verified'], '')
        self.assertIn('no adapter is live-verified', adapters.live_claim())


@unittest.skipUnless(sys.platform.startswith('linux'),
                     'external live probe: Linux/Kali host only — recorded as a '
                     'skip, never reported as a pass')
class LiveExternalProbeTests(unittest.TestCase):
    def test_nmap_probe_on_real_binary(self):
        if _shell.which('nmap') is None:
            self.skipTest('nmap is not installed on this host')
        result = adapters.probe(adapters.CONTRACTS['nmap'])
        self.assertEqual(result['status'], 'ok')


if __name__ == '__main__':
    unittest.main()



class LiveAcceptanceGuardTests(ProjectCase):
    """A note is the only thing that admits a tool, so it must be evidence."""

    def setUp(self):
        super().setUp()
        snap = patch.object(adapters, 'snapshot_path',
                            return_value=self.root / 'adapter_snapshots.json')
        snap.start()
        self.addCleanup(snap.stop)

    def test_usage_template_is_refused(self):
        with self.assertRaises(ValueError) as ctx:
            adapters.record_live_acceptance(
                ['httpx', 'hakrawler', 'katana'],
                'ran on <host> <date>: N exchanges metered, M endpoints')
        self.assertIn('template', str(ctx.exception))

    def test_placeholder_counter_is_refused(self):
        with self.assertRaises(ValueError):
            adapters.record_live_acceptance(
                ['katana'], 'kali 2026-11-01: N exchanges metered, 12 endpoints')

    def test_todo_marker_is_refused(self):
        with self.assertRaises(ValueError):
            adapters.record_live_acceptance(['katana'], 'TODO: fill in the numbers')

    def test_real_note_is_recorded_and_admits_the_tool(self):
        adapters.record_live_acceptance(
            ['katana'],
            'kali 2026-11-01: 42 exchanges metered through the gateway, 9 endpoints crawled')
        self.assertTrue(adapters.live_verified('katana'))

    def test_revoke_closes_the_gate_again(self):
        adapters.record_live_acceptance(
            ['katana'], 'kali 2026-11-01: 42 exchanges metered, 9 endpoints crawled')
        self.assertEqual(adapters.revoke_live_acceptance(['katana']), ['katana'])
        self.assertFalse(adapters.live_verified('katana'))

    def test_revoke_unknown_tool_is_an_error(self):
        with self.assertRaises(ValueError):
            adapters.revoke_live_acceptance(['not-a-tool'])

    def test_revoke_resolves_a_binary_stem(self):
        adapters.record_live_acceptance(['smuggler.py'], 'kali 2026-11-01: 4 exchanges metered')
        self.assertEqual(adapters.revoke_live_acceptance(['smuggler']), ['smuggler.py'])
        self.assertFalse(adapters.live_verified('smuggler.py'))



class PerHostSnapshotTests(ProjectCase):
    """One snapshot file per platform: neither host can claim the other's tools."""

    def setUp(self):
        super().setUp()
        store = self.root / 'data'
        store.mkdir(parents=True, exist_ok=True)
        self.path = store / 'adapter_snapshots.linux-x86_64.json'
        self.legacy = store / 'adapter_snapshots.json'
        for patcher in (patch.object(adapters, 'snapshot_path', return_value=self.path),
                        patch.object(adapters, '_legacy_snapshot_path', return_value=self.legacy),
                        patch.object(adapters, '_platform', return_value='linux-x86_64')):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _write_legacy(self, tools):
        self.legacy.write_text(json.dumps({'version': 1, 'tools': tools}), encoding='utf-8')

    def test_migration_carries_only_this_hosts_entries(self):
        self._write_legacy({
            'katana': {'approved': {'platform': 'linux-x86_64', 'digest': 'a', 'version': '1.8.0'},
                       'observed': {'platform': 'win32-AMD64', 'digest': 'b', 'version': '1.8.0'},
                       'pending_review': True, 'live_verified': ''},
            'httpx': {'approved': {'platform': 'win32-AMD64', 'digest': 'c'},
                      'observed': None, 'pending_review': False, 'live_verified': ''}})
        data = adapters._load()
        self.assertIn('katana', data['tools'])
        self.assertNotIn('httpx', data['tools'])
        self.assertEqual(data['tools']['katana']['approved']['platform'], 'linux-x86_64')
        self.assertIsNone(data['tools']['katana']['observed'])
        self.assertFalse(data['tools']['katana']['pending_review'])

    def test_migration_drops_a_note_recorded_on_another_host(self):
        self._write_legacy({'katana': {'approved': None, 'observed': None,
                                       'pending_review': False,
                                       'live_verified': 'katana 1.8.0 win32: 120/120 exchanges'}})
        data = adapters._load()
        self.assertNotIn('katana', data['tools'])

    def test_migration_keeps_a_note_that_names_this_host(self):
        self._write_legacy({'katana': {'approved': None,
                                       'observed': {'platform': 'linux-x86_64'},
                                       'pending_review': False,
                                       'live_verified': 'kali linux 2026-11-01: 91 exchanges metered'}})
        data = adapters._load()
        self.assertEqual(data['tools']['katana']['live_verified'],
                         'kali linux 2026-11-01: 91 exchanges metered')

    def test_migration_writes_the_host_file_and_leaves_the_shared_one(self):
        self._write_legacy({'katana': {'approved': {'platform': 'linux-x86_64'},
                                       'observed': None, 'pending_review': False,
                                       'live_verified': ''}})
        adapters._load()
        self.assertTrue(self.path.exists())
        self.assertTrue(self.legacy.exists())

    def test_a_legacy_file_from_another_directory_is_ignored(self):
        other = self.root / 'other' / 'adapter_snapshots.json'
        other.parent.mkdir(parents=True)
        other.write_text(json.dumps({'version': 1, 'tools': {
            'katana': {'approved': {'platform': 'linux-x86_64'}}}}), encoding='utf-8')
        with patch.object(adapters, '_legacy_snapshot_path', return_value=other):
            data = adapters._load()
        self.assertEqual(data['tools'], {})


class SnapshotPathTests(unittest.TestCase):
    def test_default_snapshot_is_per_platform(self):
        path = adapters.snapshot_path()
        self.assertTrue(path.name.startswith('adapter_snapshots.'))
        self.assertIn(adapters._platform(), path.name)
        self.assertNotEqual(path.name, 'adapter_snapshots.json')



class VersionParsingTests(unittest.TestCase):
    """A help-text example address must never become a version number."""

    def test_ip_octets_are_not_versions(self):
        self.assertEqual(adapters._version('example: -proxy http://127.0.0.1:8080'), '')

    def test_a_real_version_after_an_ip_is_found(self):
        self.assertEqual(adapters._version('proxy 127.0.0.1:8080 then v1.8.0'), '1.8.0')

    def test_httpx_asks_for_its_version_banner(self):
        self.assertEqual(adapters.CONTRACTS['httpx'].version_probe, ('-version',))



class ApproveDriftCliTests(ProjectCase):
    def setUp(self):
        super().setUp()
        snap = patch.object(adapters, 'snapshot_path',
                            return_value=self.root / 'adapter_snapshots.json')
        snap.start()
        self.addCleanup(snap.stop)

    def test_the_review_flag_is_parsed(self):
        from app import cli
        args = cli.build_parser().parse_args(['--approve-drift', 'httpx,wafw00f'])
        self.assertEqual(args.approve_drift, 'httpx,wafw00f')

    def test_approving_without_an_observed_snapshot_is_an_error(self):
        with self.assertRaises(ValueError):
            adapters.approve('httpx')



class ScanHostNoteTests(unittest.TestCase):
    """Seven missing binaries are one fact: this host does not scan."""

    def test_all_missing_is_reported_as_one_line(self):
        verdicts = {name: {'verdict': 'missing'} for name in adapters.SCAN_TOOLCHAIN}
        self.assertIn('no scanning toolchain', adapters.scan_host_note(verdicts))

    def test_one_installed_scanner_suppresses_the_note(self):
        verdicts = {name: {'verdict': 'missing'} for name in adapters.SCAN_TOOLCHAIN}
        verdicts['httpx'] = {'verdict': 'ok'}
        self.assertEqual(adapters.scan_host_note(verdicts), '')

    def test_the_budget_refusal_names_the_missing_toolchain(self):
        with patch.object(_shell, 'which', return_value=None):
            note = _shell._blocked_note(['katana', '-u', 'http://example.test/'])
        self.assertIn('scanning toolchain', note)


class SearchsploitUsageExitTests(unittest.TestCase):
    def test_usage_after_exit_two_is_accepted(self):
        self.assertTrue(adapters.CONTRACTS['searchsploit'].help_exit_ok)

    def test_every_other_tool_still_requires_a_zero_exit(self):
        without = [n for n, c in adapters.CONTRACTS.items()
                   if c.help_exit_ok and n not in ('hakrawler', 'searchsploit')]
        self.assertEqual(without, [])
