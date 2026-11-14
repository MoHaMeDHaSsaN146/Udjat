"""A reviewer-restored format is evidence for its finding, not for the corpus."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe  # noqa: E402


def finding(index: int, allow=(), media='text/yaml', spec_paths=1) -> dict:
    """A doc-route YAML paste that fails the deterministic minimum (2 spec
    paths) and is therefore admitted ONLY by the reviewer's allowance."""
    raw = {'response': {'anon': {
        'status': 200,
        'headers': {'Content-Type': media},
        'formats': ['openapi-spec'],
        'body_stats': {'spec_paths': spec_paths, 'colon_records': 0},
        'final_url': f'http://host.test/docs/doc{index}',
    }}}
    item = {'id': index, 'kind': 'endpoint', 'hostname': 'host.test',
            'value': f'host.test/docs/doc{index}',
            'endpoint_path': f'/docs/doc{index}',
            'raw_json': json.dumps(raw)}
    if allow:
        item['llm_format_allow'] = list(allow)
    return item


class IsolationTest(unittest.TestCase):
    def test_restored_format_is_scoring_evidence(self):
        reviewed = finding(2, allow=('openapi-spec',))
        evidence = pe._finding_evidence(reviewed)
        self.assertIn('body:openapi-spec', evidence)

    def test_restored_format_is_absent_from_the_population(self):
        plain = finding(1)
        reviewed = finding(2, allow=('openapi-spec',))
        evidence = [pe._finding_evidence(f) for f in (plain, reviewed)]
        population = pe._population_evidence([plain, reviewed], evidence)
        self.assertIn('body:openapi-spec', evidence[1])
        self.assertNotIn('body:openapi-spec', population[1])
        # The finding without a review is reused untouched (no recompute).
        self.assertIs(population[0], evidence[0])

    def test_deterministic_findings_are_not_rewritten(self):
        plain = finding(1)
        evidence = [pe._finding_evidence(plain)]
        self.assertIs(pe._population_evidence([plain], evidence)[0], evidence[0])


if __name__ == '__main__':
    unittest.main()
