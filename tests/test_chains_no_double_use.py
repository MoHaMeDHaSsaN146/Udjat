"""D-C: one finding must not satisfy two steps of the same chain.

The reviewer's decoy D-C is "a single finding that satisfies two different chain
steps at once". `chain-traceback-to-served-settings` is the only spec in the
tree where that is even possible, because its first step is constrained by
FORMAT only (`format: stack-trace`) and carries no path predicate, while its
second step is a path (`^/config/settings\\.py$`). A page that is both a
traceback and a served settings module therefore binds step 1 and step 2 at
once, and the `path_suffix` link then verifies against the finding's own path —
the chain "proves" a pivot from a page to itself.

Why this is a test and not a lab route: adding a second `/config/settings.py`
to the lab creates additional *legitimate* bindings, because the link is
path-based and ignores the host. That would move the positive count and hide
the very thing under test. A synthetic finding keeps the experiment isolated.

Run: PYTHONPATH=D:/Udjat python -m unittest tests.test_chains_no_double_use
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import chains  # noqa: E402

SPEC_PATH = ROOT / "playbooks_chains" / "chain-traceback-to-served-settings.yaml"
TRACE_PB = "server-stack-trace-disclosure-marker-scan"
SETTINGS_PB = "exposed-python-settings-file"


def _finding(fid: int, host: str, path: str, formats: list[str],
             files: list[str] | None = None) -> dict:
    return {
        "id": fid,
        "hostname": host,
        "value": f"{host}{path}",
        "kind": "endpoint",
        "endpoint_path": path,
        "raw_json": json.dumps({"response": {"anon": {
            "status": 200,
            "content_type": "text/plain",
            "formats": formats,
            "headers": {"content-type": "text/plain"},
            "params": [], "json_keys": [], "forms": [],
            "hints": {"files": files or []},
        }}}),
    }


def _spec():
    spec, err = chains._load_one(SPEC_PATH)
    assert spec is not None, err
    return spec


class DoubleUseTest(unittest.TestCase):
    def test_one_finding_cannot_fill_both_steps(self):
        """D-C: the same finding must not be consumed twice in one evaluation."""
        spec = _spec()
        combined = _finding(
            101, "127.0.0.4", "/config/settings.py",
            ["stack-trace", "python-settings"],
            files=["/srv/app/config/settings.py"])
        scores = {(101, TRACE_PB): 0.9, (101, SETTINGS_PB): 0.9}
        matches = chains.match_chains([spec], [combined], scores)
        self.assertEqual(
            matches, [],
            "one finding satisfied both steps: " + json.dumps(
                [m.steps for m in matches], default=str))

    def test_two_distinct_findings_still_match(self):
        """Control: the fix must not block a legitimate two-page pivot."""
        spec = _spec()
        trace = _finding(201, "127.0.0.1", "/api/orders/1", ["stack-trace"],
                         files=["/srv/app/config/settings.py"])
        served = _finding(202, "127.0.0.4", "/config/settings.py",
                          ["python-settings"])
        scores = {(201, TRACE_PB): 0.9, (202, SETTINGS_PB): 0.9}
        matches = chains.match_chains([spec], [trace, served], scores)
        self.assertEqual(len(matches), 1, "legitimate chain stopped firing")
        ids = [s.finding_id for s in matches[0].steps]
        self.assertEqual(ids, [201, 202])
        self.assertEqual(len(set(ids)), 2, "a finding was reused across steps")


if __name__ == "__main__":
    unittest.main()
