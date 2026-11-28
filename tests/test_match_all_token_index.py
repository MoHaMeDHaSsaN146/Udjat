"""PD-2 regression: the token index must pick exactly the pairs a full scan picks.

`match_all` now walks a finding's own tokens through a token -> drafts index
instead of comparing every finding against every draft. That is only safe if
every pair that could score above zero shares at least one indexed token, so
this file compares the indexed run against an oracle run that is forced to scan
all drafts (the finding kind is added to the override set, and the score-0
signal-override path is neutralised so only candidate selection differs).
"""

import unittest
from unittest import mock

from app import playbook_engine as pe


def _pb(pid, indicator, context=None, severity="info"):
    return pe.Playbook.model_validate({
        "id": pid, "category": "INFO",
        "trigger": {"indicator": indicator, "context": context},
        "technique": "look at it", "confidence": "low",
        "severity": severity, "source": "test",
    })


def _finding(fid, value, kind="body", path=None):
    return {"id": fid, "hostname": "example.test", "kind": kind,
            "value": value, "endpoint_path": path, "raw_json": "{}"}


def library():
    return [
        _pb("widget-panel", "widget panel"),
        _pb("sprocket-debug", "sprocket debug console"),
        _pb("gallery-export", "gallery export endpoint"),
        _pb("invoice-download", "invoice download path"),
        _pb("profile-search", "profile search form"),
        _pb("session-reset", "session reset token"),
        _pb("billing-portal", "billing portal console"),
        _pb("metrics-status", "metrics status page"),
        _pb("webhook-callback", "webhook callback url"),
        _pb("upload-token", "upload token header"),
        # Two drafts that share NOTHING with any finding: the index must never
        # reach them, and a full scan must also score them 0.0.
        _pb("unrelated-one", "s3 bucket listing"),
        _pb("unrelated-two", "kubernetes dashboard token"),
    ]


def corpus():
    return [
        _finding(1, "widget panel on host"),
        _finding(2, "sprocket debug console at /debug", path="/debug"),
        _finding(3, "gallery export endpoint /gallery/export"),
        _finding(4, "invoice download path /invoice/9"),
        _finding(5, "profile search form with q"),
        _finding(6, "session reset token cookie"),
        _finding(7, "billing portal console page"),
        _finding(8, "metrics status page 200"),
        _finding(9, "webhook callback url hook"),
        _finding(10, "upload token header present"),
        _finding(11, "totally generic observation"),
        _finding(12, "an unrelated tech banner", kind="tech"),
    ]


def _rows(suggestions):
    return sorted((s.finding_id, s.playbook_id, s.score, tuple(s.matched))
                  for s in suggestions)


class TokenIndexEquivalenceTests(unittest.TestCase):
    def test_indexed_scan_equals_full_scan(self):
        books, findings = library(), corpus()
        indexed = pe.match_all(books, findings)
        self.assertTrue(indexed, "fixture must produce suggestions")
        with mock.patch.object(pe, "_OVERRIDE_KINDS",
                               pe._OVERRIDE_KINDS | {"body"}), \
             mock.patch.object(pe, "signal_override",
                               lambda *a, **k: None):
            brute = pe.match_all(books, findings)
        self.assertEqual(_rows(indexed), _rows(brute))

    def test_unrelated_drafts_are_never_suggested(self):
        got = pe.match_all(library(), corpus())
        ids = {s.playbook_id for s in got}
        self.assertNotIn("unrelated-one", ids)
        self.assertNotIn("unrelated-two", ids)

    def test_forced_pair_without_shared_tokens_still_lands(self):
        # A force-list pair is admitted at score 0, so the index has to reach a
        # draft the finding's own tokens never point at -- for a kind that does
        # not take the full-scan override branch.
        books = [_pb("forced-quiet", "s3 bucket listing")]
        findings = [_finding(1, "totally generic observation", kind="body")]
        self.assertEqual(pe.match_all(books, findings), [])
        got = pe.match_all(books, findings, forced={("forced-quiet", "body")})
        self.assertEqual([s.playbook_id for s in got], ["forced-quiet"])
        self.assertIn("force-listed", got[0].reason)


if __name__ == "__main__":
    unittest.main()
