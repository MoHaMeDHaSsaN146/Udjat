"""The optional Anthropic gray-zone reviewer (app/llm_verdict.py).

Pins the contract the operator relies on: off by default, one deterministic
question at temperature 0, cached by response signature, audited per decision,
and a hard fallback to the deterministic guard on ANY failure. No test here
needs network access: the transport is injected.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import inputs, llm_verdict, playbook_engine as pe
from app.crawl_modes import _json_keys, body_stats

PASSWD_FRAGMENT = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)
# The restore case needs a format a SHIPPED draft actually claims. `passwd-file`
# is detected and scored, but no playbook declares it; the old fixture passed
# only because the htpasswd drafts matched its prose before the identity gate.
HTPASSWD_FRAGMENT = (
    "admin:$apr1$abcdefgh$0123456789abcdefghijklmnop\n"
    "deploy:$2y$10$abcdefghijklmnopqrstuv\n"
)


def _finding(path="/docs/passwd-reference", body=PASSWD_FRAGMENT):
    if isinstance(body, str):
        body = body.encode()
    url = f"http://127.0.0.1{path}"
    entry = {
        "status": 200, "final_url": url,
        "content_type": "text/plain; charset=utf-8", "length": len(body),
        "headers": {"content-type": "text/plain; charset=utf-8"},
        "formats": pe.detect_body_formats(body),
        "quoted_formats": pe.detect_quoted_formats(body),
        "json_keys": _json_keys(body, "text/plain"),
        "forms": inputs.parse_forms(body, url), "params": [],
        "body_stats": body_stats(body),
    }
    return {"id": 7, "hostname": "127.0.0.1", "kind": "endpoint",
            "value": f"127.0.0.1{path}", "endpoint_path": path,
            "category": "INFO", "raw_json": json.dumps({"response": {"anon": entry}})}


class FakeTransport:
    def __init__(self, answer='{"label": "real_response", "confidence": 0.9, '
                            '"reason": "layout"}', error=None):
        self.answer = answer
        self.error = error
        self.calls = []

    def __call__(self, body):
        self.calls.append(json.loads(json.dumps(body)))
        if self.error:
            raise self.error
        return self.answer


class ReviewerSetup(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.env = patch.dict(os.environ, {}, clear=False)
        self.env.start()
        for key in ("UDJAT_LLM_REVIEW", "ANTHROPIC_API_KEY", "ANTHROPIC_MODEL",
                    "UDJAT_LLM_REVIEW_CACHE", "UDJAT_LLM_REVIEW_LOG",
                    "UDJAT_LLM_EXCERPT"):
            os.environ.pop(key, None)

    def tearDown(self):
        self.env.stop()
        self._tmp.cleanup()

    def reviewer(self, transport, **over):
        return llm_verdict.Reviewer(
            api_key="test-key", model="claude-sonnet-4-6",
            cache_path=self.tmp / "cache.json",
            log_path=self.tmp / "log.jsonl", transport=transport, **over)


class DisabledByDefault(unittest.TestCase):
    def test_from_env_is_none_without_the_flag(self):
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "k"}, clear=False):
            os.environ.pop("UDJAT_LLM_REVIEW", None)
            self.assertIsNone(llm_verdict.from_env())

    def test_from_env_is_none_without_a_key(self):
        with patch.dict(os.environ, {"UDJAT_LLM_REVIEW": "1"}, clear=False):
            os.environ.pop("ANTHROPIC_API_KEY", None)
            self.assertIsNone(llm_verdict.from_env())

    def test_match_all_without_a_reviewer_never_annotates(self):
        finding = _finding()
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("UDJAT_LLM_REVIEW", None)
            suggestions = pe.match_all(list(pe.load_playbooks()), [finding])
        self.assertEqual(suggestions, [])
        self.assertNotIn("llm_format_allow", finding)


class CallShape(ReviewerSetup):
    def test_temperature_zero_and_prefilled_json(self):
        transport = FakeTransport()
        self.reviewer(transport).review({"format": "passwd-file",
                                         "media": "text/plain",
                                         "route": "/docs/passwd-reference",
                                         "doc_route": True,
                                         "colon_records": 2, "length": 120})
        sent = transport.calls[0]
        self.assertEqual(sent["temperature"], 0)
        self.assertEqual(sent["model"], "claude-sonnet-4-6")
        self.assertEqual(sent["messages"][-1],
                         {"role": "assistant", "content": "{"})
        facts = json.loads(sent["messages"][0]["content"])
        self.assertEqual(facts["format"], "passwd-file")
        self.assertTrue(facts["doc_route"])
        # The body itself is never sent unless the operator opts in.
        self.assertNotIn("excerpt", facts)

    def test_successful_verdict_is_cached_by_signature(self):
        transport = FakeTransport()
        reviewer = self.reviewer(transport)
        meta = {"format": "passwd-file", "media": "text/plain",
                "route": "/docs/x", "doc_route": True, "colon_records": 2}
        first = reviewer.review(meta)
        second = reviewer.review(dict(meta))
        self.assertEqual(first.label, "real_response")
        self.assertEqual(second.label, "real_response")
        self.assertFalse(first.cached)
        self.assertTrue(second.cached)
        self.assertEqual(len(transport.calls), 1, "second call hit the API")
        self.assertTrue((self.tmp / "cache.json").exists())


class Fallback(ReviewerSetup):
    def test_transport_error_means_no_decision(self):
        verdict = self.reviewer(FakeTransport(error=RuntimeError("HTTP 503"))).review(
            {"format": "passwd-file", "media": "text/plain"})
        self.assertTrue(verdict.error)
        self.assertEqual(verdict.label, "")

    def test_unparseable_answer_means_no_decision(self):
        verdict = self.reviewer(FakeTransport(answer="I think it is real")).review(
            {"format": "passwd-file", "media": "text/plain"})
        self.assertTrue(verdict.error)

    def test_unknown_label_means_no_decision(self):
        verdict = self.reviewer(
            FakeTransport(answer='{"label": "maybe", "confidence": 0.9}')).review(
                {"format": "passwd-file"})
        self.assertTrue(verdict.error)

    def test_match_all_falls_back_to_the_deterministic_suppression(self):
        reviewer = self.reviewer(FakeTransport(error=RuntimeError("offline")))
        suggestions = pe.match_all(list(pe.load_playbooks()), [_finding()],
                                   llm_reviewer=reviewer)
        self.assertEqual(suggestions, [])
        lines = (self.tmp / "log.jsonl").read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[-1])
        self.assertEqual(record["effect"], "kept-suppressed")
        self.assertTrue(record["output"]["error"])
        self.assertEqual(record["input"]["format"], "passwd-file")


class RestoresOnlyInTheGrayZone(ReviewerSetup):
    def test_confident_real_response_restores_the_format(self):
        reviewer = self.reviewer(FakeTransport())
        finding = _finding(path="/docs/htpasswd-sample",
                           body=HTPASSWD_FRAGMENT)
        suggestions = pe.match_all(list(pe.load_playbooks()), [finding],
                                   llm_reviewer=reviewer)
        ids = {s.playbook_id for s in suggestions}
        self.assertTrue(ids, "reviewer-cleared format produced no suggestion")
        record = json.loads((self.tmp / "log.jsonl")
                            .read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(record["effect"], "format-evidence-restored")
        self.assertEqual(record["output"]["label"], "real_response")

    def test_low_confidence_keeps_the_suppression(self):
        answer = '{"label": "real_response", "confidence": 0.4}'
        reviewer = self.reviewer(FakeTransport(answer=answer))
        suggestions = pe.match_all(list(pe.load_playbooks()), [_finding()],
                                   llm_reviewer=reviewer)
        self.assertEqual(suggestions, [])

    def test_documentation_copy_verdict_keeps_the_suppression(self):
        answer = '{"label": "documentation_copy", "confidence": 0.95}'
        reviewer = self.reviewer(FakeTransport(answer=answer))
        self.assertEqual(pe.match_all(list(pe.load_playbooks()), [_finding()],
                                      llm_reviewer=reviewer), [])

    def test_html_pages_are_never_sent_for_review(self):
        # The content-type half of the guard is not ambiguous.
        body = "<html><body>" + PASSWD_FRAGMENT + "</body></html>"
        finding = _finding(path="/docs/x", body=body)
        finding["raw_json"] = finding["raw_json"].replace(
            "text/plain; charset=utf-8", "text/html; charset=utf-8")
        transport = FakeTransport()
        pe.match_all(list(pe.load_playbooks()), [finding],
                     llm_reviewer=self.reviewer(transport))
        self.assertEqual(transport.calls, [])

    def test_quoted_markers_are_never_reviewed(self):
        # A marker that only occurs inside <pre> is a quotation: the
        # deterministic guard already decides it, so no call is spent.
        body = "<pre>root:x:0:0:root:/root:/bin/bash</pre>"
        finding = _finding(path="/docs/quoted-sample", body=body)
        transport = FakeTransport()
        pe.match_all(list(pe.load_playbooks()), [finding],
                     llm_reviewer=self.reviewer(transport))
        self.assertEqual(transport.calls, [])

    def test_call_cap_stops_the_scan_stalling(self):
        transport = FakeTransport()
        reviewer = self.reviewer(transport)
        findings = [_finding(path=f"/docs/passwd-{index}") for index in range(5)]
        with patch.object(pe, "LLM_REVIEW_CALL_CAP", 2):
            pe.match_all(list(pe.load_playbooks()), findings,
                         llm_reviewer=reviewer)
        self.assertEqual(len(transport.calls), 2)


class AuditTrail(ReviewerSetup):
    def test_every_decision_logs_input_output_and_effect(self):
        reviewer = self.reviewer(FakeTransport())
        reviewer.log({"format": "passwd-file", "media": "text/plain",
                      "route": "/docs/x", "doc_route": True},
                     reviewer.review({"format": "passwd-file",
                                      "media": "text/plain",
                                      "route": "/docs/x", "doc_route": True}),
                     "format-evidence-restored", finding_id=7)
        record = json.loads((self.tmp / "log.jsonl")
                            .read_text(encoding="utf-8").splitlines()[-1])
        for key in ("ts", "signature", "input", "output", "effect", "model",
                    "prompt_version", "finding_id"):
            self.assertIn(key, record)
        self.assertEqual(record["finding_id"], 7)
        self.assertEqual(record["output"]["raw"][:1], "{")

    def test_excerpt_is_redacted_when_opted_in(self):
        reviewer = self.reviewer(FakeTransport(), include_excerpt=True)
        facts = reviewer._facts({"format": "private-key",
                                 "excerpt": "-----BEGIN RSA PRIVATE KEY-----\n"
                                            "MIIEow\n-----END RSA PRIVATE KEY-----"})
        self.assertNotIn("MIIEow", json.dumps(facts))
        self.assertIn("[redacted]", json.dumps(facts))


if __name__ == "__main__":
    unittest.main()
