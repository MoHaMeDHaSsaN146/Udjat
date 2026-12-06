"""Escaped in JSON is not the same as safe.

`reflected-script-xss` treated any escaped payload as `not_found`. On PracticeD
that produced a false negative claim: the JSON body carries the payload with
`\\"` escapes, the SPA parses it and renders the markup, and the check said
"cannot execute".

The rule pinned here:

* escaped, but the JSON parses back to the raw payload -> `inconclusive`
  ("escaped-but-renders"; the client sink was not observed);
* escaped and still encoded after parsing (HTML entities), or a non-JSON body
  such as text/plain -> `not_found` is legitimate;
* a JSON content-type with no parsable document -> `inconclusive` (fail-closed).

`reflected-json-sink` also stops ignoring the operator's cookie.
"""

import html
import json
import unittest
import urllib.parse
from unittest.mock import patch

from app import checks

JSON = {"content-type": "application/json"}
TEXT = {"content-type": "text/plain; charset=utf-8"}
URL = "https://shop.test/api/search?q=hello"


class _Stub:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def __enter__(self):
        def fake_http(method, url, **kw):
            self.calls.append((method, url, dict(kw.get("headers") or {})))
            code, headers, body = self.responder(method, url, kw)
            return code, dict(headers), body

        self._p1 = patch.object(checks, "_http", side_effect=fake_http)
        self._p2 = patch.object(checks, "_checked_host", return_value="shop.test")
        self._p1.start()
        self._p2.start()
        return self

    def __exit__(self, *exc):
        self._p2.stop()
        self._p1.stop()
        return False


def _value(url):
    query = urllib.parse.urlsplit(url).query
    return urllib.parse.parse_qs(query).get("q", [""])[0]


def _json_echo(method, url, kw):
    return 200, JSON, json.dumps({"out": _value(url)})


def _json_entity(method, url, kw):
    return 200, JSON, json.dumps({"out": html.escape(_value(url))})


def _plain_entity(method, url, kw):
    return 200, TEXT, html.escape(_value(url))


def _json_broken(method, url, kw):
    # Token present but the payload is escaped and the body is not JSON.
    return 200, JSON, "not json " + html.escape(_value(url))


def _run(responder, inputs):
    with _Stub(responder) as stub:
        result = checks.check_reflected_script_xss(
            {"hostname": "shop.test"}, inputs, None)
    return result, stub


def _escapes_quotes_only(method, url, kw):
    """Escape payloads that carry a quote or a slash, like PracticeD does."""
    value = _value(url)
    if '"' in value or "/" in value:
        return 200, JSON, json.dumps({"out": html.escape(value)})
    return 200, JSON, json.dumps({"out": value})


def _escapes_everything(method, url, kw):
    return 200, JSON, json.dumps({"out": html.escape(_value(url))})


class EscapedJsonVerdictTests(unittest.TestCase):
    def setUp(self):
        self.inputs = {"url": URL, "param": "q"}

    def test_escaped_json_that_parses_back_is_inconclusive(self):
        with patch.object(checks, "_bound_session_cookie", return_value=""):
            result, stub = _run(_json_echo, self.inputs)
        self.assertEqual("inconclusive", result.verdict,
                         f"old code claimed not_found: {result.summary}")
        self.assertIn("parses back", result.summary)
        self.assertIn("parses_to_raw=True", result.evidence)
        self.assertIn("json_body=True", result.evidence)

    def test_entity_encoded_json_value_is_not_found(self):
        with patch.object(checks, "_bound_session_cookie", return_value=""):
            result, stub = _run(_json_entity, self.inputs)
        self.assertEqual("not_found", result.verdict, result.summary)
        self.assertIn("parses_to_raw=False", result.evidence)

    def test_text_plain_escaping_is_not_found(self):
        with patch.object(checks, "_bound_session_cookie", return_value=""):
            result, stub = _run(_plain_entity, self.inputs)
        self.assertEqual("not_found", result.verdict, result.summary)
        self.assertIn("json_body=False", result.evidence)

    def test_a_json_content_type_without_a_document_is_inconclusive(self):
        with patch.object(checks, "_bound_session_cookie", return_value=""):
            result, stub = _run(_json_broken, self.inputs)
        self.assertEqual("inconclusive", result.verdict, result.summary)

    def test_an_escaped_payload_retries_with_a_bare_variant(self):
        """Escaping this payload is not proof the sink is safe."""
        with patch.object(checks, "_bound_session_cookie", return_value=""):
            result, stub = _run(_escapes_quotes_only, self.inputs)
        self.assertEqual(3, len(stub.calls), "baseline + payload + bare retry")
        self.assertEqual("inconclusive", result.verdict,
                         f"old code claimed not_found: {result.summary}")
        self.assertIn("bare_raw=True", result.evidence)
        self.assertIn("quote/slash-free", result.summary)

    def test_a_target_that_escapes_everything_stays_not_found(self):
        with patch.object(checks, "_bound_session_cookie", return_value=""):
            result, stub = _run(_escapes_everything, self.inputs)
        self.assertEqual("not_found", result.verdict, result.summary)
        self.assertIn("bare_raw=False", result.evidence)


class JsonSinkCookieTests(unittest.TestCase):
    def test_the_json_sink_check_sends_the_operator_cookie(self):
        def responder(method, url, kw):
            return 200, JSON, json.dumps({"out": _value(url)})

        with _Stub(responder) as stub:
            with patch.object(checks, "_bound_session_cookie", return_value=""):
                checks.check_reflected_json_marker(
                    {"hostname": "shop.test"},
                    {"url": URL, "param": "q", "cookie": "sess=json1"}, None)
        self.assertEqual(2, len(stub.calls))
        for method, url, headers in stub.calls:
            self.assertEqual("sess=json1", headers.get("Cookie"), url)


if __name__ == "__main__":
    unittest.main()
