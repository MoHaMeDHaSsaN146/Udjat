"""Two client-side shapes: a message listener with no origin check and a
session-shaped value written into web storage.

Both are inventory, not findings: a listener may check the origin in a helper
the 500-character window does not reach, and a stored value may be a public
preference with a misleading name.  The tests pin the window and the key/value
match so the rule cannot quietly widen.
"""
from __future__ import annotations

import unittest

from app.collectors import js_analysis


class PostMessageOriginTests(unittest.TestCase):
    def test_a_listener_without_an_origin_read_is_a_hit(self):
        body = "window.addEventListener('message', function (e) { go(e.data); });"
        self.assertEqual(js_analysis.sink_hits(body).get("postmessage-no-origin"),
                         1)

    def test_a_listener_that_checks_the_origin_is_not(self):
        body = ("window.addEventListener('message', function (e) {\n"
                "  if (e.origin !== 'https://app.example') return;\n"
                "  go(e.data);\n});")
        self.assertNotIn("postmessage-no-origin", js_analysis.sink_hits(body))

    def test_the_listener_inventory_hit_remains(self):
        body = "window.addEventListener('message', onMessage);"
        hits = js_analysis.sink_hits(body)
        self.assertIn("postmessage-listener", hits)
        self.assertEqual(hits.get("postmessage-no-origin"), 1)


class PostMessageTargetTests(unittest.TestCase):
    """The sending side: a wildcard targetOrigin hands the message to anyone."""

    def test_a_wildcard_target_is_a_hit(self):
        body = "target.postMessage(payload, '*');"
        self.assertEqual(
            js_analysis.sink_hits(body).get("postmessage-wildcard-target"), 1)

    def test_double_quoted_wildcard_is_a_hit(self):
        body = 'parent.postMessage({token: jwt}, "*");'
        self.assertEqual(
            js_analysis.sink_hits(body).get("postmessage-wildcard-target"), 1)

    def test_an_explicit_origin_is_not(self):
        body = "target.postMessage(payload, 'https://app.example');"
        self.assertNotIn("postmessage-wildcard-target",
                         js_analysis.sink_hits(body))

    def test_a_receiving_listener_is_not_a_send(self):
        body = "window.addEventListener('message', function (e) { go(e.data); });"
        self.assertNotIn("postmessage-wildcard-target",
                         js_analysis.sink_hits(body))


class WebStorageTokenTests(unittest.TestCase):
    def test_a_token_key_is_a_hit(self):
        body = "localStorage.setItem('access_token', response.token);"
        self.assertEqual(js_analysis.sink_hits(body).get("web-storage-token"), 1)

    def test_a_token_value_is_a_hit(self):
        body = "sessionStorage.setItem('cfg', jwt);"
        self.assertEqual(js_analysis.sink_hits(body).get("web-storage-token"), 1)

    def test_a_preference_is_not(self):
        body = "localStorage.setItem('theme', 'dark');"
        self.assertNotIn("web-storage-token", js_analysis.sink_hits(body))

    def test_a_read_is_not_a_write(self):
        body = "const t = localStorage.getItem('token');"
        self.assertNotIn("web-storage-token", js_analysis.sink_hits(body))


if __name__ == "__main__":
    unittest.main()
