"""IPv6 targets must be able to hold a session.

`normalize_host` refused anything with more than one colon ("host must be
host:port, not an IPv6 literal"), so an IPv6 target could not be given a login
session at all — no authenticated crawl, no authz matrix, no bearer replay. The
refusal was deliberate-looking but wrong: a bracketed literal is exactly the
authority form every other layer already accepts.

The literal is normalised to one bracketed identity, and a port still requires
brackets because `::1:8080` is itself a valid address.
"""

import unittest

from app import sessions
from app.browser import session as browser_session
from test_regressions import ProjectCase


class NormalizeHostTests(unittest.TestCase):
    def test_every_spelling_collapses_to_one_identity(self):
        for raw in ("::1", "[::1]", "[0:0:0:0:0:0:0:1]", "[0000::1]"):
            with self.subTest(raw=raw):
                self.assertEqual(sessions.normalize_host(raw), "[::1]")

    def test_a_port_is_carried_in_brackets(self):
        self.assertEqual(sessions.normalize_host("[::1]:8080"), "[::1]:8080")
        self.assertEqual(sessions.normalize_host("[2001:DB8::1]:443"),
                         "[2001:db8::1]:443")

    def test_a_bare_literal_with_a_port_is_still_ambiguous(self):
        # ::1:8080 is a valid address, so it must not be read as host:port.
        self.assertEqual(sessions.normalize_host("::1:8080"), "[::1:8080]")

    def test_invalid_literals_are_refused(self):
        for bad in ("[not-an-ip]", "[127.0.0.1]", "[::1]:99999", "[::1]x",
                    "[::1"):
            with self.subTest(bad=bad):
                with self.assertRaises(sessions.SessionError):
                    sessions.normalize_host(bad)


class Ipv6SessionTests(ProjectCase):
    def test_a_cookie_session_binds_to_an_ipv6_origin(self):
        sessions.save_session(self.project, "v6", "user", "[::1]:8080", "sid=abc")
        self.assertEqual(
            sessions.jar_for(self.project, "v6", "[::1]:8080"), "sid=abc")
        # Host lock still holds: another address on the same port gets nothing.
        self.assertIsNone(sessions.jar_for(self.project, "v6", "[::2]:8080"))

    def test_bearer_headers_reach_the_browser_layer(self):
        sessions.save_session(self.project, "v6b", "user", "[::1]:8080", "",
                              bearer="tok-123")
        headers = browser_session.headers_for_url(
            self.project, "v6b", "http://[::1]:8080/rest/user/whoami")
        self.assertEqual(headers.get("Authorization"), "Bearer tok-123")

    def test_the_default_port_is_canonical(self):
        sessions.save_session(self.project, "v6c", "user", "[::1]", "sid=abc")
        self.assertEqual(
            sessions.jar_for(self.project, "v6c", "[::1]:443", "https"), "sid=abc")

    def test_https_only_still_denies_cleartext_on_ipv6(self):
        sessions.save_session(self.project, "v6d", "user", "[::1]:8080",
                              "sid=abc", https_only=True)
        self.assertIsNone(sessions.jar_for(self.project, "v6d", "[::1]:8080", "http"))
        self.assertEqual(
            sessions.jar_for(self.project, "v6d", "[::1]:8080", "https"), "sid=abc")


if __name__ == "__main__":
    unittest.main()
