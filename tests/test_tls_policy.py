"""The TLS opt-in must last only for the scans that asked for it.

The old code assigned ``ssl._create_default_https_context`` once and never
restored it, so one project disabled certificate verification for every other
project in the dashboard process.
"""
from __future__ import annotations

import ssl
import unittest

from app import tls_policy


class TruthyTests(unittest.TestCase):
    def test_only_true_and_yes_words_enable(self):
        for value in (True, 1, "1", "true", " TRUE ", "yes", "on"):
            self.assertTrue(tls_policy.truthy(value), value)
        for value in (False, 0, 2, "0", "false", "no", "off", "", None, [], {}):
            self.assertFalse(tls_policy.truthy(value), value)


class InsecureDefaultHttpsTests(unittest.TestCase):
    def setUp(self):
        self.original = ssl._create_default_https_context
        self.assertEqual(tls_policy._depth, 0,
                         "a previous test leaked the TLS depth counter")

    def tearDown(self):
        ssl._create_default_https_context = self.original
        tls_policy._depth = 0
        tls_policy._original = None

    def test_disabled_is_a_noop(self):
        with tls_policy.insecure_default_https(False):
            self.assertIs(ssl._create_default_https_context, self.original)
        self.assertIs(ssl._create_default_https_context, self.original)

    def test_restores_after_the_block(self):
        with tls_policy.insecure_default_https(True):
            self.assertIs(ssl._create_default_https_context,
                          ssl._create_unverified_context)
        self.assertIs(ssl._create_default_https_context, self.original)

    def test_exception_still_restores(self):
        with self.assertRaises(RuntimeError):
            with tls_policy.insecure_default_https(True):
                raise RuntimeError("scan failed")
        self.assertIs(ssl._create_default_https_context, self.original)

    def test_nested_blocks_restore_only_at_the_last_exit(self):
        with tls_policy.insecure_default_https(True):
            with tls_policy.insecure_default_https(True):
                self.assertIs(ssl._create_default_https_context,
                              ssl._create_unverified_context)
            self.assertIs(ssl._create_default_https_context,
                          ssl._create_unverified_context)
        self.assertIs(ssl._create_default_https_context, self.original)


if __name__ == "__main__":
    unittest.main()
