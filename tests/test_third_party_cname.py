"""Third-party CNAME policy ([7]): record, refuse, and approve.

A host that points at a SaaS provider must not receive active tests until the
operator decides.  The store is fail-closed; the collector never writes
.scope; an explicit affirmative rule is the only way back in.
"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import third_party
from app.collectors import cname_policy
from app.models import Project


class ProviderTests(unittest.TestCase):
    def test_known_suffix(self):
        self.assertEqual(third_party.provider_for("acme.zendesk.com"),
                         "Zendesk")

    def test_suffix_needs_a_dot_boundary(self):
        self.assertIsNone(third_party.provider_for("notzendesk.com"))

    def test_cdn_is_not_third_party(self):
        self.assertIsNone(third_party.provider_for("d1.cloudfront.net"))


class StoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_record_then_block(self):
        self.assertTrue(third_party.record(
            self.dir, "docs.example.com", "acme.zendesk.com", "Zendesk"))
        self.assertTrue(third_party.blocks(
            self.dir, "https://docs.example.com/help", ["*.example.com"]))
        third_party._LAST_PATH, third_party._LAST = "", {}

    def test_explicit_affirmative_rule_unblocks(self):
        third_party.record(self.dir, "docs.example.com",
                           "acme.zendesk.com", "Zendesk")
        lines = ["*.example.com", "docs.example.com"]
        self.assertFalse(third_party.blocks(
            self.dir, "https://docs.example.com/help", lines))
        third_party._LAST_PATH, third_party._LAST = "", {}

    def test_unrecorded_host_is_never_blocked(self):
        self.assertFalse(third_party.blocks(
            self.dir, "https://api.example.com/", ["*.example.com"]))

    def test_remove_clears_the_block(self):
        third_party.record(self.dir, "docs.example.com",
                           "acme.zendesk.com", "Zendesk")
        self.assertTrue(third_party.remove(self.dir, "docs.example.com"))
        self.assertFalse(third_party.blocks(
            self.dir, "https://docs.example.com/", ["*.example.com"]))
        third_party._LAST_PATH, third_party._LAST = "", {}


class CollectorTests(unittest.TestCase):
    def test_root_is_skipped_and_subdomain_is_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            project = Project("p", "example.com", directory,
                              directory / "project.db",
                              directory / ".scope")
            with mock.patch.object(cname_policy.db, "list_hostnames",
                                   return_value=["example.com",
                                                 "docs.example.com"]), \
                    mock.patch.object(cname_policy, "_resolve",
                                      return_value="acme.zendesk.com"):
                findings = cname_policy.run(project, directory)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].hostname, "docs.example.com")
            self.assertEqual(findings[0].kind, "third_party_cname")
            self.assertTrue(third_party.blocks(
                directory, "https://docs.example.com/help",
                ["*.example.com"]))
            third_party._LAST_PATH, third_party._LAST = "", {}

    def test_no_cname_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            project = Project("p", "example.com", directory,
                              directory / "project.db",
                              directory / ".scope")
            with mock.patch.object(cname_policy.db, "list_hostnames",
                                   return_value=["docs.example.com"]), \
                    mock.patch.object(cname_policy, "_resolve",
                                      return_value="example.com"):
                findings = cname_policy.run(project, directory)
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
