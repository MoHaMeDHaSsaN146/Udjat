"""Mass assignment: dossier, a persisted privileged field, and an ignoring twin."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import mass_assignment_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class MassAssignmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/mass/object/1", allow=False):
        profile = {"routes": {"object": path},
                   "objects": {"object": "1"}}
        return Context(self.base, profile=profile, allow_state_change=allow,
                       opener=urllib.request.urlopen)

    def test_without_approval_it_is_a_dossier(self):
        ctx = self.context()
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier")
        self.assertEqual(ctx.requests, 0)

    def test_a_persisted_field_is_a_candidate(self):
        result = module.run(self.context(allow=True))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("role", result.raw["persisted"])
        self.assertIn("roleid", result.raw["persisted"])

    def test_a_twin_that_ignores_the_body_is_negative(self):
        result = module.run(self.context("/mass/hardened/1", allow=True))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_the_go_dash_field_is_offered(self):
        # json:"-,omitempty" names the field "-", so the body key is "-".
        self.assertIn(("-", True), module.FIELDS)

    def test_no_object_is_blocked(self):
        ctx = Context(self.base,
                      profile={"routes": {"object": "/mass/object/1"}},
                      allow_state_change=True,
                      opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
