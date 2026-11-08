"""The suggestion queue must describe probes, not pages.

Measured on AltoroMutual 2026-10-29: 13 pages render a search form whose action
is `/search.jsp` with a `query` field. The old key (host, page path, playbook)
treated those as 13 different probes and queued 13 identical sqlmap suggestions,
while two different parameters on the SAME page collapsed into one because the
parameter was not part of the key.

The other half is class coverage: `query` is a SQL-injection candidate by name
and a reflected-input candidate by type. The single-class mapping dropped the
second, and the value was independently confirmed to reflect raw — a real false
negative, not a cosmetic duplicate.
"""
import unittest

from app import scan


class MultiClassTests(unittest.TestCase):
    def test_an_injection_shaped_reflective_slot_is_two_questions(self):
        self.assertEqual(
            scan._input_playbooks("query", "query"),
            ["sqlmap-injection-probe", "dalfox-xss-probe"])
        self.assertEqual(
            scan._input_playbooks("productId", "query"),
            ["sqlmap-injection-probe", "dalfox-xss-probe"])

    def test_sink_classes_stay_single(self):
        self.assertEqual(scan._input_playbooks("uploaded", "file"),
                         ["file-upload-probe"])
        self.assertEqual(scan._input_playbooks("redirect", "text"),
                         ["open-redirect-probe"])
        self.assertEqual(scan._input_playbooks("page", "query"),
                         ["lfi-traversal-probe"])
        self.assertEqual(scan._input_playbooks("ip", "text"),
                         ["command-injection-probe"])

    def test_a_plain_reflective_slot_is_still_one_question(self):
        # It was never an injection candidate; adding sqlmap here would invent
        # evidence the type does not carry.
        self.assertEqual(scan._input_playbooks("doc", "query"),
                         ["dalfox-xss-probe"])

    def test_a_hidden_or_unknown_slot_is_not_queued(self):
        self.assertEqual(scan._input_playbooks("csrf", "hidden"), [])

    def test_a_declared_sqli_route_promotes_an_unlisted_parameter(self):
        # title is not in the SQLi name allowlist, but /sqli_1.php declares its
        # class.  The normal evidence check still decides whether it is real.
        self.assertEqual(
            scan._input_playbooks("title", "query", "/sqli_1.php"),
            ["sqlmap-injection-probe", "dalfox-xss-probe"])

    def test_redirect_names_are_matched_by_shape_not_only_exact_name(self):
        self.assertIn("open-redirect-probe",
                      scan._input_playbooks("ReturnUrl", "query"))
        self.assertIn("open-redirect-probe",
                      scan._input_playbooks("redirectTo", "text"))
        self.assertIn("open-redirect-probe",
                      scan._input_playbooks("url", "select"))

    def test_a_redirect_named_select_is_a_candidate(self):
        row = {"path": "/unvalidated_redir_fwd_1.php", "params": [],
               "forms": [{"action": "/unvalidated_redir_fwd_1.php",
                          "action_path": "/unvalidated_redir_fwd_1.php",
                          "method": "get",
                          "fields": [{"name": "url", "type": "select"}]}]}
        names = [c["name"] for c in scan._input_candidates(row)]
        self.assertIn("url", names)


class ProbeKeyTests(unittest.TestCase):
    SEARCH_FORM = {"name": "query", "type": "query", "action": "",
                   "method": "get", "action_path": "/search.jsp",
                   "post_fields": []}

    def test_two_pages_with_the_same_form_action_are_one_probe(self):
        index = {"path": "/index.jsp"}
        login = {"path": "/login.jsp"}
        self.assertEqual(
            scan._bridge_probe_key("h", self.SEARCH_FORM, index, "sqlmap-injection-probe"),
            scan._bridge_probe_key("h", self.SEARCH_FORM, login, "sqlmap-injection-probe"))

    def test_two_parameters_on_one_page_are_two_probes(self):
        row = {"path": "/search.jsp"}
        first = dict(self.SEARCH_FORM, name="query", action_path="/search.jsp")
        second = dict(self.SEARCH_FORM, name="page", action_path="/search.jsp")
        self.assertNotEqual(
            scan._bridge_probe_key("h", first, row, "sqlmap-injection-probe"),
            scan._bridge_probe_key("h", second, row, "sqlmap-injection-probe"))

    def test_two_classes_on_one_parameter_are_two_probes(self):
        row = {"path": "/search.jsp"}
        self.assertNotEqual(
            scan._bridge_probe_key("h", self.SEARCH_FORM, row, "sqlmap-injection-probe"),
            scan._bridge_probe_key("h", self.SEARCH_FORM, row, "dalfox-xss-probe"))

    def test_a_missing_action_path_falls_back_to_the_page(self):
        candidate = dict(self.SEARCH_FORM, action_path="")
        self.assertEqual(
            scan._bridge_probe_key("h", candidate, {"path": "/p"}, "x")[1], "/p")

    def test_trailing_slashes_fold(self):
        candidate = dict(self.SEARCH_FORM, action_path="/search.jsp/")
        self.assertEqual(
            scan._bridge_probe_key("h", candidate, {"path": "/x"}, "x")[1],
            "/search.jsp")


class PlaybookNameTests(unittest.TestCase):
    def test_the_single_class_mapping_is_unchanged(self):
        # The wrapper must not silently rewrite the older answers; callers that
        # still ask for one class keep getting exactly the old one.
        self.assertEqual(scan._input_playbook("query", "query"),
                         "sqlmap-injection-probe")
        self.assertEqual(scan._input_playbook("doc", "query"),
                         "dalfox-xss-probe")
        self.assertEqual(scan._input_playbook("page", "query"),
                         "lfi-traversal-probe")


if __name__ == "__main__":
    unittest.main()
