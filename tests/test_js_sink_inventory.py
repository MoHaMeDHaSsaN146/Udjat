"""Client-side sinks are inventory, not match evidence.

Measured gap (ginandjuice.shop, 2026-10-28): 11 of 12 declared classes were
invisible to the tool because the whole library speaks server-side tokens. The
cheapest honest improvement is to look inside the JS the collector already
downloads — but a sink hit is not a vulnerability, so it must never become a
suggestion and must never move anybody else's score.
"""
import json
import unittest

from app import playbook_engine as pe
from app.collectors import js_analysis


class SinkPatternTests(unittest.TestCase):
    def test_innerhtml_assignment(self):
        self.assertIn("innerhtml",
                      js_analysis.sink_hits("el.innerHTML = userInput;"))

    def test_document_write(self):
        self.assertIn("document-write",
                      js_analysis.sink_hits("document.write(x)"))

    def test_eval(self):
        self.assertIn("eval", js_analysis.sink_hits("eval('1+1')"))

    def test_location_assignment(self):
        self.assertIn("location-assign",
                      js_analysis.sink_hits("window.location = next"))

    def test_prototype_pollution(self):
        self.assertIn("proto-pollution",
                      js_analysis.sink_hits("obj['__proto__'].admin = true"))

    def test_postmessage_listener(self):
        self.assertIn("postmessage-listener", js_analysis.sink_hits(
            "window.addEventListener('message', onMessage)"))

    def test_jquery_deep_extend_is_inventory(self):
        # EDB 52141 / CVE-2019-11358: the deep merge is the sink that copies a
        # __proto__ key; it is not proof that a gadget reads the property.
        self.assertIn("jquery-extend", js_analysis.sink_hits(
            "const cfg = $.extend(true, {}, userInput);"))
        self.assertIn("jquery-extend", js_analysis.sink_hits(
            "jQuery.extend( true, {}, data );"))
        self.assertNotIn("jquery-extend", js_analysis.sink_hits(
            "const cfg = $.extend({}, defaults);"))

    def test_equality_is_not_an_assignment(self):
        # `location.href === '/x'` compares; it does not navigate.
        self.assertNotIn("location-assign",
                         js_analysis.sink_hits("if (location.href === '/x') {}"))

    def test_plain_text_produces_nothing(self):
        self.assertEqual(js_analysis.sink_hits("<p>hello</p>"), {})

    def test_empty_body_produces_nothing(self):
        self.assertEqual(js_analysis.sink_hits(""), {})


class InventoryIsNotEvidenceTests(unittest.TestCase):
    def _sink(self):
        return {
            "id": 99, "hostname": "shop.test", "kind": "js_sink",
            "category": "INFO", "value": "innerhtml in inline script on /blog",
            "endpoint_path": "/blog",
            "raw_json": json.dumps({"sink": "innerhtml", "url": "/blog",
                                    "inline": True}),
        }

    def test_sink_kind_is_inventory(self):
        self.assertTrue(pe._leading_kind(self._sink()))

    def test_no_playbook_scores_on_a_sink_finding(self):
        sink = self._sink()
        for pb in pe.load_playbooks():
            score, _ = pe.match_score(pb, sink)
            self.assertEqual(score, 0.0, pb.id)

    def test_a_sink_does_not_move_another_finding_s_score(self):
        endpoint = {
            "id": 1, "hostname": "shop.test", "kind": "endpoint",
            "category": "CONFIG", "value": "shop.test/actuator/env",
            "endpoint_path": "/actuator/env",
            "raw_json": json.dumps({"host": "shop.test", "path": "/actuator/env"}),
        }
        playbooks = pe.load_playbooks()
        alone = {s.playbook_id: round(s.score, 6)
                 for s in pe.match_all(playbooks, [endpoint])}
        together = {s.playbook_id: round(s.score, 6)
                    for s in pe.match_all(playbooks, [endpoint, self._sink()])}
        self.assertEqual(alone, together)


if __name__ == "__main__":
    unittest.main()
