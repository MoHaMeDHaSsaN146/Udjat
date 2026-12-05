"""Parameter discovery for technique cards.

A card writes ``query.{param}``; the name comes from the endpoint's own query
string (or the collector's parameter table), never from a fixed ``q``.  The
runner replaces the existing value instead of appending a duplicate, because
``?term=&term=payload`` lets the server read the empty first value.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from app.differential import Response
from app.technique_runner import ControlSpec, TargetContext, TechniqueRunner
from app.techniques import parse_pack
from app.techniques.schema import PackError
from app.techniques.target_model import (
    EndpointFacts,
    _params,
    parameter_name,
    query_parameter,
)


def _now() -> datetime:
    return datetime(2026, 12, 4, 21, 0, tzinfo=timezone.utc)


def _pack(**overrides):
    data = {
        "id": "parameter-test",
        "title": "Discovered parameter",
        "category": "INPVAL",
        "severity": "low",
        "safety_class": "read_only",
        "preconditions": ["parameter_accepted"],
        "endpoint_archetype": "parameterised_get",
        "probe": {"type": "http", "method": "GET",
                  "mutate": {"query.{param}": "hello world"}},
        "oracle": {"type": "status_delta", "expect": "200",
                   "control": "401"},
        "controls": ["a plain GET is the baseline"],
        "references": ["https://owasp.org/"],
        "tier": "draft",
    }
    data.update(overrides)
    return parse_pack(data)


def _context(pack, **overrides) -> TargetContext:
    values = {
        "target": "param-lab",
        "endpoint": "http://lab.test/search?term=old&view=1",
        "facts": {name: True for name in pack.preconditions},
        "controls": (ControlSpec("default", "http://lab.test/search?term=old",
                                 "allow", "plain GET baseline"),),
        "parameter": "term",
        "lab": True,
        "run_id": "parameter-test",
        "now": _now,
    }
    values.update(overrides)
    return TargetContext(**values)


class QueryParameterTests(unittest.TestCase):

    def test_the_first_query_name_is_returned(self):
        self.assertEqual(query_parameter("https://a.test/s?term=x&view=1"),
                         "term")
        self.assertIsNone(query_parameter("https://a.test/s"))
        self.assertIsNone(query_parameter("https://a.test/s?=x"))

    def test_the_collector_parameter_table_is_a_fallback(self):
        endpoint = EndpointFacts(
            url="https://a.test/s", path="/s", method="GET",
            archetype="parameterised_get", params=("search",))
        self.assertEqual(parameter_name(endpoint), "search")

    def test_a_url_query_also_counts_as_a_parameter(self):
        endpoint = EndpointFacts(
            url="https://a.test/s?term=x", path="/s", method="GET",
            archetype="parameterised_get")
        self.assertTrue(endpoint.has_params)
        self.assertEqual(parameter_name(endpoint), "term")

    def test_the_inventory_query_column_is_parsed(self):
        self.assertEqual(_params({"query": "term=x&view=1", "params": []}),
                         ("term", "view"))


class ParameterPlaceholderTests(unittest.TestCase):

    def test_the_existing_query_value_is_replaced_once(self):
        pack = _pack()
        seen: list = []

        def fetch(request):
            seen.append(request)
            return Response(200, body="ok", url=request.endpoint)

        result = TechniqueRunner(pack, _context(pack), fetch).run()

        self.assertEqual(result.verdict, "candidate")
        probe = next(request for request in seen
                     if request.phase == "probe")
        self.assertEqual(
            probe.endpoint,
            "http://lab.test/search?term=hello%20world&view=1")
        self.assertEqual(probe.endpoint.count("term="), 1)

    def test_no_parameter_name_skips_before_a_request(self):
        pack = _pack()
        calls: list = []
        result = TechniqueRunner(
            pack, _context(pack, parameter=None),
            lambda request: calls.append(request)).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("{param}", result.reason)
        self.assertEqual(calls, [])

    def test_an_invalid_parameter_name_is_rejected(self):
        with self.assertRaises(ValueError):
            TargetContext(target="lab", endpoint="http://lab.test/",
                          parameter="bad name")

    def test_the_placeholder_is_only_allowed_on_query_and_body(self):
        with self.assertRaises(PackError) as caught:
            _pack(probe={"type": "http", "method": "GET",
                         "mutate": {"path.{param}": "x"}})
        self.assertIn("placeholder", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
