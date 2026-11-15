"""Unit contracts for the browser discovery request recorder.

These tests do not launch Chromium: event objects are tiny fakes, so the
same-origin rule, input extraction and exception safety are pinned cheaply.
"""

from __future__ import annotations

import unittest

from app.browser.recorder import RequestRecorder, same_origin


class _Request:
    def __init__(self, method, url, resource_type="xhr", post_data=None,
                 content_type=""):
        self.method = method
        self.url = url
        self.resource_type = resource_type
        self.post_data = post_data
        self.headers = {"content-type": content_type} if content_type else {}


class _Response:
    def __init__(self, url, status):
        self.url = url
        self.status = status


class _Page:
    def __init__(self):
        self.handlers = {}

    def on(self, event, handler):
        self.handlers[event] = handler


class SameOriginTests(unittest.TestCase):
    def test_exact_origin_default_ports_match(self):
        self.assertTrue(same_origin("http://app.test", "http://app.test/x"))
        self.assertTrue(same_origin("http://app.test:80", "http://app.test/x"))
        self.assertTrue(same_origin("https://app.test", "https://app.test:443/x"))

    def test_scheme_host_and_nondefault_port_are_significant(self):
        self.assertFalse(same_origin("http://app.test", "https://app.test/x"))
        self.assertFalse(same_origin("http://app.test:8080", "http://app.test/x"))
        self.assertFalse(same_origin("http://app.test", "http://api.app.test/x"))
        self.assertFalse(same_origin("http://app.test", "http://other.test/x"))


class RecorderTests(unittest.TestCase):
    def setUp(self):
        self.recorder = RequestRecorder("http://app.test:8080")

    def test_only_xhr_and_fetch_same_origin_are_recorded(self):
        self.assertIsNone(self.recorder.record(
            "GET", "http://other.test/api", "xhr"))
        self.assertIsNone(self.recorder.record(
            "GET", "http://app.test:8080/api", "document"))
        self.assertIsNotNone(self.recorder.record(
            "GET", "http://app.test:8080/api?q=1", "xhr"))
        self.assertIsNotNone(self.recorder.record(
            "POST", "http://app.test:8080/api", "fetch", "a=1"))

    def test_query_names_are_deduplicated_and_values_are_not_kept(self):
        item = self.recorder.record(
            "GET", "http://app.test:8080/search?q=secret&page=2&q=other", "xhr")
        self.assertEqual(item.query, ["q", "page"])
        self.assertEqual(item.names, ["q", "page"])
        self.assertNotIn("secret", repr(item))
        self.assertNotIn("other", repr(item))

    def test_json_body_keys_are_flattened_to_a_bounded_depth(self):
        item = self.recorder.record(
            "POST", "http://app.test:8080/api", "fetch",
            '{"user":{"id":7,"name":"x"},"enabled":true}',
            "application/json")
        self.assertEqual(item.body, ["user", "user.id", "user.name", "enabled"])
        self.assertNotIn("7", repr(item))

    def test_form_body_names_are_extracted(self):
        item = self.recorder.record(
            "POST", "http://app.test:8080/api", "xhr",
            "name=alice&role=user", "application/x-www-form-urlencoded")
        self.assertEqual(item.body, ["name", "role"])

    def test_identifier_shaped_path_segments_are_named_without_values(self):
        item = self.recorder.record(
            "GET", "http://app.test:8080/orders/12345/items/"
            "550e8400-e29b-41d4-a716-446655440000", "xhr")
        self.assertEqual(item.path_params, ["id"])
        self.assertEqual(item.path.count("/"), 4)

    def test_plain_words_are_not_path_parameters(self):
        item = self.recorder.record(
            "GET", "http://app.test:8080/orders/history", "xhr")
        self.assertEqual(item.path_params, [])

    def test_static_route_number_is_not_a_path_parameter(self):
        # A numeric route literal (challenge 8) is not an object selector.
        item = self.recorder.record(
            "GET", "http://app.test:8080/challenge/8/votes/", "xhr")
        self.assertEqual(item.path_params, [])
        self.assertEqual(self.recorder.endpoints()[0].params, [])

    def test_repeated_static_route_number_stays_out(self):
        self.recorder.record(
            "GET", "http://app.test:8080/challenge/8/votes/", "xhr")
        self.recorder.record(
            "GET", "http://app.test:8080/challenge/8/votes/average", "xhr")
        self.assertEqual(self.recorder.requests[0].path_params, [])
        self.assertEqual(self.recorder.requests[1].path_params, [])

    def test_terminal_numeric_object_id_is_still_a_candidate(self):
        item = self.recorder.record(
            "GET", "http://app.test:8080/profile/123", "xhr")
        self.assertEqual(item.path_params, ["id"])

    def test_repeated_terminal_route_number_stays_out(self):
        item = self.recorder.record(
            "GET", "http://app.test:8080/challenge/8", "xhr")
        self.recorder.record(
            "GET", "http://app.test:8080/challenge/8", "xhr")
        self.assertEqual(item.path_params, [])

    def test_varying_inner_object_ids_are_candidates(self):
        self.recorder.record(
            "GET", "http://app.test:8080/users/1/orders", "xhr")
        self.recorder.record(
            "GET", "http://app.test:8080/users/2/orders", "xhr")
        self.assertEqual(self.recorder.requests[0].path_params, ["id"])
        self.assertEqual(self.recorder.requests[1].path_params, ["id"])

    def test_duplicate_shape_updates_status_and_does_not_duplicate(self):
        first = self.recorder.record(
            "GET", "http://app.test:8080/api?id=1", "xhr")
        second = self.recorder.record(
            "GET", "http://app.test:8080/api?id=2", "xhr", status=200)
        self.assertIs(first, second)
        self.assertEqual(second.status, 200)
        self.assertEqual(len(self.recorder.requests), 1)

    def test_endpoint_observation_uses_empty_query_names(self):
        self.recorder.record(
            "POST", "http://app.test:8080/items?tab=1", "xhr",
            "name=x&role=y", "application/x-www-form-urlencoded")
        endpoints = self.recorder.endpoints()
        self.assertEqual(len(endpoints), 1)
        row = endpoints[0]
        self.assertEqual(row.endpoint_path, "/items?tab=")
        self.assertEqual(row.params, ["tab", "name", "role"])
        observation = row.observation()
        self.assertEqual(observation["params"], ["tab", "name", "role"])
        self.assertEqual(observation["forms"][0]["method"], "post")
        self.assertEqual(observation["forms"][0]["action"],
                         "http://app.test:8080/items")

    def test_attach_is_exception_safe(self):
        page = _Page()
        self.recorder.attach(page)
        self.assertIn("request", page.handlers)
        self.assertIn("response", page.handlers)
        page.handlers["request"](object())  # no attributes: must not raise
        page.handlers["response"](object())
        self.assertEqual(self.recorder.requests, [])

    def test_response_event_updates_known_request(self):
        page = _Page()
        self.recorder.attach(page)
        page.handlers["request"](_Request(
            "GET", "http://app.test:8080/api?id=1", "xhr"))
        page.handlers["response"](_Response(
            "http://app.test:8080/api?id=1", 204))
        self.assertEqual(self.recorder.requests[0].status, 204)

    def test_max_requests_is_a_hard_bound(self):
        recorder = RequestRecorder("http://app.test", max_requests=2)
        recorder.record("GET", "http://app.test/a", "xhr")
        recorder.record("GET", "http://app.test/b", "xhr")
        recorder.record("GET", "http://app.test/c", "xhr")
        self.assertEqual(len(recorder.requests), 2)
        self.assertEqual(recorder.summary()["requests"], 2)


if __name__ == "__main__":
    unittest.main()
