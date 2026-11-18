"""Static JS API extraction: method + body field names, never values."""
from __future__ import annotations

import unittest

from app.collectors import _jsparse


class JsApiExtractionTests(unittest.TestCase):
    def test_angular_httpclient_login_carries_post_and_fields(self):
        refs = _jsparse.extract_refs(
            "this.http.post('/rest/user/login', {email: this.email, "
            "password: this.password});",
            "https://shop.test/app.js", True)
        login = next(r for r in refs if r.url.endswith("/rest/user/login"))
        self.assertEqual(login.method, "POST")
        self.assertEqual(login.body_fields, ("email", "password"))
        self.assertEqual(login.body_format, "json")

    def test_fetch_json_body_and_method_are_extracted(self):
        refs = _jsparse.extract_refs(
            "fetch('/api/login', {method: 'POST', body: JSON.stringify("
            "{username: user, password: pass})});",
            "https://shop.test/app.js", True)
        login = next(r for r in refs if r.url.endswith("/api/login"))
        self.assertEqual(login.method, "POST")
        self.assertEqual(login.body_fields, ("username", "password"))

    def test_axios_method_call_is_extracted(self):
        refs = _jsparse.extract_refs(
            "axios.put('/api/user', {displayName: name});",
            "https://shop.test/app.js", True)
        user = next(r for r in refs if r.url.endswith("/api/user"))
        self.assertEqual(user.method, "PUT")
        self.assertEqual(user.body_fields, ("displayName",))

    def test_values_are_not_copied_into_evidence(self):
        refs = _jsparse.extract_refs(
            "this.http.post('/rest/user/login', {email: 'alice@example.test', "
            "password: 'secret-value'});",
            "https://shop.test/app.js", True)
        login = next(r for r in refs if r.url.endswith("/rest/user/login"))
        self.assertNotIn("alice@example.test", login.evidence)
        self.assertNotIn("secret-value", login.evidence)

    def test_gateway_base_literals_are_combined_with_bare_api_routes(self):
        refs = _jsparse.extract_refs(
            'const a="identity/",b="workshop/",c="static/";'
            'const routes={GET:"api/v2/vehicle/vehicles",'
            'LOC:"api/v2/vehicle/<carId>/location"};',
            "https://shop.test/static/js/main.js", True)
        urls = {r.url for r in refs}
        self.assertIn("https://shop.test/identity/api/v2/vehicle/vehicles", urls)
        self.assertIn("https://shop.test/workshop/api/v2/vehicle/vehicles", urls)
        self.assertIn(
            "https://shop.test/identity/api/v2/vehicle/<carId>/location", urls)
        self.assertIn("https://shop.test/api/v2/vehicle/vehicles", urls)
        self.assertEqual(_jsparse.extract_gateway_prefixes(
            'a="identity/",b="static/",c="en/",d="community/"'),
            ["identity", "community"])

    def test_bare_api_path_literals_in_route_tables_are_extracted(self):
        refs = _jsparse.extract_refs(
            "const routes={vehicle:'/identity/api/v1/user/vehicle',"
            "orders:\"workshop/api/v1/orders\","
            "login:'api/auth/login',"
            "static:'/static/js/main.js'}; ",
            "https://shop.test/static/js/main.js", True)
        urls = {r.url for r in refs}
        self.assertIn("https://shop.test/identity/api/v1/user/vehicle", urls)
        self.assertIn("https://shop.test/workshop/api/v1/orders", urls)
        self.assertIn("https://shop.test/api/auth/login", urls)
        self.assertNotIn("https://shop.test/static/js/main.js", urls)
        self.assertNotIn("https://shop.test/static/js/api/auth/login", urls)


if __name__ == "__main__":
    unittest.main()
