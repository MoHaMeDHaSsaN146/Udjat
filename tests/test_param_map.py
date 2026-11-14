"""The parameter map must separate "not read" from "read but silent".

The three response shapes here are the ones measured on a real endpoint in
round 13: a reflected value inside an href, a parameter the page ignores
(byte-identical answer), and a parameter that only changes the page length.
"""
import unittest
import urllib.parse
from unittest import mock

from app import param_map


def _url_of(call):
    return urllib.parse.urlsplit(call)


class DiscoverTests(unittest.TestCase):
    def _fetch(self, reflected=(), silent=(), ignore_rest=True):
        calls = []

        def fetch(url):
            calls.append(url)
            parts = _url_of(url)
            query = dict(urllib.parse.parse_qsl(parts.query))
            body = "<html><body><a href='/search?term=x'>x</a></body></html>"
            for name in reflected:
                if name in query:
                    body = ("<html><body><a href='/nav?"
                            + query[name] + "'>go</a></body></html>")
            for name in silent:
                if name in query:
                    body = "<html><body>" + "z" * 40 + "</body></html>"
            if ignore_rest:
                return 200, body
            return 200, body

        fetch.calls = calls
        return fetch

    def test_only_the_read_parameters_are_reported(self):
        fetch = self._fetch(reflected=["searchTerm"], silent=["category"])
        result = param_map.discover("https://shop.test/catalog", fetch,
                                    ["searchTerm", "category", "nope"],
                                    pause=0)
        self.assertEqual(result["read"], ["category", "searchTerm"])
        self.assertEqual(result["reflected"], ["searchTerm"])

    def test_an_ignored_parameter_is_still_probed(self):
        fetch = self._fetch()
        result = param_map.discover("https://shop.test/catalog", fetch,
                                    ["nope"], pause=0)
        self.assertEqual(result["read"], [])
        self.assertEqual(fetch.calls, ["https://shop.test/catalog",
                                      "https://shop.test/catalog",
                                      "https://shop.test/catalog?nope=udjat00canary"])

    def test_existing_query_is_kept_and_replaced_not_duplicated(self):
        fetch = self._fetch(reflected=["searchTerm"])
        param_map.discover("https://shop.test/catalog?searchTerm=old&x=1",
                           fetch, ["searchTerm"], pause=0)
        query = urllib.parse.parse_qs(_url_of(fetch.calls[-1]).query)
        self.assertEqual(query["x"], ["1"])
        self.assertEqual(len(query["searchTerm"]), 1)
        self.assertTrue(query["searchTerm"][0].endswith("canary"))

    def test_each_name_gets_its_own_canary(self):
        fetch = self._fetch()
        param_map.discover("https://shop.test/c", fetch, ["a", "b"], pause=0)
        values = [urllib.parse.parse_qs(_url_of(u).query) for u in fetch.calls[2:]]
        self.assertNotEqual(values[0]["a"], values[1]["b"])

    def test_base64_pass_uses_encoded_values(self):
        calls = []

        def fetch(url):
            calls.append(url)
            return 200, "<html></html>"

        param_map.discover("https://shop.test/c", fetch, ["q"],
                           base64_pass=True, pause=0)
        modes = [urllib.parse.parse_qs(_url_of(u).query)["q"][0]
                 for u in calls[2:]]
        self.assertEqual(len(modes), 2)
        self.assertEqual(modes[1], "dWRqYXQwMGNhbmFyeQ==")

    def test_pacing_is_applied_between_requests(self):
        slept = []
        fetch = self._fetch()
        param_map.discover("https://shop.test/c", fetch, ["a", "b"],
                           pause=0.5, sleep=slept.append)
        self.assertEqual(len(slept), 4)  # two baseline calls + one per name

    def test_max_names_caps_the_run(self):
        fetch = self._fetch()
        result = param_map.discover("https://shop.test/c", fetch,
                                    ["a", "b", "c"], max_names=2, pause=0)
        self.assertEqual(len(fetch.calls), 4)
        self.assertEqual([r["name"] for r in result["rows"]], ["a", "b"])

    def test_an_unstable_baseline_disables_the_length_signal(self):
        bodies = ["<html>a</html>", "<html>bb</html>"]

        def fetch(url):
            if url == "https://shop.test/c":
                return 200, bodies.pop(0)
            # Every param changes the length, but none reflects a canary.
            return 200, "<html>zzzzzzzz</html>"

        result = param_map.discover("https://shop.test/c", fetch, ["q"], pause=0)
        self.assertFalse(result["baseline"]["stable"])
        self.assertEqual(result["read"], [])
        self.assertIn("baseline", result["rows"][0]["note"])

    def test_attribute_context_is_labelled(self):
        fetch = self._fetch(reflected=["searchTerm"])
        result = param_map.discover("https://shop.test/c", fetch,
                                    ["searchTerm"], pause=0)
        self.assertEqual(result["rows"][0]["context"], "attribute")
        self.assertIn("href", result["rows"][0]["snippet"])

    def test_script_context_is_labelled(self):
        def fetch(url):
            return 200, "<script>var x = 'udjat00canary';</script>"

        result = param_map.discover("https://shop.test/c", fetch, ["x"], pause=0)
        self.assertEqual(result["rows"][0]["context"], "script")

    def test_render_names_the_read_set(self):
        fetch = self._fetch(reflected=["searchTerm"])
        text = param_map.render(param_map.discover(
            "https://shop.test/c", fetch, ["searchTerm", "nope"], pause=0))
        self.assertIn("read: searchTerm", text)


class CliTests(unittest.TestCase):
    def test_a_host_outside_the_declared_scope_is_refused(self):
        with mock.patch("app.checks._http") as http:
            code = param_map.main(["https://other.test/c", "--scope", "shop.test"])
        self.assertEqual(code, 2)
        http.assert_not_called()

    def test_a_non_http_url_is_refused(self):
        self.assertEqual(param_map.main(["ftp://shop.test/c", "--scope",
                                         "shop.test"]), 2)



class LoopbackTests(unittest.TestCase):
    """One real HTTP server on loopback: the wiring, not just the logic."""

    def test_a_real_local_page_maps_its_parameter(self):
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                from urllib.parse import parse_qs, urlsplit
                q = parse_qs(urlsplit(self.path).query)
                term = (q.get("q") or [""])[0]
                body = f"<html><a href='/s?q={term}'>x</a></html>".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            result = param_map.discover(
                f"http://127.0.0.1:{port}/catalog", _real_fetch,
                ["q", "nope"], pause=0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertEqual(result["read"], ["q"])
        self.assertEqual(result["rows"][0]["context"], "attribute")


def _real_fetch(url):
    import urllib.request
    with urllib.request.urlopen(url, timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")

if __name__ == "__main__":
    unittest.main()
