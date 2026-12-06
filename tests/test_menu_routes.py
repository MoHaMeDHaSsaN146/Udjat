"""menu_routes: a POST <select> menu declares routes the crawler cannot see.

PracticeB's 127 vulnerability scripts are reachable only through portal.php's
`bug=` select, so the crawl recorded 46 asset/portal endpoints and zero
vulnerability pages. The collector must read those declared options, submit
them (no payload), and record the route each one redirects to.
"""

import json
import os
import unittest
import urllib.parse
from unittest.mock import patch

from app import db
from app.collectors import menu_routes
from test_regressions import ProjectCase

PAGE = """<html><body>
<form method="post" action="http://example.test/portal.php">
  <input type="hidden" name="form" value="submit">
  <input type="hidden" name="security_level" value="0">
  <select name="bug">
    <option value="0">SQL Injection (GET/Search)</option>
    <option value="1">SQL Injection (GET/Select)</option>
    <option value="2">OS Command Injection</option>
  </select>
</form></body></html>
"""


class ParseMenusTests(unittest.TestCase):
    def test_reads_options_and_hidden_inputs(self):
        selects, hidden = menu_routes.parse_menus(PAGE)
        self.assertEqual(len(selects), 1)
        self.assertEqual(selects[0]["name"], "bug")
        self.assertEqual(selects[0]["options"], ["0", "1", "2"])
        self.assertEqual([h[0] for h in hidden], ["form", "security_level"])

    def test_submit_control_is_collected_for_the_post(self):
        page = ('<form method="post" action="/portal.php">'
                '<select name="bug"><option value="1">a</option>'
                '<option value="2">b</option><option value="3">c</option>'
                '</select><input type="hidden" name="csrf" value="t">'
                '<button type="submit" name="form" value="submit">Hack'
                '</button></form>')
        selects, extras = menu_routes.parse_menus(page)
        self.assertEqual(selects[0]["name"], "bug")
        self.assertIn(("csrf", "t"), extras)
        self.assertIn(("form", "submit"), extras)

    def test_body_routes_reads_forms_links_and_scripts(self):
        page = ('<a href="/xss_get.php?name=1">x</a>'
                '<form action="http://example.test/sqli_1.php">'
                '<script src="http://example.test/js/app.js"></script>')
        routes = menu_routes.body_routes(page, "http://example.test/portal.php")
        self.assertEqual(routes, ["/xss_get.php?name=1", "/sqli_1.php",
                                  "/js/app.js"])

    def test_body_routes_ignores_foreign_and_root(self):
        page = ('<a href="http://foreign.test/a.php">a</a>'
                '<a href="/">root</a><a href="#frag">f</a>')
        self.assertEqual(
            menu_routes.body_routes(page, "http://example.test/p.php"), [])

    def test_no_select_is_empty(self):
        self.assertEqual(menu_routes.parse_menus("<p>nothing</p>"), ([], []))

    def test_two_option_select_is_not_a_route_list(self):
        page = ('<form method="post" action="/x">'
                '<select name="a"><option value="1">y</option>'
                '<option value="0">n</option></select></form>')
        selects, _hidden = menu_routes.parse_menus(page)
        self.assertEqual(selects[0]["options"], ["1", "0"])


class MenuRoutesRunTests(ProjectCase):
    def _seed(self, action="http://example.test/portal.php",
              method="post", path="/portal.php"):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        endpoint_id = db.add_endpoint(self.project.db_path, host_id, path,
                                      scan_id, source="crawler")
        conn = db.get_conn(self.project.db_path)
        try:
            conn.execute(
                "INSERT INTO endpoint_forms(endpoint_id, action, action_path, "
                "method, fields_json, buttons_json, source_mode, seen_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (endpoint_id, action,
                 urllib.parse.urlsplit(action).path or "/",
                 method.upper(), "[]", "[]", "anon",
                 "2026-11-09T00:00:00+00:00"))
            conn.commit()
        finally:
            conn.close()
        return scan_id

    def _fake(self, targets):
        calls = []

        def request(url, headers, data=None):
            calls.append((url, data))
            if data is None:
                return 200, PAGE, url, ""
            body = data.decode()
            value = body.rsplit("bug=", 1)[-1].split("&")[0]
            target = targets.get(value)
            if target:
                return 302, "", "http://example.test" + target, ""
            return 200, PAGE, url, ""

        return request, calls

    def test_records_the_route_each_option_declares(self):
        self._seed()
        request, calls = self._fake({"0": "/sqli_1.php?title=",
                                     "2": "/commandi.php"})
        with patch.object(menu_routes, "_request", request):
            found = menu_routes.run(self.project, self.project.project_dir)
        routes = {f.endpoint_path for f in found}
        self.assertEqual(routes, {"/sqli_1.php?title=", "/commandi.php"})
        self.assertTrue(all(f.kind == "endpoint" for f in found))
        payload = json.loads(found[0].raw_json)
        self.assertEqual(payload["source"], "menu_option")
        # one page GET + one POST per option, never more
        self.assertEqual(len([c for c in calls if c[1] is None]), 1)
        self.assertEqual(len([c for c in calls if c[1] is not None]), 3)

    def test_submit_control_is_sent_with_each_option(self):
        """PracticeB answers the portal page unless `form=submit` is posted; that
        control is what the server keys on, so it must travel with every
        option."""
        self._seed()
        bodies = []

        def request(url, headers, data=None):
            if data is None:
                return 200, "<html></html>", url, ""
            bodies.append(data.decode())
            return 302, "", url.replace("/portal.php", "/sqli_1.php"), ""

        menus = ([{"name": "bug", "options": ["1", "2", "3"]}],
                 [("form", "submit")])
        with patch.object(menu_routes, "parse_menus", lambda body: menus), \
             patch.object(menu_routes, "_request", request):
            found = menu_routes.run(self.project, self.project.project_dir)
        self.assertIn("form=submit", bodies[0])
        self.assertIn("bug=1", bodies[0])
        self.assertEqual(len(bodies), 3)
        self.assertEqual({f.endpoint_path for f in found}, {"/sqli_1.php"})

    def test_option_cap_bounds_the_run(self):
        self._seed()
        request, calls = self._fake({"0": "/a.php", "1": "/b.php",
                                     "2": "/c.php"})
        with patch.object(menu_routes, "_request", request), \
                patch.dict("os.environ", {"UDJAT_MENU_OPTIONS": "1"}):
            found = menu_routes.run(self.project, self.project.project_dir)
        self.assertEqual(len(found), 1)
        self.assertEqual(len([c for c in calls if c[1] is not None]), 1)

    def test_a_get_form_is_not_a_menu(self):
        self._seed(method="get")
        request, calls = self._fake({})
        with patch.object(menu_routes, "_request", request):
            found = menu_routes.run(self.project, self.project.project_dir)
        self.assertEqual(found, [])
        self.assertEqual(calls, [])

    def test_out_of_scope_action_is_refused_before_any_request(self):
        self._seed(action="http://foreign.test/portal.php")
        request, calls = self._fake({})
        with patch.object(menu_routes, "_request", request):
            found = menu_routes.run(self.project, self.project.project_dir)
        self.assertEqual(found, [])
        self.assertEqual(calls, [])

    def test_inline_page_routes_are_harvested(self):
        """PracticeB answers 200 on portal.php for every option; the rendered page
        names /sqli_1.php etc. Those are the routes the crawl never saw."""
        self._seed()
        rendered = ('<html><body><a href="/sqli_1.php?title=search">SQLi</a>'
                    '<a href="/xss_get.php?name=1">XSS</a>'
                    '<a href="/images/bee.png">img</a></body></html>')

        def request(url, headers, data=None):
            if data is None:
                return 200, PAGE, url, ""
            return 200, rendered, url, ""

        with patch.object(menu_routes, "_request", request):
            found = menu_routes.run(self.project, self.project.project_dir)
        routes = {f.endpoint_path for f in found}
        self.assertIn("/sqli_1.php?title=search", routes)
        self.assertIn("/xss_get.php?name=1", routes)
        payload = json.loads(found[0].raw_json)
        self.assertEqual(payload["source"], "menu_option_body")

    def test_body_routes_does_not_stop_at_the_recording_cap(self):
        """Reading and recording are two different bounds: the raw read must see
        the whole page, because the route that matters sits after the chrome."""
        page = "".join(f'<a href="/p{i}.php">x</a>' for i in range(40))
        routes = menu_routes.body_routes(page, "http://example.test/portal.php")
        self.assertEqual(len(routes), 40)

    def test_new_route_after_known_navigation_links_is_recorded(self):
        """Measured on PracticeB: the rendered page names /secret_html.php after 27
        navigation links. They were already recorded, so they must not consume
        the per-page allowance and hide the route the option renders."""
        scan_id = self._seed()
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        for index in range(30):
            db.add_endpoint(self.project.db_path, host_id, f"/nav{index}.php",
                            scan_id, source="crawler")
        rendered = ("".join(f'<a href="/nav{i}.php">n</a>' for i in range(30))
                    + '<a href="/secret_html.php">secret</a>')

        def request(url, headers, data=None):
            if data is None:
                return 200, PAGE, url, ""
            return 200, rendered, url, ""

        with patch.object(menu_routes, "_request", request):
            found = menu_routes.run(self.project, self.project.project_dir)
        self.assertIn("/secret_html.php", {f.endpoint_path for f in found})

    def test_inline_200_with_no_new_routes_records_nothing(self):
        self._seed()
        request, _calls = self._fake({})
        with patch.object(menu_routes, "_request", request):
            found = menu_routes.run(self.project, self.project.project_dir)
        self.assertEqual(found, [])

    def test_default_cap_covers_the_full_PracticeB_menu(self):
        """The 40-option default stopped at a quarter of PracticeB's 159 routes."""
        self._seed()
        options = [str(index) for index in range(159)]
        menus = ([{"name": "bug", "options": options}],
                 [("form", "submit")])

        def request(url, headers, data=None):
            if data is None:
                return 200, PAGE, url, ""
            value = data.decode().rsplit("bug=", 1)[-1].split("&")[0]
            return 302, "", f"http://example.test/p{value}.php", ""

        with patch.object(menu_routes, "parse_menus", lambda body: menus), \
             patch.object(menu_routes, "_request", request), \
             patch.dict("os.environ", {}, clear=False):
            os.environ.pop("UDJAT_MENU_OPTIONS", None)
            found = menu_routes.run(self.project, self.project.project_dir)
        self.assertEqual(len(found), 159)
        self.assertEqual(len({f.endpoint_path for f in found}), 159)

    def test_menu_after_many_small_forms_is_not_skipped(self):
        """Alphabetical inventory put portal.php after many tiny security
        selects; the old six-form cap never reached the 159-option menu."""
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        small = ('<form method="post" action="http://example.test/form{}.php">'
                 '<select name="security_level"><option value="0">low</option>'
                 '<option value="1">medium</option>'
                 '<option value="2">high</option></select></form>')
        large = ('<form method="post" action="http://example.test/portal.php">'
                 '<select name="bug">'
                 + ''.join(f'<option value="{i}">x</option>'
                           for i in range(159)) +
                 '</select></form>')
        for index in range(8):
            endpoint_id = db.add_endpoint(
                self.project.db_path, host_id, f"/form{index}.php", scan_id,
                source="crawler")
            action = ("http://example.test/portal.php" if index == 7
                      else f"http://example.test/form{index}.php")
            conn = db.get_conn(self.project.db_path)
            try:
                conn.execute(
                    "INSERT INTO endpoint_forms(endpoint_id, action, action_path, "
                    "method, fields_json, buttons_json, source_mode, seen_at) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (endpoint_id, action, urllib.parse.urlsplit(action).path,
                     "POST", "[]", "[]", "anon",
                     "2026-11-09T00:00:00+00:00"))
                conn.commit()
            finally:
                conn.close()

        def request(url, headers, data=None):
            if data is None:
                return 200, (large if url.endswith("/portal.php") else
                             small.format(url.rsplit("form", 1)[-1].split(".")[0])), url, ""
            value = data.decode().rsplit("bug=", 1)[-1].split("&")[0]
            return 302, "", f"http://example.test/p{value}.php", ""

        with patch.object(menu_routes, "_request", request):
            found = menu_routes.run(self.project, self.project.project_dir)
        self.assertEqual(len(found), 162)
        self.assertTrue({f"/p{i}.php" for i in range(159)}
                        <= {f.endpoint_path for f in found})

    def test_largest_menu_gets_the_option_budget_first(self):
        """Discovery must precede submission: with a one-option budget, the
        159-route menu has to win over the tiny security-level forms that sit
        before it in inventory order."""
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        small = ('<form method="post" action="http://example.test/small.php">'
                 '<select name="security_level">'
                 '<option value="0">low</option>'
                 '<option value="1">medium</option>'
                 '<option value="2">high</option></select></form>')
        large = ('<form method="post" action="http://example.test/portal.php">'
                 '<select name="bug">'
                 + ''.join(f'<option value="{i}">x</option>'
                           for i in range(5)) + '</select></form>')
        for path, action in (("/small.php", "http://example.test/small.php"),
                             ("/portal.php", "http://example.test/portal.php")):
            endpoint_id = db.add_endpoint(
                self.project.db_path, host_id, path, scan_id, source="crawler")
            conn = db.get_conn(self.project.db_path)
            try:
                conn.execute(
                    "INSERT INTO endpoint_forms(endpoint_id, action, action_path, "
                    "method, fields_json, buttons_json, source_mode, seen_at) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (endpoint_id, action, path, "POST", "[]", "[]", "anon",
                     "2026-11-09T00:00:00+00:00"))
                conn.commit()
            finally:
                conn.close()

        def request(url, headers, data=None):
            if data is None:
                return 200, (large if url.endswith("/portal.php") else small), url, ""
            value = data.decode().rsplit("bug=", 1)[-1].split("&")[0]
            return 302, "", f"http://example.test/p{value}.php", ""

        with patch.object(menu_routes, "_request", request), \
                patch.dict("os.environ", {"UDJAT_MENU_OPTIONS": "1"}):
            found = menu_routes.run(self.project, self.project.project_dir)
        self.assertEqual({f.endpoint_path for f in found}, {"/p0.php"})


if __name__ == "__main__":
    unittest.main()
