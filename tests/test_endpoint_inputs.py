"""Passive form/parameter extraction, inventory, matcher evidence, gated test.

These pin the 2026-10-27 operator directive:

- form fields (name + type only) and query parameter names are captured
  automatically for every captured HTML response;
- the inventory page lists EVERY discovered endpoint, with or without a
  suggestion;
- form evidence is Tier B and only a sink-named field or a file input may
  floor a match to the suggestion threshold;
- an operator-requested test queues a normal suggested match and never
  executes anything itself (Hard Rules 1-5 unchanged).
"""

import json
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import checks, db, inputs, playbook_engine as pe, scan, web
from test_regressions import ProjectCase


PAGE = b"""<html><body>
<form action="/upload/" method="post" enctype="multipart/form-data">
  <input type="file" name="uploaded">
  <input type="hidden" name="MAX_FILE_SIZE" value="100000">
  <input type="submit" name="Upload" value="Upload">
</form>
<form action="/search?tab=all">
  <input name="q" type="text">
  <select name="sort"><option>new</option></select>
  <textarea name="note"></textarea>
</form>
</body></html>"""


def _finding(value, raw, *, fid=1, path=None):
    return {"id": fid, "hostname": "example.test", "kind": "endpoint",
            "value": value, "endpoint_path": path, "category": "INFO",
            "raw_json": json.dumps(raw) if isinstance(raw, dict) else raw}


def _pb(indicator, *, steps=None, pid="t-form", **over):
    data = {
        "id": pid, "category": "INFO",
        "trigger": {"indicator": indicator, "context": None},
        "technique": "test technique", "confidence": "low",
        "severity": "info", "source": "test",
    }
    if steps:
        data["steps"] = steps
    data.update(over)
    return pe.Playbook.model_validate(data)


class ParseFormTests(unittest.TestCase):
    def test_action_method_and_name_type_only(self):
        forms = inputs.parse_forms(PAGE, "http://example.test/page")
        self.assertEqual(len(forms), 2)
        upload = forms[0]
        self.assertEqual(upload["action"], "http://example.test/upload/")
        self.assertEqual(upload["action_path"], "/upload/")
        self.assertEqual(upload["method"], "post")
        self.assertEqual(
            [(f["name"], f["type"]) for f in upload["fields"]],
            [("uploaded", "file"), ("MAX_FILE_SIZE", "hidden")])
        # The submit button's NAME is kept (a POST handler often requires it),
        # its value never is, and it is not a fillable field.
        self.assertEqual(upload["buttons"], ["Upload"])
        search = forms[1]
        self.assertEqual(search["action_path"], "/search")
        self.assertEqual(search["action_query"], "tab=all")
        self.assertEqual(search["method"], "get")
        self.assertEqual([(f["name"], f["type"]) for f in search["fields"]],
                         [("q", "text"), ("sort", "select"), ("note", "textarea")])
        self.assertEqual(inputs.post_fields(upload), ["uploaded", "MAX_FILE_SIZE",
                                                      "Upload"])
        self.assertEqual(inputs.post_fields(search), [])

    def test_values_are_never_extracted(self):
        body = b'<form action="/login"><input name="user" value="admin">' \
               b'<input type="password" name="pass" value="hunter2"></form>'
        forms = inputs.parse_forms(body, "http://example.test/login")
        self.assertNotIn("admin", json.dumps(forms))
        self.assertNotIn("hunter2", json.dumps(forms))

    def test_query_params_are_unique_names(self):
        self.assertEqual(
            inputs.query_params("http://h/p?a=1&b=2&a=3"), ["a", "b"])
        self.assertEqual(inputs.query_params("http://h/p?novalue"), ["novalue"])

    def test_evidence_tokens_include_form_namespace_and_file_type(self):
        forms = inputs.parse_forms(PAGE, "http://example.test/page")
        ev = inputs.form_evidence(forms, ["debug"])
        self.assertIn("param:debug", ev)
        self.assertIn("form-param:uploaded", ev)
        self.assertIn("form-param:uploaded[file]", ev)
        self.assertIn("form-type:file", ev)
        self.assertIn("param:q", ev)
        # A generic text field gets the form namespace too; only the strong
        # token set (file input / sink name) may floor a match.
        self.assertIn("form-param:q[text]", ev)
        self.assertNotIn("form-param:q[text]", pe.STRONG_FORM_TOKENS)


class InventoryTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(self.project.db_path, "example.test",
                                      "example.test", self.scan_id,
                                      is_root=True)

    def add(self, path, query=""):
        suffix = f"?{query}" if query else ""
        return db.add_endpoint(
            self.project.db_path, self.host_id, path, self.scan_id,
            source="crawler", url=f"http://example.test{path}{suffix}")

    def test_every_endpoint_is_listed_with_forms_and_params(self):
        upload = self.add("/upload/")
        search = self.add("/search?q=1")
        plain = self.add("/nothing")
        forms = inputs.parse_forms(PAGE, "http://example.test/upload/")
        db.replace_endpoint_inputs(self.project.db_path, upload, {
            "anon": {"forms": forms, "params": []},
            "auth": {"forms": forms, "params": ["debug"]}})
        db.replace_endpoint_inputs(self.project.db_path, search, {
            "anon": {"forms": [], "params": ["q"]}, "auth": None})
        rows = {row["id"]: row for row in
                db.list_endpoint_inventory(self.project.db_path, self.scan_id)}
        self.assertEqual({upload, search, plain}, set(rows))
        self.assertEqual({f["action_path"] for f in rows[upload]["forms"]},
                         {"/upload/", "/search"})
        self.assertEqual([p["name"] for p in rows[upload]["params"]], ["debug"])
        upload_form = [f for f in rows[upload]["forms"]
                       if f["action_path"] == "/upload/"][0]
        self.assertEqual(upload_form["source_mode"], "both")
        self.assertEqual(upload_form["buttons"], ["Upload"])
        self.assertEqual([p["name"] for p in rows[search]["params"]], ["q"])
        self.assertTrue(rows[upload]["candidate"])
        self.assertTrue(rows[search]["candidate"])
        self.assertFalse(rows[plain]["candidate"])
        self.assertEqual(rows[search]["full_path"], "/search?q=1")

    def test_a_suggestion_removes_the_candidate_flag_but_not_the_row(self):
        eid = self.add("/upload/")
        fid = db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, eid, "INFO",
            "endpoint", "example.test/upload/", "{}", None)
        db.add_match(self.project.db_path, fid, "file-upload-probe",
                     status="suggested")
        db.replace_endpoint_inputs(self.project.db_path, eid, {
            "anon": {"forms": inputs.parse_forms(PAGE, "http://x/upload/")}})
        row = [r for r in db.list_endpoint_inventory(self.project.db_path)
               if r["id"] == eid][0]
        self.assertTrue(row["has_suggestion"])
        self.assertFalse(row["candidate"])
        self.assertEqual(row["matches"][0]["playbook_id"], "file-upload-probe")


class MatcherFormEvidenceTests(unittest.TestCase):
    def test_file_input_floors_an_upload_playbook(self):
        pb = _pb("file upload endpoint",
                 steps=["Upload a test file and check whether it is served."])
        finding = _finding("example.test/handler", {
            "response": {"anon": {"status": 200, "forms": [
                {"action": "http://example.test/upload", "method": "post",
                 "fields": [{"name": "uploaded", "type": "file"}]}]}}})
        score, matched = pe.match_score(pb, finding)
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("file (form field) [Tier B]", matched)

    def test_generic_text_field_does_not_floor(self):
        pb = _pb("file upload endpoint",
                 steps=["Upload a test file and check whether it is served."])
        finding = _finding("example.test/handler", {
            "response": {"anon": {"status": 200, "forms": [
                {"action": "http://example.test/search", "method": "get",
                 "fields": [{"name": "q", "type": "text"}]}]}}})
        score, _matched = pe.match_score(pb, finding)
        self.assertLess(score, pe.SUGGEST_THRESHOLD)

    def test_generic_name_field_is_not_mechanism_evidence(self):
        # DVWA's /vulnerabilities/xss_r/ form field is literally `name`. It
        # made an SSTI draft and a package.json draft fire; an ordinary slot
        # must not become a Tier B mechanism token just because it is inside
        # a <form>.
        pb = _pb("server-side template injection via the name parameter",
                 steps=["Request ?name={{7*7}} and compare the rendered value."],
                 pid="ssti-name")
        finding = _finding("example.test/xss_r/", {
            "response": {"auth": {"status": 200, "forms": [
                {"action": "http://example.test/xss_r/", "method": "get",
                 "fields": [{"name": "name", "type": "text"}]}]}}})
        score, matched = pe.match_score(pb, finding)
        self.assertLess(score, pe.SUGGEST_THRESHOLD)
        self.assertEqual(matched, [])

    def test_file_input_does_not_floor_an_unrelated_upload_step(self):
        # The Struts CVE's exploitation step says "upload a shell"; that must
        # not claim the file-input mechanism for a playbook whose identity is
        # a Content-Type parser bug.
        pb = _pb("CVE-2017-5638 Apache Struts 2 content-type parser",
                 steps=["Upload a shell with a crafted Content-Type header."],
                 pid="struts")
        finding = _finding("example.test/upload/", {
            "response": {"auth": {"status": 200, "forms": [
                {"action": "http://example.test/upload/", "method": "post",
                 "fields": [{"name": "uploaded", "type": "file"}]}]}}})
        score, _matched = pe.match_score(pb, finding)
        self.assertLess(score, pe.SUGGEST_THRESHOLD)

    def test_sink_named_text_field_floors_its_playbook(self):
        pb = _pb("https://host/ping?cmd=1 command injection",
                 steps=["Request /ping?cmd= with a sleep payload."],
                 pid="cmdi-ping")
        finding = _finding("example.test/ping", {
            "response": {"auth": {"status": 200, "forms": [
                {"action": "http://example.test/ping", "method": "get",
                 "fields": [{"name": "cmd", "type": "text"}]}]}}})
        score, matched = pe.match_score(pb, finding)
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("cmd (form field) [Tier B]", matched)


class InputCandidateTests(unittest.TestCase):
    def _row(self, forms=(), params=(), query=""):
        return {"forms": list(forms), "params": list(params),
                "query": query, "path": "/x"}

    def test_query_string_names_are_candidates(self):
        row = self._row(query="page=file1.php&Submit=Submit")
        names = [c["name"] for c in scan._input_candidates(row)]
        self.assertEqual(names, ["page"])

    def test_login_fields_and_selects_are_skipped(self):
        login = {"action": "http://h/login", "action_path": "/login",
                 "method": "post", "fields": [
                     {"name": "username", "type": "text"},
                     {"name": "password", "type": "password"}]}
        selector = {"action": "http://h/x", "action_path": "/x",
                    "method": "get", "fields": [
                        {"name": "default", "type": "select"}]}
        self.assertEqual(scan._input_candidates(self._row([login, selector])), [])

    def test_generic_names_never_queue_a_probe(self):
        # The matcher's set (app.inputs.GENERIC_FORM_NAMES) is the one source
        # of truth: DVWA's /vulnerabilities/xss_r/ field is literally `name`,
        # and `id` is the same ordinary slot for a query string.
        row = self._row(
            forms=[{"action": "http://h/xss_r/", "action_path": "/xss_r/",
                    "method": "get", "buttons": [],
                    "fields": [{"name": "name", "type": "text"}]}],
            query="id=1&name=x")
        self.assertEqual(scan._input_candidates(row), [])

    def test_lone_id_field_is_a_record_selector(self):
        # DVWA /vulnerabilities/sqli/ is a GET form whose only field is `id`.
        # A one-input route is a lookup: the field name is the record selector,
        # so `id` here is mechanism evidence and maps to the sqlmap question.
        # (Two or more inputs stay "ordinary slots" — see the test above.)
        form = {"action": "http://h/sqli/", "action_path": "/sqli/",
                "method": "get", "buttons": [],
                "fields": [{"name": "id", "type": "text"},
                           {"name": "Submit", "type": "submit"}]}
        candidates = scan._input_candidates(self._row([form]))
        self.assertEqual([c["name"] for c in candidates], ["id"])
        self.assertEqual(scan._input_playbook("id", candidates[0]["type"]),
                         "sqlmap-injection-probe")

    def test_id_on_a_multi_input_form_stays_a_label(self):
        # Same field name, but the route has other inputs, so the name no
        # longer identifies the mechanism.
        form = {"action": "http://h/order/", "action_path": "/order/",
                "method": "get", "buttons": [],
                "fields": [{"name": "id", "type": "text"},
                           {"name": "q", "type": "text"}]}
        names = [c["name"] for c in scan._input_candidates(self._row([form]))]
        self.assertNotIn("id", names)
        self.assertIn("q", names)

    def test_post_candidate_carries_its_body_names(self):
        form = {"action": "http://h/exec/", "action_path": "/exec/",
                "method": "post", "buttons": ["Submit"],
                "fields": [{"name": "ip", "type": "text"}]}
        candidate = scan._input_candidates(self._row([form]))[0]
        self.assertEqual(candidate["name"], "ip")
        self.assertEqual(candidate["post_fields"], ["ip", "Submit"])

    def test_whitelist_key_name_is_not_an_lfi_parameter(self):
        # DVWA /instructions.php?doc= indexes a whitelist array; it is not a
        # file path and must not queue lfi-traversal-probe (the XSS probe class
        # is a different, non-exposure claim).
        self.assertNotEqual(scan._input_playbook("doc", "query"),
                            "lfi-traversal-probe")
        self.assertEqual(scan._input_playbook("page", "query"),
                         "lfi-traversal-probe")

    def test_id_shaped_query_parameter_is_a_sqlmap_question(self):
        # `postId` was queued for dalfox while `productId` (the same shape, but
        # listed by name) went to sqlmap — measured on ginandjuice 2026-10-26.
        for name in ("postId", "productId", "orderID", "user_id", "id",
                     "ID"):
            self.assertEqual(scan._input_playbook(name, "query"),
                             "sqlmap-injection-probe", name)
        # A plain English word that merely ends in "id" is not a row selector,
        # and a text field is a reflection question whatever its name.
        for name in ("valid", "grid", "VALID"):
            self.assertEqual(scan._input_playbook(name, "query"),
                             "dalfox-xss-probe", name)
        self.assertEqual(scan._input_playbook("postId", "text"),
                         "dalfox-xss-probe")

    def test_sink_fields_map_to_one_probe_class(self):
        cases = {"ip": "command-injection-probe",
                 "page": "lfi-traversal-probe",
                 "redirect": "open-redirect-probe",
                 "uploaded": "file-upload-probe"}
        for name, expected in cases.items():
            field_type = "file" if name == "uploaded" else "text"
            self.assertEqual(scan._input_playbook(name, field_type), expected,
                             name)
        token_form = {"action": "http://h/login", "action_path": "/login",
                      "method": "post", "fields": [
                          {"name": "user_token", "type": "hidden"}]}
        self.assertEqual(scan._input_candidates(self._row([token_form])), [])


class LoginBridgeTests(ProjectCase):
    """Option B: one login-throttle suggestion per LOGIN FORM, not per route.

    A login form is a credential-identity slot plus a password slot. The rule
    is deliberately narrower than "any password field", and the suggestion is
    deduped by the form's own identity (action + field set) because the same
    form is served at every route that redirects to it.
    """

    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(self.project.db_path, "example.test",
                                      "example.test", self.scan_id,
                                      is_root=True)

    def add(self, path, page):
        eid = db.add_endpoint(self.project.db_path, self.host_id, path,
                              self.scan_id, source="crawler",
                              url=f"http://example.test{path}")
        db.add_finding(self.project.db_path, self.scan_id, self.host_id, eid,
                       "INFO", "endpoint", f"example.test{path}", "{}", None)
        forms = inputs.parse_forms(page.encode(), f"http://example.test{path}")
        db.replace_endpoint_inputs(self.project.db_path, eid,
                                   {"anon": {"forms": forms}})
        return eid

    def suggestions(self):
        out = []
        for row in db.list_endpoint_inventory(self.project.db_path,
                                              self.scan_id):
            for match in row.get("matches") or ():
                if match.get("playbook_id") == "login-throttle-probe":
                    out.append((row.get("path"), match.get("result")))
        return out

    def bridge(self):
        scan._bridge_form_inputs(self.project, self.scan_id, pe)
        return self.suggestions()

    LOGIN = ("<form method='post' action='/login'>"
             "<input name='username'><input type='password' name='password'>"
             "<input type='submit' name='Login'></form>")

    def test_one_suggestion_per_form_however_many_routes_serve_it(self):
        # /login, /login/ and both /profile routes all render action='/login'
        # (measured on the non-DVWA PilotLab, 2026-10-27): four routes, one
        # form, so one suggestion.
        for path in ("/login", "/login/", "/profile", "/profile/email"):
            self.add(path, self.LOGIN)
        self.assertEqual(len(self.bridge()), 1, self.suggestions())

    def test_two_different_login_forms_stay_two(self):
        self.add("/login", self.LOGIN)
        self.add("/admin", "<form method='post' action='/admin/login'>"
                           "<input name='email'>"
                           "<input type='password' name='pass'></form>")
        self.assertEqual(len(self.bridge()), 2, self.suggestions())

    def test_password_change_form_is_not_a_login_surface(self):
        # DVWA's CSRF module is `password_new` + `password_conf`: a password
        # change, not a login. A throttle probe there is a wrong playbook.
        self.add("/vulnerabilities/csrf/",
                 "<form method='post' action='/vulnerabilities/csrf/'>"
                 "<input type='password' name='password_new'>"
                 "<input type='password' name='password_conf'>"
                 "<input type='submit' name='Change'></form>")
        self.assertEqual(self.bridge(), [])

    def test_a_token_only_password_form_is_not_a_login(self):
        # `user_token` matches the identity pattern but is an anti-CSRF field;
        # the token filter has to run first or every protected form reads as a
        # login surface.
        self.add("/protected",
                 "<form method='post' action='/protected'>"
                 "<input type='password' name='password'>"
                 "<input type='hidden' name='user_token' value='x'></form>")
        self.assertEqual(self.bridge(), [])

    def test_account_recovery_form_is_not_a_login_surface(self):
        # `username` + `new_password` is a credential CHANGE with an identity
        # field, so the identity test alone lets it through. Measured on the
        # stored corpus 2026-10-27: matrix-all-renamed
        # /alt/191/account-recovery-reset and matrix-all195-exact
        # /docs/account/reset were both queued as logins before this guard.
        self.add("/alt/191/account-recovery-reset",
                 "<form method='post' action='/alt/191/account-recovery-reset'>"
                 "<input name='username'>"
                 "<input type='password' name='new_password'>"
                 "<input type='submit' name='Reset'></form>")
        self.assertEqual(self.bridge(), [])

    def test_the_suggestion_names_the_identity_slot(self):
        self.add("/login.php",
                 "<form method='post' action='/login.php'>"
                 "<input name='username'><input type='password' name='password'>"
                 "<input type='hidden' name='user_token' value='x'></form>")
        hits = self.bridge()
        self.assertEqual(len(hits), 1, hits)
        # The probe fills both slots; the parameter it is recorded against is
        # the identity one, never the anti-CSRF token.
        self.assertIn("username+password", hits[0][1])
        self.assertNotIn("user_token", hits[0][1])


class RequestTestGateTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(self.project.db_path, "example.test",
                                      "example.test", self.scan_id,
                                      is_root=True)
        self.eid = db.add_endpoint(
            self.project.db_path, self.host_id, "/upload/", self.scan_id,
            source="crawler", url="http://example.test/upload/")
        db.replace_endpoint_inputs(self.project.db_path, self.eid, {
            "anon": {"forms": inputs.parse_forms(PAGE,
                                                 "http://example.test/upload/"),
                     "params": []}})
        self.client = TestClient(web.app, base_url="http://localhost",
                                 client=("127.0.0.1", 50002))

    def _post(self, playbook="file-upload-probe", param="uploaded"):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            return self.client.post(
                f"/projects/x/endpoints/{self.eid}/request-test",
                data={"playbook_id": playbook, "param": param},
                follow_redirects=False)

    def test_request_queues_a_suggestion_and_never_executes(self):
        with patch.object(checks, "run_check") as run:
            response = self._post()
        run.assert_not_called()
        self.assertEqual(response.status_code, 302)
        matches = db.list_matches(self.project.db_path)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["status"], "suggested")
        self.assertIsNone(matches[0]["approved_by"])
        self.assertIn("uploaded (file, POST)", matches[0]["result"])
        self.assertIn("/approve", response.headers["location"])

    def test_unknown_parameter_is_refused(self):
        with patch.object(checks, "run_check") as run:
            response = self._post(param="not_a_field")
        run.assert_not_called()
        self.assertEqual(response.status_code, 400)
        self.assertEqual(db.list_matches(self.project.db_path), [])

    def test_playbook_without_a_check_is_refused(self):
        response = self._post(playbook="no-such-playbook", param="")
        self.assertEqual(response.status_code, 400)

    def test_repeated_request_reuses_the_existing_suggestion(self):
        first = self._post()
        second = self._post()
        self.assertEqual(first.status_code, 302)
        self.assertEqual(first.headers["location"], second.headers["location"])
        self.assertEqual(len(db.list_matches(self.project.db_path)), 1)


class PostApprovalPageTests(ProjectCase):
    """End-to-end: a POST form's queued test prefills a real body."""

    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(self.project.db_path, "example.test",
                                      "example.test", self.scan_id,
                                      is_root=True)
        self.eid = db.add_endpoint(
            self.project.db_path, self.host_id, "/vulnerabilities/exec/",
            self.scan_id, source="crawler",
            url="http://example.test/vulnerabilities/exec/")
        form = {"action": "http://example.test/vulnerabilities/exec/",
                "action_path": "/vulnerabilities/exec/", "method": "post",
                "buttons": ["Submit"],
                "fields": [{"name": "ip", "type": "text"}]}
        db.replace_endpoint_inputs(self.project.db_path, self.eid, {
            "anon": {"forms": [form], "params": []}})
        self.client = TestClient(web.app, base_url="http://localhost",
                                 client=("127.0.0.1", 50002))

    def test_approve_page_carries_the_post_body_and_method(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            queued = self.client.post(
                f"/projects/x/endpoints/{self.eid}/request-test",
                data={"playbook_id": "command-injection-probe",
                      "param": "ip"}, follow_redirects=False)
            page = self.client.get(queued.headers["location"])
        self.assertEqual(queued.status_code, 302)
        self.assertEqual(page.status_code, 200)
        self.assertIn('name="data"', page.text)
        self.assertIn("ip=&amp;Submit=", page.text)

    def test_ssti_method_field_is_prefilled_post(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            queued = self.client.post(
                f"/projects/x/endpoints/{self.eid}/request-test",
                data={"playbook_id": "ssti-probe", "param": "ip"},
                follow_redirects=False)
            page = self.client.get(queued.headers["location"])
        self.assertEqual(queued.status_code, 302)
        self.assertIn('name="method" value="POST"', page.text)


class ApprovalPrefillTests(unittest.TestCase):
    def _prefilled(self, playbook_id, raw):
        finding = {"hostname": "example.test", "raw_json": json.dumps(raw)}
        return {field.name: field.default for field in checks.prefill_fields(
            finding, checks.needs_input(playbook_id))}

    def test_post_body_is_prefilled_from_the_captured_form(self):
        values = self._prefilled("command-injection-probe", {
            "host": "example.test", "path": "/vulnerabilities/exec/",
            "param": "ip", "url": "http://example.test/vulnerabilities/exec/",
            "form_method": "post", "post_fields": ["ip", "Submit"]})
        self.assertEqual(values["param"], "ip")
        self.assertEqual(values["data"], "ip=&Submit=")

    def test_post_method_is_prefilled_for_a_method_field(self):
        values = self._prefilled("ssti-probe", {
            "host": "example.test", "path": "/greet", "param": "name",
            "url": "http://example.test/greet", "form_method": "post",
            "post_fields": ["name"]})
        self.assertEqual(values["method"], "POST")

    def test_get_url_carries_the_parameter_it_will_be_tested_on(self):
        # The bridge stores the form action (`/blog/post`), not a URL with the
        # parameter; a probe told to test `postId` on a request line without it
        # cannot run (measured 2026-10-26).
        values = self._prefilled("sqlmap-injection-probe", {
            "host": "example.test", "path": "/blog/post", "param": "postId",
            "url": "http://example.test/blog/post", "form_method": "get"})
        self.assertEqual(values["url"], "http://example.test/blog/post?postId=")
        # An existing query is preserved and an already-present parameter is
        # not duplicated.
        values = self._prefilled("sqlmap-injection-probe", {
            "host": "example.test", "path": "/blog/post", "param": "postId",
            "url": "https://example.test/blog/post?page=2&postId=1"})
        self.assertEqual(values["url"],
                         "https://example.test/blog/post?page=2&postId=1")

    def test_get_finding_keeps_an_empty_body(self):
        values = self._prefilled("command-injection-probe", {
            "host": "example.test", "path": "/ping", "param": "ip",
            "url": "http://example.test/ping?ip=", "form_method": "get"})
        self.assertEqual(values["data"], "")


if __name__ == "__main__":
    unittest.main()
