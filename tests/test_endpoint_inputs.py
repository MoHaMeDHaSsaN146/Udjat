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
import os
import unittest
from unittest.mock import patch

# Building the app calls reconcile_interrupted_scans(), which marks ANY scan
# row still in `running` as failed — including a scan that is genuinely live in
# ANOTHER process. Two of us share PROJECTS_DIR, so a test run during a scan
# corrupts that scan's status (happened twice on 2026-10-27). Tests never
# reconcile; a real dashboard start leaves this unset.
os.environ.setdefault("UDJAT_DISABLE_RECONCILE", "1")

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
        # PracticeA's /vulnerabilities/xss_r/ form field is literally `name`. It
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

    def test_generic_names_stay_closed_while_the_record_selector_survives(self):
        # The matcher's set (app.inputs.GENERIC_FORM_NAMES) is the one source
        # of truth for ordinary labels: PracticeA's /vulnerabilities/xss_r/ field is
        # literally `name` and must stay closed. `id` is a record selector, so
        # it is the one generic-looking name that still queues a probe.
        row = self._row(
            forms=[{"action": "http://h/xss_r/", "action_path": "/xss_r/",
                    "method": "get", "buttons": [],
                    "fields": [{"name": "name", "type": "text"}]}],
            query="id=1&name=x")
        self.assertEqual([c["name"] for c in scan._input_candidates(row)],
                         ["id"])

    def test_lone_id_field_is_a_record_selector(self):
        # PracticeA /vulnerabilities/sqli/ is a GET form whose only field is `id`.
        # A one-input route is a lookup: the field name is the record selector,
        # so `id` here is mechanism evidence and maps to the sqlmap question.
        form = {"action": "http://h/sqli/", "action_path": "/sqli/",
                "method": "get", "buttons": [],
                "fields": [{"name": "id", "type": "text"},
                           {"name": "Submit", "type": "submit"}]}
        candidates = scan._input_candidates(self._row([form]))
        self.assertEqual([c["name"] for c in candidates], ["id"])
        self.assertEqual(scan._input_playbook("id", candidates[0]["type"]),
                         "sqlmap-injection-probe")

    def test_id_on_a_multi_input_form_is_still_a_record_selector(self):
        # Each input is its own question. `id` names the row and `q` names the
        # search text; the presence of `q` must not erase the selector.
        form = {"action": "http://h/order/", "action_path": "/order/",
                "method": "get", "buttons": [],
                "fields": [{"name": "id", "type": "text"},
                           {"name": "q", "type": "text"}]}
        candidates = scan._input_candidates(self._row([form]))
        names = [c["name"] for c in candidates]
        self.assertIn("id", names)
        self.assertIn("q", names)
        selector = next(c for c in candidates if c["name"] == "id")
        self.assertIn("sqlmap-injection-probe",
                      scan._input_playbooks("id", selector["type"]))

    def test_query_id_survives_a_second_query_parameter(self):
        # testaspnet 2026-10-30: ReadNews.aspx carries `id` and `NewsAd`; the
        # two-input endpoint used to hide the confirmed SQLi parameter.
        row = self._row(query="id=1&NewsAd=ads/def.html")
        names = [c["name"] for c in scan._input_candidates(row)]
        self.assertIn("id", names)
        self.assertIn("NewsAd", names)

    def test_three_random_generic_inputs_stay_closed(self):
        # The selector exception must not become "any generic name on a page
        # with several inputs".
        row = self._row(query="name=x&message=y&title=z")
        self.assertEqual(scan._input_candidates(row), [])

    def test_post_candidate_carries_its_body_names(self):
        form = {"action": "http://h/exec/", "action_path": "/exec/",
                "method": "post", "buttons": ["Submit"],
                "fields": [{"name": "ip", "type": "text"}]}
        candidate = scan._input_candidates(self._row([form]))[0]
        self.assertEqual(candidate["name"], "ip")
        self.assertEqual(candidate["post_fields"], ["ip", "Submit"])

    def test_whitelist_key_name_is_not_an_lfi_parameter(self):
        # PracticeA /instructions.php?doc= indexes a whitelist array; it is not a
        # file path and must not queue lfi-traversal-probe (the XSS probe class
        # is a different, non-exposure claim).
        self.assertNotEqual(scan._input_playbook("doc", "query"),
                            "lfi-traversal-probe")
        self.assertEqual(scan._input_playbook("page", "query"),
                         "lfi-traversal-probe")

    def test_id_shaped_query_parameter_is_a_sqlmap_question(self):
        # `postId` was queued for dalfox while `productId` (the same shape, but
        # listed by name) went to sqlmap — measured on PracticeC 2026-10-26.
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

    def injection_suggestions(self):
        """G-23: sqlmap suggestions queued by the login-form bridge."""
        out = []
        for row in db.list_endpoint_inventory(self.project.db_path,
                                              self.scan_id):
            for match in row.get("matches") or ():
                if match.get("playbook_id") == "sqlmap-injection-probe":
                    out.append((row.get("path"), match.get("result")))
        return out

    LOGIN = ("<form method='post' action='/login'>"
             "<input name='username'><input type='password' name='password'>"
             "<input type='submit' name='Login'></form>")

    def test_one_suggestion_per_form_however_many_routes_serve_it(self):
        # /login, /login/ and both /profile routes all render action='/login'
        # (measured on the non-PracticeA PilotLab, 2026-10-27): four routes, one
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
        # PracticeA's CSRF module is `password_new` + `password_conf`: a password
        # change, not a login. A throttle probe there is a wrong playbook.
        self.add("/vulnerabilities/csrf/",
                 "<form method='post' action='/vulnerabilities/csrf/'>"
                 "<input type='password' name='password_new'>"
                 "<input type='password' name='password_conf'>"
                 "<input type='submit' name='Change'></form>")
        self.assertEqual(self.bridge(), [])

    def test_a_registration_form_is_not_a_login_surface(self):
        # G-19, measured on testaspnet.vulnweb.com 2026-10-30: /Signup.aspx and
        # /login.aspx serve the SAME credential fields (tbUsername +
        # tbPassword), so no field-shape rule separates them — only the route
        # word does. A registration page is not a login to throttle.
        self.add("/Signup.aspx",
                 "<form method='post' action='/Signup.aspx'>"
                 "<input name='tbUsername'><input type='password' name='tbPassword'>"
                 "<input type='submit' name='btnSignup'></form>")
        self.assertEqual(self.bridge(), [])

    def test_the_login_form_next_to_it_still_counts(self):
        # The exclusion must not swallow the real login page on the same host.
        self.add("/Signup.aspx",
                 "<form method='post' action='/Signup.aspx'>"
                 "<input name='tbUsername'><input type='password' name='tbPassword'>"
                 "<input type='submit' name='btnSignup'></form>")
        self.add("/login.aspx", self.LOGIN.replace("/login", "/login.aspx"))
        self.assertEqual(len(self.bridge()), 1, self.suggestions())

    def test_a_token_only_password_form_is_not_a_login(self):
        # `user_token` matches the identity pattern but is an anti-CSRF field;
        # the token filter has to run first or every protected form reads as a
        # login surface.
        self.add("/protected",
                 "<form method='post' action='/protected'>"
                 "<input type='password' name='password'>"
                 "<input type='hidden' name='user_token' value='x'></form>")
        self.assertEqual(self.bridge(), [])

    # --- a login credential field is not a data-bearing SQL sink -----------

    def test_a_login_form_does_not_queue_an_injection_suggestion(self):
        # A login field is an authentication slot, not a search/record
        # selector. Queueing SQLi there produced 11 false suggestions on the
        # clean crawl while the login-throttle check already owns the surface.
        self.add("/login", self.LOGIN)
        self.bridge()
        self.assertEqual(self.injection_suggestions(), [])

    def test_a_registration_form_queues_no_injection_suggestion(self):
        self.add("/Signup.aspx",
                 "<form method='post' action='/Signup.aspx'>"
                 "<input name='tbUsername'><input type='password' name='tbPassword'>"
                 "<input type='submit' name='btnSignup'></form>")
        self.bridge()
        self.assertEqual(self.injection_suggestions(), [])

    def test_a_plain_search_form_gets_no_LOGIN_bridge_suggestion(self):
        # A search param already gets a type-based injection suggestion from
        # the pre-existing path (measured: `q` on /search is queued by
        # "type-based: q (query) ... quote probe unreachable"). What must not
        # happen is the LOGIN bridge claiming it.
        self.add("/search",
                 "<form method='get' action='/search'>"
                 "<input name='q'><input type='submit' value='Go'></form>")
        self.bridge()
        for _path, result in self.injection_suggestions():
            self.assertNotIn("login credential field", result.lower())

    def test_no_injection_suggestion_per_login_form_however_many_routes(self):
        for path in ("/login", "/login/", "/profile"):
            self.add(path, self.LOGIN)
        self.bridge()
        self.assertEqual(self.injection_suggestions(), [])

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

    def test_profile_upload_form_with_password_is_not_a_login(self):
        # PathTraversal profile-upload forms carry `fullName`, `email`, a
        # password and a file input. `fullName` matches the broad identity
        # regex, but this is a profile write, not a login. The file input is a
        # structural discriminator, so it must stop both the throttle and the
        # login-SQLmap bridges.
        self.add("/profile-upload",
                 "<form method='post' action='/profile-upload' "
                 "enctype='multipart/form-data'>"
                 "<input type='file' name='uploadedFile'>"
                 "<input name='fullName'><input type='email' name='email'>"
                 "<input type='password' name='password'>"
                 "<input type='submit' name='Save'></form>")
        self.assertEqual(self.bridge(), [])
        self.assertEqual(self.injection_suggestions(), [])

    def test_js_json_login_gets_a_json_sqlmap_suggestion(self):
        path = "/rest/user/login"
        eid = db.add_endpoint(
            self.project.db_path, self.host_id, path, self.scan_id,
            source="js_analysis", method="POST",
            url=f"http://example.test{path}")
        db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, eid, "INFO",
            "endpoint", f"example.test{path}", json.dumps({
                "via": "js_ref", "method": "POST",
                "body_fields": ["email", "password"],
                "body_format": "json",
            }), None)
        scan._bridge_form_inputs(self.project, self.scan_id, pe)
        hits = [row for row in self.injection_suggestions()
                if row[0] == path]
        self.assertEqual(len(hits), 1, hits)
        self.assertIn("js api bridge", hits[0][1].lower())
        findings = db.get_scan_findings(self.project.db_path, self.scan_id)
        detail = next(f for f in findings
                      if f.get("kind") == "discovered_param"
                      and path in (f.get("value") or ""))
        raw = json.loads(detail["raw_json"])
        self.assertEqual(raw["method"], "POST")
        self.assertEqual(raw["content_type"], "application/json")
        self.assertEqual(json.loads(raw["body"]),
                         {"email": "udjat", "password": "udjat"})


class ReflectionGateTests(ProjectCase):
    """Dalfox is queued only after a raw reflection was observed."""

    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(self.project.db_path, "example.test",
                                      "example.test", self.scan_id,
                                      is_root=True)

    def add_form(self):
        path = "/reflect"
        eid = db.add_endpoint(self.project.db_path, self.host_id, path,
                              self.scan_id, source="crawler",
                              url=f"http://example.test{path}")
        db.add_finding(self.project.db_path, self.scan_id, self.host_id, eid,
                       "INFO", "endpoint", f"example.test{path}", "{}", None)
        forms = inputs.parse_forms(
            b"<form method='get' action='/reflect'>"
            b"<input name='q'><input type='submit' name='Go'></form>",
            f"http://example.test{path}")
        db.replace_endpoint_inputs(self.project.db_path, eid,
                                   {"anon": {"forms": forms}})
        return eid

    def suggestions(self):
        out = []
        for row in db.list_endpoint_inventory(self.project.db_path,
                                              self.scan_id):
            for match in row.get("matches") or ():
                out.append(match.get("playbook_id"))
        return out

    def test_no_reflection_means_no_dalfox_bridge_suggestion(self):
        self.add_form()
        scan._bridge_form_inputs(self.project, self.scan_id, pe)
        self.assertNotIn("dalfox-xss-probe", self.suggestions())

    def test_raw_reflection_for_the_same_param_admits_dalfox(self):
        eid = self.add_form()
        db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, eid,
            "INPVAL", "reflected_input_raw",
            "example.test/reflect q", json.dumps({"param": "q"}), None)
        scan._bridge_form_inputs(self.project, self.scan_id, pe)
        self.assertIn("dalfox-xss-probe", self.suggestions())


class CookieBridgeTests(ProjectCase):
    """weak_id and CSRF are cookie questions, not form questions.

    `Set-Cookie` is redacted wholesale, so the capture keeps only the cookie
    NAME and its security attributes. These pin what those facts may and may
    not produce.
    """

    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(self.project.db_path, "example.test",
                                      "example.test", self.scan_id,
                                      is_root=True)

    def add(self, path, page="", cookies=None, post_actions=None):
        eid = db.add_endpoint(self.project.db_path, self.host_id, path,
                              self.scan_id, source="crawler",
                              url=f"http://example.test{path}")
        db.add_finding(self.project.db_path, self.scan_id, self.host_id, eid,
                       "INFO", "endpoint", f"example.test{path}", "{}", None)
        if page:
            forms = inputs.parse_forms(page.encode(),
                                       f"http://example.test{path}")
            db.replace_endpoint_inputs(self.project.db_path, eid,
                                       {"anon": {"forms": forms}})
        db.queue_endpoint_capture(self.project.db_path, eid, self.scan_id,
                                  "example.test", path,
                                  f"http://example.test{path}")
        db.finish_endpoint_capture(
            self.project.db_path, eid, "captured", "same",
            anon={"status": 200, "cookies": cookies or [],
                  "post_actions": post_actions or []})
        return eid

    def csrf_hits(self):
        return [hit for hit in self.bridge() if hit[1] == scan.CSRF_PLAYBOOK]

    def findings(self):
        conn = db.get_conn(self.project.db_path)
        try:
            return [dict(row) for row in conn.execute(
                "SELECT kind, value FROM findings WHERE kind='discovered_cookie'")]
        finally:
            conn.close()

    def bridge(self):
        scan._bridge_session_and_csrf(self.project, self.scan_id, pe)
        out = []
        for row in db.list_endpoint_inventory(self.project.db_path,
                                              self.scan_id):
            for match in row.get("matches") or ():
                out.append((row.get("path"), match.get("playbook_id")))
        return out

    SESSION = {"name": "PHPSESSID", "samesite": "", "secure": False,
               "httponly": False}
    PROTECTED = {"name": "PHPSESSID", "samesite": "lax", "secure": True,
                 "httponly": True}
    CHANGE = ("<form method='post' action='/account/password'>"
              "<input type='password' name='password_new'>"
              "<input type='password' name='password_conf'></form>")
    GENERATOR = [{"action_path": "/vulnerabilities/weak_id/", "method": "post"}]

    def test_a_session_cookie_is_recorded_but_not_claimed(self):
        # `PHPSESSID` is what a HEALTHY PHP app issues. The old rule turned it
        # into a weak-session claim, which is a false positive on every PHP
        # target. The observation is still recorded; the claim is not.
        self.add("/login.php", cookies=[self.SESSION])
        self.assertEqual(self.bridge(), [])
        self.assertEqual(len(self.findings()), 1)

    def test_one_finding_per_cookie_name_not_per_route(self):
        for path in ("/a", "/b", "/c"):
            self.add(path, cookies=[self.SESSION])
        self.bridge()
        self.assertEqual(len(self.findings()), 1, self.findings())

    def test_a_second_cookie_name_is_a_second_question(self):
        self.add("/a", cookies=[self.SESSION])
        self.add("/b", cookies=[{"name": "PracticeASession", "samesite": "",
                                 "secure": False, "httponly": False}])
        self.bridge()
        self.assertEqual(len(self.findings()), 2, self.findings())

    def test_the_probe_never_runs_without_the_flag(self):
        # Six POSTs is state-changing traffic: it happens only on request.
        self.add("/weak", cookies=[self.SESSION],
                 post_actions=self.GENERATOR)
        with patch.object(scan, "_rotated_cookie_name") as rotated, \
                patch.object(scan, "_confirm_weak_session") as confirmed:
            self.assertEqual(self.bridge(), [])
        rotated.assert_not_called()
        confirmed.assert_not_called()

    def test_a_confirmed_sequence_is_the_only_thing_that_claims_weakness(self):
        self.add("/weak", cookies=[self.SESSION],
                 post_actions=self.GENERATOR)
        with patch.dict("os.environ", {scan.WEAK_ID_PROBE_ENV: "1"}), \
                patch.object(scan, "_session_cookie_header",
                             return_value="PHPSESSID=abc"), \
                patch.object(scan, "_rotated_cookie_name",
                             return_value="PracticeASession"), \
                patch.object(scan, "_confirm_weak_session",
                             return_value=(True, "arithmetic sequence")):
            self.assertEqual(self.bridge(),
                             [("/weak", "weak-session-id-probe")])

    def test_an_inconclusive_probe_claims_nothing(self):
        # A random identifier, a hash, or an unreachable baseline is NOT a
        # pass — the target may simply be defended.
        self.add("/weak", cookies=[self.SESSION],
                 post_actions=self.GENERATOR)
        with patch.dict("os.environ", {scan.WEAK_ID_PROBE_ENV: "1"}), \
                patch.object(scan, "_session_cookie_header",
                             return_value="PHPSESSID=abc"), \
                patch.object(scan, "_rotated_cookie_name",
                             return_value="PracticeASession"), \
                patch.object(scan, "_confirm_weak_session",
                             return_value=(False, "no arithmetic sequence")):
            self.assertEqual(self.bridge(), [])

    def test_a_redacted_cookie_name_never_becomes_a_suggestion(self):
        # The name is dropped when it looks like a secret; a suggestion must
        # not be built from the placeholder.
        self.add("/a", cookies=[{"name": "[redacted]", "samesite": "",
                                 "secure": False, "httponly": False}])
        self.assertEqual(self.bridge(), [])

    def test_a_non_session_cookie_is_not_a_weak_id_question(self):
        self.add("/a", cookies=[{"name": "theme", "samesite": "",
                                 "secure": False, "httponly": False}])
        self.assertEqual(self.bridge(), [])

    def test_token_less_password_form_without_samesite_is_a_csrf_candidate(self):
        self.add("/account/password", self.CHANGE, cookies=[self.SESSION])
        self.assertEqual(self.csrf_hits(),
                         [("/account/password", scan.CSRF_PLAYBOOK)])

    def test_samesite_is_the_defence_that_silences_the_rule(self):
        # The PilotLab case: a token-less reset form whose session cookie is
        # SameSite=Lax. This is exactly why the round-2 rule was refused.
        self.add("/account/password", self.CHANGE, cookies=[self.PROTECTED])
        self.assertEqual(self.csrf_hits(), [])

    def test_a_token_field_silences_the_rule(self):
        self.add("/account/password",
                 "<form method='post' action='/account/password'>"
                 "<input type='password' name='password_new'>"
                 "<input type='hidden' name='user_token' value='x'></form>",
                 cookies=[self.SESSION])
        self.assertEqual(self.csrf_hits(), [])

    def test_a_login_form_is_not_a_csrf_candidate(self):
        # It creates a session rather than changing state; the throttle bridge
        # owns that surface.
        self.add("/login",
                 "<form method='post' action='/login'>"
                 "<input name='username'>"
                 "<input type='password' name='password'></form>",
                 cookies=[self.SESSION])
        self.assertEqual(self.csrf_hits(), [])


class AuthzBridgeTests(ProjectCase):
    """Authorization bypass is a two-role question, never a one-session one.

    The finding is not "this endpoint exists" or "this endpoint returns data";
    it is "a role that should not have this data receives it anyway". Each
    test pins one of the conditions that keep the rule from firing on a
    public directory or on a properly defended endpoint.
    """

    USERS = [{"user_id": str(i), "first_name": f"u{i}", "surname": "x"}
             for i in range(5)]
    DENIED = {"result": "fail", "error": "Access denied"}

    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(self.project.db_path, "example.test",
                                      "example.test", self.scan_id,
                                      is_root=True)
        self.eid = db.add_endpoint(
            self.project.db_path, self.host_id,
            "/vulnerabilities/authbypass/get_user_data.php", self.scan_id,
            source="crawler",
            url="http://example.test/vulnerabilities/authbypass/get_user_data.php")
        db.add_finding(self.project.db_path, self.scan_id, self.host_id,
                       self.eid, "INFO", "endpoint", "example.test/x", "{}", None)
        db.queue_endpoint_capture(
            self.project.db_path, self.eid, self.scan_id, "example.test",
            "/vulnerabilities/authbypass/get_user_data.php",
            "http://example.test/vulnerabilities/authbypass/get_user_data.php")
        db.finish_endpoint_capture(
            self.project.db_path, self.eid, "captured", "auth-gated",
            anon={"status": 200, "title": ""},
            auth={"status": 200, "title": ""})

    def run_bridge(self, anon_payload, priv_payload, ord_payload,
                   priv_role="admin", ord_role="user"):
        # Call order inside the bridge: privileged, anonymous, ordinary.
        replies = [(200, priv_payload), (200, anon_payload), (200, ord_payload)]
        with patch.object(scan, "_role_sessions",
                          return_value=({"name": "a", "role": priv_role},
                                        {"name": "b", "role": ord_role})), \
                patch.object(scan.sessions, "headers_for",
                             side_effect=lambda p, n, h, scheme="": {"Cookie": f"{n}=1"}), \
                patch.object(scan, "_fetch_json", side_effect=replies):
            scan._bridge_authz(self.project, self.scan_id, pe)
        conn = db.get_conn(self.project.db_path)
        try:
            return [dict(r) for r in conn.execute(
                "SELECT playbook_id FROM playbook_matches")]
        finally:
            conn.close()

    def test_authenticated_is_not_treated_as_a_lower_role(self):
        # A login named "authenticated" carries no role hierarchy. Picking it
        # as the ordinary side makes the bridge compare admin with another
        # admin-capable session — or with a dead cookie — and skip the real
        # low-privilege user that comes later in the list.
        saved = [
            {"name": "admin", "role": "privileged", "host": "h:3000"},
            {"name": "login", "role": "authenticated", "host": "h:3000"},
            {"name": "jim", "role": "user", "host": "h:3000"},
        ]
        with patch.object(scan.sessions, "list_sessions", return_value=saved):
            privileged, ordinary = scan._role_sessions(self.project, "h:3000")
        self.assertEqual(privileged["name"], "admin")
        self.assertEqual(ordinary["name"], "jim")

    def test_a_lower_role_receiving_the_collection_is_a_finding(self):
        hits = self.run_bridge(self.DENIED, self.USERS, self.USERS)
        self.assertEqual([h["playbook_id"] for h in hits],
                         [scan.AUTHZ_PLAYBOOK])

    def test_a_public_collection_is_not_an_authorization_flaw(self):
        # Anonymous already gets the same records: the data is public, and
        # calling that an authorization bypass would be a false positive.
        self.assertEqual(self.run_bridge(self.USERS, self.USERS, self.USERS), [])

    def test_a_denied_lower_role_is_not_a_finding(self):
        # This is the defended case (PracticeA at `high`): the app answers the
        # lower role with an error envelope and no records.
        self.assertEqual(self.run_bridge(self.DENIED, self.USERS, self.DENIED), [])

    def test_no_privileged_role_means_no_claim(self):
        with patch.object(scan, "_role_sessions", return_value=(None, None)):
            scan._bridge_authz(self.project, self.scan_id, pe)
        conn = db.get_conn(self.project.db_path)
        try:
            self.assertEqual(conn.execute(
                "SELECT count(*) FROM playbook_matches").fetchone()[0], 0)
        finally:
            conn.close()

    def test_an_error_envelope_is_not_a_collection(self):
        self.assertEqual(scan._identity_records(self.DENIED), 0)
        self.assertEqual(scan._identity_records([{"a": 1}]), 0)
        self.assertEqual(scan._identity_records(["a", "b"]), 0)
        self.assertEqual(scan._identity_records([{"name": "x"}, {"name": "y"}]), 2)
        # API envelopes are the common shape (PracticeC answers
        # {"status":"success","data":[...]}), not a bare top-level list.
        self.assertEqual(scan._identity_records(
            {"status": "success", "data": [{"id": 1}, {"id": 2}]}), 2)
        self.assertEqual(scan._identity_records(
            {"data": {"users": [{"email": "a@x"}, {"email": "b@x"}]}}), 2)
        self.assertEqual(scan._identity_records({"status": "success", "data": []}), 0)
        self.assertEqual(scan._identity_records({"result": "fail"}), 0)


class AuthzCandidateTests(ProjectCase):
    """Which endpoints the authz bridge is willing to probe at all.

    Both bugs this pins were found end-to-end on PracticeA14-p6-low, after the
    fetch conditions were already correct: the bridge produced zero
    suggestions while the same four checks passed by hand.
    """

    USERS = [{"user_id": str(i), "first_name": f"u{i}", "surname": "x"}
             for i in range(5)]
    DENIED = {"result": "fail", "error": "Access denied"}

    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(self.project.db_path, "example.test",
                                      "example.test", self.scan_id,
                                      is_root=True)

    def _capture(self, path, auth=None, anon=None):
        eid = db.add_endpoint(
            self.project.db_path, self.host_id, path, self.scan_id,
            source="crawler", url="http://example.test" + path)
        db.add_finding(self.project.db_path, self.scan_id, self.host_id,
                       eid, "INFO", "endpoint", "example.test" + path, "{}", None)
        db.queue_endpoint_capture(self.project.db_path, eid, self.scan_id,
                                  "example.test", path,
                                  "http://example.test" + path)
        db.finish_endpoint_capture(
            self.project.db_path, eid, "captured", "auth-gated",
            anon=anon or {"status": 200, "title": ""},
            auth=auth or {"status": 200, "title": ""})
        return eid

    def _run(self):
        calls = []

        def reply(_project, url, auth):
            calls.append(url)
            cookie = (auth or {}).get("Cookie", "")
            if cookie.endswith("a=1"):          # privileged session
                return (200, self.USERS)
            if not auth:                        # anonymous
                return (200, self.DENIED)
            return (200, self.USERS)            # ordinary session

        with patch.object(scan, "_role_sessions",
                          return_value=({"name": "a", "role": "admin"},
                                        {"name": "b", "role": "user"})), \
                patch.object(scan.sessions, "headers_for",
                             side_effect=lambda p, n, h, scheme="": {"Cookie": f"{n}=1"}), \
                patch.object(scan, "_fetch_json", side_effect=reply):
            scan._bridge_authz(self.project, self.scan_id, pe)
        return calls

    def test_an_endpoint_a_shipped_script_calls_is_a_candidate(self):
        # `script_refs` is a field of the captured response side, not a column
        # of endpoint_captures. Reading it off the row yields None and the
        # loop is a silent no-op — which is exactly what happened.
        self._capture("/static/app.js",
                      auth={"status": 200, "title": "",
                            "script_refs": ["/api/users.php"]})
        fetched = self._run()
        self.assertIn("http://example.test/api/users.php", fetched)

    def test_a_static_asset_is_never_a_candidate(self):
        # A stylesheet or an image cannot be an identity collection. Before
        # the fix the extension test accepted every suffix, so 24 assets
        # filled the candidate cap and the real endpoint was never tried.
        for asset in ("/README.md", "/PracticeA/css/main.css", "/PracticeA/images/logo.png",
                      "/compose.yml", "/favicon.ico"):
            self._capture(asset)
        self.assertEqual(self._run(), [])

    def test_a_script_endpoint_is_tried_before_a_pile_of_guesses(self):
        # The cap is a network budget. If guesses are tried first they consume
        # it, so a script-referenced endpoint must come first regardless of
        # how many captured routes exist.
        self._capture("/static/app.js",
                      auth={"status": 200, "title": "",
                            "script_refs": ["/api/users.php"]})
        for i in range(scan.AUTHZ_MAX_CANDIDATES + 4):
            self._capture(f"/api/guess{i}.php")
        fetched = self._run()
        self.assertEqual(fetched[0], "http://example.test/api/users.php")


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


class CspRelaxationTests(unittest.TestCase):
    """The policy text decides, so the parser is the whole detection.

    Each case is a real header shape: a tight policy must stay silent, and a
    policy that gives up a restriction must name the restriction it gave up.
    """

    def test_a_self_only_policy_is_tight(self):
        self.assertEqual(scan.csp_relaxations("script-src 'self'"), [])
        self.assertEqual(scan.csp_relaxations("default-src 'self'; script-src 'self'"),
                         [])

    def test_unsafe_inline_is_named(self):
        self.assertEqual(scan.csp_relaxations("script-src 'self' 'unsafe-inline'"),
                         ["'unsafe-inline'"])

    def test_a_nonce_neutralises_unsafe_inline(self):
        # CSP Level 2: a nonce or hash in script-src makes browsers IGNORE
        # 'unsafe-inline'. PracticeA at `medium` sends exactly this policy and was
        # being reported as permissive — a false positive measured on the
        # target, then on the playbook that consumed it.
        self.assertEqual(scan.csp_relaxations(
            "script-src 'self' 'unsafe-inline' 'nonce-abc123='"), [])
        self.assertEqual(scan.csp_relaxations(
            "script-src 'self' 'unsafe-inline' 'sha256-abc123'"), [])

    def test_unsafe_eval_survives_a_nonce(self):
        # The negative control for the rule above: 'unsafe-eval' is NOT
        # neutralised by a nonce, so a policy carrying it is still reported.
        # google-firing-range sends this exact header.
        reasons = scan.csp_relaxations(
            "object-src 'none'; script-src 'strict-dynamic' 'nonce-{random}' "
            "'unsafe-inline' 'unsafe-eval' https: http:; base-uri 'none'")
        self.assertEqual(reasons, ["'unsafe-eval'"])

    def test_strict_dynamic_makes_host_sources_moot_only_with_a_nonce(self):
        # With strict-dynamic AND a nonce/hash, host and scheme sources are
        # ignored. Without the nonce, strict-dynamic blocks every script
        # instead, so the scheme source is still what it is.
        self.assertEqual(scan.csp_relaxations(
            "script-src 'strict-dynamic' 'nonce-x' https: http:"), [])
        self.assertEqual(scan.csp_relaxations(
            "script-src 'strict-dynamic' https:"), ["scheme-only source"])
        self.assertEqual(scan.csp_relaxations(
            "script-src 'strict-dynamic' 'nonce-x' *"), [])

    def test_default_src_is_read_only_when_script_src_is_absent(self):
        self.assertEqual(scan.csp_relaxations("default-src 'self' 'unsafe-eval'"),
                         ["'unsafe-eval'"])
        # script-src present and tight wins over a loose default-src.
        self.assertEqual(
            scan.csp_relaxations("default-src *; script-src 'self'"), [])

    def test_wildcard_and_scheme_only_sources_are_named(self):
        self.assertEqual(scan.csp_relaxations("script-src *"), ["wildcard source"])
        self.assertEqual(scan.csp_relaxations("script-src https:"),
                         ["scheme-only source"])
        self.assertEqual(scan.csp_relaxations("script-src 'self' data:"),
                         ["scheme-only source"])

    def test_a_policy_without_any_script_directive_is_the_strongest_case(self):
        self.assertEqual(scan.csp_relaxations("img-src 'self'; report-uri /csp"),
                         ["no script-src or default-src directive"])

    def test_a_specific_host_allowlist_is_not_flagged(self):
        # Measured on PracticeA `low`: the policy names concrete third-party hosts
        # (pastebin, hastebin, a CDN). Calling every third-party origin a
        # weakness would flag every site that uses a CDN, so the parser stays
        # out of that judgement; it is recorded as a known gap instead.
        self.assertEqual(scan.csp_relaxations(
            "script-src 'self' https://pastebin.com hastebin.com "
            "code.jquery.com https://ssl.google-analytics.com"), [])


class CspBridgeTests(ProjectCase):
    """A permissive CSP is a header question, and headers are not findings.

    `_bridge_cors_and_hygiene` reads the single `live_host` row (the crawl
    root), so a policy that only deeper routes emit was unreachable. These pin
    what the capture may and may not produce.
    """

    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(self.project.db_path, "example.test",
                                      "example.test", self.scan_id,
                                      is_root=True)

    def add(self, path, csp=None, header_name="content-security-policy"):
        eid = db.add_endpoint(self.project.db_path, self.host_id, path,
                              self.scan_id, source="crawler",
                              url=f"http://example.test{path}")
        db.add_finding(self.project.db_path, self.scan_id, self.host_id, eid,
                       "INFO", "endpoint", f"example.test{path}", "{}", None)
        db.queue_endpoint_capture(self.project.db_path, eid, self.scan_id,
                                  "example.test", path,
                                  f"http://example.test{path}")
        headers = {}
        if csp is not None:
            headers[header_name] = csp
        db.finish_endpoint_capture(
            self.project.db_path, eid, "captured", "same",
            anon={"status": 200, "headers": headers})
        return eid

    def bridge(self):
        scan._bridge_security_headers(self.project, self.scan_id, pe)
        out = []
        for row in db.list_endpoint_inventory(self.project.db_path,
                                              self.scan_id):
            for match in row.get("matches") or ():
                out.append((row.get("path"), match.get("playbook_id")))
        return out

    def test_a_permissive_policy_is_suggested(self):
        self.add("/app/", "script-src 'self' 'unsafe-inline'")
        self.assertEqual(self.bridge(),
                         [("/app/", "csp-permissive-script-policy")])

    def test_a_tight_policy_is_silent(self):
        self.add("/app/", "script-src 'self'; object-src 'none'")
        self.assertEqual(self.bridge(), [])

    def test_no_csp_header_is_silent(self):
        # A missing header is a different finding; this rule must not claim it.
        self.add("/app/")
        self.assertEqual(self.bridge(), [])

    def test_report_only_is_not_this_class(self):
        # Report-Only is a monitoring mode, not an enforcing policy, and it has
        # its own playbook. Matching the enforcing name only keeps the two
        # apart instead of double-counting one header as two weaknesses.
        self.add("/app/", "script-src 'self' 'unsafe-inline'",
                 header_name="content-security-policy-report-only")
        self.assertEqual(self.bridge(), [])

    def test_the_header_name_is_matched_case_insensitively(self):
        self.add("/app/", "script-src 'self' 'unsafe-eval'",
                 header_name="Content-Security-Policy")
        self.assertEqual(self.bridge(),
                         [("/app/", "csp-permissive-script-policy")])

    def test_one_suggestion_per_host_not_per_route(self):
        for path in ("/a", "/b", "/c"):
            self.add(path, "script-src 'self' 'unsafe-inline'")
        self.assertEqual(self.bridge(),
                         [("/a", "csp-permissive-script-policy")])

    def test_a_tight_route_does_not_shadow_a_permissive_one(self):
        # Ordering is by path, so a tight `/a` must not stop `/b` being seen.
        self.add("/a", "script-src 'self'")
        self.add("/b", "script-src 'self' 'unsafe-inline'")
        self.assertEqual(self.bridge(),
                         [("/b", "csp-permissive-script-policy")])

    def test_the_finding_carries_the_policy_text(self):
        self.add("/app/", "script-src 'self' 'unsafe-inline'")
        self.bridge()
        conn = db.get_conn(self.project.db_path)
        try:
            raw = conn.execute(
                "select raw_json from findings where kind='discovered_header'"
            ).fetchone()[0]
        finally:
            conn.close()
        payload = json.loads(raw)
        self.assertEqual(payload["csp_policy"],
                         "script-src 'self' 'unsafe-inline'")
        self.assertEqual(payload["csp_relaxations"], ["'unsafe-inline'"])
        self.assertEqual(payload["header"], "content-security-policy")


class InlineScriptParamTests(unittest.TestCase):
    """A client-rendered link names a parameter no form or href exposes."""

    def test_category_from_a_client_side_link_map(self):
        body = '''<html><body><form action="/catalog"><input name="searchTerm"></form>
<script>
const categories = {"All":"/catalog","Books":"/catalog?category=Books&searchTerm=test"};
</script></body></html>'''
        names = inputs.inline_query_params(body)
        self.assertIn("category", names)
        self.assertIn("searchTerm", names)

    def test_tokens_and_templates_are_not_harvested(self):
        body = ('<html><script>var a="?csrf=1"; var b="/x?{{id}}=2"; '
                'var c="/ok?page=3";</script></html>')
        names = inputs.inline_query_params(body)
        self.assertIn("page", names)
        self.assertNotIn("csrf", names)

    def test_no_script_block_means_no_names(self):
        self.assertEqual(inputs.inline_query_params("<html><body>x</body></html>"), [])


if __name__ == "__main__":
    unittest.main()



class SecondOrderBridgeTests(ProjectCase):
    """A1 stage 4: a storage field is a SUGGESTION, and only with a session."""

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

    def login(self):
        from app import sessions
        sessions.save_session(self.project, "login", "authenticated",
                              "example.test", "sid=abc")

    def bridge(self):
        return scan._second_order_suggestions(
            self.project,
            db.list_endpoint_inventory(self.project.db_path, self.scan_id),
            self.scan_id, pe)

    def rows(self):
        out = []
        for row in db.list_endpoint_inventory(self.project.db_path,
                                              self.scan_id):
            for match in row.get("matches") or ():
                if match.get("playbook_id") == "second-order-injection-candidate":
                    out.append(match.get("result") or "")
        return out

    PROFILE = ("<form method='post' action='/profile'>"
               "<input name='bio'><input type='submit'></form>")

    def test_without_a_session_there_is_no_candidate(self):
        self.add("/profile", self.PROFILE)
        self.assertEqual(self.bridge(), 0)
        self.assertEqual(self.rows(), [])

    def test_a_storage_field_with_a_session_is_a_suggestion(self):
        self.login()
        self.add("/profile", self.PROFILE)
        self.assertEqual(self.bridge(), 1)
        text = self.rows()[0].lower()
        self.assertIn("storage field", text)
        self.assertIn("explicit approval", text)

    def test_a_search_field_is_not_storage(self):
        self.login()
        self.add("/search", "<form method='post' action='/search'>"
                            "<input name='q'></form>")
        self.assertEqual(self.bridge(), 0)

    def test_a_get_form_is_not_storage(self):
        self.login()
        self.add("/profile", "<form method='get' action='/profile'>"
                             "<input name='bio'></form>")
        self.assertEqual(self.bridge(), 0)

    def test_the_suggestion_is_never_a_claim(self):
        # Suggestion-only by construction: the draft has no Tier-B evidence, so
        # the matcher can never produce it on its own, and it cannot be
        # auto-run.
        pbs = {pb.id: pb for pb in pe.load_playbooks()}
        draft = pbs["second-order-injection-candidate"]
        self.assertFalse(draft.auto_try)
        self.assertTrue(draft.requires_second_confirmation)
        ev = pe._playbook_evidence(draft)
        self.assertEqual([t for t, (_w, c) in ev.items()
                          if c in pe.TIER_B_CLASSES], [])


class SecondOrderBridgeTests(ProjectCase):
    """A1 stage 4: a storage field is a SUGGESTION, and only with a session."""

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

    def login(self):
        from app import sessions
        sessions.save_session(self.project, "login", "authenticated",
                              "example.test", "sid=abc")

    def bridge(self):
        return scan._second_order_suggestions(
            self.project,
            db.list_endpoint_inventory(self.project.db_path, self.scan_id),
            self.scan_id, pe)

    def rows(self):
        out = []
        for row in db.list_endpoint_inventory(self.project.db_path,
                                              self.scan_id):
            for match in row.get("matches") or ():
                if match.get("playbook_id") == "second-order-injection-candidate":
                    out.append(match.get("result") or "")
        return out

    PROFILE = ("<form method='post' action='/profile'>"
               "<input name='bio'><input type='submit'></form>")

    def test_without_a_session_there_is_no_candidate(self):
        self.add("/profile", self.PROFILE)
        self.assertEqual(self.bridge(), 0)
        self.assertEqual(self.rows(), [])

    def test_a_storage_field_with_a_session_is_a_suggestion(self):
        self.login()
        self.add("/profile", self.PROFILE)
        self.assertEqual(self.bridge(), 1)
        text = self.rows()[0].lower()
        self.assertIn("storage field", text)
        self.assertIn("explicit approval", text)

    def test_a_search_field_is_not_storage(self):
        self.login()
        self.add("/search", "<form method='post' action='/search'>"
                            "<input name='q'></form>")
        self.assertEqual(self.bridge(), 0)

    def test_a_get_form_is_not_storage(self):
        self.login()
        self.add("/profile", "<form method='get' action='/profile'>"
                             "<input name='bio'></form>")
        self.assertEqual(self.bridge(), 0)

    def test_the_suggestion_is_never_a_claim(self):
        # Suggestion-only by construction: the draft has no Tier-B evidence, so
        # the matcher can never produce it on its own, and it cannot be
        # auto-run.
        pbs = {pb.id: pb for pb in pe.load_playbooks()}
        draft = pbs["second-order-injection-candidate"]
        self.assertFalse(draft.auto_try)
        self.assertTrue(draft.requires_second_confirmation)
        ev = pe._playbook_evidence(draft)
        self.assertEqual([t for t, (_w, c) in ev.items()
                          if c in pe.TIER_B_CLASSES], [])

    def test_auth_and_validation_forms_are_not_storage_candidates(self):
        self.login()
        self.add("/auth-bypass",
                 "<form method='post' action='/auth/verify-account'>"
                 "<input name='secQuestion0'></form>")
        self.add("/BypassRestrictions",
                 "<form method='post' action='/BypassRestrictions/frontendValidation'>"
                 "<input name='field1'></form>")
        self.assertEqual(self.bridge(), 0)
        self.assertEqual(self.rows(), [])

    def test_only_content_fields_are_second_order_candidates(self):
        self.login()
        self.add("/lesson",
                 "<form method='post' action='/submit'>"
                 "<input name='flag'><input name='successMessage'>"
                 "<input name='number'><input name='reviewText'>"
                 "<input name='secretText'><input name='message'></form>")
        self.assertEqual(self.bridge(), 2)
        text = " ".join(self.rows())
        self.assertIn("reviewText", text)
        self.assertIn("message", text)
        self.assertNotIn("flag", text)
        self.assertNotIn("number", text)


class EntityDecodeTests(ProjectCase):
    """G-14: an href's `&amp;` must not become part of a parameter name."""

    def test_a_single_escaped_ampersand_is_one_decode(self):
        self.assertEqual(inputs.query_params(
            "http://t/ReadNews.aspx?id=0&amp;NewsAd=javascript:alert(1)"),
            ["id", "NewsAd"])

    def test_a_double_escaped_ampersand_leaves_no_remnant(self):
        # `&amp;amp;` survives one html.unescape as `&amp;`, and the leftover
        # prefix is what used to produce the duplicate suggestion.
        self.assertEqual(inputs.query_params(
            "http://t/x?id=0&amp;amp;NewsAd=y"), ["id", "NewsAd"])

    def test_the_numeric_form_is_handled_too(self):
        self.assertEqual(inputs.query_params("http://t/x?id=0&#38;n=y"), ["id", "n"])

    def test_a_normal_query_is_untouched(self):
        self.assertEqual(inputs.query_params("http://t/x?a=1&b=2"), ["a", "b"])
