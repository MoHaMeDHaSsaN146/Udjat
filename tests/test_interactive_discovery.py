"""Regression controls for the opt-in one-shot interactive form stage.

No browser is launched here. The tests pin the fail-closed eligibility rules,
the single-POST guard, value-free tracing, the DB funnel and the registration
boundary.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from app import db
from app.browser.config import Config, Pacing, Runs, Timeouts
from app.browser.recorder import EndpointObservation
from app.collectors import interactive_discovery as discovery
from app.models import Project
from app.scan import COLLECTORS, DEFAULT_ORDER, OPT_IN_DEPS, plan_tiers

ORIGIN = "http://app.test:8080"
PAGE = "http://app.test:8080/lesson"


def _field(index, name, kind="text", tag="input", visible=True):
    return {"index": index, "name": name, "type": kind, "tag": tag,
            "visible": visible, "disabled": False}


def _form(*, action="/save", method="post", fields=None, submit=True,
          progress_markers=None):
    fields = fields or [_field(0, "note")]
    rows = list(fields)
    if submit:
        rows.append(_field(len(rows), "submit", "submit"))
    form = {
        "index": 0, "id": "form-1", "name": "form", "action": action,
        "method": method, "visible": True, "fields": rows,
        "submit": rows[-1] if submit else None,
        "submit_count": 1 if submit else 0,
    }
    if progress_markers is not None:
        form["progress_markers"] = progress_markers
    return form


class EligibilityTests(unittest.TestCase):
    def test_simple_post_form_is_eligible(self):
        ok, reason = discovery._form_decision(_form(), PAGE, ORIGIN)
        self.assertTrue(ok, reason)

    def test_simple_get_form_is_eligible(self):
        form = _form(method="get", action="/search", fields=[
            _field(0, "field1"), _field(1, "QTY1", "number")])
        ok, reason = discovery._form_decision(form, PAGE, ORIGIN)
        self.assertTrue(ok, reason)

    def test_password_field_is_rejected(self):
        for kind, name in (("password", "password"), ("email", "email"),
                           ("file", "upload")):
            ok, reason = discovery._form_decision(
                _form(fields=[_field(0, name, kind)]), PAGE, ORIGIN)
            self.assertFalse(ok)
            self.assertTrue(reason)

    def test_auth_progress_and_destructive_fields_are_rejected(self):
        for name in ("username", "login", "successMessage", "confirmFlagVal",
                     "secretText", "signature"):
            ok, _ = discovery._form_decision(
                _form(fields=[_field(0, name)]), PAGE, ORIGIN)
            self.assertFalse(ok, name)

    def test_destructive_action_is_rejected(self):
        for action in ("/delete", "/logout", "/upload", "/register"):
            ok, _ = discovery._form_decision(
                _form(action=action), PAGE, ORIGIN)
            self.assertFalse(ok, action)

    def test_cross_origin_and_multiple_submit_forms_are_rejected(self):
        ok, _ = discovery._form_decision(
            _form(action="http://other.test/save"), PAGE, ORIGIN)
        self.assertFalse(ok)
        form = _form()
        form["submit_count"] = 2
        ok, _ = discovery._form_decision(form, PAGE, ORIGIN)
        self.assertFalse(ok)

    def test_select_and_checkbox_forms_are_rejected(self):
        ok, _ = discovery._form_decision(
            _form(fields=[_field(0, "choice", "", "select")]), PAGE, ORIGIN)
        self.assertFalse(ok)
        ok, _ = discovery._form_decision(
            _form(fields=[_field(0, "agree", "checkbox")]), PAGE, ORIGIN)
        self.assertFalse(ok)

    def test_placeholder_shape_follows_the_control_type(self):
        self.assertEqual(discovery._value_for(_field(0, "qty", "number")), "1")
        self.assertTrue(discovery._value_for(_field(0, "site", "url"))
                        .startswith("http://example.invalid/"))
        self.assertEqual(discovery._value_for(_field(0, "phone", "tel")),
                         "1000000000")
        self.assertEqual(discovery._value_for(_field(0, "note")),
                         discovery.PLACEHOLDER)

    def test_submit_control_is_never_filled(self):
        form = _form(fields=[_field(0, "note"), _field(1, "SUBMIT", "submit")])
        self.assertEqual(
            [row["name"] for row in discovery._fillable_fields(form)],
            ["note"])

    def test_only_one_eligible_form_is_chosen(self):
        one = _form(action="/one")
        two = _form(action="/two")
        chosen, skipped = discovery._select_one([one, two], PAGE, ORIGIN)
        self.assertIs(chosen, one)
        self.assertEqual(skipped[-1]["reason"], "one-form cap reached")

    def test_safe_url_removes_query_values(self):
        self.assertEqual(
            discovery._safe_url("http://app.test/search?q=private&x=1#frag"),
            "http://app.test/search?q=&x=")

    def test_progress_context_requires_manual_review(self):
        # This is the regression that failed before the nearby-context gate:
        # the old code ignored the marker and called the form eligible.
        for marker in ("assignment", "feedback", "result", "progress",
                       "status", "live-region"):
            ok, reason = discovery._form_decision(
                _form(progress_markers=[marker]), PAGE, ORIGIN)
            self.assertFalse(ok, marker)
            self.assertTrue(reason.startswith(discovery.MANUAL_REVIEW_PREFIX),
                            reason)
            self.assertIn(marker, reason)

    def test_unknown_progress_marker_fails_closed_without_echo(self):
        sentinel = "target-specific-sentinel-42"
        ok, reason = discovery._form_decision(
            _form(progress_markers=[sentinel]), PAGE, ORIGIN)
        self.assertFalse(ok)
        self.assertIn("unclassified", reason)
        self.assertNotIn(sentinel, reason)

    def test_progress_context_is_a_manual_review_skip_not_an_eligible_form(self):
        flagged = _form(action="/flagged", progress_markers=["assignment"])
        clean = _form(action="/clean")
        chosen, skipped = discovery._select_one(
            [flagged, clean], PAGE, ORIGIN)
        self.assertIs(chosen, clean)
        self.assertEqual(skipped[0]["classification"], "needs_manual_review")
        self.assertIn("assignment", skipped[0]["reason"])


class TraceTests(unittest.TestCase):
    class Page:
        def __init__(self):
            self.handlers = {}

        def on(self, name, handler):
            self.handlers[name] = handler

    class Request:
        def __init__(self, method, url, kind):
            self.method = method
            self.url = url
            self.resource_type = kind

    class Response:
        def __init__(self, url, status):
            self.url = url
            self.status = status

    def test_only_after_submit_requests_are_reported(self):
        trace = discovery.SubmissionTrace(ORIGIN)
        page = self.Page()
        trace.attach(page)
        page.handlers["request"](self.Request(
            "GET", ORIGIN + "/lesson?token=secret", "document"))
        trace.arm()
        page.handlers["request"](self.Request(
            "POST", ORIGIN + "/save?token=secret", "document"))
        page.handlers["response"](self.Response(
            ORIGIN + "/save?token=secret", 200))
        after = trace.after_submit()
        self.assertEqual(len(after), 1)
        self.assertEqual(after[0]["method"], "POST")
        self.assertEqual(after[0]["url"], ORIGIN + "/save?token=")
        self.assertEqual(after[0]["status"], 200)
        self.assertNotIn("secret", json.dumps(trace.summary()))


class GuardTests(unittest.TestCase):
    class Route:
        def __init__(self):
            self.aborted = 0
            self.continued = 0

        def abort(self):
            self.aborted += 1

        def continue_(self):
            self.continued += 1

    class Request:
        def __init__(self, method, url):
            self.method = method
            self.url = url
            self.resource_type = "document"

    def _guard(self):
        config = Config(
            path=Path("test"), allowlist=("app.test",),
            methods=("GET", "HEAD", "POST"),
            pacing=Pacing(delay_ms=0, max_rps=20.0, max_pages=1),
            timeouts=Timeouts(navigation_ms=1000, settle_ms=0),
            runs=Runs(confirmations=1, parallel_pages=1),
        )
        return discovery.OneShotSubmitGuard(config)

    def test_exactly_one_post_to_the_selected_action(self):
        guard = self._guard()
        guard.arm(ORIGIN + "/save")
        first, second, off = self.Route(), self.Route(), self.Route()
        guard.route(first, self.Request("POST", ORIGIN + "/save"))
        guard.route(second, self.Request("POST", ORIGIN + "/save"))
        guard.route(off, self.Request("POST", ORIGIN + "/other"))
        self.assertEqual(first.continued, 1)
        self.assertEqual(second.aborted, 1)
        self.assertEqual(off.aborted, 1)
        self.assertEqual(guard.allowed_posts, 1)
        self.assertEqual(len(guard.blocked), 2)

    def test_get_is_not_limited_by_the_post_guard(self):
        guard = self._guard()
        route = self.Route()
        guard.route(route, self.Request("GET", ORIGIN + "/lesson"))
        self.assertEqual(route.continued, 1)
        self.assertEqual(guard.allowed_posts, 0)


class PersistenceTests(unittest.TestCase):
    def _project(self, root: Path) -> Project:
        db_path = root / "project.db"
        db.init_project_db(db_path)
        return Project(
            name="interactive-test", root_target="app.test",
            project_dir=root, db_path=db_path, scope_path=root / ".scope",
        )

    def test_form_action_and_xhr_endpoint_are_persisted(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = self._project(Path(tmp))
            scan_id = db.create_scan(project.db_path)
            form = _form(action="/save")
            observation = EndpointObservation(
                method="POST", path="/save", url=ORIGIN + "/save",
                body=["note"])
            written, findings = discovery._persist(
                project, scan_id, "app.test", ORIGIN + "/save", form,
                [observation])
            self.assertEqual(written, 2)
            self.assertEqual(len(findings), 1)
            rows = db.list_endpoint_inventory(project.db_path, scan_id)
            self.assertTrue(any(row["source"] == "interactive_discovery"
                                for row in rows))
            raw = json.loads(findings[0].raw_json)
            self.assertEqual(raw["source"], "interactive_discovery")
            self.assertEqual(raw["form_action"], ORIGIN + "/save")


class RegistrationTests(unittest.TestCase):
    def test_stage_is_opt_in_only(self):
        self.assertIn("interactive_discovery", COLLECTORS)
        self.assertIn("interactive_discovery", OPT_IN_DEPS)
        self.assertNotIn("interactive_discovery", DEFAULT_ORDER)
        self.assertEqual(
            plan_tiers(["interactive_discovery"]), [["interactive_discovery"]])


if __name__ == "__main__":
    unittest.main()
