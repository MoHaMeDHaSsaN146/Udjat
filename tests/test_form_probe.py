"""form_probe: only GET forms, only real parameters, and a marker that must survive raw."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import db as appdb
from app.collectors import form_probe as m
from app.web import Project

PAGE = '''<html><body>
<form id="frmSearch" method="get" action="/search.jsp">
  <input type="text" name="query" size="50">
  <input type="submit" name="btnSearch" value="Go">
</form>
<form method="post" action="/doLogin">
  <input name="uid"><input name="passw" type="password">
</form>
</body></html>'''


class FormProbeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()); (self.tmp / "p").mkdir()
        self.db_path = self.tmp / "p" / "project.db"
        appdb.init_project_db(self.db_path)
        self.project = Project(name="p", root_target="t.test", project_dir=self.db_path.parent,
                               db_path=self.db_path, scope_path=self.db_path.parent / ".scope")

    def test_both_methods_are_inventoried_and_only_get_carries_params(self):
        # 2026-11-02: POST actions are recorded too, because keeping GET only
        # hid every POST route from the endpoint table (/bank/showTransactions
        # never appeared for demo.example.test). The GET form is the one that
        # carries probe-able parameters.
        forms = m._forms(PAGE, "https://t.test/")
        self.assertEqual(len(forms), 2)
        get_form = next(f for f in forms if f["action"].endswith("/search.jsp"))
        self.assertEqual([p["name"] for p in get_form["params"]], ["query"])
        post_form = next(f for f in forms if f["action"].endswith("/doLogin"))
        self.assertEqual(post_form.get("method"), "post")

    def test_raw_reflection_is_reported_and_post_form_ignored(self):
        def fake(url, *a, **k):
            if "query=" in url:
                return "<html>results: <b>udjat7391</b></html>"
            return PAGE
        with mock.patch.object(m, "_get_any", side_effect=fake):
            found = m.run(self.project, self.tmp)
        by_kind = {}
        for f in found:
            by_kind.setdefault(f.kind, []).append(f)
        self.assertIn("form_endpoint", by_kind)
        self.assertTrue(any("/search.jsp?query" in f.value
                            for f in by_kind["form_endpoint"]))
        self.assertIn("reflected_input_raw", by_kind)
        self.assertTrue(any(f.value == "query @ /search.jsp"
                            for f in by_kind["reflected_input_raw"]))
        # A POST action is inventoried, never submitted: it must produce no
        # reflection evidence at all.
        self.assertFalse(any("uid" in f.value or "passw" in f.value
                             for f in by_kind.get("reflected_input_raw", [])))

    def test_escaped_reflection_is_not_called_raw(self):
        def fake(url, *a, **k):
            if "query=" in url:
                return "<html>results: &lt;b&gt;udjat7391&lt;/b&gt;</html>"
            return PAGE
        with mock.patch.object(m, "_get_any", side_effect=fake):
            found = m.run(self.project, self.tmp)
        kinds = {f.kind for f in found}
        self.assertIn("reflected_input_escaped", kinds)
        self.assertNotIn("reflected_input_raw", kinds)


    def test_out_of_scope_request_is_counted_not_answered(self):
        # P9: _get used to call urllib.request.urlopen directly, so a form
        # action pointing at another host was fetched with no scope, budget or
        # audit check. A refusal is counted now and must never be mistaken for
        # an empty answer.
        stats: dict = {}
        with mock.patch.object(m, "_get",
                               side_effect=PermissionError("out of scope")):
            self.assertIsNone(m._get_any("https://elsewhere.test/x", stats=stats))
        self.assertEqual(stats.get("scope_refused"), 1)

    def test_get_uses_the_scoped_transport(self):
        import inspect

        source = inspect.getsource(m._get)
        self.assertIn("app.scope", source)
        self.assertNotIn("urllib.request.urlopen(", source)


if __name__ == "__main__":
    unittest.main()
