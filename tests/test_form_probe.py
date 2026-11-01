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

    def test_only_get_forms_and_real_inputs(self):
        forms = m._forms(PAGE, "https://t.test/")
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["action"], "https://t.test/search.jsp")
        self.assertEqual([p["name"] for p in forms[0]["params"]], ["query"])

    def test_raw_reflection_is_reported_and_post_form_ignored(self):
        def fake(url, *a, **k):
            if "query=" in url:
                return "<html>results: <b>udjat7391</b></html>"
            return PAGE
        with mock.patch.object(m, "_get_any", side_effect=fake):
            found = m.run(self.project, self.tmp)
        kinds = {f.kind: f for f in found}
        self.assertIn("form_endpoint", kinds)
        self.assertEqual(kinds["form_endpoint"].value, "/search.jsp?query")
        self.assertIn("reflected_input_raw", kinds)
        self.assertEqual(kinds["reflected_input_raw"].value, "query @ /search.jsp")
        self.assertNotIn("/doLogin", {f.endpoint_path for f in found})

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


if __name__ == "__main__":
    unittest.main()
