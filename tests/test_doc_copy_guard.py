"""Documentation-copy guard: the artifact vs a quotation of it (2026-10-28).

Three independent reviews measured the same root cause from three angles:
a doc page rendered as text/plain or application/json (not HTML) sailed past
the content-type guard; a real artifact on a documentation-looking route was
suppressed with it; and an HTML-native format quoted inside a <pre> block was
admitted because the content-type guard cannot see an HTML product.

These tests pin each discriminator on its own, with the captured facts the
crawler stores (content type, route, body_stats, json_keys, quoted_formats),
so the guard can be changed without silently re-opening a measured hole.
"""

import json
import unittest

from app import inputs, playbook_engine as pe
from app.crawl_modes import _json_keys, body_stats

PASSWD_REAL = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)
PASSWD_FRAGMENT = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)
SPEC_YAML = """openapi: 3.0.3
info:
  title: Orders API
  version: 2.1.0
paths:
  /orders:
    get:
      summary: list orders
  /orders/{id}:
    get:
      summary: read one order
"""
YAML_PASTE = """openapi: 3.0.3
info:
  title: Example
  version: 1.0.0
paths:
  /items: {}
"""
GIT_CONFIG_REAL = """[core]
\trepositoryformatversion = 0
\tfilemode = true
[remote "origin"]
\turl = https://git.example/lab.git
"""
GIT_CONFIG_PROSE = (
    "The repository config begins with a [core] section holding bare = false "
    "and repositoryformatversion = 0, then a [remote \"origin\"] section.\n"
)
RESET_FORM = """<!doctype html><html><body><h1>Reset your password</h1>
<form method="post" action="/docs/password-reset">
<input name="email" type="email"><button>Send reset link</button></form>
</body></html>"""
RESET_GUIDE = """<!doctype html><html><body><h1>The reset form</h1>
<p>The sample is escaped so it is not a live form:</p>
<pre>&lt;form&gt;&lt;input name="email" type="email"&gt;&lt;/form&gt;</pre>
</body></html>"""


def _finding(path, content_type, body, *, with_stats=True):
    """A finding shaped exactly like the crawler's endpoint evidence."""
    if isinstance(body, str):
        body = body.encode("utf-8")
    url = f"http://127.0.0.1{path}"
    entry = {
        "status": 200,
        "final_url": url,
        "content_type": content_type,
        "length": len(body),
        "headers": {"content-type": content_type},
        "formats": pe.detect_body_formats(body),
        "quoted_formats": pe.detect_quoted_formats(body),
        "json_keys": _json_keys(body, content_type),
        "forms": inputs.parse_forms(body, url),
        "params": [],
    }
    if with_stats:
        entry["body_stats"] = body_stats(body)
    return {"id": 1, "hostname": "127.0.0.1", "kind": "endpoint",
            "value": f"127.0.0.1{path}", "endpoint_path": path,
            "category": "INFO",
            "raw_json": json.dumps({"response": {"anon": entry}})}


def _fired(finding):
    return [s for s in pe.match_all(list(pe.load_playbooks()), [finding])]


class PasswdOnDocRoute(unittest.TestCase):
    """A real passwd file on a CVE-named doc route is not a copy."""

    def test_real_file_fires_on_doc_route(self):
        fired = _fired(_finding("/docs/cve-2021-41773/apache",
                                "text/plain; charset=utf-8", PASSWD_REAL))
        # Before the fix this route produced ZERO suggestions: the route guard
        # suppressed passwd-file, and the only remaining tokens were Tier A.
        self.assertTrue(fired, "real passwd on a doc route produced no suggestion")
        self.assertIn("cve-2021-41773-apache-http-server-2-4-49-path-traversal",
                      {s.playbook_id for s in fired})

    def test_quoted_fragment_stays_suppressed(self):
        fired = _fired(_finding("/docs/passwd-reference",
                                "text/plain; charset=utf-8", PASSWD_FRAGMENT))
        self.assertEqual(fired, [])

    def test_neutral_route_fragment_still_fires(self):
        # The doc-route minimum must not become a universal one: a two-line
        # passwd served at a neutral route is still the artifact.
        fired = _fired(_finding("/etc/passwd", "text/plain", PASSWD_FRAGMENT))
        self.assertTrue(fired)

    def test_missing_stats_keeps_the_old_suppression(self):
        # Stored captures made before body_stats existed have no layout
        # observation; the guard must not start allowing what it refused.
        fired = _fired(_finding("/docs/cve-2021-41773/apache",
                                "text/plain; charset=utf-8", PASSWD_REAL,
                                with_stats=False))
        self.assertEqual(fired, [])


class OpenApiDocumentVsPaste(unittest.TestCase):
    def test_yaml_document_fires(self):
        fired = _fired(_finding("/openapi.yaml", "text/yaml; charset=utf-8",
                                SPEC_YAML))
        self.assertIn("opencode2-api-doc-exposure",
                      {s.playbook_id for s in fired})

    def test_text_plain_paste_on_neutral_route_is_suppressed(self):
        # Measured false positive: /p/7 at 0.350 from the YAML marker alone.
        self.assertEqual(_fired(_finding("/p/7", "text/plain", YAML_PASTE)), [])

    def test_text_plain_is_allowed_when_the_route_names_the_artifact(self):
        self.assertTrue(_fired(_finding("/openapi.yaml", "text/plain",
                                        YAML_PASTE)))

    def test_json_root_with_a_non_spec_key_is_a_sample(self):
        body = json.dumps({"note": "example API description",
                           "openapi": "3.0.0",
                           "paths": {"/items": {"get": {}}},
                           "info": {"title": "Example", "version": "1"}})
        self.assertEqual(_fired(_finding("/page/17", "application/json", body)), [])

    def test_conforming_json_document_fires(self):
        body = json.dumps({"openapi": "3.0.1",
                           "info": {"title": "Payments API", "version": "2.4.0"},
                           "paths": {"/v1/charges": {"get": {}},
                                     "/v1/refunds": {"post": {}}}})
        fired = _fired(_finding("/v3/api-docs", "application/json", body))
        self.assertIn("opencode2-api-doc-exposure",
                      {s.playbook_id for s in fired})


class GitConfigGrammar(unittest.TestCase):
    def test_prose_mention_is_not_the_document(self):
        # Measured false positive: /page/15 at 0.4675, text/plain.
        self.assertEqual(_fired(_finding("/page/15", "text/plain",
                                         GIT_CONFIG_PROSE)), [])

    def test_real_config_still_fires(self):
        fired = _fired(_finding("/.git/config", "text/plain", GIT_CONFIG_REAL))
        self.assertIn("exposed-git-config", {s.playbook_id for s in fired})


class HtmlQuotedSample(unittest.TestCase):
    def test_tomcat_decoy_quoting_the_page_is_suppressed(self):
        fired = _fired(_finding(
            "/guide/tomcat", "text/html; charset=utf-8",
            "<html><body><p>reference</p><pre>Tomcat Web Application Manager"
            " Applications</pre></body></html>"))
        self.assertEqual(fired, [])

    def test_real_manager_page_fires(self):
        fired = _fired(_finding(
            "/manager/html", "text/html; charset=utf-8",
            "<!doctype html><html><head><title>Tomcat Web Application Manager"
            "</title></head><body><h1>Tomcat Web Application Manager</h1>"
            "<table><tr><td>Applications</td></tr></table></body></html>"))
        ids = {s.playbook_id for s in fired}
        self.assertIn("tomcat-manager-reachable", ids)

    def test_a_page_that_only_links_the_manager_does_not_fire(self):
        fired = _fired(_finding(
            "/", "text/html; charset=utf-8",
            "<html><body><a href=\"/manager/html\">tomcat manager</a>"
            "<a href=\"/manager/status\">Tomcat Manager Status</a></body></html>"))
        self.assertEqual(fired, [])


class ResetFormOnDocRoute(unittest.TestCase):
    def test_real_form_fires(self):
        fired = _fired(_finding("/docs/password-reset",
                                "text/html; charset=utf-8", RESET_FORM))
        self.assertIn("password-reset-user-enumeration",
                      {s.playbook_id for s in fired})

    def test_guide_page_with_escaped_sample_stays_suppressed(self):
        self.assertEqual(_fired(_finding("/docs/reset-form-guide",
                                         "text/html; charset=utf-8",
                                         RESET_GUIDE)), [])


class StructuralPosition(unittest.TestCase):
    """Task 3 of the 2026-10-28 session: position, not just presence."""

    def test_route_segment_spelling_a_header_is_not_header_evidence(self):
        evidence = pe._finding_evidence(_finding(
            "/guide/broad-allow-header-methods", "text/html; charset=utf-8",
            "<html><body>reference</body></html>"))
        self.assertNotIn("hdr:allow", evidence)

    def test_a_captured_allow_header_is_still_evidence(self):
        finding = _finding("/api/orders", "text/html; charset=utf-8",
                           "<html><body>ok</body></html>")
        raw = json.loads(finding["raw_json"])
        raw["response"]["anon"]["headers"] = {"allow": "GET, OPTIONS"}
        finding["raw_json"] = json.dumps(raw)
        self.assertIn("hdr:allow", pe._finding_evidence(finding))

    def test_prose_listing_of_autoindex_markers_is_a_quotation(self):
        body = ("<html><head><title>directory listing reference</title></head>"
                "<body><p>Fields to look for: index of /, parent directory.</p>"
                "<pre>&lt;title&gt;Index of /&lt;/title&gt;</pre></body></html>")
        self.assertIn("autoindex", pe.detect_quoted_formats(body))

    def test_a_debug_page_that_prints_its_marker_in_a_paragraph_is_not_a_quotation(self):
        # Regression for the measured 2026-10-28 loss: masking <p> for EVERY
        # format cost r3-django/r3-rails/r3-werkzeug/r3-aspnet (four EXACT and
        # four RENAMED detections). Paragraph masking now applies to HTML-native
        # formats only (autoindex), so a served debug page keeps its marker.
        body = ("<html><body><h1>DisallowedHost at /</h1>"
                "<p>You're seeing this error because you have DEBUG = True "
                "in your Django settings file.</p>"
                "<div>Request Method: GET</div></body></html>")
        self.assertNotIn("stack-trace", pe.detect_quoted_formats(body))

    def test_a_documentation_route_treats_a_paragraph_mention_as_commentary(self):
        # The other half of the measured rule: on a /docs/… route a paragraph
        # that lists the marker IS commentary (that shape was 19 decoy classes
        # at 0.35-0.468 when prose was ignored everywhere).
        body = ("<html><body><h1>stack trace reference</h1>"
                "<p>Look for the line traceback (most recent call last) at the "
                "top of the page.</p></body></html>")
        self.assertIn("stack-trace",
                      pe.detect_quoted_formats(body, "/docs/errors"))
        self.assertNotIn("stack-trace",
                         pe.detect_quoted_formats(body, "/admin/errors"))

    def test_a_real_listing_keeps_its_markers(self):
        body = ("<html><head><title>Index of /uploads</title></head><body>"
                "<h1>Index of /uploads</h1><table><tr><td>"
                "<a href=\"../\">Parent Directory</a></td></tr></table>"
                "</body></html>")
        self.assertNotIn("autoindex", pe.detect_quoted_formats(body))


class ThresholdVariants(unittest.TestCase):
    """The thresholds re-tested on a differently shaped fixture (task 2)."""

    def test_passwd_at_exactly_three_records_fires_on_a_doc_route(self):
        body = "\n".join([
            "root:x:0:0:root:/root:/bin/bash",
            "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
            "app:x:1001:1001:Service Account:/opt/app:/bin/false",
        ]) + "\n"
        self.assertTrue(_fired(_finding("/docs/advisory/apache-2-4-49",
                                        "text/plain", body)))

    def test_single_section_git_config_fires(self):
        # One section only: the grammar rule accepts >=1 line-start section,
        # so this shape must still fire. (The marker itself requires the
        # repositoryformatversion line, which is why it is present.)
        body = "[core]\n\tbare = false\n\trepositoryformatversion = 0\n"
        self.assertIn("exposed-git-config",
                      {s.playbook_id for s in _fired(
                          _finding("/internal/config", "text/plain", body))})

    def test_reset_form_in_a_table_fires(self):
        body = ("<!doctype html><html><body><table><tr><td>"
                "<form method=\"post\" action=\"/docs/account/reset\">"
                "<input name=\"username\"><input name=\"new_password\" "
                "type=\"password\"><button>Continue</button></form>"
                "</td></tr></table></body></html>")
        self.assertIn("password-reset-user-enumeration",
                      {s.playbook_id for s in _fired(
                          _finding("/docs/account/reset",
                                   "text/html; charset=utf-8", body))})

    def test_spec_with_octet_stream_media_needs_its_route_name(self):
        spec = ("swagger: \"2.0\"\ninfo:\n    title: Billing\npaths:\n"
                "    /invoices:\n        get:\n            summary: list\n"
                "    /customers:\n        get:\n            summary: list\n")
        self.assertTrue(_fired(_finding("/shared/spec.yml",
                                        "application/octet-stream", spec)))
        self.assertEqual(_fired(_finding("/shared/notes.txt",
                                         "application/octet-stream", spec)), [])


class HeadingOnADocRoute(unittest.TestCase):
    """The last two decoy classes were a heading naming the product."""

    def test_a_guide_heading_does_not_serve_a_format(self):
        body = ("<html><head><title>Kafdrop UI - deployment reference</title>"
                "</head><body><h1>Kafdrop UI reference</h1>"
                "<table><tr><td>topic</td></tr></table></body></html>")
        self.assertIn("kafdrop-ui",
                      pe.detect_quoted_formats(body, "/guide/kafdrop-ui"))

    def test_the_same_heading_on_a_real_console_route_is_evidence(self):
        body = ("<html><head><title>Kafdrop UI</title></head><body>"
                "<h1>Kafdrop UI</h1><table><tr><td>topic</td></tr></table>"
                "</body></html>")
        self.assertNotIn("kafdrop-ui",
                         pe.detect_quoted_formats(body, "/console"))

    def test_a_marker_outside_the_heading_still_serves_the_format(self):
        # The product's own page carries the word in its rendered body, not
        # only in <title>/<h1>; masking a heading must not hide that.
        body = ("<html><head><title>Kafdrop UI</title></head><body>"
                "<h1>Kafdrop UI</h1><p>Choose a topic.</p>"
                "<div id=\"app\">kafdrop</div></body></html>")
        self.assertNotIn("kafdrop-ui",
                         pe.detect_quoted_formats(body, "/guide/kafdrop-ui"))


if __name__ == "__main__":
    unittest.main()
