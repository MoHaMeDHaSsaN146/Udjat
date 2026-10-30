"""G-16: a robots.txt is a finding for what it DISALLOWS, not for existing.

Measured on testaspnet.vulnweb.com 2026-10-30: the file is 13 bytes
("User-agent: *") and `robots-sensitive-path-disclosure-scan` fired anyway,
twice, because the only structural token it could offer was the filename. The
draft's own steps say the confirmation is a sensitive path INSIDE the file.

The engine phase is offline by design (no bridge does network I/O), so the
content has to be recorded at capture time. It now is, and the matcher emits
`robots-sensitive:<path>` from it for a closed vocabulary of sensitive names.
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import playbook_engine as pe  # noqa: E402
from app.crawl_modes import robots_directives  # noqa: E402

ROBOTS = "robots-sensitive-path-disclosure-scan"


def finding(fid: int, directives, path="/robots.txt") -> dict:
    return {
        "id": fid, "hostname": "target.test", "kind": "endpoint",
        "value": "target.test" + path, "endpoint_path": path,
        "raw_json": json.dumps({"response": {"anon": {
            "status": 200, "content_type": "text/plain",
            "final_url": "http://target.test" + path,
            "headers": {}, "cookies": [], "forms": [],
            "robots": list(directives),
        }}}),
    }


class DirectiveParsingTests(unittest.TestCase):
    def test_disallow_and_allow_are_collected(self):
        body = b"User-agent: *\nDisallow: /admin\nAllow: /public\nDisallow: /backup\n"
        self.assertEqual(robots_directives(body, "http://t/robots.txt"),
                         ["/admin", "/public", "/backup"])

    def test_a_file_with_no_directives_yields_nothing(self):
        # The exact testaspnet case: 13 bytes, one User-agent line.
        self.assertEqual(robots_directives(b"User-agent: *", "http://t/robots.txt"), [])

    def test_comments_and_blank_lines_are_ignored(self):
        body = b"# a comment\n\nDisallow: /x\n"
        self.assertEqual(robots_directives(body, "http://t/robots.txt"), ["/x"])

    def test_a_non_robots_url_yields_nothing(self):
        self.assertEqual(robots_directives(b"Disallow: /admin", "http://t/other.txt"), [])

    def test_the_list_is_capped(self):
        body = "\n".join(f"Disallow: /p{i}" for i in range(50)).encode()
        self.assertEqual(len(robots_directives(body, "http://t/robots.txt")), 20)


class RobotsEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pbs = {pb.id: pb for pb in pe.load_playbooks()}

    def tokens(self, directives):
        return pe._response_tokens(finding(1, directives))

    def test_a_sensitive_path_emits_a_token(self):
        toks = self.tokens(["/admin"])
        self.assertIn("robots-sensitive:admin", toks)
        self.assertEqual(toks["robots-sensitive:admin"][1], "robots")

    def test_an_ordinary_path_emits_nothing(self):
        self.assertEqual([t for t in self.tokens(["/search", "/cart", "/print"])
                          if t.startswith("robots-sensitive:")], [])

    def test_no_directives_emit_nothing(self):
        self.assertEqual([t for t in self.tokens([])
                          if t.startswith("robots-sensitive:")], [])

    def suggested(self, directives):
        return {s.playbook_id for s in
                pe.match_all(list(self.pbs.values()), [finding(2, directives)])}

    def test_the_draft_fires_on_a_sensitive_disallow(self):
        self.assertIn(ROBOTS, self.suggested(["/admin"]))

    def test_the_draft_stays_quiet_on_an_empty_robots(self):
        self.assertNotIn(ROBOTS, self.suggested([]))

    def test_the_draft_stays_quiet_on_ordinary_paths(self):
        self.assertNotIn(ROBOTS, self.suggested(["/search", "/cart"]))


if __name__ == "__main__":
    unittest.main()


class CacheEvidenceTests(unittest.TestCase):
    """G-21: cache poisoning needs a shared cache, not a reachable page."""

    @classmethod
    def setUpClass(cls):
        cls.pbs = {pb.id: pb for pb in pe.load_playbooks()}

    def finding(self, fid, headers):
        f = finding(fid, [], path="/")
        data = json.loads(f["raw_json"])
        data["response"]["anon"]["headers"] = headers
        f["raw_json"] = json.dumps(data)
        return f

    def test_a_cache_hit_is_evidence(self):
        toks = pe._response_tokens(self.finding(1, {"x-cache": "HIT"}))
        self.assertIn("cache:hit", toks)
        self.assertEqual(toks["cache:hit"][1], "cache")

    def test_a_private_response_without_a_cache_is_not(self):
        # The exact testaspnet shape: Cache-Control: private, no CDN header.
        toks = pe._response_tokens(self.finding(2, {"cache-control": "private"}))
        self.assertNotIn("cache:hit", toks)

    def test_a_public_policy_alone_is_not_enough(self):
        # The draft says so explicitly: "Age or a public/s-maxage policy alone
        # is not sufficient".
        toks = pe._response_tokens(self.finding(
            3, {"cache-control": "public, max-age=60"}))
        self.assertNotIn("cache:hit", toks)

    def suggested(self, headers):
        return {s.playbook_id for s in
                pe.match_all(list(self.pbs.values()), [self.finding(4, headers)])}

    def test_the_draft_does_not_fire_without_a_hit(self):
        self.assertNotIn("cache-poisoning-probe",
                         self.suggested({"cache-control": "private"}))

    def test_the_draft_fires_when_a_cache_served_the_page(self):
        self.assertIn("cache-poisoning-probe", self.suggested({"x-cache": "HIT"}))


if __name__ == "__main__":
    unittest.main()


class AspNetVersionEvidenceTests(unittest.TestCase):
    """G-18: the version a header states is evidence; a neighbour is not."""

    def test_the_header_is_recorded_with_its_source(self):
        from app.collectors import tech_fingerprint
        out = tech_fingerprint._version_header_findings(
            "t.test", {"x-aspnet-version": "2.0.50727"})
        self.assertEqual(len(out), 1)
        self.assertIn("2.0.50727", out[0].value)
        payload = json.loads(out[0].raw_json)
        self.assertEqual(payload["source"], "x-aspnet-version")

    def test_the_mvc_header_is_recorded_separately(self):
        from app.collectors import tech_fingerprint
        out = tech_fingerprint._version_header_findings(
            "t.test", {"x-aspnetmvc-version": "5.2"})
        self.assertEqual(json.loads(out[0].raw_json)["source"], "x-aspnetmvc-version")

    def test_no_header_produces_no_finding(self):
        # The MVC draft must stay quiet when the header is absent, which is the
        # whole point of recording the header rather than the product word.
        from app.collectors import tech_fingerprint
        self.assertEqual(
            tech_fingerprint._version_header_findings("t.test", {"server": "IIS"}), [])
