"""Evidence-scoring matcher tests (2026-10-22 redesign).

These pin the behaviours the multi-vuln pilot exposed as broken: placeholder
URL words, CVE text, OSINT leads and generic path vocabulary must not decide a
match, while a documented path/segment must.
"""

import unittest

from app import playbook_engine as pe


def _pb(indicator, context=None, *, steps=None, body=None, keywords=None,
        pid="t-evidence", **over):
    data = {
        "id": pid,
        "category": "INFO",
        "trigger": {"indicator": indicator, "context": context},
        "technique": body or "test technique",
        "confidence": "low",
        "severity": "info",
        "source": "test",
    }
    if steps:
        data["steps"] = steps
    if keywords:
        data["keywords"] = keywords
    data.update(over)
    return pe.Playbook.model_validate(data)


def _finding(value, *, kind="endpoint", path=None, raw="{}", fid=1):
    return {"id": fid, "hostname": "example.test", "kind": kind,
            "value": value, "endpoint_path": path, "category": "INFO",
            "raw_json": raw}


class PlaceholderURLTests(unittest.TestCase):
    def test_trigger_url_path_is_the_evidence_not_the_host(self):
        # Tier-gate era: one route word alone is NEVER enough, however
        # specific — the placeholder-host half of this test's name still
        # holds (https/host never match), but "actuator" alone now gates
        # to zero. With a Tier B signal (the captured response really was
        # the actuator format) the same pair fires and cites both tiers.
        # A bare "HTTP 200" is deliberately NOT enough any more: the route
        # being reachable is what the crawl proved, not what it served.
        pb = _pb("https://host/actuator")
        self.assertEqual(
            pe.match_score(pb, _finding("example.test/actuator",
                                        path="/actuator")), (0.0, []))
        anchored = _pb(
            "https://host/actuator",
            steps=["Baseline: GET /actuator with redirects disabled; "
                   "exposed actuator returns HTTP 200 with JSON."])
        score, matched = pe.match_score(
            anchored, _finding("example.test/actuator", path="/actuator",
                               raw='{"response": {"anon": {"status": 200, '
                                   '"formats": ["spring-actuator"]}}}'))
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("actuator [Tier A]", matched)
        self.assertIn("spring-actuator (body format) [Tier B]", matched)
        self.assertFalse([m for m in matched if m in ("https", "host")])

    def test_placeholder_words_alone_never_match(self):
        pb = _pb("https://host/admin")
        score, matched = pe.match_score(
            pb, _finding("https example test host", path="/home"))
        self.assertEqual((score, matched), (0.0, []))

    def test_extension_vocabulary_is_not_evidence(self):
        pb = _pb("http://example.test/uploads/")
        self.assertEqual(
            pe.match_score(pb, _finding("example.test/Assets/index.php",
                                        path="/Assets/index.php"))[0], 0.0)


class StructuralEvidenceTests(unittest.TestCase):
    def test_documented_request_path_in_the_body_bridges_a_cve_title(self):
        pb = _pb("CVE-2024-0012 PAN-OS management authentication bypass",
                 steps=["Baseline: GET /php/ztp_gate.php/.js.map with redirects "
                        "disabled and record the status code."])
        ok = _finding("example.test/php/ztp_gate.php/.js.map",
                      path="/php/ztp_gate.php/.js.map")
        no = _finding("example.test/login", path="/login")
        self.assertGreaterEqual(pe.match_score(pb, ok)[0],
                                pe.SUGGEST_THRESHOLD)
        self.assertEqual(pe.match_score(pb, no)[0], 0.0)

    def test_dotted_filename_is_not_reduced_to_generic_stem(self):
        # "/web.config" used to be tokenized as "web" (any short alphabetic
        # suffix was stripped as an extension), and "/debug.log" disappeared
        # entirely (log was treated as a download artifact). Both are files a
        # playbook documents by name, so the whole name is the evidence.
        config = _pb("http://example.test/web.config")
        log = _pb("https://host/debug.log")
        self.assertGreaterEqual(
            pe.match_score(config, _finding("example.test/web.config",
                                            path="/web.config"))[0],
            pe.SUGGEST_THRESHOLD)
        self.assertGreaterEqual(
            pe.match_score(log, _finding("example.test/debug.log",
                                         path="/debug.log"))[0],
            pe.SUGGEST_THRESHOLD)

    def test_raw_json_structural_evidence_keeps_metadata_weight(self):
        # A header name found only in raw_json is metadata (0.25), not direct
        # evidence; the same header in the finding's own value is direct.
        pb = _pb("X-Cache header reflection")
        raw_only = _finding("example.test/page", path="/page",
                            raw='{"x-cache": "HIT"}')
        direct = _finding("x-cache header", path=None)
        self.assertLess(pe.match_score(pb, raw_only)[0], pe.SUGGEST_THRESHOLD)
        self.assertGreaterEqual(pe.match_score(pb, direct)[0],
                                pe.SUGGEST_THRESHOLD)

    def test_cve_identifier_is_one_structural_token(self):
        pb = _pb("CVE-2021-41773 Apache HTTP Server path traversal")
        score, matched = pe.match_score(pb, _finding("CVE-2021-41773 seen"))
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertTrue(any("cve" in m for m in matched))

    def test_numeric_id_path_shape(self):
        pb = _pb("http://example.test/api/orders/42")
        self.assertGreaterEqual(
            pe.match_score(pb, _finding("example.test/api/users/1",
                                        path="/api/users/1"))[0],
            pe.SUGGEST_THRESHOLD)
        self.assertEqual(
            pe.match_score(pb, _finding("example.test/login",
                                        path="/login"))[0], 0.0)

    def test_file_artifacts_are_not_routes(self):
        pb = _pb("X-Original-URL ACL bypass on /admin")
        self.assertEqual(
            pe.match_score(pb, _finding("example.test/admin.bak",
                                        path="/admin.bak"))[0], 0.0)

    def test_query_values_are_not_paths(self):
        pb = _pb("https://host/account")
        self.assertEqual(
            pe.match_score(pb, _finding(
                "example.test/oauth/callback?next=/account",
                path="/oauth/callback"))[0], 0.0)

    def test_parameter_alias_alone_never_admits(self):
        # A finding exposes the bare name of each query parameter as a weak
        # alias, because triggers legitimately name parameters in prose
        # (open-redirect-probe: "next, url, return, continue"). The alias may
        # corroborate a match, never carry one: alone it must stay far below
        # the threshold, at its documented cap EVIDENCE_BASE * weight.
        pb = _pb("object identifier resource owner")
        score, _ = pe.match_score(pb, _finding(
            "example.test/api/items?identifier=7", path="/api/items"))
        self.assertLess(score, pe.SUGGEST_THRESHOLD)
        self.assertLessEqual(score,
                             pe.EVIDENCE_BASE * pe.PARAM_ALIAS_WEIGHT + 1e-9)

    def test_parameter_alias_plus_one_soft_word_still_below_threshold(self):
        # Worst case the matcher can produce: alias + the strongest single
        # soft token (a context keyword, field weight 0.5) = 0.315. Two weak
        # signals may never combine into an admission on their own.
        pb = _pb("object identifier resource owner",
                 context="served over the wire")
        score, matched = pe.match_score(pb, _finding(
            "example.test/wire?identifier=7", path="/wire"))
        self.assertLess(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("wire [Tier A]", matched)

    def test_parameter_alias_corroborates_a_real_anchor(self):
        # The bridge ssrf-oob-probe/open-redirect-probe rely on still works:
        # prose-named parameter plus one structural anchor clears the gate.
        pb = _pb("callback consumed server-side",
                 steps=["GET /fetch echoes the callback body verbatim."])
        score, matched = pe.match_score(pb, _finding(
            "shop.test/fetch?callback=https://x.invalid", path="/fetch"))
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("callback", " ".join(matched))


class PopulationAndKindTests(unittest.TestCase):
    def test_corpus_rarity_separates_a_specific_token_from_a_shared_one(self):
        # Tier-gate era: corpus rarity still separates the tokens, but a
        # lone prose word is Tier A-only and gates to zero for EVERYONE —
        # specificity convex or not, one generic word is never a suggestion.
        # Give the specific playbook a structural anchor and it fires alone.
        unique = _pb("widget", pid="unique")
        shared_a = _pb("common", pid="shared-a")
        shared_b = _pb("common", pid="shared-b")
        got = pe.match_all([unique, shared_a, shared_b],
                           [_finding("common widget on host")])
        self.assertEqual(got, [])
        anchored = _pb("widget CVE-2024-0001", pid="unique-anchored")
        got2 = pe.match_all(
            [anchored, shared_a, shared_b],
            [_finding("common widget on host CVE-2024-0001")])
        self.assertEqual([s.playbook_id for s in got2],
                         ["unique-anchored"])

    def test_live_host_title_and_root_status_are_not_route_evidence(self):
        # Regression for the last surviving single-word signal: a page title
        # ("Recall Lab Home") plus the host root's [200] admitted a
        # path-specific draft. Titles are page text, not routes; a status
        # code alone corroborates but never decides (see _tier_gate).
        home = _pb("https://host/api/dashboards/home", pid="grafana")
        live = {"id": 1, "hostname": "127.0.0.1", "kind": "live_host",
                "value": "127.0.0.1 [200] Recall Lab Home",
                "endpoint_path": None, "category": "INFO",
                "raw_json": '{"status": 200, "title": "Recall Lab Home"}'}
        self.assertEqual(pe.match_score(home, live), (0.0, []))

    def test_osint_lead_kinds_are_never_suggested(self):
        pb = _pb("https://host/admin")
        dork = _finding("site:example.test inurl:admin "
                        "https://www.google.com/search?q=inurl%3Aadmin",
                        kind="dork_suggestion")
        repo = _finding("org/repo admin panel", kind="github_hit")
        self.assertEqual(pe.match_all([pb], [dork]), [])
        self.assertEqual(pe.match_all([pb], [repo]), [])

    def test_collector_taxonomy_words_are_not_evidence(self):
        pb = _pb("tech_fingerprint of the templating engine")
        finding = _finding("nginx 1.24", kind="tech")
        self.assertEqual(pe.match_score(pb, finding)[0], 0.0)

    def test_ubiquitous_route_segment_cannot_decide_alone(self):
        # Tier-gate era: this test's NAME is now the whole rule. Neither
        # eight "api" claimants nor one unique "actuator" fires on a bare
        # route word — the actuator playbook needs a Tier B signal too.
        pbs = [_pb("https://host/api", pid=f"api-{i}") for i in range(8)]
        pbs.append(_pb(
            "https://host/actuator", pid="actuator",
            steps=["Baseline: GET /actuator; exposed actuator returns "
                   "HTTP 200 with JSON."]))
        bare = [
            _finding("example.test/api/users/1", path="/api/users/1", fid=1),
            _finding("example.test/actuator", path="/actuator", fid=2),
        ]
        self.assertEqual(pe.match_all(pbs, bare), [])
        exposed = _finding("example.test/actuator", path="/actuator",
                           raw='{"response": {"anon": {"status": 200, '
                               '"formats": ["spring-actuator"]}}}', fid=2)
        got = pe.match_all(pbs, [exposed])
        self.assertIn((2, "actuator"), {(s.finding_id, s.playbook_id)
                                        for s in got})
        self.assertFalse([s for s in got if s.playbook_id.startswith("api-")])

    def test_pathtoken_population_dilutes_ubiquitous_segments(self):
        # 'api' is on every finding, 'actuator' on one; the segment that is
        # ubiquitous in this scan must not carry the same weight.
        pb = _pb("https://host/api")
        findings = [_finding("example.test/api", path="/api", fid=1)]
        findings += [_finding(f"example.test/api/v{i}", path=f"/api/v{i}",
                              fid=i + 2) for i in range(19)]
        findings.append(_finding("example.test/actuator",
                                 path="/actuator", fid=99))
        got = pe.match_all([pb], findings)
        self.assertNotIn(1, [s.finding_id for s in got])
        self.assertNotIn(99, [s.finding_id for s in got])


class SemanticsTests(unittest.TestCase):
    def test_generic_overlap_alone_does_not_admit_a_suggestion(self):
        pb = _pb("endpoint reflects a query parameter into the html response")
        self.assertEqual(
            pe.match_score(pb, _finding("example.test/page.html",
                                        path="/page.html"))[0], 0.0)

    def test_force_list_still_bypasses_and_is_marked(self):
        pb = _pb("https://host/actuator")
        got = pe.match_all([pb], [_finding("example.test/zzz", path="/zzz")],
                           forced={("t-evidence", "endpoint")})
        self.assertEqual([s.playbook_id for s in got], ["t-evidence"])
        self.assertIn("force-listed", got[0].reason)

    def test_signal_override_still_bypasses_and_is_marked(self):
        pb = _pb("https://host/actuator", pid="password-reset-user-enumeration")
        got = pe.match_all([pb], [_finding("example.test/password-reset",
                                           path="/password-reset")])
        self.assertEqual([s.playbook_id for s in got],
                         ["password-reset-user-enumeration"])
        self.assertIn("signal-override: password-reset-endpoint", got[0].reason)


class ErrorEvidenceFormatTests(unittest.TestCase):
    """sql-error / stack-trace detectors, including their prose lookalikes."""

    def test_database_error_bodies_are_detected(self):
        bodies = {
            "mysql": b"You have an error in your SQL syntax; check the manual "
                     b"that corresponds to your MySQL server version",
            "pgsql": b"Warning: pg_query(): Query failed: ERROR: syntax error",
            "oracle": b"ORA-01756: quoted string not properly terminated",
            "pdo": b"SQLSTATE[42000]: Syntax error or access violation",
        }
        for name, body in bodies.items():
            self.assertIn("sql-error", pe.detect_body_formats(body), name)

    def test_prose_about_sql_errors_is_not_a_database_error(self):
        body = (b"<h1>Common SQL errors</h1><p>A syntax error usually means a "
                b"missing quote. Read the driver's message.</p>")
        self.assertNotIn("sql-error", pe.detect_body_formats(body))
        # One half of the MySQL group is not the driver's output.
        self.assertNotIn("sql-error", pe.detect_body_formats(
            b"You have an error in your SQL syntax is the first line of the "
            b"message, according to this tutorial."))

    def test_framework_tracebacks_are_detected(self):
        bodies = {
            "python": b"Traceback (most recent call last):\n  File \"/a.py\", "
                      b"line 3\nTypeError: boom",
            "java": b"java.lang.NullPointerException\n\tat com.acme.A.b(A.java:7)",
            "php": b"<b>Fatal error</b>: Uncaught Error: boom in /a.php on line 3",
            "aspnet": b"Server Error in '/' Application. System.NullReferenceException",
            "werkzeug": b"<h1>Werkzeug Debugger</h1>",
            "ignition": b"Whoops! There was an error. Ignition is enabled.",
        }
        for name, body in bodies.items():
            self.assertIn("stack-trace", pe.detect_body_formats(body), name)

    def test_prose_about_stack_traces_is_not_a_traceback(self):
        self.assertNotIn("stack-trace", pe.detect_body_formats(
            b"<p>A stack trace lists active frames; production should log it."
            b"</p>"))
        self.assertNotIn("stack-trace", pe.detect_body_formats(
            b"<p>Check the server stack trace field in the docs.</p>"))

    def test_sql_error_draft_floors_on_the_format(self):
        from app import playbook_engine

        lib = {p.id: p for p in playbook_engine.load_playbooks()}
        draft = lib["error-based-sql-syntax-disclosure"]
        self.assertIn("sql-error", playbook_engine._playbook_trigger_formats(draft))
        finding = _finding("example.test/debug/mysql", path="/debug/mysql",
                           raw='{"response": {"anon": {"status": 200, '
                               '"formats": ["sql-error"]}}}')
        score, matched = playbook_engine.match_score(draft, finding)
        self.assertGreaterEqual(score, playbook_engine.SUGGEST_THRESHOLD)
        self.assertIn("sql-error (body format) [Tier B]", matched)

    def test_cloud_metadata_documents_are_detected(self):
        root = b"ami-id\ninstance-id\ninstance-type\nplacement/availability-zone\n"
        creds = (b'{"AccessKeyId": "ASIAX", "SecretAccessKey": "s", '
                 b'"Token": "t"}')
        for body in (root, creds):
            self.assertIn("cloud-metadata", pe.detect_body_formats(body))
        self.assertNotIn("cloud-metadata", pe.detect_body_formats(
            b"<p>The metadata service exposes ami-id and instance-id; use "
            b"IMDSv2.</p>"))

    def test_private_key_block_is_detected_only_when_terminated(self):
        key = (b"-----BEGIN RSA PRIVATE KEY-----\nAAAA\n"
               b"-----END RSA PRIVATE KEY-----\n")
        self.assertIn("private-key", pe.detect_body_formats(key))
        self.assertNotIn("private-key", pe.detect_body_formats(
            b"<p>A file starts with -----BEGIN RSA PRIVATE KEY-----.</p>"))
        self.assertNotIn("private-key", pe.detect_body_formats(
            b"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ example@host"))

    def test_credential_drafts_floor_on_their_formats(self):
        from app import playbook_engine

        lib = {p.id: p for p in playbook_engine.load_playbooks()}
        meta = lib["cloud-metadata-service-exposure"]
        self.assertTrue(meta.requires_second_confirmation)
        meta_finding = _finding(
            "example.test/latest/meta-data/", path="/latest/meta-data/",
            raw='{"response": {"anon": {"status": 200, '
                '"formats": ["cloud-metadata"]}}}')
        score, matched = playbook_engine.match_score(meta, meta_finding)
        self.assertGreaterEqual(score, playbook_engine.SUGGEST_THRESHOLD)
        self.assertIn("cloud-metadata (body format) [Tier B]", matched)

        key = lib["private-key-material-exposure"]
        key_finding = _finding("example.test/backup/id_rsa",
                               path="/backup/id_rsa",
                               raw='{"response": {"anon": {"status": 200, '
                                   '"formats": ["private-key"]}}}')
        score, matched = playbook_engine.match_score(key, key_finding)
        self.assertGreaterEqual(score, playbook_engine.SUGGEST_THRESHOLD)
        self.assertIn("private-key (body format) [Tier B]", matched)

    def test_stack_trace_draft_floors_on_the_format(self):
        from app import playbook_engine

        lib = {p.id: p for p in playbook_engine.load_playbooks()}
        draft = lib["server-stack-trace-disclosure-marker-scan"]
        self.assertIn("stack-trace", playbook_engine._playbook_trigger_formats(draft))
        finding = _finding("example.test/report", path="/report",
                           raw='{"response": {"anon": {"status": 200, '
                               '"formats": ["stack-trace"]}}}')
        score, matched = playbook_engine.match_score(draft, finding)
        self.assertGreaterEqual(score, playbook_engine.SUGGEST_THRESHOLD)
        self.assertIn("stack-trace (body format) [Tier B]", matched)


if __name__ == "__main__":
    unittest.main()
