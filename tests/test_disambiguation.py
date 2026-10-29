"""Tests for the probabilistic disambiguation layer.

The layer is only allowed to reorder. Every test below either proves a guard
holds (no corpus -> no change, single candidate -> no change, unknown class ->
rejected) or proves the one thing it is for (a near tie with corpus coverage on
both sides is reordered, and the suggestion set is untouched).
"""

from __future__ import annotations

import json
import unittest

from app import playbook_engine as pe
from app.disambiguation import parse, rerank
from app.disambiguation.embed import LexicalEmbedder, cosine
from app.disambiguation.lexical_v3 import TfidfLexicalEmbedder
from app.disambiguation.schema import CorpusEntry, CorpusError, load_corpus, parse_line

FINDING = {
    "id": 7,
    "endpoint_path": "/status",
    "endpoint_method": "GET",
    "raw_json": json.dumps({"response": {"anon": {
        "status": 200,
        "content_type": "text/html",
        "title": "Apache Status",
        "headers": {"server": "Apache/2.4"},
        "formats": ["apache-status"],
    }}}),
}


def entry(eid: str, cls: str, evidence: str, **extra) -> CorpusEntry:
    return CorpusEntry.model_validate({
        "id": eid, "class": cls, "cwe": None, "title": f"title {eid}",
        "source_url": "https://example.org/doc", "source_kind": "documentation",
        "retrieved": "2026-10-25", "license": "vendor-docs",
        "evidence": evidence,
        "negative_control": "a different artifact entirely, not this one",
        "confirmed_by": "human", "format": "html", **extra,
    })


def suggestion(fid: int, pid: str, score: float):
    return pe.Suggestion(finding_id=fid, hostname="127.0.0.1", finding_value="/status",
                         playbook_id=pid, score=score, matched=[])


class TfidfEmbedTests(unittest.TestCase):
    """lexical-v3: the weight of a term must reflect how rare it is in the corpus.

    These are the assertions the round's brief asks for by name — a generic word
    like `status` must weigh measurably less than a distinctive one like
    `jolokia` or `repositoryformatversion` — plus the guard that makes the
    ablation honest: an unfitted v3 must reproduce v2 exactly, so any measured
    difference is the weighting and not a second change hiding beside it.
    """

    # A corpus where the boilerplate is dominant and the technical terms are
    # rare, which is what the real corpus looks like (measured: `and` in 40 of
    # 44 entries, 301 of 464 terms in exactly one).
    CORPUS = [
        "the response is a status document and the status is shown in the body",
        "the response is a status page and the page shows the status of each job",
        "the response is a status report and the report lists the status of tasks",
        "the response is a json document and the status field is present",
        "the jolokia agent answers with a json document and the status field",
        "the repositoryformatversion field is two and the response is a config",
    ]

    def setUp(self):
        self.emb = TfidfLexicalEmbedder().fit(self.CORPUS)

    def test_generic_word_weighs_less_than_a_distinctive_one(self):
        generic = self.emb.term_weight("status")
        self.assertLess(generic, self.emb.term_weight("jolokia"))
        self.assertLess(generic, self.emb.term_weight("repositoryformatversion"))

    def test_boilerplate_weighs_less_than_technical_vocabulary(self):
        self.assertLess(self.emb.term_weight("the"), self.emb.term_weight("jolokia"))
        self.assertLess(self.emb.term_weight("response"), self.emb.term_weight("jolokia"))

    def test_ordering_is_strict_and_measurable_not_a_rounding_artifact(self):
        ratio = self.emb.term_weight("jolokia") / self.emb.term_weight("the")
        self.assertGreater(ratio, 2.0, f"idf ratio {ratio:.2f} is not a real gap")

    def test_a_term_absent_from_the_corpus_gets_the_maximum_weight(self):
        self.assertGreater(self.emb.term_weight("zzz-not-in-corpus"),
                           self.emb.term_weight("the"))

    def test_unfitted_embedder_reproduces_lexical_v2(self):
        """The ablation's control: no fit, no idf, same vectors as v2."""
        text = "the apache status page shows a worker scoreboard"
        v2 = LexicalEmbedder().embed([text])[0]
        v3 = TfidfLexicalEmbedder().embed([text])[0]
        self.assertEqual(v2, v3)

    def test_char_grams_are_an_optional_feature_not_the_basis(self):
        text = "the apache status page shows a worker scoreboard"
        with_char = TfidfLexicalEmbedder().fit(self.CORPUS)
        without = TfidfLexicalEmbedder(use_char=False).fit(self.CORPUS)
        self.assertEqual(with_char.name, "lexical-v3")
        self.assertEqual(without.name, "lexical-v3-nochar")
        a, b = with_char.embed([text])[0], without.embed([text])[0]
        self.assertNotEqual(a, b, "use_char=False must actually change the vector")
        self.assertEqual(len(a), len(b))

    def test_v3_is_opt_in_and_v2_stays_the_default(self):
        """TF-IDF measured +0 over v2, so it does not get to be the default.
        This test exists to make that a decision rather than a drift."""
        import os
        from unittest import mock
        from app.disambiguation.embed import from_env
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("UDJAT_LEXICAL_EMBEDDER", None)
            self.assertEqual(from_env().name, "lexical-v2")
            os.environ["UDJAT_LEXICAL_EMBEDDER"] = "lexical-v3"
            self.assertEqual(from_env().name, "lexical-v3")
            os.environ["UDJAT_LEXICAL_EMBEDDER"] = "nonsense"
            self.assertEqual(from_env().name, "lexical-v2")


class DiscriminatorTests(unittest.TestCase):
    """Hand-written per-class terms, added only after a named collision.

    The pair reproduced here is the real `/x/093/` failure: the observation says
    `wp-config-backup`, the wp-config exemplar shares not one token with it, and
    a WordPress REST entry wins on 4-gram noise from `-tion`. A discriminator is
    the mechanism that lets a class say "if you see this string, it is me".
    """

    def setUp(self):
        self.entries = [
            entry("wc-1", "wp-config-class",
                  "the response is php source rather than executed output with "
                  "define calls for database constants",
                  discriminators=["wp-config", "table_prefix"]),
            entry("wr-1", "wp-rest-class",
                  "the users collection answers with a json array of account "
                  "objects carrying id and name"),
        ]
        self.emb = TfidfLexicalEmbedder()

    def _layer(self, **kw):
        return rerank.Disambiguator(self.emb, self.entries, **kw)

    def _finding(self, formats):
        return {
            "id": 9, "endpoint_path": "/x/093/abc", "endpoint_method": "GET",
            "raw_json": json.dumps({"response": {"anon": {
                "status": 200, "content_type": "text/plain",
                "formats": formats, "body_stats": {"lines": 5}, "length": 136,
            }}}),
        }

    def test_discriminator_flips_a_tie_the_cosine_loses(self):
        finding = self._finding(["wp-config-backup"])
        group = [suggestion(9, "wp-rest-class", 0.50),
                 suggestion(9, "wp-config-class", 0.50)]
        out, decision = self._layer().rerank(finding, group)
        self.assertTrue(decision.applied)
        self.assertEqual(out[0].playbook_id, "wp-config-class")
        self.assertEqual(decision.discriminator_hits["wp-config-class"],
                         ["wp-config"])

    def test_zero_gamma_is_the_plain_cosine_control(self):
        """With gamma=0 the discriminator must have no effect at all — that is
        what makes the ablation attributable to the mechanism."""
        finding = self._finding(["wp-config-backup"])
        group = [suggestion(9, "wp-rest-class", 0.50),
                 suggestion(9, "wp-config-class", 0.50)]
        _, decision = self._layer(gamma=0.0).rerank(finding, group)
        self.assertEqual(decision.final_similarity, decision.similarity)
        # the hit is still recorded for the audit trail; only its weight is 0
        self.assertEqual(decision.discriminator_hits["wp-config-class"],
                         ["wp-config"])

    def test_absent_discriminator_earns_nothing(self):
        finding = self._finding(["generic-json"])
        group = [suggestion(9, "wp-rest-class", 0.50),
                 suggestion(9, "wp-config-class", 0.50)]
        _, decision = self._layer().rerank(finding, group)
        self.assertNotIn("wp-config-class", decision.discriminator_hits)

    def test_bonus_is_proportional_to_the_matched_share(self):
        finding = self._finding(["wp-config"])
        group = [suggestion(9, "wp-rest-class", 0.50),
                 suggestion(9, "wp-config-class", 0.50)]
        _, decision = self._layer(gamma=0.20).rerank(finding, group)
        raw = decision.similarity["wp-config-class"]
        final = decision.final_similarity["wp-config-class"]
        # one hit saturates half of gamma: 0.20 * (1 - 0.5**1)
        self.assertAlmostEqual(final - raw, 0.10, places=6)

    def test_bonus_saturates_and_never_exceeds_gamma(self):
        """Two confirming terms are worth more than one but still bounded by
        gamma, and the list's length must not dilute a single hit."""
        layer = rerank.Disambiguator(
            self.emb, [entry("wc-2", "wp-config-class",
                             "the response is php source rather than executed "
                             "output with define calls for database constants",
                             discriminators=["wp-config", "table_prefix"])],
            gamma=0.20)
        layer.prepare()
        one = layer._similarity(
            self.emb.embed(["body formats wp-config"])[0],
            "wp-config-class", "body formats wp-config", set())
        two = layer._similarity(
            self.emb.embed(["wp-config table_prefix"])[0],
            "wp-config-class", "wp-config table_prefix", set())
        self.assertEqual(len(one.hits), 1)
        self.assertEqual(len(two.hits), 2)
        self.assertGreater(two.final - two.base, 0.20 * 0.5)
        self.assertLess(two.final - two.base, 0.20)
        # Saturation is monotone in the number of confirming terms but bounded:
        # a third hit can never push the bonus past gamma itself.
        self.assertGreater(two.final - two.base, one.final - one.base)
        self.assertLessEqual(two.final - two.base, 0.20)

    def test_matching_is_word_bounded_not_a_bare_substring(self):
        """`red` must not fire on `shared`/`required` — the failure mode a plain
        `in` check would have introduced with the colour words."""
        layer = rerank.Disambiguator(
            self.emb, [entry("es-1", "elastic-class",
                             "the cluster health document reports a colour word "
                             "and a count of nodes",
                             discriminators=["red", "green"])], gamma=0.10)
        self.assertFalse(layer._matches("red", "the response is shared and required"))
        self.assertTrue(layer._matches("red", "status as red in the body"))
        self.assertTrue(layer._matches("wp-config", "body formats wp-config-backup"))


class NegativeControlTests(unittest.TestCase):
    """`negative_control` as a penalty — measured in round 4 and shipped off.

    The field is a *contrastive description of a sibling artifact* ("this is what
    it looks like when it is the other thing"), so the tests here fix the
    arithmetic and the default, not a claim that the field helps: on the
    187-route matrix it measured worse than doing nothing, and `neg_lambda`
    stays at 0.0. What must hold regardless is that the mechanism is invisible
    unless asked for, and that when asked for it moves the score in the stated
    direction and nothing else.
    """

    def setUp(self):
        self.emb = LexicalEmbedder()
        self.finding = dict(FINDING)
        self.text = rerank.finding_text(FINDING)

    def _entries(self, negative: str = "a login form with a password field"):
        return [
            entry("apache", "apache-status-page-anonymous-access",
                  "the server status page shows total accesses and a worker scoreboard",
                  negative_control=negative),
            entry("docker", "docker-registry-v2-anonymous",
                  "the registry answers with a json document listing api version fields"),
        ]

    def _group(self):
        return [suggestion(7, "docker-registry-v2-anonymous", 0.50),
                suggestion(7, "apache-status-page-anonymous-access", 0.50)]

    def test_off_by_default_and_never_embedded(self):
        """The default configuration must not pay for 44 extra embeddings."""
        layer = rerank.Disambiguator(self.emb, self._entries())
        self.assertFalse(layer.negative_enabled)
        layer.prepare()
        self.assertEqual(layer.negative, {})

    def test_penalty_lowers_the_score_of_the_class_it_describes(self):
        """A negative control that *is* the observation is the worst case: the
        penalty must land on that class and leave its sibling alone."""
        layer = rerank.Disambiguator(self.emb, self._entries(negative=self.text),
                                     neg_lambda=0.5)
        _, decision = layer.rerank(self.finding, self._group())
        target = "apache-status-page-anonymous-access"
        sibling = "docker-registry-v2-anonymous"
        self.assertGreater(decision.negative_similarity[target], 0.99)
        self.assertAlmostEqual(
            decision.final_similarity[target],
            decision.similarity[target] - 0.5 * decision.negative_similarity[target],
            places=6)
        # The sibling still carries its own (unrelated) control; what matters is
        # that the penalty is proportional to the cosine, not that it is zero.
        self.assertLess(decision.negative_similarity[sibling],
                        0.2 * decision.negative_similarity[target])

    def test_threshold_disqualifies_instead_of_shifting(self):
        """A threshold is a veto, not a weight: the class is zeroed, which is a
        different decision from being pushed down by a fraction."""
        layer = rerank.Disambiguator(self.emb, self._entries(negative=self.text),
                                     neg_threshold=0.20)
        _, decision = layer.rerank(self.finding, self._group())
        self.assertEqual(
            decision.final_similarity["apache-status-page-anonymous-access"], 0.0)
        self.assertGreater(
            decision.final_similarity["docker-registry-v2-anonymous"], 0.0)

    def test_unreachable_threshold_is_identical_to_the_feature_being_off(self):
        """A threshold no cosine can reach is the measurement switch the round-4
        ablation used: the cosine is reported for the report to cite, while the
        ranking is bit-identical to the run with no negative control at all."""
        entries = self._entries(negative=self.text)
        switched = rerank.Disambiguator(self.emb, entries, neg_threshold=2.0)
        off = rerank.Disambiguator(self.emb, entries)
        out_on, decision = switched.rerank(self.finding, self._group())
        out_off, _ = off.rerank(self.finding, self._group())
        self.assertEqual([s.playbook_id for s in out_on],
                         [s.playbook_id for s in out_off])
        self.assertTrue(decision.negative_similarity)


class JsonKeyTests(unittest.TestCase):
    """The JSON-key Jaccard feature: field *names* as a signal of their own.

    `finding_text` flattens `{"sealed": true, "cluster_name": "prod"}` into the
    words `sealed cluster_name prod`, so the fact that these were field names is
    lost. This feature compares the key sets directly. It is additive and off by
    default; the tests pin the arithmetic, the vocabulary guard, and the case
    where the observation carries no keys at all (a text/plain body), where the
    feature must be a measured zero rather than a guess.
    """

    def setUp(self):
        self.emb = LexicalEmbedder()

    def _layer(self, **kw):
        return rerank.Disambiguator(self.emb, [
            entry("vault-1", "vault-class",
                  "the seal status document reports sealed and initialized "
                  "with a cluster_name field"),
            entry("es-1", "elastic-class",
                  "the cluster health document reports a status and a cluster_name"),
        ], **kw)

    def _finding(self, keys):
        raw = json.loads(FINDING["raw_json"])
        raw["response"]["anon"]["json_keys"] = keys
        return dict(FINDING, raw_json=json.dumps(raw))

    def test_keys_are_extracted_and_normalised(self):
        found = rerank.finding_json_keys(self._finding(["Sealed", " cluster_name "]))
        self.assertEqual(found, {"sealed", "cluster_name"})
        self.assertEqual(rerank.finding_json_keys(FINDING), set())

    def test_jaccard_prefers_the_class_whose_evidence_names_more_keys(self):
        """The real corpus writes field names literally (`sealed`, `cluster_name`,
        `replication_dr_mode`), so the entry side can be intersected with the
        observation's keys. Vault's evidence names 4 of the vocabulary, 3 of
        them appear in the observation: 3 / (5 + 4 - 3) = 0.500 against 2/7 for
        elasticsearch, which is the whole point of the feature."""
        keys = ["sealed", "cluster_name", "initialized", "version", "standby"]
        layer = self._layer(key_weight=0.30,
                            key_vocab={"sealed", "cluster_name", "initialized",
                                       "version", "standby", "status"})
        layer.prepare()
        text = rerank.finding_text(self._finding(keys))
        vec = self.emb.embed([text])[0]
        low = " ".join(text.lower().split())
        vault = layer._similarity(vec, "vault-class", low, set(keys))
        elastic = layer._similarity(vec, "elastic-class", low, set(keys))
        self.assertAlmostEqual(vault.keys, 0.50, places=6)
        # elasticsearch names 2 vocabulary keys, only `cluster_name` is shared:
        # 1 / (5 + 2 - 1) = 0.167.
        self.assertAlmostEqual(elastic.keys, 1 / 6, places=6)
        self.assertGreater(vault.final, vault.base)

    def test_multi_word_key_written_as_prose_does_not_count(self):
        """The asymmetry that limits this feature: the observation side has
        exact field names, the evidence side is prose, so `cluster name` is not
        `cluster_name`. Documented rather than papered over — it is why the
        feature could not carry `/x/093/`."""
        layer = rerank.Disambiguator(self.emb, [
            entry("prose-1", "prose-class",
                  "the document reports a sealed state and a cluster name"),
        ], key_weight=0.30, key_vocab={"sealed", "cluster_name"})
        layer.prepare()
        self.assertEqual(layer.entry_keys["prose-class"], {"sealed"})

    def test_no_vocabulary_means_no_feature(self):
        """Without the scan's field-name vocabulary there is nothing to
        intersect, so the weight must contribute exactly zero — otherwise the
        feature would silently become a token-overlap bonus."""
        keys = ["sealed", "cluster_name"]
        layer = self._layer(key_weight=0.30)
        layer.prepare()
        text = rerank.finding_text(self._finding(keys))
        vec = self.emb.embed([text])[0]
        score = layer._similarity(vec, "vault-class", text.lower(), set(keys))
        self.assertEqual(score.keys, 0.0)
        self.assertAlmostEqual(score.final, score.base, places=9)

    def test_observation_without_keys_is_untouched(self):
        """`/x/093/` is `text/plain` with zero JSON keys; the feature cannot see
        it, and that must be a zero rather than a silent pass-through."""
        layer = self._layer(key_weight=0.30, key_vocab={"sealed", "status"})
        layer.prepare()
        text = rerank.finding_text(FINDING)
        vec = self.emb.embed([text])[0]
        score = layer._similarity(vec, "vault-class", text.lower(), set())
        self.assertEqual(score.keys, 0.0)
        self.assertAlmostEqual(score.final, score.base, places=9)

    def test_weight_zero_keeps_the_feature_off(self):
        keys = ["sealed", "cluster_name"]
        layer = self._layer(key_vocab={"sealed", "cluster_name"})
        layer.prepare()
        text = rerank.finding_text(self._finding(keys))
        vec = self.emb.embed([text])[0]
        score = layer._similarity(vec, "vault-class", text.lower(), set(keys))
        self.assertEqual(score.keys, 0.0)


class SchemaTests(unittest.TestCase):
    def test_valid_entry_round_trips(self):
        row = entry("a-1", "apache-status-page-anonymous-access",
                    "the server status page lists total accesses and a worker scoreboard")
        self.assertEqual(row.label, "apache-status-page-anonymous-access")

    def test_request_line_is_not_evidence(self):
        with self.assertRaises(CorpusError):
            parse_line(json.dumps({
                "id": "a-2", "class": "x", "cwe": None, "title": "a title here",
                "source_url": "https://example.org", "source_kind": "documentation",
                "retrieved": "2026-10-25", "license": "x",
                "evidence": "GET /admin HTTP/1.1 returned a 200 with the dashboard",
                "negative_control": "a login form instead", "confirmed_by": "human",
                "format": "html"}))

    def test_ai_draft_is_rejected(self):
        with self.assertRaises(CorpusError):
            parse_line(json.dumps({
                "id": "a-3", "class": "x", "cwe": None, "title": "a title here",
                "source_url": "https://example.org", "source_kind": "documentation",
                "retrieved": "2026-10-25", "license": "x",
                "evidence": "the response contains a table of configuration directives",
                "negative_control": "a login form instead", "confirmed_by": "ai-draft",
                "format": "html"}))

    def test_unknown_class_is_an_error_not_a_skip(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "c.jsonl"
            path.write_text(
                json.dumps({"schema": 1}) + "\n" +
                json.dumps({"id": "a-4", "class": "no-such-playbook", "cwe": None,
                            "title": "a title here", "source_url": "https://example.org",
                            "source_kind": "documentation", "retrieved": "2026-10-25",
                            "license": "x",
                            "evidence": "the response contains a table of configuration directives",
                            "negative_control": "a login form instead",
                            "confirmed_by": "human", "format": "html"}) + "\n",
                encoding="utf-8")
            entries, errors = load_corpus(path, known_classes={"real-id"})
            self.assertEqual(entries, [])
            self.assertEqual(len(errors), 1)
            self.assertIn("not in the playbook library", errors[0])

    def test_discriminators_default_to_empty(self):
        """No entry carries a hand-written term unless a measured collision
        justified one — the default must stay empty, not become a dumping
        ground for "improvements"."""
        row = entry("a-9", "c",
                    "the response carries a status field and a list of worker entries")
        self.assertEqual(row.discriminators, [])

    def test_discriminator_must_be_lowercase_and_matchable(self):
        with self.assertRaises(CorpusError):
            parse_line(json.dumps({
                "id": "a-10", "class": "c", "cwe": None, "title": "a title here",
                "source_url": "https://example.org", "source_kind": "documentation",
                "retrieved": "2026-10-25", "license": "x",
                "evidence": "the response contains a table of configuration directives",
                "negative_control": "a login form instead", "confirmed_by": "human",
                "format": "html", "discriminators": ["WP-Config"]}))

    def test_duplicate_discriminator_is_rejected(self):
        with self.assertRaises(CorpusError):
            parse_line(json.dumps({
                "id": "a-11", "class": "c", "cwe": None, "title": "a title here",
                "source_url": "https://example.org", "source_kind": "documentation",
                "retrieved": "2026-10-25", "license": "x",
                "evidence": "the response contains a table of configuration directives",
                "negative_control": "a login form instead", "confirmed_by": "human",
                "format": "html", "discriminators": ["sealed", "sealed"]}))


class EmbedTests(unittest.TestCase):
    def test_deterministic_across_instances(self):
        a = LexicalEmbedder().embed(["apache server status scoreboard"])[0]
        b = LexicalEmbedder().embed(["apache server status scoreboard"])[0]
        self.assertEqual(a, b)
        self.assertAlmostEqual(cosine(a, b), 1.0, places=6)

    def test_dissimilar_text_is_less_similar(self):
        emb = LexicalEmbedder()
        query, close, far = emb.embed([
            "apache server status page with scoreboard",
            "the apache status page shows a worker scoreboard",
            "graphql introspection returns a schema type list"])
        self.assertGreater(cosine(query, close), cosine(query, far))


class RerankTests(unittest.TestCase):
    def setUp(self):
        self.emb = LexicalEmbedder()
        self.entries = [
            entry("s-1", "apache-status-page-anonymous-access",
                  "the server status page shows total accesses and a worker scoreboard"),
            entry("v-1", "docker-registry-v2-anonymous",
                  "the registry answers with a json document listing api version fields"),
        ]

    def _layer(self, **kw):
        return rerank.Disambiguator(self.emb, self.entries, **kw)

    def test_single_candidate_is_untouched(self):
        group = [suggestion(7, "apache-status-page-anonymous-access", 0.5)]
        out, decision = self._layer().rerank(FINDING, group)
        self.assertEqual([s.playbook_id for s in out], [s.playbook_id for s in group])
        self.assertFalse(decision.applied)
        self.assertEqual(decision.reason, "single candidate")

    def test_no_near_tie_is_untouched(self):
        group = [suggestion(7, "docker-registry-v2-anonymous", 0.9),
                 suggestion(7, "apache-status-page-anonymous-access", 0.4)]
        out, decision = self._layer().rerank(FINDING, group)
        self.assertEqual([s.playbook_id for s in out], [s.playbook_id for s in group])
        self.assertEqual(decision.reason, "no near tie")

    def test_near_tie_without_coverage_falls_back(self):
        group = [suggestion(7, "unknown-a", 0.5), suggestion(7, "unknown-b", 0.5)]
        out, decision = self._layer().rerank(FINDING, group)
        self.assertFalse(decision.applied)
        self.assertIn("fallback", decision.reason)
        self.assertEqual([s.playbook_id for s in out], ["unknown-a", "unknown-b"])

    def test_near_tie_with_coverage_reorders_and_preserves_set(self):
        group = [suggestion(7, "docker-registry-v2-anonymous", 0.50),
                 suggestion(7, "apache-status-page-anonymous-access", 0.50)]
        out, decision = self._layer().rerank(FINDING, group)
        self.assertTrue(decision.applied)
        self.assertEqual(out[0].playbook_id, "apache-status-page-anonymous-access")
        self.assertEqual({s.playbook_id for s in out}, {s.playbook_id for s in group})
        self.assertEqual(len(out), len(group))
        self.assertGreater(decision.probabilities["apache-status-page-anonymous-access"],
                           decision.probabilities["docker-registry-v2-anonymous"])

    def test_uncovered_candidate_is_never_jumped(self):
        group = [suggestion(7, "unknown-a", 0.500),
                 suggestion(7, "docker-registry-v2-anonymous", 0.500),
                 suggestion(7, "apache-status-page-anonymous-access", 0.500)]
        out, decision = self._layer().rerank(FINDING, group)
        self.assertEqual(out[0].playbook_id, "unknown-a")
        self.assertEqual(out[1].playbook_id, "apache-status-page-anonymous-access")
        self.assertEqual(out[2].playbook_id, "docker-registry-v2-anonymous")

    def test_rank_order_outside_the_band_keeps_its_slot(self):
        """`match_all` ranks by tier + A-29 order key, so rank 1 can carry a
        score below the delta band while ranks 2-3 are inside it. The band is
        then a filter, not a prefix: rebuilding the list would push the rank-1
        candidate to the tail (measured: 1 of 156 findings on the 187-route
        matrix). Only band slots may move."""
        group = [suggestion(7, "out-of-band-tier-a", 0.30),
                 suggestion(7, "docker-registry-v2-anonymous", 0.50),
                 suggestion(7, "apache-status-page-anonymous-access", 0.50)]
        out, decision = self._layer().rerank(FINDING, group)
        self.assertTrue(decision.applied)
        self.assertEqual([s.playbook_id for s in out],
                         ["out-of-band-tier-a",
                          "apache-status-page-anonymous-access",
                          "docker-registry-v2-anonymous"])

    def test_no_embedder_means_no_change(self):
        group = [suggestion(7, "docker-registry-v2-anonymous", 0.5),
                 suggestion(7, "apache-status-page-anonymous-access", 0.5)]
        out, decision = rerank.Disambiguator(None, self.entries).rerank(FINDING, group)
        self.assertFalse(decision.applied)
        self.assertIn("fallback", decision.reason)
        self.assertEqual([s.playbook_id for s in out], [s.playbook_id for s in group])

    def test_min_entries_guard_disables_thin_classes(self):
        group = [suggestion(7, "docker-registry-v2-anonymous", 0.5),
                 suggestion(7, "apache-status-page-anonymous-access", 0.5)]
        out, decision = self._layer(min_entries=2).rerank(FINDING, group)
        self.assertFalse(decision.applied)
        self.assertIn("fallback", decision.reason)


class ParseTests(unittest.TestCase):
    DOC = """# Dashboard exposed

## Summary
The dashboard page lists every job and the build status of each one.

## Steps To Reproduce
1. Navigate to /dashboard
2. Observe the job table

## Proof of Concept
```
GET /dashboard HTTP/1.1
Host: target
```

## Impact
I think this is a critical issue and should be fixed immediately.

## Response
The server returns HTTP/1.1 200 OK with a title of Dashboard and a table listing
three job names.
"""

    def test_four_way_split(self):
        sections = parse.parse_document(self.DOC, "markdown")
        joined_evidence = " ".join(sections.evidence)
        joined_payload = " ".join(sections.payload)
        joined_opinion = " ".join(sections.opinion)
        self.assertIn("lists every job", joined_evidence)
        self.assertIn("GET /dashboard", joined_payload)
        self.assertNotIn("GET /dashboard", joined_evidence)
        self.assertIn("critical issue", joined_opinion)
        self.assertNotIn("critical issue", joined_evidence)
        self.assertIn("200 OK", joined_evidence)

    def test_html_headings_become_sections(self):
        html = ("<html><body><h2>Summary</h2><p>The endpoint returns a schema.</p>"
                "<h2>Impact</h2><p>Probably severe.</p></body></html>")
        sections = parse.parse_document(html, "html")
        self.assertTrue(any("returns a schema" in s for s in sections.evidence))
        self.assertTrue(any("Probably severe" in s for s in sections.opinion))


if __name__ == "__main__":
    unittest.main()
