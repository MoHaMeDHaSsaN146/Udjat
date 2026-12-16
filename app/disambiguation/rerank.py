"""Probabilistic disambiguation between near-tied playbook candidates.

The tier engine scores each (finding, playbook) pair from evidence tokens. When
two candidates land within a few hundredths of each other the ordering it
produces is arbitrary — measured on the 561-route matrix, 64 candidate sets are
within 0.05, and 18 of them rank a wrong class first, often because every
member carries the *same* single Tier B token and the tie is broken by list
order.

This layer answers only that question: given the evidence Udjat actually
captured, which of these near-tied classes does it look most like, according to
what real write-ups say the evidence for each class looks like?

Three hard constraints, each of which is a design decision rather than an
implementation detail:

1. **Reorder only.** The layer never adds a suggestion and never removes one.
   `match_all`'s set is the contract; if the true class is not in the set, this
   layer cannot invent it. That is why the set-level matrix numbers must be
   identical with the layer on and off, and why any change there is a bug.
2. **Never override the tier decision outside the tie band.** Candidates more
   than `delta` below the top are not touched, and inside the band only
   candidates whose class has corpus coverage are reordered — they move among
   themselves and never jump over an uncovered candidate.
3. **Deterministic fallback.** No embedder, no corpus, an embedding failure, or
   a class with fewer than `min_entries` entries all mean "keep the tier order",
   with a recorded reason. The layer is never allowed to guess in the dark.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import NamedTuple

from app.disambiguation import embed as embed_mod
from app.disambiguation.schema import CorpusEntry

DEFAULT_DELTA = 0.05
DEFAULT_TEMPERATURE = 0.25
DEFAULT_ALPHA = 1.0   # weight on the tier score
DEFAULT_BETA = 1.0    # weight on corpus similarity
DEFAULT_MIN_ENTRIES = 1
# A matched discriminator is worth `gamma * (matched / len(list))` on top of the
# cosine. 0.10 is chosen a priori, not tuned: it is the same order as the
# cosine spread between two competing classes in the measured collisions
# (0.027 at `/x/085/`, 0.028 at `/x/093/`), so one term out of a five-term list
# can settle a tie without being able to overturn a clear one. The measurement
# reports a sweep over 0, 0.05, 0.10 and 0.20 so the reader can see whether the
# result depends on this number.
DEFAULT_GAMMA = 0.10
# `negative_control` is a mandatory corpus field that the layer did not read
# until round 4. Both knobs default to off, so the shipped behaviour is
# unchanged; a round that wants to test the field turns one of them on.
#   neg_lambda  — subtract `neg_lambda * cosine(finding, negative_control)`
#   neg_threshold — if `cosine(finding, negative_control) >= threshold`, the
#                   class is disqualified outright (final similarity 0)
DEFAULT_NEG_LAMBDA = 0.0
DEFAULT_NEG_THRESHOLD: float | None = None
# JSON-key overlap, as a Jaccard over field names instead of prose. Off by
# default; a round turns it on with `key_weight`.
DEFAULT_KEY_WEIGHT = 0.0


@dataclass
class Decision:
    """What the layer did for one finding, and why. Always produced."""

    finding_id: int
    applied: bool
    reason: str
    band: list[str] = field(default_factory=list)
    before: list[str] = field(default_factory=list)
    after: list[str] = field(default_factory=list)
    probabilities: dict[str, float] = field(default_factory=dict)
    similarity: dict[str, float] = field(default_factory=dict)
    coverage: dict[str, int] = field(default_factory=dict)
    provider: str = ""
    # What the discriminators added, kept separate from `similarity` so a
    # decision is still attributable to the embedding alone.
    final_similarity: dict[str, float] = field(default_factory=dict)
    discriminator_hits: dict[str, list[str]] = field(default_factory=dict)
    negative_similarity: dict[str, float] = field(default_factory=dict)
    key_similarity: dict[str, float] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"finding_id": self.finding_id, "applied": self.applied,
                "reason": self.reason, "band": self.band, "before": self.before,
                "after": self.after,
                "probabilities": {k: round(v, 4) for k, v in self.probabilities.items()},
                "similarity": {k: round(v, 4) for k, v in self.similarity.items()},
                "final_similarity": {k: round(v, 4)
                                     for k, v in self.final_similarity.items()},
                "discriminator_hits": self.discriminator_hits,
                "negative_similarity": {k: round(v, 4)
                                        for k, v in self.negative_similarity.items()},
                "key_similarity": {k: round(v, 4)
                                   for k, v in self.key_similarity.items()},
                "coverage": self.coverage, "provider": self.provider}


def finding_text(finding: dict) -> str:
    """A compact description of what was observed, for comparison with corpus
    evidence.

    The scan stores response metadata, not the body (measured: `anon` carries
    status/content_type/headers/formats/title/json_keys, no body). That is not a
    limitation here — the corpus evidence is also a description of the artifact
    (status, headers, body shape), not a raw dump, so the two sides are the same
    kind of text.
    """
    raw = finding.get("raw_json")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raw = {}
    raw = raw or {}
    response = (raw.get("response") or {}) if isinstance(raw, dict) else {}
    block = response.get("anon") or response.get("auth") or {}
    parts: list[str] = []
    path = finding.get("endpoint_path") or ""
    method = finding.get("endpoint_method") or "GET"
    parts.append(f"{method} {path}")
    if block:
        if block.get("status"):
            parts.append(f"status {block['status']}")
        if block.get("content_type"):
            parts.append(f"content type {block['content_type']}")
        if block.get("title"):
            parts.append(f"title {block['title']}")
        headers = block.get("headers") or {}
        for name in ("server", "x-powered-by", "www-authenticate",
                     "content-disposition", "allow", "x-aspnet-version",
                     "docker-distribution-api-version"):
            if headers.get(name):
                parts.append(f"header {name}: {headers[name]}")
        if block.get("formats"):
            parts.append("body formats " + ", ".join(block["formats"]))
        if block.get("quoted_formats"):
            parts.append("quoted formats " + ", ".join(block["quoted_formats"]))
        if block.get("json_keys"):
            parts.append("json keys " + ", ".join(block["json_keys"][:12]))
        if block.get("forms"):
            parts.append(f"{len(block['forms'])} html forms")
        stats = block.get("body_stats") or {}
        if stats:
            parts.append("body stats " + ", ".join(f"{k}={v}" for k, v in stats.items()))
        if block.get("length"):
            parts.append(f"body length {block['length']}")
    return ". ".join(parts)


class _Score(NamedTuple):
    """One candidate's score, with every component kept separable."""

    final: float
    base: float
    hits: list[str]
    negative: float
    keys: float


def finding_json_keys(finding: dict) -> set[str]:
    """The observation's JSON field names, as a set rather than as prose.

    `finding_text` flattens `json keys initialized, sealed, …` into words, which
    is exactly the information loss this function exists to undo: `sealed` as a
    *field name* is evidence, `sealed` as a word in a sentence is weaker. Returns
    an empty set when the response had no JSON body, in which case the key
    feature contributes nothing rather than guessing.
    """
    raw = finding.get("raw_json")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return set()
    raw = raw or {}
    response = (raw.get("response") or {}) if isinstance(raw, dict) else {}
    block = response.get("anon") or response.get("auth") or {}
    keys = block.get("json_keys") or []
    return {str(k).strip().lower() for k in keys if str(k).strip()}


class Disambiguator:
    """Corpus-similarity tie-breaker over `match_all`'s candidate sets."""

    def __init__(self, embedder, entries: list[CorpusEntry], *,
                 delta: float = DEFAULT_DELTA,
                 temperature: float = DEFAULT_TEMPERATURE,
                 alpha: float = DEFAULT_ALPHA, beta: float = DEFAULT_BETA,
                 min_entries: int = DEFAULT_MIN_ENTRIES,
                 gamma: float = DEFAULT_GAMMA,
                 neg_lambda: float = DEFAULT_NEG_LAMBDA,
                 neg_threshold: float | None = DEFAULT_NEG_THRESHOLD,
                 key_weight: float = DEFAULT_KEY_WEIGHT,
                 key_vocab: set[str] | None = None) -> None:
        self.embedder = embedder
        self.entries = list(entries)
        self.delta = delta
        self.temperature = temperature
        self.alpha = alpha
        self.beta = beta
        self.min_entries = min_entries
        self.gamma = gamma
        self.neg_lambda = neg_lambda
        self.neg_threshold = neg_threshold
        self.key_weight = key_weight
        self.key_vocab = {str(k).strip().lower() for k in (key_vocab or set())}
        self.provider = getattr(embedder, "name", "none") if embedder else "none"
        self.by_class: dict[str, list[list[float]]] = {}
        self.discriminators: dict[str, list[str]] = {}
        self.negative: dict[str, list[list[float]]] = {}
        self.entry_keys: dict[str, set[str]] = {}
        self._patterns: dict[str, re.Pattern[str]] = {}
        self.error: str | None = None
        self._prepared = False

    @property
    def negative_enabled(self) -> bool:
        return bool(self.neg_lambda) or self.neg_threshold is not None

    def prepare(self) -> bool:
        if self._prepared:
            return True
        if self.embedder is None:
            self.error = "no embedder configured"
            return False
        if not self.entries:
            self.error = "corpus is empty"
            return False
        # An embedder that fits on a reference distribution (lexical-v3's IDF)
        # gets the corpus as that distribution. Providers that need no fitting
        # (the API, lexical-v2) simply do not have the method, so this is a
        # capability probe rather than a provider check.
        fit = getattr(self.embedder, "fit", None)
        if callable(fit):
            try:
                fit([e.evidence for e in self.entries])
            except Exception as exc:  # a broken fit must not become a guess
                self.error = f"fit failed: {type(exc).__name__}: {exc}"
                return False
        try:
            vectors = self.embedder.embed([e.evidence for e in self.entries])
        except Exception as exc:  # EmbedError or provider trouble
            self.error = f"embedding failed: {type(exc).__name__}: {exc}"
            return False
        for entry, vector in zip(self.entries, vectors):
            self.by_class.setdefault(entry.label, []).append(vector)
            if entry.discriminators:
                self.discriminators.setdefault(entry.label, []).extend(
                    entry.discriminators)
        if self.negative_enabled:
            # Only paid for when the feature is on: a real provider would
            # otherwise send 44 more texts for a mechanism it will not use.
            try:
                neg_vectors = self.embedder.embed(
                    [e.negative_control for e in self.entries])
            except Exception as exc:
                self.error = f"negative embedding failed: {type(exc).__name__}: {exc}"
                return False
            for entry, vector in zip(self.entries, neg_vectors):
                self.negative.setdefault(entry.label, []).append(vector)
        if self.key_weight and self.key_vocab:
            for entry in self.entries:
                tokens = set(re.findall(r"[a-z0-9_]+", entry.evidence.lower()))
                self.entry_keys.setdefault(entry.label, set()).update(
                    tokens & self.key_vocab)
        self._prepared = True
        return True

    def _similarity(self, text_vec: list[float], playbook_id: str,
                    low_text: str, keys: set[str]) -> "_Score | None":
        """Every component of one candidate's score, kept separable.

        `base` is what the layer would decide on with no hand input and no
        extra feature; `hits` is the discriminator mechanism, `negative` the
        `negative_control` cosine, `keys` the JSON-key Jaccard. Each is
        reported in the `Decision` so a reorder can always be traced to the one
        that moved it, and so a measurement can say what a mechanism *would*
        have contributed without letting it change the result.

        Matching is word-bounded, not a bare substring: `red` must not fire on
        `shared` or `required`, while `wp-config` must still fire inside
        `wp-config-backup` (the `-` is a boundary, so `\\bwp-config\\b` does).
        The bonus saturates — each extra confirming term halves the remaining
        distance to `gamma` — so a class with a long list is not penalised by
        its own length and one hit is worth half of the maximum.
        """
        vectors = self.by_class.get(playbook_id) or []
        if len(vectors) < self.min_entries:
            return None
        base = max(embed_mod.cosine(text_vec, vec) for vec in vectors)
        terms = self.discriminators.get(playbook_id) or []
        hits = [term for term in terms if self._matches(term, low_text)]
        bonus = self.gamma * (1.0 - 0.5 ** len(hits)) if hits else 0.0
        neg_vectors = self.negative.get(playbook_id) or []
        neg = (max(embed_mod.cosine(text_vec, vec) for vec in neg_vectors)
               if neg_vectors else 0.0)
        key_sim = 0.0
        if self.key_weight and keys:
            entry_keys = self.entry_keys.get(playbook_id) or set()
            if entry_keys:
                key_sim = len(keys & entry_keys) / len(keys | entry_keys)
        final = base + bonus + self.key_weight * key_sim
        if self.neg_lambda:
            final -= self.neg_lambda * neg
        if self.neg_threshold is not None and neg >= self.neg_threshold:
            final = 0.0
        return _Score(final, base, hits, neg, key_sim)

    def _matches(self, term: str, low_text: str) -> bool:
        pattern = self._patterns.get(term)
        if pattern is None:
            pattern = re.compile(r"\b" + re.escape(term) + r"\b")
            self._patterns[term] = pattern
        return pattern.search(low_text) is not None

    def rerank(self, finding: dict, group: list) -> tuple[list, Decision]:
        """Reorder one finding's suggestions.

        `group` is in `match_all` RANK order, which is not score order: the
        engine ranks by tier and then by the A-29 order key (prior x dismiss x
        boost), and only reports `score` beside it. Measured on the 187-route
        matrix: one finding has a candidate at rank 2 whose score is *below* the
        delta band while candidates ranked 3-7 are inside it. So the band is a
        filter over the group, never a prefix, and the reorder below is an
        in-place permutation of band positions rather than a rebuild — that is
        what guarantees a candidate outside the band cannot be displaced.
        """
        fid = int(finding.get("id") or (group[0].finding_id if group else 0))
        before = [s.playbook_id for s in group]
        decision = Decision(finding_id=fid, applied=False, reason="", band=[],
                            before=before, after=before, provider=self.provider)
        if len(group) < 2:
            decision.reason = "single candidate"
            return group, decision
        # "Near tie" is a statement about scores, so the reference is the best
        # score in the group, not the score of the rank-1 candidate (they can
        # differ, see the docstring).
        top = max(s.score for s in group)
        band_positions = [i for i, s in enumerate(group)
                          if top - s.score <= self.delta]
        band = [group[i] for i in band_positions]
        decision.band = [s.playbook_id for s in band]
        if len(band) < 2:
            decision.reason = "no near tie"
            return group, decision
        if not self.prepare():
            decision.reason = f"fallback: {self.error}"
            return group, decision

        text = finding_text(finding)
        if not text.strip():
            decision.reason = "fallback: no evidence text"
            return group, decision
        try:
            text_vec = self.embedder.embed([text])[0]
        except Exception as exc:
            decision.reason = f"fallback: embedding failed ({type(exc).__name__})"
            return group, decision

        low_text = " ".join(text.lower().split())
        keys = finding_json_keys(finding)
        sims: dict[str, float] = {}
        for suggestion in band:
            value = self._similarity(text_vec, suggestion.playbook_id, low_text,
                                     keys)
            decision.coverage[suggestion.playbook_id] = len(
                self.by_class.get(suggestion.playbook_id) or [])
            if value is not None:
                sims[suggestion.playbook_id] = value.final
                decision.similarity[suggestion.playbook_id] = value.base
                decision.final_similarity[suggestion.playbook_id] = value.final
                if value.hits:
                    decision.discriminator_hits[suggestion.playbook_id] = value.hits
                if value.negative:
                    decision.negative_similarity[suggestion.playbook_id] = \
                        value.negative
                if value.keys:
                    decision.key_similarity[suggestion.playbook_id] = value.keys
        if len(sims) < 2:
            decision.reason = ("fallback: fewer than 2 band members have corpus "
                               "coverage")
            return group, decision

        # Softmax over (tier score, similarity). The tier score is included so
        # the layer can only overturn a tie when the corpus disagrees clearly;
        # it is not a free vote.
        raw = {pid: self.alpha * dict((s.playbook_id, s.score) for s in band)[pid]
               + self.beta * sims[pid] for pid in sims}
        peak = max(raw.values())
        exp = {pid: pow(2.718281828459045, (value - peak) / self.temperature)
               for pid, value in raw.items()}
        total = sum(exp.values())
        decision.probabilities = {pid: value / total for pid, value in exp.items()}

        # Covered candidates reorder among themselves, in place, at the exact
        # slots they already occupy. Everything else — uncovered band members
        # and candidates outside the band — keeps its index, so the layer can
        # never lift a class over evidence it cannot judge, and can never
        # displace a candidate it was not asked about.
        covered = [i for i in band_positions if group[i].playbook_id in sims]
        ordered = sorted((group[i] for i in covered),
                         key=lambda s: (-decision.probabilities[s.playbook_id],
                                        -s.score, s.playbook_id))
        new_group = list(group)
        for slot, suggestion in zip(covered, ordered):
            new_group[slot] = suggestion
        if [s.playbook_id for s in new_group] == before:
            decision.reason = "tie confirmed: corpus agrees with tier order"
            return group, decision
        decision.applied = True
        decision.reason = "reordered within the tie band by corpus similarity"
        decision.after = [s.playbook_id for s in new_group]
        return new_group, decision


def rerank_all(findings: list[dict], suggestions: list, *,
               embedder=None, entries: list[CorpusEntry] | None = None,
               **kwargs) -> tuple[list, list[Decision]]:
    """Apply the layer to a whole `match_all` result.

    Returns (reordered suggestions, decisions). Grouping is by finding, and the
    relative order of different findings is preserved.
    """
    if entries is None:
        from app.disambiguation.schema import load_corpus
        from app import playbook_engine as pe
        entries, _ = load_corpus(
            known_classes={pb.id for pb in pe.load_playbooks()})
    if embedder is None:
        embedder = embed_mod.from_env()
    if kwargs.get("key_weight") and not kwargs.get("key_vocab"):
        # The vocabulary of *field names* in this scan's observations. It is
        # vocabulary, not supervision: no class label enters it, and it is
        # built from the same findings the layer is already reading.
        vocab: set[str] = set()
        for finding in findings:
            vocab |= finding_json_keys(finding)
        kwargs["key_vocab"] = vocab
    layer = Disambiguator(embedder, entries, **kwargs)
    by_finding: dict[int, list] = {}
    for suggestion in suggestions:
        by_finding.setdefault(suggestion.finding_id, []).append(suggestion)
    lookup = {f.get("id"): f for f in findings}

    out: list = []
    decisions: list[Decision] = []
    seen: set[int] = set()
    for suggestion in suggestions:
        fid = suggestion.finding_id
        if fid in seen:
            continue
        seen.add(fid)
        group = by_finding[fid]
        finding = lookup.get(fid) or {}
        reordered, decision = layer.rerank(finding, group)
        out.extend(reordered)
        decisions.append(decision)
    return out, decisions
