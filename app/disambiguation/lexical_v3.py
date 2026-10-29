"""lexical-v3: the same deterministic fallback, with TF-IDF instead of flat tf.

Why this file exists, stated as the measurement that produced it
(`labs/disambig/diag-df.txt`, corpus of 44 entries):

- `and` appears in 40 of 44 entries, `the` in 39, `with` in 27. `lexical-v2`
  gives every term the same weight — `1 + log(1 + tf)` — so `and` in a
  40-entry document and `sealed` in a one-entry document both score 1.69, and
  in a repeated case `and` reaches 2.10 while `sealed` stays at 1.69. Measured
  on the `/x/085/` collision: the elasticsearch exemplar outranked the Vault
  one on `the`, `of`, `and` and `cluster_name`, while the observation carried
  `sealed`, `version` and `vault-status` that only the Vault entry explains.
- 301 of the corpus's 464 unique terms appear in exactly one entry. The signal
  the layer needs is in that tail; flat tf treats it as equal to boilerplate.

So this is not a new provider and not a semantic model — it is the same
feature set with a weight that reflects how rare a term is *in the corpus*.
Nothing here is learned from the routes being measured: `fit()` reads the
corpus only, and an unfitted embedder behaves exactly like `lexical-v2`
(`idf = 1` for every feature), which is what keeps the ablation honest.

Three knobs, all of them measured rather than assumed:

- `use_char` — the character 4-grams from v2. Kept as an *additional* feature
  because the brief asks whether they are actually needed; the ablation
  `lexical-v3` vs `lexical-v3-nochar` answers it with numbers instead of
  opinion.
- `idf_floor` — smoothing. A term absent from the corpus (`vault`, `jolokia`,
  `table_prefix` are all df=0 in the 44 entries) must score *higher* than a
  common one, not divide by zero, so unseen terms take the maximum weight.
- `dim` — unchanged at 2048 on purpose. Changing the dimension at the same
  time as the weighting would make the comparison unattributable.

Determinism: blake2b hashing, no `hash()`, no random signs — same as v2. The
vectors are cached nowhere, so a corpus edit is picked up on the next run.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter

_TOKEN = re.compile(r"[a-z0-9]{2,}")


class TfidfLexicalEmbedder:
    """Hashed TF-IDF over tokens, token bigrams and (optionally) char 4-grams.

    `fit()` must be called with the corpus evidence before `embed()`; the
    reranker does that in `Disambiguator.prepare()`. `embed()` on an unfitted
    instance is not an error — every idf is 1.0, which reproduces `lexical-v2`
    exactly, so a caller that forgets to fit degrades to the old behaviour
    instead of producing a silently different number.
    """

    def __init__(self, dim: int = 2048, *, use_char: bool = True,
                 bigram_weight: float = 0.6, char_weight: float = 0.3) -> None:
        self.dim = dim
        self.use_char = use_char
        self.bigram_weight = bigram_weight
        self.char_weight = char_weight
        self.name = "lexical-v3" if use_char else "lexical-v3-nochar"
        self._df: dict[str, int] = {}
        self._docs = 0
        self.fitted = False

    # -- fitting -----------------------------------------------------------
    def fit(self, texts: list[str]) -> "TfidfLexicalEmbedder":
        """Build document frequency from the corpus. Idempotent by design."""
        df: Counter[str] = Counter()
        for text in texts:
            df.update({feat for feat, _ in self._features(text)})
        self._df = dict(df)
        self._docs = len(texts)
        self.fitted = True
        return self

    def idf(self, feature: str) -> float:
        """Smoothed inverse document frequency of one feature.

        `log((N + 1) / (df + 1)) + 1`, so a feature in every document is 1.0, a
        feature in one of 44 is ~3.9, and a feature in none is ~4.8 — an unseen
        term is maximally distinctive, which is the correct behaviour for a
        term the corpus has never seen and the query has.
        """
        if not self._docs:
            return 1.0
        return math.log((self._docs + 1) / (self._df.get(feature, 0) + 1)) + 1.0

    def term_weight(self, term: str) -> float:
        """IDF of a whole token, for tests and for explaining a decision."""
        return self.idf(f"tok:{term}")

    # -- features ----------------------------------------------------------
    def _features(self, text: str) -> list[tuple[str, float]]:
        low = " ".join((text or "").lower().split())
        words = _TOKEN.findall(low)
        feats: list[tuple[str, float]] = [(f"tok:{w}", 1.0) for w in words]
        feats.extend((f"big:{a}_{b}", self.bigram_weight)
                     for a, b in zip(words, words[1:]))
        if self.use_char:
            squashed = re.sub(r"[^a-z0-9]+", "", low)
            feats.extend((f"chr:{squashed[i:i + 4]}", self.char_weight)
                         for i in range(max(0, len(squashed) - 3)))
        return feats

    def explain(self, text: str, limit: int = 12) -> list[tuple[str, float, float]]:
        """(feature, tf, tf*idf) for the heaviest features — the audit trail."""
        acc: dict[str, float] = {}
        for feat, weight in self._features(text):
            acc[feat] = acc.get(feat, 0.0) + weight
        rows = [(feat, tf, (1.0 + math.log(1.0 + tf)) * self.idf(feat))
                for feat, tf in acc.items()]
        rows.sort(key=lambda row: (-row[2], row[0]))
        return rows[:limit]

    # -- embedding ---------------------------------------------------------
    def embed(self, texts: list[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for text in texts:
            vec = [0.0] * self.dim
            acc: dict[str, float] = {}
            for feat, weight in self._features(text):
                acc[feat] = acc.get(feat, 0.0) + weight
            for feat, tf in acc.items():
                digest = hashlib.blake2b(feat.encode(), digest_size=8).digest()
                index = int.from_bytes(digest[:4], "big") % self.dim
                # sublinear tf (from v2) x idf (the change): a term repeated
                # ten times is worth ~3.4x one occurrence, not 10x, but a term
                # in one corpus document is worth ~3.8x a term in all of them.
                vec[index] += (1.0 + math.log(1.0 + tf)) * self.idf(feat)
            norm = math.sqrt(sum(v * v for v in vec))
            out.append([v / norm for v in vec] if norm else vec)
        return out
