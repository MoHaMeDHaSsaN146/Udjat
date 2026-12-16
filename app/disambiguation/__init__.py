"""Probabilistic disambiguation layer (corpus-driven tie-breaking).

Public surface:

    from app.disambiguation import rerank_all, load_corpus, from_env

`rerank_all` takes the findings and the `match_all` suggestions and returns the
same suggestions, reordered inside near-tie bands only, plus one `Decision` per
finding that records what was done and why. It never adds or removes a
suggestion.
"""

from app.disambiguation.embed import (Embedder, EmbedError, LexicalEmbedder,
                                      from_env, lexical_from_env)
from app.disambiguation.lexical_v3 import TfidfLexicalEmbedder
from app.disambiguation.rerank import Decision, Disambiguator, rerank_all
from app.disambiguation.schema import CorpusEntry, load_corpus

__all__ = ["Embedder", "EmbedError", "LexicalEmbedder", "TfidfLexicalEmbedder",
           "from_env", "lexical_from_env",
           "Decision", "Disambiguator", "rerank_all", "CorpusEntry",
           "load_corpus"]
