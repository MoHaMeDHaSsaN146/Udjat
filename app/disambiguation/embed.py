"""Embedding providers for the disambiguation layer.

Two implementations, same interface:

- `APIEmbedder` — OpenAI-compatible `POST {base}/embeddings`. Configured only
  from the environment (`EMBED_API_BASE`, `EMBED_MODEL`, `EMBED_API_KEY`), so
  the repository never carries a credential and a machine without one is not
  broken. This is the intended provider: no local training, no model weights
  on disk, no GPU.
- `LexicalEmbedder` — deterministic, dependency-free fallback built from
  hashed tokens and character 4-grams. It is **not** a semantic model and is
  not advertised as one: it matches wording, so it separates classes whose
  evidence vocabulary differs and fails on paraphrase. It exists because the
  layer must degrade to something reproducible when the API is absent or
  failing, and because a deterministic fallback is testable in CI.

The caller (`rerank.py`) does not know which one it holds, and the report
always states which one produced a number.

Failure policy: `APIEmbedder.embed` raises `EmbedError`. It never silently
falls back — the caller decides, because a silent switch would make a measured
result unattributable to a provider.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Protocol, runtime_checkable

log = logging.getLogger(__name__)

CACHE_PATH = Path(__file__).resolve().parents[2] / "data" / "writeups" / "embed_cache.json"
_TOKEN = re.compile(r"[a-z0-9]{2,}")


class EmbedError(RuntimeError):
    """The configured provider could not produce vectors."""


@runtime_checkable
class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, texts: list[str]) -> list[list[float]]: ...


def _normalize(vec: list[float]) -> list[float]:
    norm = math.sqrt(sum(v * v for v in vec))
    return [v / norm for v in vec] if norm else vec


def cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(x * y for x, y in zip(a, b))


class LexicalEmbedder:
    """Hashed bag of tokens, token bigrams and character 4-grams.

    Deterministic across processes: hashing uses blake2b, never `hash()`
    (which is salted per process and would make cached vectors meaningless).

    No random sign flipping. The first version used signed hashing at 512
    dimensions and produced noise on short texts — measured on a two-sentence
    case: an unrelated class scored 0.058 against an on-topic one at 0.032.
    Collisions now only ever add positive mass, the dimension is larger, and
    whole tokens outweigh character fragments, which is what makes "apache
    status" match "Apache Status" reliably.
    """

    name = "lexical-v2"

    def __init__(self, dim: int = 2048) -> None:
        self.dim = dim

    def _features(self, text: str) -> list[tuple[str, float]]:
        low = " ".join((text or "").lower().split())
        words = _TOKEN.findall(low)
        feats: list[tuple[str, float]] = [(f"tok:{w}", 1.0) for w in words]
        feats.extend((f"big:{a}_{b}", 0.6) for a, b in zip(words, words[1:]))
        squashed = re.sub(r"[^a-z0-9]+", "", low)
        feats.extend((f"chr:{squashed[i:i + 4]}", 0.3)
                     for i in range(max(0, len(squashed) - 3)))
        return feats

    def embed(self, texts: list[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for text in texts:
            vec = [0.0] * self.dim
            weights: dict[str, float] = {}
            for feat, weight in self._features(text):
                weights[feat] = weights.get(feat, 0.0) + weight
            for feat, weight in weights.items():
                digest = hashlib.blake2b(feat.encode(), digest_size=8).digest()
                index = int.from_bytes(digest[:4], "big") % self.dim
                # sublinear tf keeps a repeated boilerplate word from dominating
                vec[index] += 1.0 + math.log(1.0 + weight)
            out.append(_normalize(vec))
        return out


class APIEmbedder:
    """OpenAI-compatible embeddings endpoint."""

    def __init__(self, base: str, model: str, api_key: str = "",
                 timeout: int = 30, cache_path: Path | None = None) -> None:
        self.base = base.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.dim = 0  # learned from the first response
        self.name = f"api:{model}"
        self._cache_path = cache_path if cache_path is not None else CACHE_PATH
        self._cache: dict[str, list[float]] = self._load_cache()

    # -- cache -------------------------------------------------------------
    def _key(self, text: str) -> str:
        return hashlib.sha256(f"{self.model}\x00{text}".encode()).hexdigest()

    def _load_cache(self) -> dict[str, list[float]]:
        try:
            return json.loads(self._cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _save_cache(self) -> None:
        try:
            self._cache_path.parent.mkdir(parents=True, exist_ok=True)
            self._cache_path.write_text(json.dumps(self._cache), encoding="utf-8")
        except OSError as exc:  # a read-only tree must not break a scan
            log.warning("embed cache not written: %s", exc)

    # -- provider ----------------------------------------------------------
    def _post(self, batch: list[str]) -> list[list[float]]:
        body = json.dumps({"model": self.model, "input": batch}).encode()
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(f"{self.base}/embeddings", data=body,
                                     headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read(500).decode("utf-8", "replace")
            except OSError:
                pass
            raise EmbedError(f"embeddings HTTP {exc.code}: {detail[:200]}")
        except (OSError, ValueError, TimeoutError) as exc:
            raise EmbedError(f"embeddings call failed ({self.base}): {exc}")
        try:
            rows = sorted(payload["data"], key=lambda row: row.get("index", 0))
            vectors = [list(map(float, row["embedding"])) for row in rows]
        except (KeyError, TypeError, ValueError) as exc:
            raise EmbedError(f"unexpected embeddings response: {exc}")
        if len(vectors) != len(batch):
            raise EmbedError(
                f"asked for {len(batch)} vectors, got {len(vectors)}")
        if vectors and not self.dim:
            self.dim = len(vectors[0])
        return [_normalize(vec) for vec in vectors]

    def embed(self, texts: list[str]) -> list[list[float]]:
        missing = [t for t in dict.fromkeys(texts) if self._key(t) not in self._cache]
        if missing:
            fresh = self._post(missing)
            for text, vec in zip(missing, fresh):
                self._cache[self._key(text)] = vec
            self._save_cache()
        return [self._cache[self._key(t)] for t in texts]


def from_env(allow_fallback: bool = True) -> Embedder | None:
    """Configured provider, or the lexical fallback, or None.

    Returns None only when `allow_fallback` is False and no API is configured —
    the caller then reports the layer as unavailable rather than silently
    measuring a different provider than the one it claims to use.

    The lexical fallback is selectable because the weighting is a measured
    choice, not an obvious one: `UDJAT_LEXICAL_EMBEDDER` takes `lexical-v2`
    (flat tf — **still the default**, see below), `lexical-v3` (TF-IDF) or
    `lexical-v3-nochar` (TF-IDF without the character 4-grams). An unknown
    value is not an error — it falls back to the default, because a typo in an
    environment variable must not make a scan refuse to run.

    Why v2 is still the default: measured on all 561 routes (2026-10-26,
    `labs/disambig/REPORT-2026-10-26-v3.md`), TF-IDF alone moved the top-1
    total by **+0** (8 improved / 2 regressed, identical to v2) and it widened
    one of the two collisions while narrowing the other. Changing the default
    for a measured non-improvement would be the kind of unearned change this
    layer exists to avoid. The improvement that did measure is the
    per-class `discriminators` field, which is provider-independent.
    """
    base = os.environ.get("EMBED_API_BASE", "").strip()
    model = os.environ.get("EMBED_MODEL", "").strip()
    if base and model:
        return APIEmbedder(base, model, os.environ.get("EMBED_API_KEY", "").strip())
    if allow_fallback:
        return lexical_from_env()
    return None


def lexical_from_env() -> Embedder:
    """The deterministic fallback, selected by `UDJAT_LEXICAL_EMBEDDER`.

    Unset (or unrecognised) means `lexical-v2`, the measured default. v3 is
    opt-in: it is built, tested and selectable, but it did not measure better
    than v2, so it does not get to be the default on the strength of its
    theory.
    """
    kind = os.environ.get("UDJAT_LEXICAL_EMBEDDER", "").strip().lower()
    if kind in ("lexical-v3", "v3"):
        from app.disambiguation.lexical_v3 import TfidfLexicalEmbedder
        return TfidfLexicalEmbedder()
    if kind in ("lexical-v3-nochar", "v3-nochar"):
        from app.disambiguation.lexical_v3 import TfidfLexicalEmbedder
        return TfidfLexicalEmbedder(use_char=False)
    return LexicalEmbedder()


def describe(embedder: Embedder | None) -> dict:
    if embedder is None:
        return {"provider": None, "note": "no embedder configured"}
    return {"provider": embedder.name, "dim": embedder.dim,
            "semantic": isinstance(embedder, APIEmbedder)}
