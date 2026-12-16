"""Optional Anthropic second opinion for the matcher's documentation gray zone.

WHY THIS EXISTS
A machine document is evidence only when the target actually serves it. The
deterministic guard in `app/playbook_engine.py` decides that from structure
(content type, route shape, grammar completeness). Two shapes stay genuinely
ambiguous: a real artifact on a route that reads as documentation, and a
documentation page that serves a complete-looking sample. This module asks ONE
question about that gray zone and returns a verdict that is recorded ALONGSIDE
the deterministic evidence.

CONTRACT (deliberately narrow)
* Opt-in only: enabled by `UDJAT_LLM_REVIEW=1` plus an `ANTHROPIC_API_KEY`.
  Unset -> `from_env()` returns None and the matcher is bit-for-bit its old
  deterministic self.
* One call, one question, `temperature=0`, JSON-only answer (assistant prefill
  makes the reply a JSON object even though the API has no strict JSON mode).
* The input is value-free structural metadata (media type, route, body length,
  grammar counts, field names). The response BODY is never sent; a caller that
  wants an excerpt must opt in with `UDJAT_LLM_EXCERPT=1`, and even then the
  excerpt is capped and redacted by `_redact`.
* Every call is cached by a signature hash, so re-scoring the same response
  signature is free and deterministic.
* Every decision is logged as one JSON line: input facts, model, cached flag,
  raw model output, parsed verdict, and the effect on the final decision.
* Any failure (unset key, HTTP error, timeout, unparseable output, unknown
  label) returns a Verdict carrying `error`; the caller falls back to the
  deterministic guard. The tool never depends on this connection.

Stdlib only, matching `app/llm.py`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from app.config import DATA_DIR

log = logging.getLogger(__name__)

PROMPT_VERSION = "doc-copy-v1"
DEFAULT_MODEL = "claude-sonnet-4-6"
ANTHROPIC_VERSION = "2023-06-01"
MAX_TOKENS = 200
TIMEOUT = 25

SYSTEM = (
    "You classify one observed HTTP response for an authorized web assessment. "
    "Decide whether the captured bytes are the REAL answer of a service endpoint "
    "or a DOCUMENTATION COPY: an article, tutorial, or reference page that quotes "
    "the same document as an example. Judge only from the structural facts given. "
    "Reply with a single JSON object and nothing else: "
    '{"label": "real_response" | "documentation_copy", "confidence": 0.0-1.0, '
    '"reason": "short"}'
)

LABELS = ("real_response", "documentation_copy")

_SETUP_HELP = (
    "The Anthropic gray-zone reviewer is off. To enable it set "
    "UDJAT_LLM_REVIEW=1 and ANTHROPIC_API_KEY=<key>; the deterministic "
    "documentation guard keeps deciding on its own until then."
)

_SECRET_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]+-----[\s\S]*?-----END [A-Z ]+-----"
    r"|\$2[aby]\$\d\d\$[./A-Za-z0-9]{20,}|\$apr1\$[./A-Za-z0-9]{8,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,})")


def _cache_path() -> Path:
    raw = os.environ.get("UDJAT_LLM_REVIEW_CACHE")
    return Path(raw).expanduser() if raw else DATA_DIR / "llm_verdict_cache.json"


def _log_path() -> Path:
    raw = os.environ.get("UDJAT_LLM_REVIEW_LOG")
    return Path(raw).expanduser() if raw else DATA_DIR / "llm_verdict.jsonl"


def enabled() -> bool:
    """The operator turned the layer on (credentials are checked separately)."""
    flag = os.environ.get("UDJAT_LLM_REVIEW", "").strip().lower()
    return flag in ("1", "true", "yes", "on")


def provider() -> str:
    name = os.environ.get("UDJAT_LLM_REVIEW_PROVIDER", "anthropic")
    return name.strip().lower() or "anthropic"


def _redact(text: str) -> str:
    return _SECRET_RE.sub("[redacted]", text or "")


@dataclass
class Verdict:
    """One classification. `error` non-empty means "fall back, no decision"."""

    label: str = ""
    confidence: float = 0.0
    reason: str = ""
    cached: bool = False
    model: str = ""
    signature: str = ""
    raw: str = ""
    error: str = ""


def signature(meta: dict) -> str:
    """Stable hash of the facts the decision is allowed to depend on."""
    payload = {key: meta.get(key) for key in (
        "format", "media", "route", "doc_route", "length", "lines",
        "colon_records", "ini_sections", "spec_paths", "json_root_keys",
        "live_form", "excerpt")}
    blob = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(f"{PROMPT_VERSION}|{blob}".encode("utf-8")).hexdigest()[:32]


class Reviewer:
    """Cached Anthropic reviewer. Construct via `from_env()`."""

    def __init__(self, *, api_key: str, model: str = DEFAULT_MODEL,
                 base_url: str = "https://api.anthropic.com",
                 cache_path: Path | None = None,
                 log_path: Path | None = None, include_excerpt: bool = False,
                 transport=None):
        self.api_key = api_key
        self.model = model or DEFAULT_MODEL
        self.base_url = (base_url or "https://api.anthropic.com").rstrip("/")
        self.cache_path = Path(cache_path) if cache_path else _cache_path()
        self.log_path = Path(log_path) if log_path else _log_path()
        self.include_excerpt = include_excerpt
        self._transport = transport or self._http

    # -- cache ---------------------------------------------------------
    def _load_cache(self) -> dict:
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _store_cache(self, cache: dict) -> None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.cache_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(cache, indent=1, sort_keys=True),
                           encoding="utf-8")
            tmp.replace(self.cache_path)
        except OSError as exc:          # a cache failure must never decide
            log.warning("llm_verdict cache write failed: %s", exc)

    # -- transport -----------------------------------------------------
    def _http(self, body: dict) -> str:
        request = urllib.request.Request(
            f"{self.base_url}/v1/messages",
            data=json.dumps(body).encode("utf-8"),
            headers={"content-type": "application/json",
                     "x-api-key": self.api_key,
                     "anthropic-version": ANTHROPIC_VERSION},
            method="POST")
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                payload = json.loads(response.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            try:
                detail = exc.read(600).decode("utf-8", "replace")
            except (OSError, ValueError):
                detail = ""
            raise RuntimeError(f"HTTP {exc.code}: {detail[:300]}")
        except (OSError, ValueError, TimeoutError) as exc:
            raise RuntimeError(f"transport: {type(exc).__name__}: {exc}")
        blocks = payload.get("content") if isinstance(payload, dict) else None
        if not isinstance(blocks, list):
            raise RuntimeError("unexpected response shape")
        return "".join(str(block.get("text") or "") for block in blocks
                       if isinstance(block, dict))

    # -- the one question ---------------------------------------------
    def _facts(self, meta: dict) -> dict:
        facts = {key: meta.get(key) for key in (
            "format", "media", "route", "doc_route", "length", "lines",
            "colon_records", "ini_sections", "spec_paths", "json_root_keys",
            "live_form") if meta.get(key) not in (None, "", [], {})}
        if self.include_excerpt:
            facts["excerpt"] = _redact(str(meta.get("excerpt") or ""))[:400]
        return facts

    def review(self, meta: dict) -> Verdict:
        sig = signature(meta)
        cache = self._load_cache()
        hit = cache.get(sig)
        if isinstance(hit, dict) and hit.get("label") in LABELS:
            return Verdict(label=str(hit["label"]),
                           confidence=float(hit.get("confidence") or 0.0),
                           reason=str(hit.get("reason") or ""), cached=True,
                           model=str(hit.get("model") or ""), signature=sig)
        body = {
            "model": self.model,
            "max_tokens": MAX_TOKENS,
            "temperature": 0,
            "system": SYSTEM,
            "messages": [
                {"role": "user", "content": json.dumps(self._facts(meta),
                                                       sort_keys=True)},
                # Prefill makes the answer a JSON object on the wire. Anthropic
                # has no response_format parameter; this is the documented way
                # to force it.
                {"role": "assistant", "content": "{"},
            ],
        }
        try:
            raw = self._transport(body)
        except RuntimeError as exc:
            return Verdict(error=str(exc)[:300], signature=sig, model=self.model)
        except Exception as exc:  # noqa: BLE001 - any failure must fall back
            return Verdict(error=f"{type(exc).__name__}: {exc}"[:300],
                           signature=sig, model=self.model)
        parsed, error = _parse(raw)
        if error:
            return Verdict(error=error, signature=sig, model=self.model,
                           raw=str(raw)[:600])
        cache[sig] = {"label": parsed["label"],
                      "confidence": parsed["confidence"],
                      "reason": parsed["reason"],
                      "model": self.model,
                      "prompt_version": PROMPT_VERSION,
                      "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        self._store_cache(cache)
        return Verdict(label=parsed["label"], confidence=parsed["confidence"],
                       reason=parsed["reason"], model=self.model,
                       signature=sig, raw=str(raw)[:600])

    # -- audit ---------------------------------------------------------
    def log(self, meta: dict, verdict: Verdict | None, effect: str,
            finding_id=None) -> None:
        """One audit line per decision: input facts, output, final effect."""
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "prompt_version": PROMPT_VERSION,
            "finding_id": finding_id,
            "signature": signature(meta),
            "input": self._facts(meta),
            "model": (verdict.model if verdict else self.model),
            "cached": bool(verdict and verdict.cached),
            "output": {
                "label": verdict.label if verdict else "",
                "confidence": verdict.confidence if verdict else 0.0,
                "reason": verdict.reason if verdict else "",
                "raw": _redact(verdict.raw) if verdict else "",
                "error": verdict.error if verdict else "reviewer-unavailable",
            },
            "effect": effect,
        }
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True) + "\n")
        except OSError as exc:
            log.warning("llm_verdict log write failed: %s", exc)


def _json_object(text: str) -> dict | None:
    """The first complete JSON object in `text`, or None."""
    text = str(text or "")
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    in_string = False
    escaped = False
    for index in range(start, len(text)):
        char = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                try:
                    data = json.loads(text[start:index + 1])
                except ValueError:
                    return None
                return data if isinstance(data, dict) else None
    return None


def _parse(raw: str) -> tuple[dict, str]:
    """Parse the model answer. Returns (verdict, error).

    The request prefills the assistant turn with "{", so the completion is the
    REST of the object. A provider that ignores the prefill (or a test double)
    may answer with the whole object, so both shapes are accepted.
    """
    raw = str(raw or "")
    data = _json_object(raw)
    if data is None and not raw.lstrip().startswith("{"):
        data = _json_object("{" + raw)
    if data is None:
        return {}, "unparseable: no complete JSON object"
    label = str(data.get("label") or "").strip().lower()
    if label not in LABELS:
        return {}, f"unknown label {label!r}"
    try:
        confidence = float(data.get("confidence"))
    except (TypeError, ValueError):
        return {}, "confidence is not a number"
    confidence = max(0.0, min(1.0, confidence))
    return ({"label": label, "confidence": confidence,
             "reason": str(data.get("reason") or "")[:200]}, "")


def _openai_transport(url: str, model: str, api_key: str):
    """OpenAI-compatible transport: same question, same JSON contract.

    Any `/chat/completions`-shaped endpoint works, with or without a key, so
    the layer is not tied to one vendor (the operator may point it at a paid
    API or at a keyless public endpoint). The Anthropic-shaped request built by
    `Reviewer.review` already carries the system prompt, the user facts and the
    `{` prefill, so the messages are forwarded unchanged.
    """
    def transport(body: dict) -> str:
        # The Anthropic request carries the classification instruction in a
        # top-level `system` field; /chat/completions has no such field. The
        # first live run of this transport forwarded only `messages`, so the
        # model received the facts and the "{" prefill with NO instruction and
        # answered by writing an example document (a passwd sample, a spec
        # example) instead of a verdict. Cheap to get wrong, cheap to pin:
        # prepend the system turn whenever there is one.
        messages = list(body.get("messages") or [])
        system = str(body.get("system") or "").strip()
        if system:
            messages.insert(0, {"role": "system", "content": system})
        payload = {
            "model": model,
            "messages": messages,
            "temperature": body.get("temperature", 0),
            "max_tokens": body.get("max_tokens", MAX_TOKENS),
        }
        headers = {"content-type": "application/json"}
        if api_key:
            headers["authorization"] = f"Bearer {api_key}"
        request = urllib.request.Request(
            url, data=json.dumps(payload).encode("utf-8"),
            headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                data = json.loads(response.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            try:
                detail = exc.read(400).decode("utf-8", "replace")
            except (OSError, ValueError):
                detail = ""
            raise RuntimeError(f"HTTP {exc.code}: {detail[:200]}")
        except (OSError, ValueError, TimeoutError) as exc:
            raise RuntimeError(f"transport: {type(exc).__name__}: {exc}")
        try:
            text = str(data["choices"][0]["message"].get("content") or "")
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise RuntimeError(f"unexpected response shape: {exc}")
        # The prefill makes the completion the REST of the object; a provider
        # that ignores it returns the whole object, which _parse also accepts.
        return text if text.lstrip().startswith("{") else "{" + text
    return transport


def from_env() -> Reviewer | None:
    """The reviewer the environment asks for, or None (deterministic path).

    Two providers:
      * `anthropic` (default): `ANTHROPIC_API_KEY`, optional `ANTHROPIC_MODEL`
        and `ANTHROPIC_BASE_URL`.
      * `openai` (any OpenAI-compatible `/chat/completions`):
        `UDJAT_LLM_REVIEW_URL` (full endpoint) or `LLM_API_BASE`, plus
        `UDJAT_LLM_REVIEW_MODEL`/`LLM_MODEL` and an optional
        `UDJAT_LLM_REVIEW_KEY`/`LLM_API_KEY` (a keyless public endpoint needs
        no key).
    Missing configuration returns None, i.e. the deterministic guard decides,
    which is the same fallback every failed call takes.
    """
    if not enabled():
        return None
    include_excerpt = os.environ.get("UDJAT_LLM_EXCERPT", "").strip() \
        in ("1", "true", "yes", "on")
    if provider() in ("openai", "openai-compatible", "generic"):
        url = os.environ.get("UDJAT_LLM_REVIEW_URL", "").strip()
        base = os.environ.get("LLM_API_BASE", "").strip().rstrip("/")
        if not url:
            if not base:
                return None
            url = f"{base}/chat/completions"
        model = (os.environ.get("UDJAT_LLM_REVIEW_MODEL", "").strip()
                 or os.environ.get("LLM_MODEL", "").strip())
        if not model:
            return None
        key = (os.environ.get("UDJAT_LLM_REVIEW_KEY", "").strip()
               or os.environ.get("LLM_API_KEY", "").strip())
        return Reviewer(api_key=key, model=model, base_url=url,
                        include_excerpt=include_excerpt,
                        transport=_openai_transport(url, model, key))
    api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if not api_key:
        return None
    return Reviewer(
        api_key=api_key,
        model=os.environ.get("ANTHROPIC_MODEL", DEFAULT_MODEL),
        base_url=os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com"),
        include_excerpt=include_excerpt)
