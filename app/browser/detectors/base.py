"""Detector contract: sources, sinks, probe, verify.

Every detector is an independent module registered in
``app.browser.detectors.DETECTORS``.  A detector may only look at an
:class:`~app.browser.manager.Observation`; it cannot open a page, change the
network guard or write a finding directly.  This is what keeps a new detector
from quietly widening what the browser is allowed to do.

Proof rules
-----------
* a finding requires a :class:`Probe` whose unique token is visible in the
  evidence (a sink call, an execution hit, a blocked navigation, or a polluted
  property);
* a detector that cannot prove anything returns ``None`` and may explain why
  through :meth:`Detector.inconclusive` — the runner records that as a note,
  never as a finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from app.browser.manager import Observation

# A browser sends the query string it was given.  Encoding every quote and
# angle bracket makes a payload invisible to any sink that reads the *raw* URL
# (``location.href.substring(...)`` is a common one) and the page then reflects
# a harmless ``%27``.  Only the characters that would change the query's own
# structure are escaped; everything else stays literal, as a human tester would
# send it.
_VALUE_SAFE = "!$'()*,/:;<=>?@[]^_`{|}~\""


def encode_param(value: str) -> str:
    return quote(str(value), safe=_VALUE_SAFE)


@dataclass(frozen=True)
class Candidate:
    url: str
    params: tuple[str, ...] = ()
    source: str = ""

    def with_param(self, param: str, value: str) -> str:
        parts = urlsplit(self.url)
        # SPA routes keep their query in the fragment (Juice Shop's
        # ``/#/search?q=`` is the canonical example).  Injecting into the
        # server query there tests a JSON/API endpoint, not the DOM page the
        # browser actually renders.  Prefer the fragment when it is a route or
        # already carries the parameter; otherwise keep the normal URL query.
        if "?" in parts.fragment or parts.fragment.startswith("/"):
            route, _, fragment_query = parts.fragment.partition("?")
            pairs = parse_qsl(fragment_query, keep_blank_values=True)
            found = False
            out: list[tuple[str, str]] = []
            for name, old in pairs:
                if name == param:
                    out.append((name, value))
                    found = True
                else:
                    out.append((name, old))
            if not found:
                out.append((param, value))
            fragment_query = "&".join(
                f"{encode_param(name)}={encode_param(val)}" for name, val in out
            )
            return urlunsplit((parts.scheme, parts.netloc, parts.path,
                               parts.query, route + "?" + fragment_query))

        pairs = parse_qsl(parts.query, keep_blank_values=True)
        found = False
        out = []
        for name, old in pairs:
            if name == param:
                out.append((name, value))
                found = True
            else:
                out.append((name, old))
        if not found:
            out.append((param, value))
        query = "&".join(f"{encode_param(name)}={encode_param(val)}" for name, val in out)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))

    def with_fragment(self, fragment: str) -> str:
        """Keep the query (including a valid seed value) and set the fragment.

        A browser sends the query to the server but never sends the fragment.
        That split is useful when a server validates the query value while the
        page's own JS reads the whole ``location.href``: the server can accept
        the seed and the fragment can still reach the client-side sink.
        """
        parts = urlsplit(self.url)
        return urlunsplit((parts.scheme, parts.netloc, parts.path,
                            parts.query, fragment))

    def with_query_pair(self, key: str, value: str) -> str:
        """Append a *new* query key instead of replacing an existing value.

        Prototype pollution through a query parser is keyed by the parameter
        name (``?__proto__[x]=1``), not by a value it might re-parse.  Keeping
        this separate from :meth:`with_param` is what lets a probe cover both
        shapes without pretending one is the other.
        """
        parts = urlsplit(self.url)
        pair = f"{encode_param(key)}={encode_param(value)}"
        if "?" in parts.fragment or parts.fragment.startswith("/"):
            route, _, fragment_query = parts.fragment.partition("?")
            fragment_query = f"{fragment_query}&{pair}" if fragment_query else pair
            return urlunsplit((parts.scheme, parts.netloc, parts.path,
                               parts.query, route + "?" + fragment_query))
        query = f"{parts.query}&{pair}" if parts.query else pair
        return urlunsplit((parts.scheme, parts.netloc, parts.path, query,
                           parts.fragment))


@dataclass(frozen=True)
class Probe:
    detector: str
    candidate_url: str
    url: str
    token: str
    param: str = ""
    payload: str = ""
    action: str = ""
    note: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    detector: str
    category: str
    url: str
    param: str
    source: str
    sink: str
    evidence: tuple[str, ...]
    confidence: str = "high"
    runs_ok: int = 1
    runs_total: int = 1

    def key(self) -> tuple[str, str, str]:
        return (self.detector, self.url, self.param)

    def as_dict(self, confirmations: int) -> dict[str, Any]:
        return {
            "detector": self.detector,
            "category": self.category,
            "url": self.url,
            "param": self.param,
            "source": self.source,
            "sink": self.sink,
            "evidence": list(self.evidence),
            "confidence": self.confidence,
            "confirmations": confirmations,
            "runs_ok": self.runs_ok,
            "runs_total": self.runs_total,
        }


class Detector:
    name = ""
    category = "CLIENT"
    needs_params = True

    def probes(self, candidate: Candidate) -> list[Probe]:  # pragma: no cover - abstract
        raise NotImplementedError

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:  # pragma: no cover
        raise NotImplementedError

    def evaluate_many(self, probe: Probe, obs: Observation) -> list[Finding]:
        """Most detectors prove at most one finding per probe."""
        found = self.evaluate(probe, obs)
        return [found] if found else []

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        """Why a probe produced no finding (empty string when nothing to say)."""
        return ""


# ------------------------------------------------------------------ helpers
def hits_of(obs: Observation, kind: str, token: str) -> list[dict[str, Any]]:
    return [
        h for h in obs.hits
        if str(h.get("kind")) == kind and str(h.get("token")) == token
    ]


def sink_events(obs: Observation, token: str) -> list[dict[str, Any]]:
    """Sink calls whose recorded argument actually contains this run's token."""
    out = []
    for event in obs.events:
        detail = str(event.get("detail") or "")
        if token and token in detail:
            out.append(event)
    return out


def describe_event(event: dict[str, Any]) -> str:
    sink = event.get("sink") or "?"
    stack = str(event.get("stack") or "").replace("\n", " ")
    stack = re.sub(r"\s+", " ", stack)[:180]
    return f"sink {sink} received the canary" + (f" (caller: {stack})" if stack else "")


def pp_value(obs: Observation) -> str:
    value = obs.snapshot.get("pp")
    return "" if value is None else str(value)


def text_has(text: str, *needles: str, window: int = 40) -> bool:
    """True when every needle appears, with the first two within ``window``.

    The window is what keeps an unrelated ``9359`` elsewhere on the page from
    turning into a CSTI finding: the evaluated marker and the canary must be
    neighbours in the rendered text.
    """
    if not needles or not text:
        return False
    low = text
    positions = []
    for needle in needles:
        idx = low.find(needle)
        if idx < 0:
            return False
        positions.append(idx)
    return max(positions) - min(positions) <= window
