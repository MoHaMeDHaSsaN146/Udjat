"""CSS injection: does a parameter reach a style context unescaped?

The probe sends two bounded GETs: the baseline, then the same route with a
random marker followed by a CSS rule.  It confirms only when the complete
``marker{--udjat:marker}`` string is found inside a ``<style>`` block or a
``style="..."`` attribute.  A marker that appears in ordinary HTML, or a rule
whose braces were stripped, is negative: the page reflects text, not CSS.

No listener is started, no external URL is fetched, and no stored value is
changed.  The check proves the sink; it deliberately does not attempt the
attribute-selector exfiltration oracle described in
``techniques/css-exfiltration.yaml`` (that remains a manual dossier).
"""
from __future__ import annotations

import re
import uuid

from app.capabilities import _query
from app.capabilities.base import Context, READ_ONLY, Result, text

NAME = "css_injection_probe"
CATEGORY = "CLIENT"
MODE = "probe"
INTENT = READ_ONLY
ANONYMOUS = True

_HINTS = (r"style|css|theme|color|template|preview|profile",)
_STYLE_BLOCK = re.compile(r"<style\b[^>]*>(.*?)</style>", re.I | re.S)
_STYLE_ATTR = re.compile(
    r"""\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I | re.S)


def _css_contexts(body: str):
    """Every style block and style-attribute value in the served HTML."""
    for match in _STYLE_BLOCK.finditer(body):
        yield match.group(1)
    for match in _STYLE_ATTR.finditer(body):
        value = match.group(1) or match.group(2) or match.group(3) or ""
        yield value


def _rules_in_context(body: str, payload: str) -> int:
    """How many style contexts carry the whole rule, braces included."""
    return sum(1 for context in _css_contexts(body) if payload in context)


def run(ctx: Context) -> list[Result]:
    route, param = _query.resolve(ctx, "css")
    if not route or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No CSS-styled parameter in the inventory",
            "profile.routes.css with a query parameter is required; the "
            "probe never guesses a style sink")]

    url = ctx.url(route)
    baseline = ctx.get(url)
    status = int(baseline.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked", "The page could not be reached",
            f"GET {route}: {baseline.get('error') or 'no response'}",
            url=url)]
    if status in (401, 403):
        return [Result(
            NAME, CATEGORY, "blocked", "The page requires a session",
            f"GET {route} -> HTTP {status}; the probe has no session to read "
            "the style sink", url=url, status=status)]

    marker = "udjat" + uuid.uuid4().hex[:10]
    payload = f"{marker}{{--udjat:{marker}}}"
    target = _query.with_value(url, param, payload)
    probe = ctx.get(target)
    probe_status = int(probe.get("status") or 0)
    if probe_status == 0:
        return [Result(
            NAME, CATEGORY, "blocked", "The injected page could not be reached",
            f"GET {route} with {param}: "
            f"{probe.get('error') or 'no response'}", url=url)]
    if probe_status in (401, 403):
        return [Result(
            NAME, CATEGORY, "blocked", "The injected page requires a session",
            f"GET {route} with {param} -> HTTP {probe_status}",
            url=url, status=probe_status)]

    body = text(probe)
    contexts = _rules_in_context(body, payload)
    evidence = (f"GET {route}: baseline={status}/no-marker; "
                f"{param}=marker; probe={probe_status}; "
                f"css_contexts_with_rule={contexts}")
    if contexts:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "A parameter reaches a style context with its braces intact",
            evidence + f"; the injected rule {payload!r} is inside a style "
            "block/attribute, so a CSS parser will read it",
            url=url, status=probe_status,
            raw={"param": param, "css_contexts": contexts,
                 "rule": payload})]
    if payload in body:
        why = "the page reflects the payload, but not inside a style context"
    elif marker in body:
        why = ("the marker survives, but the rule's braces do not: the sink "
               "filters CSS syntax")
    else:
        why = "the parameter value does not reach the response"
    return [Result(
        NAME, CATEGORY, "negative",
        "The parameter does not reach a style context intact",
        evidence + f"; {why}", url=url, status=probe_status,
        raw={"param": param, "css_contexts": 0})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
