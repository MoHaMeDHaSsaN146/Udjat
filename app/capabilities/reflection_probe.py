"""Does a parameter come back as markup instead of text?

A reflected cross-site scripting sink needs one observable fact before any
payload matters: the value the caller sent is written into the response without
HTML encoding.  This probe measures exactly that and stops there — it sends a
framed ``<b>`` marker and an attribute-breaking ``">`` marker, never a script,
an event handler or a URL.

* the benign frame comes back, and the ``<b>`` frame comes back with its tag
  intact -> ``candidate`` (the value reaches an HTML context unencoded);
* the attribute frame's quote and tag survive -> ``candidate`` with the
  attribute context named;
* the tag is entity-encoded while the frame survives -> ``negative``;
* the frame is absent -> ``inconclusive`` (the value is not reflected, or the
  endpoint is not the one that renders it).

A page may gate the reflection behind a hidden token (a search form that
requires its own anti-CSRF value, a token-protected preview).  When the benign
frame is absent, the probe reads the same page once, takes the first hidden
field whose name belongs to the token vocabulary, and repeats the frames with
that field.  The token is scraped and sent, never guessed; the rule is the
generic hidden-token pattern, not a target name.

GET only, at most four requests, no body stored.  A ``candidate`` is not an
executed XSS: the browser context, the CSP and any client-side sanitizer still
decide whether a payload runs, and that confirmation is a manual step.
"""
from __future__ import annotations

import re
import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, text

NAME = "reflection_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True

_TAG = re.compile(r"<b>\s*udjatmark\s*</b>", re.I)
_ESCAPED = re.compile(r"&lt;\s*b\s*&gt;|&#0*60;\s*b\s*&#0*62;", re.I)
_INPUT = re.compile(r"(?is)<input\b([^>]*)>")
_NAME = re.compile(r"(?i)\bname\s*=\s*['\"]?([^'\"\s>]+)")
_VALUE = re.compile(r"(?i)\bvalue\s*=\s*['\"]([^'\"]*)['\"]")
_TYPE = re.compile(r"(?i)\btype\s*=\s*['\"]?([a-z]+)")
# The same token vocabulary as csrf_form_surface_probe: the csrf/xsrf family,
# `__RequestVerificationToken`, or any `<prefix>_token` hidden field.
_TOKEN_NAME = re.compile(
    r"(?i)(?:csrf|xsrf)|(?:^|[_\-])token$|__requestverificationtoken")


def _page_token(ctx: Context, url: str) -> tuple[str, str]:
    """``(name, value)`` of the page's first hidden token field, or ``("", "")``."""
    page = ctx.get(url, headers=ctx.headers)
    for attrs in _INPUT.findall(text(page)):
        kind = (_TYPE.search(attrs) or [None, "text"])[1].lower()
        if kind != "hidden":
            continue
        name = _NAME.search(attrs)
        value = _VALUE.search(attrs)
        if not name or not value or not _TOKEN_NAME.search(name.group(1)):
            continue
        return name.group(1), value.group(1)
    return "", ""


def _endpoint(ctx: Context) -> tuple[str, str]:
    spec = (ctx.profile.get("routes") or {}).get("reflection")
    if isinstance(spec, dict):
        path = str(spec.get("path") or "")
        param = str(spec.get("param") or "")
        if path and param:
            return path, param
    if isinstance(spec, str) and "?" in spec:
        path, _, query = spec.partition("?")
        from urllib.parse import parse_qsl
        pairs = parse_qsl(query, keep_blank_values=True)
        if path and pairs:
            return path, pairs[0][0]
    return resolve(ctx, "reflection")


def run(ctx: Context) -> list[Result]:
    path, param = _endpoint(ctx)
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No reflecting parameter available",
            "profile.routes.reflection (path + param) or a discovered GET "
            "route with a query parameter is required")]
    url = ctx.url(path)
    token = uuid.uuid4().hex[:8]
    benign = f"udjat{token}plain"
    markup = f"udjat{token}<b>udjatmark</b>"
    attribute = f"udjat{token}\"><b>udjatmark</b>"

    baseline = ctx.get(with_value(url, param, benign), headers=ctx.headers)
    status = int(baseline.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The parameter could not be reached",
            f"{param}: {baseline.get('error') or 'no response'}", url=url)]
    token_name = token_value = ""
    if benign not in text(baseline):
        # A token-gated page answers the un-tokenised request with the form
        # instead of the result.  Read that form once and repeat the baseline
        # with its hidden token before deciding the value is not reflected.
        token_name, token_value = _page_token(ctx, url)
        if token_name and token_value:
            baseline = ctx.get(
                with_value(with_value(url, param, benign),
                           token_name, token_value), headers=ctx.headers)
            status = int(baseline.get("status") or 0)
            if status == 0:
                return [Result(
                    NAME, CATEGORY, "blocked",
                    "The token-gated parameter could not be reached",
                    f"{param}: {baseline.get('error') or 'no response'}",
                    url=url)]
    token_note = f"; token={token_name}" if token_name else ""
    if benign not in text(baseline):
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "The parameter is not reflected, so encoding cannot be read",
            f"{param}: status={status}{token_note}; the benign frame is "
            "absent from the response", url=url, status=status)]

    def _request(value: str) -> dict:
        target = with_value(url, param, value)
        if token_name and token_value:
            target = with_value(target, token_name, token_value)
        return ctx.get(target, headers=ctx.headers)

    html = _request(markup)
    body = text(html)
    html_status = int(html.get("status") or 0)
    if _TAG.search(body):
        return [Result(
            NAME, CATEGORY, "candidate",
            "The parameter is reflected as markup, not text",
            f"{param}: status={html_status}{token_note}; the <b> marker comes "
            "back with its tag intact, so the value reaches an HTML context "
            "unencoded. No script or event handler was sent; execution is a "
            "manual step.",
            url=with_value(url, param, markup), status=html_status,
            raw={"param": param, "context": "html",
                 "token": bool(token_name)})]
    if _ESCAPED.search(body):
        return [Result(
            NAME, CATEGORY, "negative",
            "The markup is entity-encoded in the response",
            f"{param}: status={html_status}{token_note}; the tag comes back "
            "as an entity while the benign frame survives", url=url,
            status=html_status)]

    attr = _request(attribute)
    attr_body = text(attr)
    attr_status = int(attr.get("status") or 0)
    if f'udjat{token}">' in attr_body:
        return [Result(
            NAME, CATEGORY, "candidate",
            "The parameter breaks out of an attribute into markup",
            f"{param}: status={attr_status}{token_note}; the value's quote "
            "survives, so the attribute can be closed and a new one opened. A "
            "tag-stripping filter does not stop this; no event handler was "
            "sent.", url=with_value(url, param, attribute), status=attr_status,
            raw={"param": param, "context": "attribute",
                 "token": bool(token_name)})]
    return [Result(
        NAME, CATEGORY, "inconclusive",
        "The markup frame is neither intact nor visibly encoded",
        f"{param}: status={html_status}{token_note}; the tag may be stripped "
        "by a filter that leaves the frame, which is not the same as encoding",
        url=url, status=html_status)]
