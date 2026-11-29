"""Does the application hand back a serialized object blob?

Read-only surface detector for deserialization exposure. One GET, then the
response's cookies and body are inspected for the wire signature of a
serializer that can carry an object graph:

* Java serialization (``rO0A...`` base64 / ``aced0005`` hex)
* .NET ``BinaryFormatter`` (``AAEAAAD...``) and a Web Forms ``__VIEWSTATE``
* PHP ``serialize()`` (``O:<n>:"``, ``a:<n>:{``)
* Python pickle (``gASV`` / ``gAJ``)
* Ruby ``Marshal`` (``BAh``)
* ``node-serialize`` function markers
* language-tagged YAML (``!!python/object`` and friends)

A blob is a ``candidate``: the format is readable in the response, but the
probe never unpickles, unmarshals, or sends a blob back, so it cannot show
that the server deserializes attacker data. Only the signature and the
location are recorded — never the blob value, which may carry session data.

A 401/403/429 or an unreachable route is ``blocked``; no blob is ``negative``.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "serialized_blob_probe"
CATEGORY = "INPVAL"
MODE = "probe"

_SIGNATURES = (
    ("java", re.compile(r"^(?:rO0A|aced0005)", re.I),
     "Java serialized stream"),
    ("dotnet", re.compile(r"^AAEAAAD", re.I),
     ".NET BinaryFormatter stream"),
    ("php", re.compile(r"^(?:a|O|s|i|b|d):\d+[:;{}]"),
     "PHP serialize() object"),
    ("python", re.compile(r"^gAS[VW]|^gAJ"),
     "Python pickle"),
    ("ruby", re.compile(r"^BAh"), "Ruby Marshal"),
    ("node", re.compile(r"_\$\$ND_FUNC\$\$_"), "node-serialize function"),
    ("yaml", re.compile(r"!!(?:python|javax|ruby|com)\."),
     "language-tagged YAML"),
)

_B64_RUN = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
_VIEWSTATE = re.compile(r"""name\s*=\s*["']__VIEWSTATE["']""", re.I)
# A PHP object can be served as plain text (a debug page, a cookie echoed into
# the body); it is not a base64 run, so the run scan above cannot see it.
_PHP_RAW = re.compile(r"(?:^|[\s,;\"'=])((?:a|O|s|i|b|d):\d+[:;{}])")
_GATE = (401, 403, 429)


def _identify(value: str) -> tuple[str, str]:
    """Return ``(format, label)`` for a blob-shaped string, else ``("", "")``."""
    raw = urllib.parse.unquote(str(value or "")).strip().strip("\"'")
    for name, pattern, label in _SIGNATURES:
        if pattern.search(raw):
            return name, label
    return "", ""


def _cookie_blob(resp: dict) -> tuple[str, str]:
    cookie = str((resp.get("headers") or {}).get("set-cookie") or "")
    for chunk in cookie.split(";"):
        _, _, value = chunk.partition("=")
        name, label = _identify(value)
        if name:
            return name, label
    return "", ""


def _body_blob(resp: dict) -> tuple[str, str]:
    body = text(resp)
    if not body:
        return "", ""
    if _VIEWSTATE.search(body):
        return "dotnet", ".NET Web Forms ViewState field"
    for run in _B64_RUN.findall(body[:60000]):
        name, label = _identify(run)
        if name:
            return name, label
    match = _PHP_RAW.search(body[:60000])
    if match:
        name, label = _identify(match.group(1))
        if name:
            return name, label
    meal = body[:60000]
    for name, pattern, label in _SIGNATURES:
        if name in ("node", "yaml") and pattern.search(meal):
            return name, label
    return "", ""


def run(ctx: Context) -> list[Result]:
    route = ctx.route(
        "deser",
        (r"login|session|account|profile|cart|checkout|order|token",),
        methods=("GET",))
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No response route available for a serialized-blob check",
            "profile.routes.deser or a discovered GET route is required")]
    url = ctx.url(route)
    response = ctx.get(url, headers=ctx.headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The route could not be reached",
            f"{response.get('error') or 'no response'}", url=url)]
    if status in _GATE:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The route answered a gate",
            f"status={status}; a login or denial page is not a session surface",
            url=url, status=status)]
    if not 200 <= status < 300:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The route did not answer a document",
            f"status={status}", url=url, status=status)]

    hits: list[tuple[str, str, str]] = []
    name, label = _cookie_blob(response)
    if name:
        hits.append(("cookie", name, label))
    name, label = _body_blob(response)
    if name:
        hits.append(("body", name, label))
    if not hits:
        return [Result(
            NAME, CATEGORY, "negative",
            "No serialized object signature in the response",
            f"GET {route} -> {status}; cookies and body carry none of "
            f"{', '.join(row[0] for row in _SIGNATURES)}",
            url=url, status=status,
            raw={"route": route})]

    surface, fmt, label = hits[0]
    evidence = (f"GET {route} -> {status}; {label} signature in the "
                f"{surface}; format={fmt}; the blob value is not stored and "
                "nothing was deserialized or sent")
    return [Result(
        NAME, CATEGORY, "candidate",
        "The response exposes a serialized object format",
        evidence, url=url, status=status,
        raw={"route": route, "surface": surface, "format": fmt,
             "formats_in_response": sorted({row[1] for row in hits}),
             "deserialization_attempted": False})]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
