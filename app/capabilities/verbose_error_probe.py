"""Does a malformed request buy the caller a stack trace?

A generic error is a message and a correlation id.  A verbose one names a
file path, a SQL fragment, a framework frame or a library version — and that is
what turns a blind endpoint into a map.  The probe sends the same route four
malformed shapes (a non-numeric value, a negative page, an oversized value, an
unbalanced quote) and reads the bodies for markers that only a trace produces.
The quote shape is the one that makes a string-concatenated SQL query speak;
without it the tree's ``quote-query`` source had no matching request.

A target can also have its own error vocabulary (a framework page that says
`Something went wrong` without a trace).  A profile may add those phrases with
``settings.error_markers``; the probe still sends the same four shapes and
still compares them with the baseline, so the extra marker is configuration,
not target-specific detection logic.  ``settings.error_min_markers`` (default
2) lets a profile say that one distinctive phrase is enough for that target.

Some pages read their value from a session field rather than the request, or
require a hidden token.  ``settings.verbose_prepare`` is a generic list of
setup requests (``path``, optional ``method``/``params``, with ``{value}``
replaced by the current shape) and ``settings.verbose_token: true`` scrapes the
page's hidden token and sends it with every shape.  Neither knows a target
name: they describe the page's own mechanics.

The route may take the value in a query string or in a form body.  A profile
sets ``settings.verbose_method: POST`` and optionally
``settings.verbose_extra`` for the page's submit field; the default remains
GET.

* two or more distinct markers in one response -> ``confirmed``;
* exactly one marker -> ``candidate`` (a single word can be a coincidence);
* no marker, or the same generic body for every shape -> ``negative``.

The marker that matched also names the engine when it comes from a database's
own error vocabulary (PayloadsAllTheThings, "SQL Injection" -> "DBMS
Identification Error Based", read 2026-11-25): ``ORA-01756`` is Oracle,
``Unclosed quotation mark after the character string`` is SQL Server. Naming
the engine is the difference between "an error leaked" and "a query built by
string concatenation reached MySQL", and the evidence carries it.

At most five requests (one baseline, four malformed).  No body is stored.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, READ_ONLY, Result, text

NAME = "verbose_error_probe"
CATEGORY = "INFO"
MODE = "probe"

_INPUT = re.compile(r"(?is)<input\b([^>]*)>")
_NAME = re.compile(r"(?i)\bname\s*=\s*['\"]?([^'\"\s>]+)")
_VALUE = re.compile(r"(?i)\bvalue\s*=\s*['\"]([^'\"]*)['\"]")
_TYPE = re.compile(r"(?i)\btype\s*=\s*['\"]?([a-z]+)")
_TOKEN_NAME = re.compile(
    r"(?i)(?:csrf|xsrf)|(?:^|[_\-])token$|__requestverificationtoken")

_BASE_MARKERS = (
    "traceback (most recent call last)",
    "at java.",
    "at org.springframework",
    "system.nullreferenceexception",
    "you have an error in your sql syntax",
    "warning: mysql",
    "org.hibernate",
    "django.core.exceptions",
    "/var/www/",
    "/srv/app/",
    "valueerror:",
    ".php on line",
    "stack trace:",
    "at microsoft.entityframeworkcore",
    "syntax error at or near",
)

# One entry per engine, each phrase copied from the engine's own error text.
# A bare product name ("mysql", "postgres") is NOT a marker: a footer or a
# stack frame would match it on a healthy page.
_DBMS_MARKERS = (
    ("mysql", (
        "check that you have the right to access",
        "mysql_fetch_assoc()",
    )),
    ("postgresql", (
        "unterminated quoted string",
        "pg::syntaxerror",
        "invalid input syntax for type",
    )),
    ("mssql", (
        "unclosed quotation mark after the character string",
        "incorrect syntax near",
        "microsoft ole db provider for sql server",
        "the conversion of the varchar value to data type int",
        "system.data.sqlclient",
    )),
    ("oracle", (
        "ora-00933",
        "ora-01756",
        "ora-00923",
        "ora-01722",
        "ora-00904",
        "ora-06512",
    )),
    ("sqlite", (
        "sqlite error",
        "sqlite3::exception",
        "unrecognized token:",
    )),
    ("db2", (
        "db2 sql error",
        "sqlcode=",
    )),
    # Jet/ACE (MS Access) is reached through the Access ODBC driver, and its
    # errors are the only thing that names it: the HackTricks Access page says
    # there is no comment delimiter and no stacked query, so the engine's own
    # text is the whole read-only oracle.
    ("msaccess", (
        "microsoft jet database engine",
        "data type mismatch in criteria expression",
        "syntax error (missing operator) in query expression",
    )),
)


def _unique(items) -> tuple[str, ...]:
    """Ordered de-duplication: a phrase listed twice would count as two
    markers and turn a single banner into a ``confirmed`` verdict."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


MARKERS = _unique(_BASE_MARKERS
                  + tuple(phrase for _, group in _DBMS_MARKERS
                          for phrase in group))


def _engine(hits) -> str:
    """The engine whose error vocabulary matched, or '' when none did."""
    for name, group in _DBMS_MARKERS:
        if any(phrase in hits for phrase in group):
            return name
    return ""


def _markers(ctx: Context) -> tuple[str, ...]:
    raw = ctx.setting("error_markers") or []
    if isinstance(raw, str):
        raw = [raw]
    extra = tuple(str(item).strip().lower() for item in raw
                  if str(item).strip())
    return _unique(MARKERS + extra)


def _flag(ctx: Context, name: str) -> bool:
    value = ctx.setting(name, False)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _threshold(ctx: Context) -> int:
    raw = ctx.setting("error_min_markers", 2)
    try:
        return max(1, int(raw))
    except (TypeError, ValueError):
        return 2


def _prepare(ctx: Context, base: str, value: str) -> None:
    """Send the profile's session-priming requests before one shape."""
    raw = ctx.setting("verbose_prepare") or []
    if isinstance(raw, dict):
        raw = [raw]
    for step in raw if isinstance(raw, list) else []:
        if not isinstance(step, dict):
            continue
        path = str(step.get("path") or "")
        if not path:
            continue
        params = step.get("params") or {}
        if not isinstance(params, dict):
            params = {}
        body = {str(key): str(item).replace("{value}", str(value))
                for key, item in params.items()}
        method = str(step.get("method") or "POST").upper()
        url = ctx.url(path)
        extra_headers = step.get("headers")
        headers = {**ctx.headers,
                   **(extra_headers if isinstance(extra_headers, dict) else {})}
        if method == "GET":
            separator = "&" if "?" in url else "?"
            ctx.get(f"{url}{separator}{urllib.parse.urlencode(body)}",
                    headers=headers)
            continue
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        ctx.send("POST", url, body=urllib.parse.urlencode(body).encode(),
                 headers=headers)


def _page_token(ctx: Context, url: str) -> tuple[str, str]:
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


def _with_token(base: str, name: str, value: str) -> str:
    if not name or not value:
        return base
    separator = "&" if "?" in base else "?"
    return f"{base}{separator}{urllib.parse.urlencode({name: value})}"


def _values() -> list[str]:
    return [
        "udjat-non-numeric",
        "-1",
        "9" * 400,
        "'",
    ]


def _method(ctx: Context) -> str:
    return str(ctx.setting("verbose_method") or "GET").upper()


def _extra(ctx: Context) -> dict:
    raw = ctx.setting("verbose_extra") or {}
    if not isinstance(raw, dict):
        return {}
    return {str(key): str(value) for key, value in raw.items()}


def _request(ctx: Context, base: str, param: str, value: str,
             token_name: str = "", token_value: str = "") -> dict:
    if _method(ctx) != "POST":
        separator = "&" if "?" in base else "?"
        target = f"{base}{separator}{param}=" + urllib.parse.quote(value, safe="")
        target = _with_token(target, token_name, token_value)
        return ctx.get(target, headers=ctx.headers)
    body = dict(_extra(ctx))
    body[param] = value
    if token_name and token_value:
        body[token_name] = token_value
    return ctx.send(
        "POST", base,
        body=urllib.parse.urlencode(body).encode(),
        headers={**ctx.headers,
                 "Content-Type": "application/x-www-form-urlencoded"},
        intent=READ_ONLY)


def run(ctx: Context) -> list[Result]:
    routes = ctx.profile.get("routes") or {}
    path = str(routes.get("verbose_error") or "")
    if not path:
        for row in ctx.routes:
            if str(row.get("method") or "GET").upper() == "GET":
                candidate = str(row.get("path") or row.get("route") or "")
                if candidate and "{" not in candidate:
                    path = candidate
                    break
    if not path:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No GET route is available to provoke an error",
            "profile.routes.verbose_error or one discovered GET route is required")]
    param = ctx.field("param", "id")
    base = ctx.url(path)
    method = _method(ctx)
    token_name = token_value = ""
    if _flag(ctx, "verbose_token"):
        token_name, token_value = _page_token(ctx, base)
    # A GET baseline must be the bare route: adding the parameter can itself
    # trigger the verbose error and make every shape look like the control.
    # With session priming or a token, the healthy value is the control.
    if method == "POST" or token_name or ctx.setting("verbose_prepare"):
        _prepare(ctx, base, "1")
        baseline = _request(ctx, base, param, "1", token_name, token_value)
    else:
        baseline = ctx.get(base)
    baseline_body = text(baseline)
    markers = _markers(ctx)
    threshold = _threshold(ctx)
    seen: list[str] = []
    for value in _values():
        _prepare(ctx, base, value)
        response = _request(ctx, base, param, value, token_name, token_value)
        status = int(response.get("status") or 0)
        body = text(response).lower()
        hits = [marker for marker in markers if marker in body]
        label = "quote" if value == "'" else value[:12]
        seen.append(f"{label}={status}/{len(hits)}")
        if not hits:
            continue
        if body == baseline_body.lower():
            continue
        engine = _engine(hits)
        evidence = (f"{method} {path}: status={status}, markers={hits[:3]}, "
                    f"dbms={engine or 'unknown'}, "
                    f"baseline_markers="
                    f"{[m for m in markers if m in baseline_body.lower()]}, "
                    f"bytes={len(body)}")
        if len(hits) >= threshold:
            return [Result(
                NAME, CATEGORY, "confirmed",
                "A malformed request returns a stack trace",
                evidence + f"; hits={len(hits)} >= threshold={threshold}; the "
                "body names internals that a generic error never carries",
                url=base, status=status,
                raw={"markers": hits, "dbms": engine})]
        return [Result(
            NAME, CATEGORY, "candidate",
            "A malformed request returns fewer markers than the profile requires",
            evidence + f"; hits={len(hits)} < threshold={threshold}; one marker "
            "can be a coincidence unless the profile names it as distinctive",
            url=base, status=status,
            raw={"markers": hits, "dbms": engine})]
    return [Result(
        NAME, CATEGORY, "negative",
        "Every malformed shape returned a generic error",
        f"{method} {path}: " + "; ".join(seen)
        + f"; baseline={int(baseline.get('status') or 0)}",
        url=base)]
