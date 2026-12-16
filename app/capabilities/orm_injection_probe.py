"""A parameter reaches an ORM query language (HQL/JPQL), not just SQL.

ORM query languages have their own parser and their own error text.  A single
quote that breaks the query returns a stack trace naming Hibernate, JPQL or
ANTLR, which a plain SQL error would not.  The probe sends three unbalanced
quote shapes and compares the error with a benign baseline; it never sends a
valid OR clause that could return another user's rows.  GET only, 4 requests,
candidate at most.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "orm_injection_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True

PAYLOADS = (
    ("quote", "'"),
    ("quote-paren", "')"),
    ("quote-comment", "'--"),
)
_ORM_ERROR = re.compile(
    r"(org\.hibernate|hibernate\.Query|QuerySyntaxException|JPQL|"
    r"InvalidDataAccessApiUsageException|antlr|unexpected token|"
    r"Named query not known|org\.springframework\.dao|"
    r"django\.core\.exceptions|FieldError|Cannot resolve keyword|"
    r"SequelizeDatabaseError|sequelize|PGRST|PostgREST)", re.I)


def _param(ctx: Context) -> str:
    raw = ctx.setting("orm_params") or []
    if isinstance(raw, str):
        raw = [raw]
    names = [str(p) for p in raw if str(p)]
    if not names:
        for row in ctx.routes:
            if str(row.get("method") or "GET").upper() == "GET":
                param = str(row.get("param") or "")
                if param:
                    names.append(param)
    if not names:
        names = [k for k, _ in urllib.parse.parse_qsl(
            urllib.parse.urlsplit(ctx.base_url).query, keep_blank_values=True)]
    return (names or [""])[0]


def _with(url: str, name: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = [(k, v) for k, v in urllib.parse.parse_qsl(
        parts.query, keep_blank_values=True) if k != name]
    query.append((name, value))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                    urllib.parse.urlencode(query), ""))


def run(ctx: Context) -> list[Result]:
    param = _param(ctx)
    if not param:
        return [Result(NAME, CATEGORY, "blocked", "No parameter to probe",
                       "profile.routes needs a GET row with a param, or "
                       "settings.orm_params")]
    base = ctx.base_url
    baseline = ctx.get(_with(base, param, "udjat-orm"))
    status = int(baseline.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The baseline failed",
                       f"{param}: {baseline.get('error') or 'no response'}")]
    base_error = (_ORM_ERROR.search(text(baseline)) or [None])[0]
    seen, hits = [], []
    for label, payload in PAYLOADS:
        response = ctx.get(_with(base, param, payload))
        code = int(response.get("status") or 0)
        body = text(response)
        error = (_ORM_ERROR.search(body) or [None])[0]
        seen.append(f"{label}={code}{(' [' + error + ']') if error else ''}")
        if code and error and str(error).lower() != str(base_error or "").lower():
            hits.append(f"{label} -> {error}")
    evidence = f"parameter={param!r}; baseline={status}; " + "; ".join(seen)
    if hits:
        return [Result(NAME, CATEGORY, "candidate",
                       "A quote shape produced an ORM parser error",
                       evidence + "; the error names the query builder's own "
                       "parser (HQL/JPQL, Django, Sequelize or PostgREST), so the "
                       "value reaches a structured query: " + "; ".join(hits),
                       url=_with(base, param, "'"), status=status,
                       raw={"parameter": param, "hits": hits})]
    return [Result(NAME, CATEGORY, "negative",
                   "No ORM parser error was produced by an unbalanced quote",
                   evidence, url=base, status=status)]
