"""A parameter reaches a Neo4j Cypher query and the parser answers.

Cypher has its own exception family (`Neo.ClientError.Statement.SyntaxError`,
`org.neo4j.driver`).  An unbalanced quote that produces one of those names is
the same error-oracle as the ORM probe, for a different engine.  The probe
sends only unbalanced quotes and a comment, never a valid MATCH that could read
another node.  GET only, four requests, candidate at most.
"""
from __future__ import annotations

import re
import urllib.parse

from app.capabilities.base import Context, Result, text

NAME = "cypher_injection_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True

PAYLOADS = (("quote", "'"), ("double", '"'), ("comment", "'//"))
_CYPHER = re.compile(
    r"(Neo\.ClientError|Neo4j|Cypher|org\.neo4j|SyntaxException|"
    r"Invalid input .*?: expected)", re.I)


def _param(ctx: Context) -> str:
    raw = ctx.setting("cypher_params") or []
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
                       "settings.cypher_params")]
    base = ctx.base_url
    baseline = ctx.get(_with(base, param, "udjat-cypher"))
    status = int(baseline.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The baseline failed",
                       f"{param}: {baseline.get('error') or 'no response'}")]
    base_error = (_CYPHER.search(text(baseline)) or [None])[0]
    seen, hits = [], []
    for label, payload in PAYLOADS:
        response = ctx.get(_with(base, param, payload))
        code = int(response.get("status") or 0)
        error = (_CYPHER.search(text(response)) or [None])[0]
        seen.append(f"{label}={code}{(' [' + str(error) + ']') if error else ''}")
        if code and error and str(error).lower() != str(base_error or "").lower():
            hits.append(f"{label} -> {error}")
    evidence = f"parameter={param!r}; baseline={status}; " + "; ".join(seen)
    if hits:
        return [Result(NAME, CATEGORY, "candidate",
                       "A quote produced a Cypher parser error",
                       evidence + "; the error names the Cypher engine: "
                       + "; ".join(hits),
                       url=_with(base, param, "'"), status=status,
                       raw={"parameter": param, "hits": hits})]
    return [Result(NAME, CATEGORY, "negative",
                   "No Cypher parser error from an unbalanced quote", evidence,
                   url=base, status=status)]
