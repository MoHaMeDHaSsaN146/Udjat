"""Is a session token carried in the path actually validated?

Three shapes put the session id in the URL instead of a cookie, and all three
have the same failure mode: the token is rewritten/decorated by a front end but
never checked, so any value is served, or a page that needs the session is
reachable without it.

The shapes are a table, not three modules — that is the extension point.  Add a
row, and every route using it is tested:

===========  ==========================================  ==================
shape        example                                     rewritten as
===========  ==========================================  ==================
``aspnet``   ``/(S(abc123))/dashboard``                  ``(S(newtoken))``
``jvm``      ``/app/dashboard;jsessionid=ABC123``        ``;jsessionid=new``
``php``      ``/app/dashboard;PHPSESSID=abc123``         ``;PHPSESSID=new``
===========  ==========================================  ==================

Read-only: three GETs per route (original, stripped, foreign token).  A route
that serves the *same* page for a random token is a ``candidate`` — the token
is decoration.  A route that serves the page with the token removed is a
``negative`` with a note, because then the route never needed the session.

ASP.NET also gets one dossier result per discovered cookieless route: the
published ``/b/(S(x))in/<assembly>.dll`` split downloads compiled code, so it is
manual by classification (AGENTS.md section B) and no request is sent.
"""
from __future__ import annotations

import re
import secrets

from app.capabilities.base import (Context, ReadyRequest, Result, denied,
                                   dossier, ok, similar)

NAME = "session_path_segment_probe"
CATEGORY = "SESS"
MODE = "probe"
NEEDS_PEER = False
ANONYMOUS = True

MAX_ROUTES = 5

TOKEN_SHAPES = (
    # (id, pattern, builder) — builder(kind, token) returns the segment text.
    ("aspnet", re.compile(r"\((?P<kind>[SAFX])\((?P<token>[^)]*)\)\)"),
     lambda kind, token: f"({kind}({token}))"),
    ("jvm", re.compile(r";jsessionid=(?P<token>[^/?#;]+)", re.I),
     lambda kind, token: f";jsessionid={token}"),
    ("php", re.compile(r";PHPSESSID=(?P<token>[^/?#;]+)", re.I),
     lambda kind, token: f";PHPSESSID={token}"),
)


def _routes(ctx: Context) -> list[str]:
    out: list[str] = []
    for spec in (ctx.profile.get("routes") or {}).values():
        path = spec if isinstance(spec, str) else str(spec.get("path") or "")
        if path:
            out.append(path)
    out.extend(str(row.get("path") or "") for row in ctx.routes)
    seen, unique = set(), []
    for path in out:
        if path in seen:
            continue
        seen.add(path)
        if any(pattern.search(path) for _name, pattern, _build in TOKEN_SHAPES):
            unique.append(path)
    return unique[:MAX_ROUTES]


def _rewrite(path: str, pattern: re.Pattern, build, token: str) -> str:
    match = pattern.search(path)
    if not match:
        return ""
    kind = match.groupdict().get("kind") or "S"
    value = build(kind, token)
    return (path[:match.start()] + value + path[match.end():])


def _strip(path: str, pattern: re.Pattern) -> str:
    match = pattern.search(path)
    if not match:
        return ""
    stripped = path[:match.start()] + path[match.end():]
    return re.sub(r"/{2,}", "/", stripped) or "/"


def _aspnet_bin(path: str, pattern: re.Pattern) -> str:
    """The published /bin split, with the real token and a name placeholder."""
    match = pattern.search(path)
    kind = (match.groupdict().get("kind") if match else "") or "S"
    token = (match.groupdict().get("token") if match else "") or "session"
    return f"/({kind}({token}))/b/({kind}({token}))in/<assembly-name>.dll"


def run(ctx: Context) -> list[Result]:
    routes = _routes(ctx)
    if not routes:
        return [Result(NAME, CATEGORY, "blocked",
                       "No route carries a session token in its path",
                       "the inventory and the profile were both scanned for "
                       "(S(...)) / ;jsessionid= / ;PHPSESSID= shapes")]
    results: list[Result] = []
    for route in routes:
        shape, pattern, build = next(
            (row for row in TOKEN_SHAPES if row[1].search(route)),
            ("", None, None))
        original = ctx.get(ctx.url(route))
        if not ok(original):
            results.append(Result(
                NAME, CATEGORY, "blocked",
                "The session-bearing route did not answer",
                f"GET {route} -> {original.get('status')}",
                url=ctx.url(route), status=int(original.get("status") or 0)))
            continue
        foreign_token = secrets.token_hex(12)
        foreign_url = ctx.url(_rewrite(route, pattern, build, foreign_token))
        foreign = ctx.get(foreign_url)
        stripped_url = ctx.url(_strip(route, pattern))
        stripped = ctx.get(stripped_url)
        evidence = (f"GET {route} -> {original.get('status')}; "
                    f"foreign token -> {foreign.get('status')}; "
                    f"stripped -> {stripped.get('status')}")
        if ok(foreign) and similar(original, foreign):
            results.append(Result(
                NAME, CATEGORY, "candidate",
                "The path session token is not validated",
                evidence + f"; a random {shape} token was served the same page, "
                "so the value is decoration rather than a session binding",
                url=foreign_url, status=int(foreign.get("status") or 0),
                raw={"shape": shape, "route": route,
                     "foreign_token": foreign_token,
                     "token_length": len(foreign_token)}))
        elif ok(stripped) and similar(original, stripped):
            results.append(Result(
                NAME, CATEGORY, "negative",
                "The route does not require the path session",
                evidence + "; the page is identical without the token, so this "
                "route is public and the token proves nothing",
                url=stripped_url, status=int(stripped.get("status") or 0),
                raw={"shape": shape, "route": route}))
        else:
            results.append(Result(
                NAME, CATEGORY, "negative",
                "The path session token is enforced",
                evidence + "; the foreign token and the stripped path are both "
                "refused", url=foreign_url,
                status=int(foreign.get("status") or 0),
                raw={"shape": shape, "route": route}))
        if shape == "aspnet":
            bin_url = ctx.url(_aspnet_bin(route, pattern))
            results.append(dossier(
                NAME, "CONF", ctx,
                "ASP.NET cookieless /bin source disclosure",
                steps=[
                    f"The route {route} carries an ASP.NET cookieless session "
                    "segment, which means cookieless sessions are enabled.",
                    "Request the /bin variant below on a throwaway deployment. "
                    "The segment split makes IIS skip its /bin block.",
                    "A DLL download is the finding; decompile it offline.",
                ],
                reason="downloads a compiled assembly (source disclosure) — "
                       "manual by classification",
                requests=[ReadyRequest("GET", bin_url, dict(ctx.headers))],
                expected="HTTP 200 with a PE/DLL body (MZ header), not an "
                         "IIS 404.3/403.",
                false_positive="A 404 or an HTML error page means the split did "
                               "not reach the assembly; try a name discovered "
                               "from the app's own pages.",
                limits=["Only against a deployment you own or are authorised "
                        "to test.",
                        "The downloaded assembly is source code: store it with "
                        "the engagement evidence, not in the repository."]))
    return results


__all__ = ["run", "NAME", "CATEGORY", "MODE", "TOKEN_SHAPES", "ANONYMOUS"]
