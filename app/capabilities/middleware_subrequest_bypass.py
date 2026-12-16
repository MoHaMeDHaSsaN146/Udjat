"""Middleware auth bypass through an internal request header.

Some routers decide whether a request may reach a protected route in middleware
and then forward an internal marker header to the handler.  If the front door
accepts that marker from the client, an unauthenticated caller can name it and
skip the check.  The shape is generic: one protected GET, a denial without the
header, a 2xx with protected content when the header is present, and the same
denial when it is removed again.

Only GET is sent; nothing is written.  Three things must all hold before a
result is ``confirmed``:

* the baseline is a real denial (401/403, or a redirect to a login page),
* the bypass response is 2xx and its body differs from the denial,
* the baseline is still a denial afterwards, and an unrelated header does not
  flip it (stability and specificity controls).

No body is stored; evidence is status and length.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, denied, ok, text

NAME = "middleware_subrequest_bypass"
CATEGORY = "AUTHZ"
MODE = "probe"

# Header values seen in the wild: a stack of framework segment names, or one
# source path.  Kept as data so the module stays framework-agnostic.
HEADER = "X-Middleware-Subrequest"
VALUES = (
    "middleware:middleware:middleware:middleware:middleware",
    "src/middleware",
    "pages/_middleware",
)
CONTROL_HEADER = "X-Udjat-Control"
_PROTECTED = re.compile(r"(admin|internal|staff|dashboard|manage|private|console)",
                        re.I)
_LOGIN_REDIRECT = re.compile(r"(login|signin|sign-in|auth)", re.I)
MAX_ROUTES = 2


def _candidates(ctx: Context) -> list[str]:
    explicit = (ctx.profile.get("routes") or {}).get("middleware_bypass")
    out: list[str] = []
    if explicit:
        path = explicit if isinstance(explicit, str) else str(
            explicit.get("path") or "")
        if path and "{" not in path:
            out.append(path)
    for row in ctx.routes:
        if str(row.get("method") or "GET").upper() != "GET":
            continue
        path = str(row.get("path") or row.get("route") or "")
        if path and "{" not in path and _PROTECTED.search(path):
            out.append(path)
    unique: list[str] = []
    for path in out:
        if path not in unique:
            unique.append(path)
    return unique[:MAX_ROUTES]


def _looks_denied(resp: dict) -> bool:
    if denied(resp):
        return True
    status = int(resp.get("status") or 0)
    location = str((resp.get("headers") or {}).get("location") or "")
    return 300 <= status < 400 and bool(_LOGIN_REDIRECT.search(location))


def _bypassed(baseline: dict, attempt: dict) -> bool:
    if not ok(attempt):
        return False
    base_text = text(baseline)
    attempt_text = text(attempt)
    if not attempt_text.strip():
        return False
    # A denial page and a protected page must differ; an identical 200 is a
    # public route, not a bypass.
    return attempt_text.strip() != base_text.strip()


def run(ctx: Context) -> list[Result]:
    results: list[Result] = []
    for path in _candidates(ctx):
        url = ctx.url(path)
        baseline = ctx.get(url, headers=ctx.headers)
        if not _looks_denied(baseline):
            results.append(Result(
                NAME, CATEGORY, "negative",
                "Route does not deny the current session",
                f"{path} -> {baseline.get('status')}; nothing to bypass",
                url=url, status=int(baseline.get("status") or 0)))
            continue
        attempt = None
        used = ""
        for value in VALUES:
            headers = dict(ctx.headers)
            headers[HEADER] = value
            attempt = ctx.get(url, headers=headers)
            if _bypassed(baseline, attempt):
                used = value
                break
        if attempt is None or not _bypassed(baseline, attempt):
            results.append(Result(
                NAME, CATEGORY, "negative",
                "Internal header did not open the protected route",
                f"{path} -> {baseline.get('status')} without header; "
                f"{attempt.get('status') if attempt else '-'} with header",
                url=url, status=int((attempt or baseline).get("status") or 0)))
            continue

        control = dict(ctx.headers)
        control[CONTROL_HEADER] = "1"
        unrelated = ctx.get(url, headers=control)
        again = ctx.get(url, headers=ctx.headers)
        if _bypassed(baseline, unrelated) or not _looks_denied(again):
            results.append(Result(
                NAME, CATEGORY, "candidate",
                "Header changed the response but the control did not hold",
                f"{path}: unrelated header -> {unrelated.get('status')}, "
                f"recheck without header -> {again.get('status')}",
                url=url, status=int(attempt.get("status") or 0)))
            continue
        results.append(Result(
            NAME, CATEGORY, "confirmed",
            "Protected route reached with an internal middleware header",
            f"{path}: {baseline.get('status')} without header, "
            f"{attempt.get('status')} with {HEADER}: {used[:40]}, "
            f"control {unrelated.get('status')}, recheck {again.get('status')}",
            url=url, status=int(attempt.get("status") or 0),
            raw={"route": path, "baseline": baseline.get("status"),
                 "bypass": attempt.get("status"),
                 "control": unrelated.get("status"),
                 "recheck": again.get("status"),
                 "header_value": used}))
    if not results:
        return [Result(NAME, CATEGORY, "blocked",
                       "No protected route available for the header test",
                       "profile.routes.middleware_bypass or a discovered "
                       "admin/internal/staff route is required")]
    return results
