"""CVE-2023-46805 Ivanti Connect Secure bypass — confirmation only.

Pilot module: NOT wired into CHECK_FUNCS or any route.

Proves: the bookmark API route answers 403 with an empty body (the documented
unmitigated answer) instead of the 403 block page, or answers 200 to an
unauthenticated caller at all.

Deliberately does NOT: call the system-information or user-backup-code routes,
read appliance internals, keep an unauthenticated 200 body, or change any
setting. The 200 case stops at status.
"""
from __future__ import annotations

from dataclasses import replace

BOOKMARK_PATH = ("/api/v1/configuration/users/user-roles/user-role/"
                 "rest-userrole1/web/web-bookmarks/bookmark")
BLOCK_MARKER = "blocked by your administrator"
DENIED = (401, 403)


def _checks():
    from app import checks
    return checks


def _result(finding: dict, verdict: str, summary: str, exchanges, evidence: str = ""):
    c = _checks()
    tail = exchanges[-1] if exchanges else None
    return replace(
        c.CheckResult(verdict, summary, evidence, finding["hostname"], c._now()),
        request_line=tail.request_line if tail else "",
        response_excerpt=tail.response_excerpt if tail else "")


def check_ivanti_auth_bypass(finding: dict, inputs: dict, project):
    c = _checks()
    base = (inputs.get("url") or f"https://{finding['hostname']}/").strip()
    try:
        c._checked_host(base, project, finding["hostname"])
    except PermissionError as exc:
        return c.CheckResult("error", f"scope refusal: {exc}", "",
                             finding["hostname"], c._now())
    except ValueError as exc:
        return c.CheckResult("error", f"bad URL: {exc}", "",
                             finding["hostname"], c._now())

    target = base.rstrip("/") + BOOKMARK_PATH
    exchanges: list = []
    try:
        code, _, body = c._http("GET", target, follow_redirects=False,
                                capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result(finding, "error", f"request failed: {exc}", exchanges)

    length = len((body or "").strip())
    block_page = BLOCK_MARKER in (body or "")[:4000].lower()
    evidence = (f"unauthenticated GET bookmark route -> {code}; body length "
                f"{length}; block-page marker={block_page}")
    if code == 403 and not block_page and length <= 40:
        return _result(finding, "confirmed",
                       "bookmark route answered an empty 403 — the documented "
                       "unmitigated appliance answer (no block page)",
                       exchanges, evidence)
    if code == 200:
        return _result(finding, "confirmed",
                       "bookmark route answered 200 without authentication — "
                       "restricted resource reachable (body not inspected or kept)",
                       exchanges, evidence)
    if block_page:
        return _result(finding, "not_found",
                       "403 carries the administrator block page — the "
                       "mitigation is applied",
                       exchanges, evidence)
    if code in DENIED:
        return _result(finding, "not_found",
                       f"route refused with {code} and no empty-body bypass "
                       "signature", exchanges, evidence)
    return _result(finding, "inconclusive",
                   f"unexpected answer ({code}) — the management interface may "
                   "not be reachable at that path", exchanges, evidence)
