"""Pilot check: an object that answers without any session at all.

Why the existing IDOR check cannot see this
------------------------------------------
``opencode.idor_reachability`` asks whether a *second* identifier answers 2xx
under the same session, and it is explicit that bodies are never compared. That
signal is "reachability". Measured on ginandjuice.shop 2026-10-29: ``/order/details``
answers a full order — number, product, masked card, total, billing and shipping
address — to a request carrying **no cookie jar at all**, and the body is
byte-identical to the authenticated view. A same-session status comparison
returns 2xx/2xx there and says nothing about the missing authorization.

The question this check asks instead: does the object come back when the
session is absent? That is the difference between "another id is reachable" and
"the id is the only credential".

Rules
-----
* GET only, and both views are plain requests through ``checks._http``, so the
  mutation gate is never involved and nothing changes state.
* A finding needs a **marker** — the object id, a product name, whatever proves
  the body is this object. It is never guessed: it comes from ``marker`` in the
  inputs, or from the last query value of the URL; without one the check returns
  inconclusive instead of scanning the body for "something interesting".
* A login page in the anonymous body is a refusal, not a leak. The body must not
  contain a form posting to /login and must not be the site's login heading.
* Both sides are fetched twice. An unstable body is inconclusive: a rotating
  token cannot be compared, and an object page that changes per request cannot
  prove anything by comparison.
* The authenticated view is optional (``cookie``). When it is supplied and the
  bodies match, that is recorded; when they differ, the finding still stands on
  the anonymous read alone, and the difference is reported, not hidden.
* Cookie values never reach the evidence: only statuses, sizes, hashes and
  marker/login flags are written.
"""
from __future__ import annotations

import hashlib
import re
import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project

LOGIN_FORM_RX = re.compile(r"action=[\"']?/login", re.I)
LOGIN_HEAD_RX = re.compile(r"<h1>\s*Login\s*</h1>", re.I)


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line,
        response_excerpt=response_excerpt[:checks.EXCERPT_CAP],
    )


def _absolute(url: str) -> str:
    parts = urllib.parse.urlsplit((url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL must be absolute http(s)")
    return url.strip()


def _digest(body: str) -> str:
    return hashlib.sha256((body or "").encode("utf-8", "replace")).hexdigest()[:16]


def _marker_from_url(url: str) -> str:
    query = urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query,
                                   keep_blank_values=True)
    return query[-1][1] if query else ""


def _looks_like_login(body: str) -> bool:
    return bool(LOGIN_FORM_RX.search(body) or LOGIN_HEAD_RX.search(body))


def check_idor_anonymous_read(finding: dict, inputs: dict,
                              project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    try:
        url = _absolute(inputs.get("url") or "")
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    marker = str(inputs.get("marker") or "").strip() or _marker_from_url(url)
    if not marker:
        return _result(
            "inconclusive",
            "no marker to recognise the object by: pass the object id (or a "
            "field that must appear in its page) — a body search without one "
            "would only produce false positives",
            f"url={url[:120]}", target)
    cookie = str(inputs.get("cookie") or "").strip()
    try:
        runs = max(2, min(4, int(inputs.get("runs") or 2)))
    except (TypeError, ValueError):
        runs = 2

    def view(use_cookie: bool) -> tuple[int, str]:
        headers = {"Cookie": cookie} if (use_cookie and cookie) else {}
        code, _headers, body = checks._http(
            "GET", url, headers=headers, follow_redirects=False)
        return code, body or ""

    sides: dict[str, list[tuple[int, str]]] = {"anonymous": [], "session": []}
    try:
        for _ in range(runs):
            sides["anonymous"].append(view(False))
        if cookie:
            for _ in range(runs):
                sides["session"].append(view(True))
    except PermissionError:
        return _result("inconclusive",
                       "the request was refused by the policy gate; nothing "
                       "was sent", f"url={url[:120]}", target)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result("inconclusive", f"request failed: {exc}",
                       f"url={url[:120]}", target)

    anon = sides["anonymous"]
    stable_anon = len({(c, _digest(b)) for c, b in anon}) == 1
    code, body = anon[0]
    evidence = (f"anonymous: HTTP {[c for c, _ in anon]} "
                f"len={[len(b) for _, b in anon]} "
                f"marker={marker in body} login_page={_looks_like_login(body)}")
    excerpt = (f"anonymous HTTP {code} len={len(body)} "
               f"marker_present={marker in body}")

    if not stable_anon:
        return _result(
            "inconclusive",
            "the anonymous response is not stable across repeated requests, so "
            "a marker hit cannot be attributed to this object",
            evidence, target, f"GET {url}", excerpt)

    if code in (401, 403):
        return _result("not_found",
                       f"an anonymous request is refused with HTTP {code} — the "
                       "access gate holds", evidence, target, f"GET {url}",
                       excerpt)
    if 300 <= code < 400:
        return _result("not_found",
                       f"an anonymous request is redirected (HTTP {code}), so "
                       "the object needs a session", evidence, target,
                       f"GET {url}", excerpt)
    if marker not in body:
        return _result("not_found",
                       "the object marker is absent from the anonymous body",
                       evidence, target, f"GET {url}", excerpt)
    if _looks_like_login(body):
        return _result("not_found",
                       "the anonymous body is a login page that happens to echo "
                       "the marker; not an object read", evidence, target,
                       f"GET {url}", excerpt)

    note = ""
    if cookie:
        sess = sides["session"]
        stable_session = len({(c, _digest(b)) for c, b in sess}) == 1
        same = stable_session and _digest(sess[0][1]) == _digest(body)
        evidence += (f"; session: HTTP {[c for c, _ in sess]} "
                     f"len={[len(b) for _, b in sess]} same_body={same}")
        note = ("; the authenticated view is byte-identical, so the endpoint "
                "ignores the session entirely" if same else
                "; the authenticated view differs, but the object is still "
                "served without one")

    return _result(
        "confirmed",
        "the object is served to a request with no session, and the body "
        "contains the object's own marker" + note,
        evidence, target, f"GET {url}", excerpt)
