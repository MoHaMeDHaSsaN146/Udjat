"""Pilot confirmation-only check: CRLF response splitting (HackerOne #2147132).

Staging area: not wired into CHECK_FUNCS or any live route.
Bounded to two request variants; confirmation stops at the canary cookie name
appearing in a response header. Page content is never read or stored.
"""
from __future__ import annotations

import urllib.parse

from app import checks
from app.checks import CheckResult
from app.models import Project
from app.scope import check_or_raise

REQUEST_CAP = 2
DEFAULT_CANARY = "udjat-crlf-confirm=confirm-only"


def _result(verdict: str, summary: str, evidence: str, target: str,
            request_line: str = "", response_excerpt: str = "") -> CheckResult:
    return CheckResult(
        verdict, summary, evidence[:checks.EVIDENCE_CAP], target, checks._now(),
        request_line=request_line, response_excerpt=response_excerpt[:checks.EXCERPT_CAP])


def _safe_line(url: str) -> str:
    return url.replace("\r", "%0d").replace("\n", "%0a")


def _inject(parts, param: str, tail: str, quote_all: bool) -> str:
    q = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    if q:
        base = dict(q).get(param, "x")
        others = [(k, v) for k, v in q if k != param]
    else:
        base = "x"
        others = []
    enc = urllib.parse.quote
    if quote_all:
        injected = enc(base + tail, safe="")
    else:
        injected = enc(base, safe="") + tail
    pairs = [f"{enc(k, safe='')}={enc(v, safe='')}" for k, v in others]
    pairs.append(f"{enc(param, safe='')}={injected}")
    return urllib.parse.urlunsplit(parts._replace(query="&".join(pairs)))


def check_crlf_response_splitting(finding: dict, inputs: dict,
                                  project: Project) -> CheckResult:
    target = finding.get("hostname", "")
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    if not url or not param:
        return _result("error", "url and param are required", "", target)
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("URL must be absolute http(s)")
        check_or_raise(url, project.project_dir)
    except ValueError as exc:
        return _result("error", f"bad URL: {exc}", "", target)
    except PermissionError as exc:
        return _result("error", f"scope refusal: {exc}", "", target)
    canary = (inputs.get("canary") or DEFAULT_CANARY).strip()
    canary_name = canary.split("=", 1)[0]
    variants = (_inject(parts, param, "\r\nSet-Cookie: " + canary, True),
                _inject(parts, param, "%0d%0aSet-Cookie: " + canary, False))
    for index, probe in enumerate(variants, 1):
        capture: list[checks.HTTPExchange] = []
        try:
            code, hdrs, _body = checks._http("GET", probe, follow_redirects=False,
                                             capture=capture)
        except (OSError, ValueError, TimeoutError) as exc:
            return _result("inconclusive",
                           f"request failed: {exc} - rerun to cover {REQUEST_CAP} variants",
                           f"variant={index}", target, _safe_line(probe))
        carrier = ""
        if canary_name in (hdrs.get("set-cookie") or ""):
            carrier = "set-cookie"
        elif canary_name in (hdrs.get("location") or ""):
            carrier = "location"
        if code < 400 and carrier:
            request_line = (capture[0].request_line if capture
                            else "GET " + _safe_line(probe))
            excerpt = (capture[0].response_excerpt if capture else "")
            return _result(
                "confirmed",
                f"CRLF bytes in parameter {param!r} reached the response "
                f"{carrier} header (canary cookie name only; content ignored)",
                f"variant={index}; header={carrier}; status={code}",
                target, request_line, excerpt)
    return _result("not_found",
                   "no injected CRLF reached any response header; "
                   "no open redirect indicated here either",
                   f"variants_tried={REQUEST_CAP}", target)


CHECK_CRLF = check_crlf_response_splitting
