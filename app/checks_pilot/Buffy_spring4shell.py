"""CVE-2022-22965 Spring4Shell data-binding — confirmation only.

Pilot module: NOT wired into CHECK_FUNCS or any route.

Proves: the binder walks a class-loader property path (the documented harmless
probe answers 400) while an unrelated unknown parameter is ignored.

Deliberately does NOT: supply any exploit parameter (logging pattern, log path,
write target), upload anything, or attempt code execution. One control request
and one probe request only.
"""
from __future__ import annotations

import urllib.parse

from dataclasses import replace

PROBE_PARAM = "class.module.classLoader.DefaultAssertionStatus"
PROBE_VALUE = "nonsense"
CONTROL_PARAM = "udjat_unknown_parameter"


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


def _with_param(url: str, name: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query.append((name, value))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                    urllib.parse.urlencode(query), ""))


def check_spring4shell(finding: dict, inputs: dict, project):
    c = _checks()
    url = (inputs.get("url") or f"https://{finding['hostname']}/").strip()
    try:
        c._checked_host(url, project, finding["hostname"])
    except PermissionError as exc:
        return c.CheckResult("error", f"scope refusal: {exc}", "",
                             finding["hostname"], c._now())
    except ValueError as exc:
        return c.CheckResult("error", f"bad URL: {exc}", "",
                             finding["hostname"], c._now())

    exchanges: list = []
    try:
        control_code, _, _ = c._http("GET", _with_param(url, CONTROL_PARAM, PROBE_VALUE),
                                     follow_redirects=False, capture=exchanges)
        probe_code, _, _ = c._http("GET", _with_param(url, PROBE_PARAM, PROBE_VALUE),
                                   follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result(finding, "error", f"request failed: {exc}", exchanges)

    evidence = (f"control {CONTROL_PARAM} -> {control_code}; "
                f"probe {PROBE_PARAM}=nonsense -> {probe_code} "
                "(statuses only, no body inspected)")
    if probe_code == 400 and control_code != 400:
        return _result(finding, "confirmed",
                       "binder rejected the class-loader property path while "
                       "ignoring an unrelated unknown parameter — property "
                       "binding walks object graphs",
                       exchanges, evidence)
    if probe_code != 400:
        return _result(finding, "not_found",
                       f"class-loader parameter answered {probe_code} like an "
                       "ordinary unknown parameter — binder does not walk it",
                       exchanges, evidence)
    return _result(finding, "inconclusive",
                   "both requests answered 400 — the endpoint rejects unknown "
                   "parameters generally, so the differential proves nothing",
                   exchanges, evidence)
