"""Pilot: horizontal resource reachability (IDOR access-control probe).

Technique source: WSTG-AUTHZ (IDOR). TWO requests, same session, status
codes ONLY. This is deliberately a reachability check: response bodies
are received from the transport but never inspected, compared or quoted.
A confirmed verdict means "the second resource answers 2xx under this
session" — NOT that object-level authorization is broken end-to-end.
Depth (content comparison, write verbs) is out of pilot scope.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result


def check_idor_reachability(finding: dict, inputs: dict, project):
    c = _c()
    url_a = (inputs.get("url_a") or "").strip()
    url_b = (inputs.get("url_b") or "").strip()
    if not url_a or not url_b:
        return c.CheckResult("error",
                             "url_a (own resource) and url_b (other "
                             "resource) are required",
                             "", finding["hostname"], c._now())
    _host, err_a = checked_url(url_a, project, finding["hostname"])
    if err_a:
        return err_a
    _host, err_b = checked_url(url_b, project, finding["hostname"])
    if err_b:
        return err_b
    headers = {}
    cookie = (inputs.get("cookie") or "").strip()
    if cookie:
        headers = {"Cookie": cookie}
    exchanges = []
    try:
        code_a, _h_a, _body_a = c._http("GET", url_a, headers=headers,
                                        follow_redirects=False,
                                        capture=exchanges)
        code_b, _h_b, _body_b = c._http("GET", url_b, headers=headers,
                                        follow_redirects=False,
                                        capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    evidence = (f"status_a={code_a} (own resource); status_b={code_b} "
                "(second resource); status-only comparison, bodies "
                "ignored by design")
    if not 200 <= code_a < 300:
        return result(finding, "inconclusive",
                      f"baseline resource answered HTTP {code_a}; session "
                      "may be dead — refresh credentials and rerun",
                      exchanges, evidence)
    if 200 <= code_b < 300:
        return result(finding, "confirmed",
                      "second resource answers 2xx under the same session "
                      "while both are status-compared only; reachability "
                      "signal — object-level authorization depth not "
                      "verified in this pilot",
                      exchanges, evidence)
    if code_b in (401, 403):
        return result(finding, "not_found",
                      f"second resource answers HTTP {code_b} under this "
                      "session — access gate holds",
                      exchanges, evidence)
    if code_b in (404, 410):
        return result(finding, "not_found",
                      f"second resource answers HTTP {code_b} — not "
                      "reachable at that identifier",
                      exchanges, evidence)
    return result(finding, "inconclusive",
                  f"second resource answered HTTP {code_b}; failed or "
                  "redirected probes are not negative evidence",
                  exchanges, evidence)
