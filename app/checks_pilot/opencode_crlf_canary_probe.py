"""Pilot: CRLF / response-header injection canary probe.

Technique source: WSTG-INPV (input validation). ONE request: the target
parameter is set to a percent-encoded CRLF sequence followed by a unique
canary header name/value (X-Udjat-CRLF-Canary: <hex>), no-follow.

Confirmed ONLY when the response's header map contains the injected
canary header name — i.e. the server split the response headers. A 3xx
whose Location merely reflects the value is not_found (reflection, not
splitting). Set-Cookie and Location are never modified or read as
injection evidence beyond the canary check. No follow-up exploitation.
"""
from __future__ import annotations

import uuid

from app.checks_pilot._common import _c, checked_url, result

_CANARY_NAME = "x-udjat-crlf-canary"


def check_crlf_header_injection(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    if not url or not param:
        return c.CheckResult("error", "url and param are required",
                             "", finding["hostname"], c._now())
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    canary = uuid.uuid4().hex
    # Raw CR/LF characters: _with_param urlencodes them to %0D%0A once.
    value = "\r\nX-Udjat-CRLF-Canary: " + canary
    exchanges = []
    try:
        code, hdrs, _body = c._http("GET", c._with_param(url, param, value),
                                    follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    injected = hdrs.get(_CANARY_NAME)
    location = (hdrs.get("location") or "")
    evidence = (f"url={url}; param={param}; status={code}; canary_header="
                f"{'present' if injected else 'absent'}; "
                f"location_reflects_value={'yes' if canary in location else 'no'}")
    if injected:
        return result(finding, "confirmed",
                      "response header map contains the injected canary "
                      "header — CRLF response-header splitting observed "
                      "(detection only; no follow-on manipulation)",
                      exchanges, evidence)
    if canary in location:
        return result(finding, "not_found",
                      "parameter value reflected in Location without "
                      "header splitting — reflection only",
                      exchanges, evidence)
    if code >= 500:
        return result(finding, "inconclusive",
                      f"server fault (HTTP {code}) after the canary value; "
                      "no split header observed — rerun before concluding",
                      exchanges, evidence)
    if code == 429:
        return result(finding, "inconclusive",
                      "rate-limited; no verdict", exchanges, evidence)
    return result(finding, "not_found",
                  "no injected canary header and no reflected value — no "
                  "header-splitting signal in this probe",
                  exchanges, evidence)
