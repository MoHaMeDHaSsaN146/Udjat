"""Pilot: XPath injection error-based differential probe.

Technique source: WSTG-INPV. TWO requests: an alphanumeric canary in
the parameter (baseline), then the same canary with a trailing single
quote. Confirmed ONLY when the second response carries a strong XPath
error signature that the baseline response does not. No query rewriting,
no data extraction, no boolean/time blind techniques. Baseline already
erroring → inconclusive. Neither body signing → not_found. 429 on
either request → inconclusive; a 5xx on request two WITH a signature
still confirms (error-based XPath failures commonly surface as 5xx).
"""
from __future__ import annotations

import uuid

from app.checks_pilot._common import _c, checked_url, result

XPATH_SIGNATURES = (
    "xpath parse error",
    "invalid xpath",
    "xpathexception",
    "org.xml.sax",
    "xpath syntax error",
    "error parsing xpath",
)


def _signatures(body: str) -> list[str]:
    low = (body or "").lower()
    return [s for s in XPATH_SIGNATURES if s in low]


def check_xpath_injection(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "").strip()
    if not url or not param:
        return c.CheckResult("error", "url and param are required",
                             "", finding["hostname"], c._now())
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    canary = "udjat" + uuid.uuid4().hex[:8]
    exchanges = []
    try:
        code_a, _h_a, body_a = c._http("GET", c._with_param(url, param, canary),
                                       follow_redirects=False, capture=exchanges)
        code_b, _h_b, body_b = c._http(
            "GET", c._with_param(url, param, canary + "'"),
            follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    if code_a == 429 or code_b == 429:
        return result(finding, "inconclusive",
                      f"rate-limited (A={code_a}, B={code_b}); no verdict",
                      exchanges, f"status_a={code_a}; status_b={code_b}")
    sig_a = _signatures(body_a)
    sig_b = _signatures(body_b)
    evidence = (f"status_a={code_a}; status_b={code_b}; "
                f"baseline_signatures={len(sig_a)}; "
                f"quoted_signatures={len(sig_b)}; "
                "two requests, no data extraction attempted")
    if sig_a and sig_b:
        return result(finding, "inconclusive",
                      "baseline already shows an XPath-ish error "
                      f"({sig_a[0]!r}); differential cannot attribute it "
                      "to the quote",
                      exchanges, evidence)
    if sig_b and not sig_a:
        return result(finding, "confirmed",
                      f"quote-appended value elicits an XPath error "
                      f"({sig_b[0]!r}) absent from the inert baseline — "
                      "error-based XPath injection signal (detection only)",
                      exchanges, evidence)
    return result(finding, "not_found",
                  "no XPath error signature in either response — no "
                  "error-based signal in this bounded probe",
                  exchanges, evidence)
