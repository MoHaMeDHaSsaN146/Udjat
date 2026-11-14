"""Pilot: JSONP callback endpoint reflection.

TWO requests: baseline GET inputs.url, then the same URL with the
callback parameter set to a unique alphanumeric canary. Confirmed when
the canary response is HTTP 200, carries a JavaScript/JSON content
type, and its body begins with the canary — a wrap-around endpoint
that executes attacker-chosen function names in a victim's origin.
Non-JS or non-reflected responses are not_found; unavailable
endpoints are inconclusive. Exactly two requests; no payload chaining.
"""
from __future__ import annotations

import uuid

from app.checks_pilot._common import _c, checked_url, gate_unavailable, result


def check_jsonp_endpoint(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    param = (inputs.get("param") or "callback").strip() or "callback"
    if not url:
        return c.CheckResult("error", "the endpoint URL is required (url)",
                             "", finding["hostname"], c._now())
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    canary = "udjatcb" + uuid.uuid4().hex[:6]
    exchanges = []
    try:
        code_a, _h_a, _b_a = c._http("GET", url, follow_redirects=False,
                                     capture=exchanges)
        code_b, h_b, body_b = c._http("GET", c._with_param(url, param, canary),
                                      follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    if gate_unavailable(code_a) or gate_unavailable(code_b):
        return result(finding, "inconclusive",
                      f"endpoint unavailable (A={code_a}, B={code_b}); "
                      "no JSONP verdict",
                      exchanges, f"status_a={code_a}; status_b={code_b}")
    ctype = (h_b.get("content-type") or "").split(";")[0].strip().lower()
    reflected = code_b == 200 and (body_b or "").lstrip().startswith(canary)
    js_type = "javascript" in ctype or ctype.endswith("json")
    evidence = (f"url={url}; param={param}; status_b={code_b}; "
                f"content_type={ctype or 'unspecified'}; "
                f"canary_reflected={'yes' if reflected else 'no'}")
    if reflected and js_type:
        return result(finding, "confirmed",
                      "callback parameter wrapped into a JavaScript "
                      "response — JSONP reflection signal (detection "
                      "only; no payload delivered to any page)",
                      exchanges, evidence)
    if reflected:
        return result(finding, "not_found",
                      f"callback reflected but content type is "
                      f"{ctype or 'unspecified'} — not a JSONP script "
                      "response",
                      exchanges, evidence)
    return result(finding, "not_found",
                  "callback parameter not wrapped into the response "
                  "body — no JSONP reflection",
                  exchanges, evidence)
