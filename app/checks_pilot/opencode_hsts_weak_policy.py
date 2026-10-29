"""Pilot: weak HSTS policy (short max-age).

ONE request (GET inputs.url, must be https://). Only evaluates an
HSTS header that is actually present — plain absence is the job of the
missing-headers baseline check and is reported as not_found with that
note. Confirmed when max-age is present but below 15552000 (180 days),
or when the header exists without any max-age directive. A policy with
max-age >= 15552000 is not_found (SameSite-style includeSubDomains
gaps are notes only). Non-served pages are inconclusive.
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, gate_unavailable, result

_MIN_MAX_AGE = 15_552_000  # 180 days
_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)


def check_hsts_weak_policy(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    if not url:
        return c.CheckResult("error", "the page URL is required (url)",
                             "", finding["hostname"], c._now())
    if not url.lower().startswith("https://"):
        return c.CheckResult("error",
                             "pass the https:// URL — HSTS only applies "
                             "to secure origins",
                             "", finding["hostname"], c._now())
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    try:
        code, hdrs, _body = c._http("GET", url, follow_redirects=False,
                                    capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    if gate_unavailable(code):
        return result(finding, "inconclusive",
                      f"page unavailable (HTTP {code}); no HSTS verdict",
                      exchanges, f"url={url}; status={code}")
    raw = (hdrs.get("strict-transport-security") or "").strip()
    if not raw:
        return result(finding, "not_found",
                      "no HSTS header on this response — header absence "
                      "is tracked by the missing-headers baseline check",
                      exchanges, f"url={url}; status={code}; hsts=absent")
    m = _MAX_AGE_RE.search(raw)
    has_isub = "includesubdomains" in raw.lower()
    evidence = (f"url={url}; status={code}; hsts={raw[:120]}; "
                f"max_age={'none' if not m else m.group(1)}; "
                f"include_subdomains={'yes' if has_isub else 'no'}")
    if not m:
        return result(finding, "confirmed",
                      "HSTS header without a max-age directive — browsers "
                      "ignore the policy as served",
                      exchanges, evidence)
    if int(m.group(1)) < _MIN_MAX_AGE:
        return result(finding, "confirmed",
                      f"HSTS max-age={m.group(1)} below the "
                      f"{_MIN_MAX_AGE} (180-day) baseline",
                      exchanges, evidence)
    summary = f"HSTS max-age={m.group(1)} meets the 180-day baseline"
    if not has_isub:
        summary += " (includeSubDomains absent — hardening note)"
    return result(finding, "not_found", summary, exchanges, evidence)
