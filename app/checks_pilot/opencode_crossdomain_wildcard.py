"""Pilot: Flash crossdomain.xml wildcard trust.

ONE request (GET <base>/crossdomain.xml). Confirmed when the response
is HTTP 200 and a <allow-access-from> element declares domain="*" —
any origin may read cross-domain content under the legacy Flash
policy. A served policy without the wildcard, or no file at all, is
not_found. Redirects and 5xx/429 inconclusive. No cross-domain request
is ever attempted.
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, result

_WILDCARD_RE = re.compile(
    r"<allow-access-from[^>]*\bdomain\s*=\s*[\"']\*[\"']", re.IGNORECASE)


def check_crossdomain_wildcard(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/crossdomain.xml"
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    try:
        code, _hdrs, body = c._http("GET", url, follow_redirects=False,
                                    capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    wildcard = bool(_WILDCARD_RE.search(body or ""))
    evidence = (f"url={url}; status={code}; wildcard_grant="
                f"{'yes' if wildcard else 'no'}; no cross-domain "
                "request attempted")
    if code == 200 and wildcard:
        return result(finding, "confirmed",
                      "crossdomain.xml grants allow-access-from to any "
                      "origin (domain=\"*\"); policy observation only",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "crossdomain.xml served without a wildcard grant",
                      exchanges, evidence)
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — path access-controlled", exchanges,
                      evidence)
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no crossdomain.xml served",
                      exchanges, evidence)
    if 300 <= code < 400:
        return result(finding, "inconclusive",
                      f"redirect observed (HTTP {code}); follow the hop "
                      "manually", exchanges, evidence)
    return result(finding, "inconclusive",
                  f"HTTP {code}; failed probes are not evidence — rerun",
                  exchanges, evidence)
