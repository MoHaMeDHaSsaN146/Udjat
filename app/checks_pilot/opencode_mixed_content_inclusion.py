"""Pilot: active mixed content on an HTTPS page.

ONE request (GET inputs.url, must be https://). Static scan of the HTML
body for <script>/<iframe> tags whose src is plain http:// — active
mixed content. Confirmed when at least one active tag qualifies.
Passive tags (img/link over http://) are recorded as a note only.
Clean pages are not_found; non-served pages (401/403/429/3xx/5xx) are
inconclusive. No resource is fetched.
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, gate_unavailable, result

_ACTIVE_RE = re.compile(
    r"<(?:script|iframe)\b[^>]*\ssrc\s*=\s*[\"']http://[^\"']+[\"']",
    re.IGNORECASE)
_PASSIVE_IMG_RE = re.compile(
    r"<img\b[^>]*\ssrc\s*=\s*[\"']http://[^\"']+[\"']", re.IGNORECASE)
_PASSIVE_LINK_RE = re.compile(
    r"<link\b[^>]*\bhref\s*=\s*[\"']http://[^\"']+[\"']", re.IGNORECASE)


def check_mixed_content_inclusion(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    if not url:
        return c.CheckResult("error", "the page URL is required (url)",
                             "", finding["hostname"], c._now())
    if not url.lower().startswith("https://"):
        return c.CheckResult("error",
                             "pass the https:// page URL — mixed content "
                             "only exists on secure origins",
                             "", finding["hostname"], c._now())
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
    if gate_unavailable(code):
        return result(finding, "inconclusive",
                      f"page unavailable (HTTP {code}); no mixed-content "
                      "verdict",
                      exchanges, f"url={url}; status={code}")
    active = len(_ACTIVE_RE.findall(body or ""))
    passive = len(_PASSIVE_IMG_RE.findall(body or "")) + \
        len(_PASSIVE_LINK_RE.findall(body or ""))
    evidence = (f"url={url}; status={code}; active_mixed={active}; "
                f"passive_mixed={passive}; no resource fetched")
    if active:
        return result(finding, "confirmed",
                      f"{active} active mixed-content inclusion(s) "
                      "(script/iframe over http:// on an https page); "
                      "static scan only, resources not fetched",
                      exchanges, evidence)
    if passive:
        return result(finding, "not_found",
                      f"no active mixed content; {passive} passive "
                      "http:// asset reference(s) noted",
                      exchanges, evidence)
    return result(finding, "not_found",
                  "no http:// resource references in this page's markup",
                  exchanges, evidence)
