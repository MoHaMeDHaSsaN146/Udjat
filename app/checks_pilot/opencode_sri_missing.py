"""Pilot: Subresource Integrity (SRI) missing on external assets.

ONE request (GET inputs.url). Static scan of <script src> and
<link rel=stylesheet href> tags pointing at a DIFFERENT host than the
page, without an integrity attribute. Confirmed when at least one such
external asset lacks SRI. Same-origin assets are ignored (SRI is not
expected there). Clean or asset-free pages are not_found; non-served
pages inconclusive. No asset is fetched.
"""
from __future__ import annotations

import re
import urllib.parse

from app.checks_pilot._common import _c, checked_url, gate_unavailable, result

_TAG_RE = re.compile(r"<(?:script|link)\b[^>]*>", re.IGNORECASE)
_URL_RE = re.compile(r"\b(?:src|href)\s*=\s*[\"']([^\"']+)[\"']",
                     re.IGNORECASE)


def check_sri_missing(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    if not url:
        return c.CheckResult("error", "the page URL is required (url)",
                             "", finding["hostname"], c._now())
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    page_host = urllib.parse.urlsplit(url).hostname or ""
    exchanges = []
    try:
        code, _hdrs, body = c._http("GET", url, follow_redirects=False,
                                    capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    if gate_unavailable(code):
        return result(finding, "inconclusive",
                      f"page unavailable (HTTP {code}); no SRI verdict",
                      exchanges, f"url={url}; status={code}")
    external = 0
    missing = 0
    for tag in _TAG_RE.findall(body or ""):
        m = _URL_RE.search(tag)
        if not m:
            continue
        parts = urllib.parse.urlsplit(m.group(1))
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        if parts.hostname == page_host:
            continue
        external += 1
        if "integrity=" not in tag.lower():
            missing += 1
    evidence = (f"url={url}; status={code}; external_assets={external}; "
                f"missing_sri={missing}; assets not fetched")
    if missing:
        return result(finding, "confirmed",
                      f"{missing} cross-origin asset(s) loaded without an "
                      "integrity attribute; static tag scan only",
                      exchanges, evidence)
    if external:
        return result(finding, "not_found",
                      f"all {external} external asset(s) carry integrity "
                      "attributes",
                      exchanges, evidence)
    return result(finding, "not_found",
                  "no cross-origin script/stylesheet references on this "
                  "page",
                  exchanges, evidence)
