"""Pilot: HTML Comment Sensitive Marker Scan.

Technique source: WSTG-INFO-01: comments carrying sensitive or dev-residue markers. ONE request (GET inputs.url) followed by
local static analysis of the returned markup — no payload is sent, no
state is touched.

Confirmed only when the response is HTTP 200, the body is HTML, and at
least 1 match(es) of the analysis pattern are found. Only keyword hit counts are recorded; comment text is never quoted. 
Redirects are inconclusive; 401/403/404 are not_found; other
4xx/5xx inconclusive (failed probes are not negative evidence).
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, result

_PATTERN = re.compile(r'<!--(.*?)-->', re.S)
_KEYWORDS = ('password', 'passwd', 'secret', 'token', 'api_key', 'apikey', 'credential', 'todo', 'fixme')
_HTML_RE = re.compile(r"(?i)<!doctype|<html")
_MIN_HITS = 1
_QUOTE_LIMIT = 0
_QUOTE_WIDTH = 0


def _matches(body: str) -> list[str]:
    out = []
    for comment in _PATTERN.findall(body):
        low = comment.lower()
        if any(k in low for k in _KEYWORDS):
            out.append(comment)
    return out


def check_html_comment_sensitive_marker_scan(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    if not url:
        return c.CheckResult("error", "the page URL is required (url)",
                             "", finding["hostname"], c._now())
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    try:
        code, hdrs, body = c._http("GET", url, follow_redirects=False,
                                   capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    if code == 200:
        if not _HTML_RE.search((body or "")[:2000]):
            return result(finding, "not_found",
                          "HTTP 200 without an HTML body — nothing to "
                          "analyze for this check",
                          exchanges, f"url={url}; status=200; not-html")
        found = [m for m in _matches(body) if m is not None]
        if len(found) >= _MIN_HITS:
            quoted = "; ".join(
                (m[:_QUOTE_WIDTH] + ("…" if len(m) > _QUOTE_WIDTH else ""))
                for m in found[:_QUOTE_LIMIT]) if _QUOTE_LIMIT else ""
            return result(finding, "confirmed",
                          "hTML Comment Sensitive Marker Scan: {len(found)} match(es) found "
                          "in static markup (detection only)",
                          exchanges,
                          f"url={url}; status=200; matches={len(found)}"
                          + (f"; sample={quoted}" if quoted else ""))
        return result(finding, "not_found",
                      f"HTTP 200 HTML with {len(found)} match(es) "
                      f"(<{_MIN_HITS} required) — pattern not observed",
                      exchanges,
                      f"url={url}; status=200; matches={len(found)}")
    if 300 <= code < 400:
        return result(finding, "inconclusive",
                      f"redirect observed (HTTP {code}); analyze the "
                      "final page manually before ruling this out",
                      exchanges,
                      f"url={url}; status={code}; location="
                      f"{(hdrs.get('location') or '')[:120]}")
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — page access-controlled",
                      exchanges, f"url={url}; status={code}")
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no such page",
                      exchanges, f"url={url}; status={code}")
    return result(finding, "inconclusive",
                  f"HTTP {code} (rate-limit/server fault); failed probes "
                  "are not negative evidence — rerun",
                  exchanges, f"url={url}; status={code}")
