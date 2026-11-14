"""Pilot: nginx stub_status Anonymous Access.

Technique source: nuclei-style endpoint detection, reframed as a
marker-presence check. ONE request (GET <base>/nginx_status).

Confirmed only when the response is HTTP 200 AND at least 2 of
the structural markers are present. HTML fallback pages cannot confirm this endpoint. Response content is
evidence-limited to marker names — no data rows are read or quoted.
Redirects are inconclusive; 401/403 are not_found (access-controlled);
404/410 not_found; other 4xx/5xx inconclusive (failed probes are not
negative evidence).
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, result

PATH = "/nginx_status"
MARKERS = ("Active connections", "accepts handled requests",)
MIN_HITS = 2
_ALLOW_HTML = False
_HTML_RE = re.compile(r"(?i)<!doctype|<html")


def check_nginx_stub_status_anonymous_access(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + PATH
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
    ctype = (hdrs.get("content-type") or "").split(";")[0].strip()
    if code == 200:
        low = (body or "").lower()
        hits = [m for m in MARKERS if m.lower() in low]
        looks_html = bool(_HTML_RE.search((body or "")[:2000]))
        if len(hits) >= MIN_HITS and (_ALLOW_HTML or not looks_html):
            return result(finding, "confirmed",
                          "nginx stub_status Anonymous Access responds anonymously: "
                          f"{len(hits)} marker(s) matched; no content "
                          "read beyond markers",
                          exchanges,
                          f"url={url}; status=200; markers={','.join(hits)}; "
                          f"content-type={ctype or 'unspecified'}")
        if looks_html and not _ALLOW_HTML:
            return result(finding, "not_found",
                          "HTTP 200 returned an HTML page — SPA/soft-404 "
                          "fallback, no endpoint observed",
                          exchanges, f"url={url}; status=200; html_fallback")
        return result(finding, "not_found",
                      f"HTTP 200 with only {len(hits)} marker(s) "
                      f"(<{MIN_HITS} required) — no endpoint observed",
                      exchanges,
                      f"url={url}; status=200; markers={len(hits)}"
                      f"/{len(MARKERS)}")
    if 300 <= code < 400:
        return result(finding, "inconclusive",
                      f"redirect observed (HTTP {code}); follow the hop "
                      "manually before ruling the endpoint out",
                      exchanges,
                      f"url={url}; status={code}; location="
                      f"{(hdrs.get('location') or '')[:120]}")
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — endpoint access-controlled; not "
                      "anonymously reachable",
                      exchanges, f"url={url}; status={code}")
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no such path served",
                      exchanges, f"url={url}; status={code}")
    return result(finding, "inconclusive",
                  f"HTTP {code} (rate-limit/server fault); failed probes "
                  "are not negative evidence — rerun",
                  exchanges, f"url={url}; status={code}")
