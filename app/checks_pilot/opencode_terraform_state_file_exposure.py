"""Pilot: Terraform State File Anonymous Read.

Technique source: nuclei-style exposure detection, reframed as a
marker-presence check. ONE request (GET <base> and fallback paths).

Confirmed only when the response is HTTP 200 AND at least 2 of
the structural markers are present AND the body does not look like an
HTML fallback page. File contents are never quoted in evidence — only
matched marker names. Redirects are inconclusive; 401/403 are
not_found (access-controlled, not anonymously exposed); 404/410
not_found; other 4xx/5xx inconclusive (failed probes are not negative
evidence).
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, result

PATHS = ("/.terraform/terraform.tfstate", "/terraform.tfstate")
MARKERS = ("terraform_version", "\"serial\"", "\"resources\"",)
MIN_HITS = 2
_HTML_RE = re.compile(r"(?i)<!doctype|<html")


def check_terraform_state_file_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    first = base + PATHS[0]
    _host, err = checked_url(first, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    try:
        last = None
        for path in PATHS:
            url = base + path
            last = (url,) + tuple(c._http("GET", url,
                                          follow_redirects=False,
                                          capture=exchanges))
            if last[1] == 200:
                break
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    url, code, hdrs, body = last
    ctype = (hdrs.get("content-type") or "").split(";")[0].strip()
    if code == 200:
        low = (body or "").lower()
        hits = [m for m in MARKERS if m.lower() in low]
        looks_html = bool(_HTML_RE.search((body or "")[:2000]))
        if len(hits) >= MIN_HITS and not looks_html:
            return result(finding, "confirmed",
                          "terraform State File Anonymous Read served anonymously: "
                          f"{len(hits)} marker(s) matched; contents "
                          "not recorded",
                          exchanges,
                          f"url={url}; status=200; markers={','.join(hits)}; "
                          f"content-type={ctype or 'unspecified'}")
        if looks_html:
            return result(finding, "not_found",
                          "HTTP 200 returned an HTML page — SPA/soft-404 "
                          "fallback, no exposure observed",
                          exchanges, f"url={url}; status=200; html_fallback")
        return result(finding, "not_found",
                      f"HTTP 200 with only {len(hits)} marker(s) "
                      f"(<{MIN_HITS} required) — no exposure observed",
                      exchanges,
                      f"url={url}; status=200; markers={len(hits)}"
                      f"/{len(MARKERS)}")
    if 300 <= code < 400:
        return result(finding, "inconclusive",
                      f"redirect observed (HTTP {code}); follow the hop "
                      "manually before ruling exposure out",
                      exchanges,
                      f"url={url}; status={code}; location="
                      f"{(hdrs.get('location') or '')[:120]}")
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — path access-controlled; not "
                      "anonymously exposed",
                      exchanges, f"url={url}; status={code}")
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no such path served",
                      exchanges, f"url={url}; status={code}")
    return result(finding, "inconclusive",
                  f"HTTP {code} (rate-limit/server fault); failed probes "
                  "are not negative evidence — rerun",
                  exchanges, f"url={url}; status={code}")
