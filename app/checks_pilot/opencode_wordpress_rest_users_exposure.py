"""Pilot: WordPress REST API users endpoint anonymous listing.

Technique source: nuclei-style wp-user-enum detection, reframed as a
presence check. ONE request (GET <base>/wp-json/wp/v2/users).

Confirmed only when the response is HTTP 200 with a JSON array of user
objects carrying id+slug fields — user NAMES/slugs are counted, never
quoted (listing valid accounts feeds credential attacks). Redirects are
inconclusive; 401/403 are not_found (endpoint locked down); 404/410
not_found; other 4xx/5xx inconclusive (failed probes are not negative
evidence).
"""
from __future__ import annotations

import json
import re

from app.checks_pilot._common import _c, checked_url, result

_HTML_RE = re.compile(r"(?i)<!doctype|<html")


def check_wordpress_rest_users_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/wp-json/wp/v2/users"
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
        if not _HTML_RE.search((body or "")[:2000]):
            try:
                payload = json.loads(body or "")
            except ValueError:
                payload = None
            if isinstance(payload, list) and payload and all(
                    isinstance(x, dict) and "id" in x and "slug" in x
                    for x in payload):
                return result(
                    finding, "confirmed",
                    f"WordPress user listing served anonymously: "
                    f"{len(payload)} account object(s) with slug fields; "
                    "identities not recorded",
                    exchanges,
                    f"url={url}; status=200; users={len(payload)}; "
                    f"content-type={ctype or 'unspecified'}")
            return result(finding, "not_found",
                          "HTTP 200 without a JSON array of user objects — "
                          "no anonymous listing observed",
                          exchanges,
                          f"url={url}; status=200; content-type="
                          f"{ctype or 'unspecified'}")
        return result(finding, "not_found",
                      "HTTP 200 returned an HTML page — SPA/soft-404 "
                      "fallback, no user listing observed",
                      exchanges, f"url={url}; status=200; html_fallback")
    if 300 <= code < 400:
        return result(finding, "inconclusive",
                      f"redirect observed (HTTP {code}); follow the hop "
                      "manually before ruling exposure out",
                      exchanges,
                      f"url={url}; status={code}; location="
                      f"{(hdrs.get('location') or '')[:120]}")
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — endpoint access-controlled; user "
                      "listing not anonymously readable",
                      exchanges, f"url={url}; status={code}")
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no such path served",
                      exchanges, f"url={url}; status={code}")
    return result(finding, "inconclusive",
                  f"HTTP {code} (rate-limit/server fault); failed probes "
                  "are not negative evidence — rerun",
                  exchanges, f"url={url}; status={code}")
