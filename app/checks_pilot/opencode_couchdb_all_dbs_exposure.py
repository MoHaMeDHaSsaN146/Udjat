"""Pilot: CouchDB _all_dbs anonymous database-name listing.

Technique source: nuclei-style unauth CouchDB detection, reframed as a
presence check. ONE request (GET <base>/_all_dbs).

Confirmed only when the response is HTTP 200 with a JSON array of
database names — database NAMES are counted, never quoted (names often
encode customers/tenants). Redirects are inconclusive; 401/403 are
not_found (access-controlled); 404/410 not_found; other 4xx/5xx
inconclusive (failed probes are not negative evidence).
"""
from __future__ import annotations

import json
import re

from app.checks_pilot._common import _c, checked_url, result

_HTML_RE = re.compile(r"(?i)<!doctype|<html")


def check_couchdb_all_dbs_exposure(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/_all_dbs"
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
                    isinstance(x, str) for x in payload):
                return result(
                    finding, "confirmed",
                    f"CouchDB _all_dbs answered anonymously: {len(payload)} "
                    "database name(s) listed; names not recorded",
                    exchanges,
                    f"url={url}; status=200; dbs={len(payload)}; "
                    f"content-type={ctype or 'unspecified'}")
            return result(finding, "not_found",
                          "HTTP 200 without a JSON string array — no "
                          "_all_dbs listing observed",
                          exchanges,
                          f"url={url}; status=200; content-type="
                          f"{ctype or 'unspecified'}")
        return result(finding, "not_found",
                      "HTTP 200 returned an HTML page — SPA/soft-404 "
                      "fallback, no database listing observed",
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
                      f"HTTP {code} — endpoint access-controlled; not "
                      "anonymously readable",
                      exchanges, f"url={url}; status={code}")
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no such path served",
                      exchanges, f"url={url}; status={code}")
    return result(finding, "inconclusive",
                  f"HTTP {code} (rate-limit/server fault); failed probes "
                  "are not negative evidence — rerun",
                  exchanges, f"url={url}; status={code}")
