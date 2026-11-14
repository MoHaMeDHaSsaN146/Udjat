"""Pilot: JavaScript source-map file exposure.

ONE request (GET inputs.url — the operator supplies the .map URL next
to a known script). Confirmed when the response is HTTP 200 and the
body carries source-map JSON structure: "sources", "mappings" and a
"version" field. Soft-404 200s without those fields are not_found.
No source content is quoted in evidence — structure markers only.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, result

STRUCTURE_MARKERS = ('"sources"', '"mappings"', '"version"')


def check_source_map_exposure(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    if not url:
        return c.CheckResult("error",
                             "the source-map URL is required (url)",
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
    hits = [m for m in STRUCTURE_MARKERS if m in body]
    evidence = (f"url={url}; status={code}; structure_markers="
                f"{len(hits)}/{len(STRUCTURE_MARKERS)}; source content "
                "not quoted")
    if code == 200 and len(hits) == len(STRUCTURE_MARKERS):
        return result(finding, "confirmed",
                      "source-map JSON served: full structure markers "
                      "present; original sources not read further",
                      exchanges, evidence)
    if code == 200:
        return result(finding, "not_found",
                      "HTTP 200 without source-map structure — soft-404 "
                      "or non-map content",
                      exchanges, evidence)
    if code in (401, 403):
        return result(finding, "not_found",
                      f"HTTP {code} — map access-controlled", exchanges,
                      evidence)
    if code in (404, 410):
        return result(finding, "not_found",
                      f"HTTP {code} — no such map served", exchanges,
                      evidence)
    if 300 <= code < 400:
        return result(finding, "inconclusive",
                      f"redirect observed (HTTP {code}); follow the hop "
                      "manually", exchanges, evidence)
    return result(finding, "inconclusive",
                  f"HTTP {code}; failed probes are not evidence — rerun",
                  exchanges, evidence)
