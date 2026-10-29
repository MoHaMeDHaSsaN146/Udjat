"""Pilot: server version banner disclosure.

ONE request (GET inputs.url). Inspects transport-level banners only:
Server, X-Powered-By, X-AspNet-Version, X-AspNetMvc-Version,
X-Generator. Confirmed when any banner contains a dotted version number
(digit.digit). Banners without a version (e.g. plain "nginx") are
not_found (fingerprint without version detail). Banner values are public
response metadata and are quoted (capped); no body content is read.
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, result

BANNER_HEADERS = ("server", "x-powered-by", "x-aspnet-version",
                  "x-aspnetmvc-version", "x-generator")
_VERSION_RE = re.compile(r"\d+\.\d+")


def check_server_banner_disclosure(finding: dict, inputs: dict, project):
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
        code, hdrs, _body = c._http("GET", url, follow_redirects=False,
                                    capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    seen = {name: (hdrs.get(name) or "").strip()
            for name in BANNER_HEADERS if hdrs.get(name)}
    versioned = {n: v for n, v in seen.items() if _VERSION_RE.search(v)}
    evidence = (f"url={url}; status={code}; banners_seen={len(seen)}; " +
                ("versioned: " +
                 "; ".join(f"{n}={v[:80]}" for n, v in versioned.items())
                 if versioned else
                 ("unversioned: " +
                  "; ".join(f"{n}={v[:80]}" for n, v in seen.items())
                  if seen else "no banners")))
    if versioned:
        first = next(iter(versioned.items()))
        return result(finding, "confirmed",
                      f"version banner disclosed: {first[0]}: "
                      f"{first[1][:60]} — server version fingerprint "
                      "observable",
                      exchanges, evidence)
    return result(finding, "not_found",
                  "no versioned server banner in the checked headers"
                  + (" (unversioned fingerprint only)" if seen else ""),
                  exchanges, evidence)
