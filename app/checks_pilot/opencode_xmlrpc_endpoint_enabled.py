"""Pilot: WordPress XML-RPC endpoint enabled (system.listMethods probe).

Technique source: nuclei-style xmlrpc detection, reframed as a benign
introspection check. ONE request (POST <base>/xmlrpc.php with a fixed
system.listMethods document — read-only introspection, no auth attempt,
no method invocation beyond listing).

Confirmed only when the response is HTTP 200 with a methodResponse
listing methods — the method NAMES are counted, never quoted.
Redirects are inconclusive; 401/403 are not_found; 404/410 not_found
(disabled/rewritten); other 4xx/5xx inconclusive (failed probes are not
negative evidence).
"""
from __future__ import annotations

import re

from app.checks_pilot._common import _c, checked_url, result

_LIST_DOC = (
    '<?xml version="1.0"?>'
    "<methodCall><methodName>system.listMethods</methodName>"
    "<params></params></methodCall>"
)
_HTML_RE = re.compile(r"(?i)<!doctype|<html")
_STR_RE = re.compile(r"<string>([^<]{3,80})</string>")


def check_xmlrpc_endpoint_enabled(finding: dict, inputs: dict, project):
    c = _c()
    base = (inputs.get("base_url") or "").strip().rstrip("/")
    if not base:
        return c.CheckResult("error",
                             "the site base URL is required (base_url)",
                             "", finding["hostname"], c._now())
    url = base + "/xmlrpc.php"
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    try:
        code, hdrs, body = c._http("POST", url, body=_LIST_DOC.encode(),
                                   follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return result(finding, "inconclusive",
                      f"request failed: {exc} — rerun", exchanges)
    ctype = (hdrs.get("content-type") or "").split(";")[0].strip()
    if code == 200:
        low = (body or "").lower()
        if "methodresponse" in low and "<string>" in low \
                and not _HTML_RE.search((body or "")[:2000]):
            methods = _STR_RE.findall(body or "")
            return result(
                finding, "confirmed",
                f"XML-RPC endpoint enabled: read-only introspection "
                f"answered with {len(methods)} method entry/entries; "
                "method names not recorded",
                exchanges,
                f"url={url}; status=200; method_entries={len(methods)}; "
                f"content-type={ctype or 'unspecified'}; "
                "one read-only introspection request, no invocation")
        if _HTML_RE.search((body or "")[:2000]):
            return result(finding, "not_found",
                          "HTTP 200 returned an HTML page — SPA/soft-404 "
                          "fallback, XML-RPC not observed",
                          exchanges, f"url={url}; status=200; html_fallback")
        return result(finding, "not_found",
                      "HTTP 200 without a methodResponse listing — "
                      "XML-RPC not observed",
                      exchanges,
                      f"url={url}; status=200; content-type="
                      f"{ctype or 'unspecified'}")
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
                      f"HTTP {code} — endpoint absent or rewritten",
                      exchanges, f"url={url}; status={code}")
    return result(finding, "inconclusive",
                  f"HTTP {code} (rate-limit/server fault); failed probes "
                  "are not negative evidence — rerun",
                  exchanges, f"url={url}; status={code}")
