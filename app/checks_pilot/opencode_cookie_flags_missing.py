"""Pilot: session cookie attribute hygiene (confirmation-only).

Technique source: WSTG-SESS. ONE request (GET inputs.url); cookie names
and attribute presence only — values are NEVER read into evidence.

Transport limitation (inherited from checks._http's header lowering):
when a response sets several Set-Cookie headers only the last one is
visible to this check. Same limitation exists in the shipped
check_transport_hygiene; merging later should upgrade both together.

Verdicts: a cookie missing HttpOnly, or missing Secure on HTTPS →
confirmed. Missing SameSite on HTTPS is a note only. No Set-Cookie at
all → not_found. 401/403/429/3xx/5xx → inconclusive.
"""
from __future__ import annotations

from app.checks_pilot._common import _c, checked_url, gate_unavailable, result


def _cookie_issue(raw: str, https: bool) -> tuple[str, list[str], list[str]]:
    """(name, hard issues, soft notes) from one Set-Cookie header line."""
    head, _, rest = (raw or "").strip().partition(";")
    name = head.split("=", 1)[0].strip() or "(unnamed)"
    attrs = rest.lower()
    attributes = {a.split("=", 1)[0].strip() for a in attrs.split(";") if a.strip()}
    issues: list[str] = []
    notes: list[str] = []
    if "httponly" not in attributes:
        issues.append("missing HttpOnly")
    if https and "secure" not in attributes:
        issues.append("missing Secure on HTTPS")
    if https and "samesite" not in attributes:
        notes.append("missing SameSite (note)")
    return name, issues, notes


def check_cookie_flags_missing(finding: dict, inputs: dict, project):
    c = _c()
    url = (inputs.get("url") or "").strip()
    if not url:
        return c.CheckResult("error", "the page URL is required (url)",
                             "", finding["hostname"], c._now())
    _host, err = checked_url(url, project, finding["hostname"])
    if err:
        return err
    exchanges = []
    code, hdrs, _body = c._http("GET", url, follow_redirects=False,
                                capture=exchanges)
    if gate_unavailable(code):
        return result(finding, "inconclusive",
                      f"page unavailable (HTTP {code}); no cookie verdict "
                      "for this endpoint",
                      exchanges, f"url={url}; status={code}")
    raw_cookie = (hdrs.get("set-cookie") or "").strip()
    if not raw_cookie:
        return result(finding, "not_found",
                      "no Set-Cookie observed on this response — nothing "
                      "to flag",
                      exchanges, f"url={url}; status={code}; set-cookie=none")
    https = url.lower().startswith("https://")
    name, issues, notes = _cookie_issue(raw_cookie, https)
    evidence = (f"url={url}; status={code}; cookie_name={name}; "
                f"secure={'yes' if 'secure' in raw_cookie.lower() else 'no'}; "
                "values not recorded; final-Set-Cookie-only transport note")
    if issues:
        return result(finding, "confirmed",
                      f"cookie '{name}' attribute gap: {', '.join(issues)}; "
                      "set Secure/HttpOnly on session cookies",
                      exchanges, evidence + f"; issues={'; '.join(issues)}")
    summary = f"cookie '{name}' has the checked hard attributes"
    if notes:
        summary += f" ({'; '.join(notes)})"
    return result(finding, "not_found", summary, exchanges, evidence)
