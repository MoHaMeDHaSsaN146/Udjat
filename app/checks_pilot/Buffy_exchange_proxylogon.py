"""CVE-2021-26855 Exchange ProxyLogon SSRF — confirmation only.

Pilot module: NOT wired into CHECK_FUNCS or any route.

Proves: the front end proxies an anonymous request to its own loopback backend
(the documented X-CalculatedBETarget: localhost marker with status 500).

Deliberately does NOT: point the proxy at any host other than localhost, probe
internal ranges, read mailboxes, keep a response body beyond the marker check,
or chain into the other ProxyLogon CVEs.
"""
from __future__ import annotations

from dataclasses import replace

PROBE_PATH = "/owa/auth/x.js"
# Loopback only: the appliance's own backend, never an arbitrary host.
PROBE_COOKIE = ("X-AnonResource=true; "
                "X-AnonResource-Backend=localhost/ecp/default.flt?~3;")
BACKEND_HEADER = "x-calculatedbetarget"
REDIRECT = (301, 302, 303, 307, 308)


def _checks():
    from app import checks
    return checks


def _result(finding: dict, verdict: str, summary: str, exchanges, evidence: str = ""):
    c = _checks()
    tail = exchanges[-1] if exchanges else None
    return replace(
        c.CheckResult(verdict, summary, evidence, finding["hostname"], c._now()),
        request_line=tail.request_line if tail else "",
        response_excerpt=tail.response_excerpt if tail else "")


def check_exchange_proxylogon(finding: dict, inputs: dict, project):
    c = _checks()
    base = (inputs.get("url") or f"https://{finding['hostname']}/").strip()
    try:
        c._checked_host(base, project, finding["hostname"])
    except PermissionError as exc:
        return c.CheckResult("error", f"scope refusal: {exc}", "",
                             finding["hostname"], c._now())
    except ValueError as exc:
        return c.CheckResult("error", f"bad URL: {exc}", "",
                             finding["hostname"], c._now())

    target = base.rstrip("/") + PROBE_PATH
    exchanges: list = []
    try:
        plain_code, plain_hdrs, _ = c._http("GET", target, follow_redirects=False,
                                            capture=exchanges)
        probe_code, probe_hdrs, _ = c._http(
            "GET", target, headers={"Cookie": PROBE_COOKIE},
            follow_redirects=False, capture=exchanges)
    except (OSError, ValueError, TimeoutError) as exc:
        return _result(finding, "error", f"request failed: {exc}", exchanges)

    backend = (probe_hdrs.get(BACKEND_HEADER, "") or "").strip().lower()
    plain_backend = (plain_hdrs.get(BACKEND_HEADER, "") or "").strip().lower()
    evidence = (f"plain GET {PROBE_PATH} -> {plain_code} "
                f"(backend header={plain_backend or 'absent'}); "
                f"anonymous-resource cookie -> {probe_code} "
                f"(X-CalculatedBETarget={backend or 'absent'})")
    if probe_code == 500 and backend == "localhost" and plain_backend != "localhost":
        return _result(finding, "confirmed",
                       "an anonymous request was proxied to the local Exchange "
                       "backend (500 + X-CalculatedBETarget: localhost)",
                       exchanges, evidence)
    if backend == "localhost" and plain_backend == "localhost":
        return _result(finding, "inconclusive",
                       "the backend marker is present without the anonymous-resource "
                       "cookie too, so a front-end or proxy artefact explains it",
                       exchanges, evidence)
    if probe_code == 503 or backend in ("", plain_backend):
        return _result(finding, "not_found",
                       f"no loopback backend marker (status {probe_code}) — the "
                       "host validation that this CVE bypasses is in place",
                       exchanges, evidence)
    if probe_code == plain_code and probe_code in REDIRECT:
        return _result(finding, "not_found",
                       "every request redirects identically — the front end is "
                       "not proxying the anonymous-resource request",
                       exchanges, evidence)
    return _result(finding, "inconclusive",
                   f"unexpected answer (plain {plain_code}, probe {probe_code}, "
                   f"backend {backend or 'absent'}) — review the evidence",
                   exchanges, evidence)
