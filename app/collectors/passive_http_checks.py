"""passive_http_checks: header/cookie/banner/spec checks — no auth, no mutations.

Measured 2026-11-01 on demo.example.test: CSP, X-Frame-Options, HSTS,
X-Content-Type-Options and Referrer-Policy were all absent, the server banner
leaked `Apache-Coyote/1.1`, `/swagger/properties.json` served the whole API
spec, and the login response set an account-data cookie without HttpOnly or
Secure. Every one of those is a plain GET, yet no scan ever reported one
because nothing ran these checks at all (execution_events=0).
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from pathlib import Path

from app import db
from app.scope import urlopen as target_urlopen
from app.models import Finding, Project

log = logging.getLogger(__name__)

REQUIRED_HEADERS = {
    "content-security-policy": "CSP header not set",
    "x-frame-options": "clickjacking header missing",
    "strict-transport-security": "HSTS not set",
    "x-content-type-options": "X-Content-Type-Options missing",
    "referrer-policy": "Referrer-Policy missing",
}

SPEC_PATHS = ("/swagger/properties.json", "/swagger.json", "/openapi.json",
              "/v3/api-docs", "/api-docs")

MAX_HOSTS = 20
TIMEOUT = 15


def _fetch(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Udjat passive)"})
    # Scope-aware and origin-aware: a project on :3000 must not be probed on
    # the default 80/443 (that produced a false http_unreachable finding).
    return target_urlopen(req, timeout=TIMEOUT)


def _first_ok(host: str):
    """(url, response) for https then http; the response stays open for reading."""
    last: Exception | None = None
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        try:
            return url, _fetch(url)
        except (OSError, ValueError, urllib.error.URLError) as exc:
            last = exc
    raise last if last else OSError(f"{host} unreachable")


def _set_cookies(response) -> list[str]:
    getter = getattr(response.headers, "get_all", None)
    if getter:
        return list(getter("Set-Cookie") or [])
    one = response.headers.get("Set-Cookie")
    return [one] if one else []


def _fetch_any(host: str, path: str = "/"):
    """Try https then http. Returns (url, response, errors-by-scheme)."""
    errors: dict[str, str] = {}
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}{path}"
        try:
            return url, _fetch(url), errors
        except (OSError, ValueError, urllib.error.URLError) as exc:
            errors[scheme] = f"{type(exc).__name__}: {exc}"[:200]
    return None, None, errors


def _cookie_flaws(response) -> list[dict]:
    secure_page = str(response.geturl()).startswith("https")
    out = []
    for raw in _set_cookies(response):
        name = raw.split("=", 1)[0].strip()
        low = raw.lower()
        flaws = []
        if "httponly" not in low:
            flaws.append("no HttpOnly")
        if secure_page and "secure" not in low:
            flaws.append("no Secure")
        if flaws:
            out.append({"name": name, "flaws": flaws})
    return out


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = (db.list_hostnames(project.db_path) or [project.root_target])[:MAX_HOSTS]
    findings: list[Finding] = []
    for host in hosts:
        url, resp, errors = _fetch_any(host)
        if resp is None:
            findings.append(Finding(hostname=host, category="CONFIG", kind="http_unreachable",
                                    value="; ".join(errors.values())[:200]))
            continue
        try:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            resp.read(200_000)
            final_url = resp.geturl()
            if "CERTIFICATE_VERIFY_FAILED" in errors.get("https", ""):
                findings.append(Finding(
                    hostname=host, category="CONFIG", kind="tls_certificate_invalid",
                    value=errors["https"],
                    raw_json=json.dumps({"url": final_url, "https_error": errors["https"]})))
            if final_url.startswith("http://") and "https" in errors:
                findings.append(Finding(
                    hostname=host, category="CONFIG", kind="cleartext_http",
                    value=f"served over http after https failed: {errors['https'][:120]}"))
            missing = [h for h in REQUIRED_HEADERS if h not in headers]
            if missing:
                findings.append(Finding(
                    hostname=host, category="CONFIG", kind="security_headers",
                    value=", ".join(missing),
                    raw_json=json.dumps({"url": final_url, "missing": missing})))
            banner = headers.get("server", "")
            if banner:
                findings.append(Finding(hostname=host, category="CONFIG",
                                        kind="server_banner", value=banner[:120]))
            insecure = _cookie_flaws(resp)
            _, login_resp, _ = _fetch_any(host, "/login.jsp")
            if login_resp is not None:
                try:
                    login_resp.read(200_000)
                    insecure += _cookie_flaws(login_resp)
                finally:
                    login_resp.close()
            seen: dict[str, dict] = {}
            for cookie in insecure:
                seen[cookie["name"]] = cookie
            if seen:
                findings.append(Finding(
                    hostname=host, category="CONFIG", kind="cookie_flags",
                    value="; ".join(f"{c['name']} ({', '.join(c['flaws'])})" for c in seen.values()),
                    raw_json=json.dumps({"url": final_url, "cookies": list(seen.values())})))
        finally:
            resp.close()

        for path in SPEC_PATHS:
            spec_url, spec, spec_errors = _fetch_any(host, path)
            if spec is None:
                continue
            try:
                data = spec.read(400_000)
                spec_headers = {k.lower(): v for k, v in spec.headers.items()}
                ctype = (spec_headers.get("content-type") or "").lower()
                if spec.status == 200 and b'"paths"' in data and ("json" in ctype or data[:1] == b"{"):
                    findings.append(Finding(
                        hostname=host, category="CONFIG", kind="api_spec_exposed",
                        endpoint_path=path, value=f"{len(data)} bytes at {path}",
                        raw_json=json.dumps({"url": spec_url, "content_type": ctype[:80]})))
                    break
            except (OSError, ValueError, urllib.error.URLError):
                continue
            finally:
                spec.close()
    log.info("passive_http_checks: %d hosts, %d findings", len(hosts), len(findings))
    return findings
