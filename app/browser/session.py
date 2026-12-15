"""Host-locked auth headers for the browser verifier.

The browser layer must not know whether a saved session uses cookies, a bearer
token or a future header-based scheme.  ``sessions.headers_for`` is the single
policy point; this helper only binds that policy to the candidate URL's exact
host and port.  Values are returned to the transport and are never logged.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from app import sessions


def material_for_url(project, session_name: str, url: str) -> tuple[list[dict[str, str]], dict[str, str]]:
    """Cookies and non-cookie headers for one browser context.

    Playwright needs cookie records, not a Cookie header.  The session store
    has already validated every pair; this helper only binds those pairs to
    the exact origin of the URL and keeps Authorization/custom headers in the
    header map.  Values never reach a log or a finding.
    """
    headers = headers_for_url(project, session_name, url)
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    session = sessions.get_session(project, session_name)
    if session.get("https_only") and parts.scheme == "http":
        raise sessions.SessionError(
            "session is https_only and the discovery URL is cleartext http"
        )
    cookies = [
        {"name": str(pair.split("=", 1)[0]),
         "value": str(pair.split("=", 1)[1]),
         "url": origin}
        for pair in session.get("cookies", []) if "=" in str(pair)
    ]
    clean_headers = {
        name: value for name, value in headers.items()
        if name.lower() != "cookie"
    }
    return cookies, clean_headers


def _bound_host(url: str) -> tuple[str, str]:
    """Session-store host identity for a URL, plus its scheme."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise sessions.SessionError(
            "browser session needs an absolute http(s) URL"
        )
    host = parts.hostname.lower()
    try:
        port = parts.port
    except ValueError:
        raise sessions.SessionError("browser URL has an invalid port") from None
    # An IPv6 literal must be bracketed to carry a port: [::1]:8080, not
    # ::1:8080 (which is a valid address on its own).
    if ":" in host:
        host = f"[{host}]"
    if port:
        host = f"{host}:{port}"
    return host, parts.scheme


def storage_for_url(project, session_name: str, url: str) -> dict[str, str]:
    """Operator-supplied localStorage seed bound to this URL's host."""
    host, scheme = _bound_host(url)
    return sessions.storage_for(project, session_name, host, scheme)


def headers_for_url(project, session_name: str, url: str) -> dict[str, str]:
    """Return the session's headers for this URL, or raise SessionError.

    The host includes the explicit port (when present), so a session bound to
    ``shop.test:3000`` is never sent to ``shop.test`` on port 80/443.
    """
    host, scheme = _bound_host(url)
    headers = sessions.headers_for(project, session_name, host, scheme)
    if not headers and not sessions.storage_for(
            project, session_name, host, scheme):
        raise sessions.SessionError(
            f"session {session_name!r} is not available for {host!r} "
            "(host-locked, expired, or https_only)"
        )
    return dict(headers)
