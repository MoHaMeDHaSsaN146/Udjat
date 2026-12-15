"""Operator session store (decision 17.8): cookies per role/service, host-locked.

Sessions are stored per project in ``sessions.json``. A session's cookie header
is produced only for the host it was bound to — no jar mixing, no cross-host
forwarding. Cookie values never appear in findings, evidence or UI listings;
surfaces show names, roles and hosts only. Actual credentials enter the tool
exclusively through this explicit store (HAR imports are redacted, decision 17.8).
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

STORE_NAME = "sessions.json"
STORE_VERSION = 1
MAX_COOKIES = 50
MAX_COOKIE_HEADER = 4096
MAX_COOKIE_VALUE = 2000
MAX_BEARER = 4096
MAX_STORAGE_KEYS = 50
MAX_STORAGE_KEY = 100
MAX_STORAGE_VALUE = 8000
MAX_STORAGE_TOTAL = 16000
_BEARER_RE = re.compile(r"^[A-Za-z0-9._~+/=-]+$")
_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
_COOKIE_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class SessionError(ValueError):
    """Invalid session input (name, role, host or cookie syntax)."""


def _store_path(project) -> Path:
    return Path(project.project_dir) / STORE_NAME


def _load(project) -> dict:
    path = _store_path(project)
    if not path.exists():
        return {"version": STORE_VERSION, "sessions": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SessionError(f"unreadable session store: {exc}")
    if not isinstance(data, dict) or not isinstance(data.get("sessions"), dict):
        raise SessionError("session store has an unexpected shape")
    data.setdefault("version", STORE_VERSION)
    return data


def _save(project, data: dict) -> None:
    path = _store_path(project)
    path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def normalize_host(host: str) -> str:
    """Accept a bare host, host:port, or an IPv6 literal; reject anything else.

    An IPv6 target used to be refused outright ("host must be host:port, not an
    IPv6 literal"), which made a whole class of targets impossible to test with
    a session: no login, no authenticated crawl, no authz matrix. The literal is
    normalised to the bracketed form so one target has one identity:
    ``::1``, ``[::1]`` and ``[0:0:0:0:0:0:0:1]`` all become ``[::1]``.

    A bare IPv6 with a port is ambiguous (``::1:8080`` is a valid address), so
    the port requires brackets — the same rule as a URL authority.
    """
    host = (host or "").strip().lower()
    if not host or any(c.isspace() for c in host) or "/" in host or "@" in host:
        raise SessionError("host must be a bare hostname or host:port")
    if "://" in host:
        raise SessionError("host must not include a scheme")
    if host.startswith("["):
        end = host.find("]")
        if end < 0:
            raise SessionError("unterminated IPv6 literal")
        address, rest = host[1:end], host[end + 1:]
        if rest and not rest.startswith(":"):
            raise SessionError("unexpected text after the IPv6 literal")
        return _ipv6_host(address, rest[1:] if rest else "")
    if host.count(":") > 1:
        # Bare IPv6, no port: nothing to disambiguate.
        return _ipv6_host(host, "")
    if ":" in host:
        name, _, port = host.partition(":")
        if not name or not port.isdigit() or not 0 < int(port) <= 65535:
            raise SessionError("host port must be 1-65535")
    return host


def _ipv6_host(address: str, port: str) -> str:
    """Bracketed, compressed IPv6 identity, with the port when one was given."""
    import ipaddress
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        raise SessionError("invalid IPv6 literal") from None
    if parsed.version != 6:
        raise SessionError("brackets are only valid around an IPv6 literal")
    if not port:
        return f"[{parsed.compressed}]"
    if not port.isdigit() or not 0 < int(port) <= 65535:
        raise SessionError("host port must be 1-65535")
    return f"[{parsed.compressed}]:{int(port)}"


def canonical_host(host: str) -> str:
    """Comparison form: lowercase with default ports 443/80 stripped.

    Seed builders may emit explicit ``:443``; a session bound to the bare
    hostname must still match — while a non-default port stays significant.
    """
    host = (host or "").strip().lower()
    for default in (":443", ":80"):
        if host.endswith(default):
            return host[: -len(default)]
    return host


def parse_cookies(text: str) -> list[str]:
    """Parse ``a=1; b=2`` into validated ``["a=1", "b=2"]`` pairs."""
    if not isinstance(text, str) or not text.strip():
        raise SessionError("cookies are required (a=1; b=2)")
    if _CONTROL_RE.search(text):
        raise SessionError("cookies must not contain control characters or newlines")
    pairs = [part.strip() for part in text.split(";") if part.strip()]
    if not pairs:
        raise SessionError("cookies are required (a=1; b=2)")
    if len(pairs) > MAX_COOKIES:
        raise SessionError(f"at most {MAX_COOKIES} cookies per session")
    for pair in pairs:
        name, sep, value = pair.partition("=")
        if not sep or not _COOKIE_NAME_RE.match(name):
            raise SessionError(f"bad cookie pair: {name[:40] or '<empty>'}")
        if len(value) > MAX_COOKIE_VALUE:
            raise SessionError(f"cookie {name} value too long (max {MAX_COOKIE_VALUE})")
        if any(c.isspace() for c in value):
            raise SessionError(f"cookie {name} value must not contain whitespace")
    header = "; ".join(pairs)
    if len(header) > MAX_COOKIE_HEADER:
        raise SessionError(f"cookie header too long (max {MAX_COOKIE_HEADER})")
    return pairs


def cookie_header(pairs: list[str]) -> str:
    return "; ".join(pairs or [])


def _parse_storage(storage) -> dict[str, str]:
    """Validate an optional localStorage seed supplied by the operator.

    Some SPAs keep the whole session object in web storage (no cookie, no
    usable Authorization header).  The seed is a JSON object of key -> string;
    it stays host-locked like every other session field and its values are
    never shown again after saving.
    """
    if not storage:
        return {}
    if isinstance(storage, str):
        try:
            storage = json.loads(storage)
        except ValueError:
            raise SessionError(
                "storage must be a JSON object of key -> string") from None
    if not isinstance(storage, dict):
        raise SessionError("storage must be a JSON object of key -> string")
    if len(storage) > MAX_STORAGE_KEYS:
        raise SessionError(f"at most {MAX_STORAGE_KEYS} storage keys per session")
    out: dict[str, str] = {}
    total = 0
    for key, value in storage.items():
        if not isinstance(key, str) or not key or len(key) > MAX_STORAGE_KEY:
            raise SessionError(
                "storage keys must be non-empty strings up to "
                f"{MAX_STORAGE_KEY} chars")
        if _CONTROL_RE.search(key):
            raise SessionError("storage keys must not contain control characters")
        if not isinstance(value, str):
            raise SessionError("storage values must be strings")
        if _CONTROL_RE.search(value):
            raise SessionError(
                f"storage value for {key[:40]} must not contain control characters")
        if len(value) > MAX_STORAGE_VALUE:
            raise SessionError(
                f"storage value for {key[:40]} too long (max {MAX_STORAGE_VALUE})")
        total += len(key) + len(value)
        out[key] = value
    if total > MAX_STORAGE_TOTAL:
        raise SessionError(f"storage seed too large (max {MAX_STORAGE_TOTAL} chars)")
    return out


def save_session(project, name: str, role: str, host: str, cookies_text: str,
                 notes: str = "", https_only: bool = False,
                 bearer: str = "", storage="") -> dict:
    """Create or update a session; returns the redacted representation.

    A session is cookie material, a bearer token, an operator-supplied
    localStorage seed, or any combination of the three. ``https_only``
    is the operator-declared transport bind: a session saved with it can never
    leak its material over cleartext http — ``jar_for``, ``headers_for`` and
    ``storage_for`` deny http for the bound host.
    """
    if not _NAME_RE.match(name or ""):
        raise SessionError("session name must be 1-40 chars of letters, digits, . _ -")
    if not _NAME_RE.match(role or ""):
        raise SessionError("role must be 1-40 chars of letters, digits, . _ -")
    if len(notes or "") > 500 or _CONTROL_RE.search(notes or ""):
        raise SessionError("notes must be plain text up to 500 chars")
    pairs = parse_cookies(cookies_text) if (cookies_text or "").strip() else []
    token = (bearer or "").strip()
    if token:
        if len(token) > MAX_BEARER:
            raise SessionError(f"bearer token too long (max {MAX_BEARER})")
        if not _BEARER_RE.match(token):
            raise SessionError("bearer token has an invalid shape")
    entries = _parse_storage(storage)
    if not pairs and not token and not entries:
        raise SessionError("cookies, a bearer token or a storage seed are required")
    data = _load(project)
    data["sessions"][name] = {
        "name": name,
        "role": role,
        "host": normalize_host(host),
        "cookies": pairs,
        "bearer": token,
        "storage": entries,
        "notes": notes or "",
        "https_only": bool(https_only),
    }
    _save(project, data)
    return _redact(data["sessions"][name])


def get_session(project, name: str) -> dict:
    """Internal accessor — includes cookie values for the transport only."""
    data = _load(project)
    session = data["sessions"].get(name)
    if session is None:
        raise SessionError(f"unknown session: {name}")
    return session


def delete_session(project, name: str) -> bool:
    data = _load(project)
    existed = data["sessions"].pop(name, None) is not None
    if existed:
        _save(project, data)
    return existed


def _redact(session: dict) -> dict:
    storage_keys = sorted((session.get("storage") or {}).keys())
    if session.get("bearer"):
        auth_kind = "bearer"
    elif session.get("cookies"):
        auth_kind = "cookie"
    elif storage_keys:
        auth_kind = "localStorage"
    else:
        auth_kind = "cookie"
    return {
        "name": session["name"],
        "role": session["role"],
        "host": session["host"],
        "cookie_count": len(session.get("cookies", [])),
        "has_bearer": bool(session.get("bearer")),
        "auth_kind": auth_kind,
        "has_storage": bool(storage_keys),
        "storage_keys": storage_keys,
        "notes": session.get("notes", ""),
        "https_only": bool(session.get("https_only")),
    }


def list_sessions(project) -> list[dict]:
    """Redacted listing for UI/evidence — never includes cookie values."""
    data = _load(project)
    return [_redact(data["sessions"][name]) for name in sorted(data["sessions"])]


def jar_for(project, name: str, host: str, scheme: str = "") -> str | None:
    """Cookie header for this session *only when* host matches its binding.

    Returns ``None`` for any other host (no jar mixing, no cross-host
    forwarding); the caller still crawls the other host anonymously.
    An ``https_only`` session additionally denies ``scheme="http"`` requests
    even for the bound host — cookies are never sent over cleartext.
    """
    session = get_session(project, name)
    try:
        target = normalize_host(host)
    except SessionError:
        return None
    if canonical_host(target) != canonical_host(session["host"]):
        return None
    if session.get("https_only") and scheme == "http":
        return None
    return cookie_header(session.get("cookies", [])) or None


def storage_for(project, name: str, host: str, scheme: str = "") -> dict[str, str]:
    """Operator-supplied localStorage seed for this session, host-bound.

    Same binding and https_only rules as ``jar_for``/``headers_for``: a seed is
    only ever returned for the host it was saved for, and never over cleartext
    http when the session was declared https_only.
    """
    session = get_session(project, name)
    try:
        target = normalize_host(host)
    except SessionError:
        return {}
    if canonical_host(target) != canonical_host(session["host"]):
        return {}
    if session.get("https_only") and scheme == "http":
        return {}
    return dict(session.get("storage") or {})


def headers_for(project, name: str, host: str, scheme: str = "") -> dict[str, str]:
    """Transport headers for this session, host-bound exactly like ``jar_for``.

    PracticeC and most JSON APIs authenticate with ``Authorization: Bearer``;
    cookie-only sessions cannot reach their protected routes at all. Returning a
    header map (instead of one cookie string) is what lets both kinds of session
    share every transport path without a second, weaker code path.
    """
    session = get_session(project, name)
    try:
        target = normalize_host(host)
    except SessionError:
        return {}
    if canonical_host(target) != canonical_host(session["host"]):
        return {}
    if session.get("https_only") and scheme == "http":
        return {}
    headers: dict[str, str] = {}
    cookies = session.get("cookies") or []
    if cookies:
        headers["Cookie"] = cookie_header(cookies)
    token = session.get("bearer") or ""
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


_SECRET_HEADER_RE = re.compile(
    r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|"
    r"x-auth-token)[ \t]*:[ \t]*.*$")
_SECRET_INLINE_RE = re.compile(
    r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}")
_SECRET_PAIR_RE = re.compile(
    r"(?i)\b(token|secret|password|passwd|api[_-]?key|session|sid)"
    r"([\"']?\s*[:=]\s*[\"']?)([^\s\"'&;<>,]{4,})")


def redact_text(text: str) -> str:
    """Mask credential-looking material before it is stored or shown."""
    if not text:
        return text
    text = _SECRET_HEADER_RE.sub(lambda m: f"{m.group(1)}: [REDACTED]", text)
    text = _SECRET_INLINE_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", text)
    return _SECRET_PAIR_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
