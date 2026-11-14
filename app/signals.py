"""Value-free signals extracted from one captured response.

A chain rule needs to say "the credential leaked at A is the one B accepts",
or "the path A disclosed is the path B serves". The capture deliberately does
not persist bodies or secret values, so this module stores only:

- internal hostnames / RFC1918 addresses  -> ``host:<name>``
- path-shaped strings                      -> ``path:/...``
- credential KEY NAMES (never values)      -> ``cred:<key>``
- SHA-256 prefixes of secret-shaped values -> ``secret-sha256:<16 hex>``
- cookie attribute flags (no values)       -> ``cookie:no-httponly`` ...
- repository names from a registry API     -> ``repo:<name>``
- protocol facts                           -> ``oauth:implicit``, ``jwt:alg-none``

A SHA-256 prefix is a correlation handle, not a credential: it cannot be
reversed, and the same value in two responses is what proves the dependency.
The prefix is truncated to 16 hex characters; a collision is irrelevant for
this use (it would only join two very rare identical-looking secrets).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re

MAX_SIGNALS = 50
MAX_PATH_SIGNALS = 15

# Credential-shaped KEY names. Values are hashed, never stored.
SENSITIVE_KEYS = frozenset({
    "aws_access_key_id", "aws_secret_access_key", "secret_access_key",
    "client_secret", "api_key", "apikey", "access_token", "refresh_token",
    "auth_token", "bearer_token", "password", "passwd", "private_key",
    "secret_key", "secret", "token",
})

_KEY_WORD = (
    r"(?:aws[_-]?access[_-]?key[_-]?id|aws[_-]?secret[_-]?access[_-]?key|"
    r"secret[_-]?access[_-]?key|client[_-]?secret|api[_-]?key|apikey|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|"
    r"private[_-]?key|secret[_-]?key|password|passwd|token)"
)
_KEY_RE = re.compile(_KEY_WORD, re.I)
_ASSIGN_RE = re.compile(
    r"(?i)(" + _KEY_WORD + r")\s*[:=]\s*[\"']?([A-Za-z0-9_\-\.+/=]{12,})")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}")
_URL_USERINFO_RE = re.compile(
    r"https?://[^/\s:@]+:([^@\s/]{12,})@", re.I)
_INTERNAL_HOST_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:internal|local|lan|corp|svc|cluster\.local)\b", re.I)
_PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
_PATH_RE = re.compile(r"(?<![\w.])/(?:[\w.~%+-]+/)*[\w.~%+-]+")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
_STATIC = re.compile(
    r"\.(?:css|js|mjs|png|jpe?g|gif|ico|svg|woff2?|ttf|eot|map|webp)$", re.I)
_REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,79}")
_HEX_RE = re.compile(r"^[0-9a-f]{12,64}$", re.I)


def _hash(value: str) -> str:
    return "secret-sha256:" + hashlib.sha256(
        value.encode("utf-8", "replace")).hexdigest()[:16]


def _norm_path(value: str) -> str | None:
    value = (value or "").strip().split("?", 1)[0].split("#", 1)[0]
    if not value.startswith("/") or value.startswith("//"):
        return None
    if len(value) > 100 or _STATIC.search(value):
        return None
    if value in ("/", "/."):
        return None
    return value


def _query_paths(url: str | None) -> list[str]:
    if not url or "?" not in url:
        return []
    from urllib.parse import parse_qsl, urlsplit
    out = []
    try:
        for _name, value in parse_qsl(urlsplit(url).query, keep_blank_values=False):
            if not isinstance(value, str) or len(value) > 100:
                continue
            if "/" not in value and "\\" not in value:
                continue
            if any(ch in value for ch in "\n\r\t \"'<>"):
                continue
            candidate = _norm_path(value.replace("\\", "/"))
            if candidate is None and value.startswith(".."):
                # `../../etc/passwd` normalises to a relative traversal; the
                # useful part for a chain is the tail, keep it as a path.
                tail = value.replace("\\", "/").lstrip("./")
                candidate = _norm_path("/" + tail)
            if candidate:
                out.append(candidate)
    except (ValueError, TypeError):
        return []
    return out


def _walk_json(value, out: set[str], depth: int = 0) -> None:
    if depth > 3:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            name = str(key).lower()
            if (name in SENSITIVE_KEYS and isinstance(item, str)
                    and len(item) >= 12):
                out.add(_hash(item))
            if name == "repositories" and isinstance(item, list):
                for repo in item[:20]:
                    if isinstance(repo, str) and _REPO_RE.fullmatch(repo):
                        out.add("repo:" + repo)
            _walk_json(item, out, depth + 1)
    elif isinstance(value, list):
        for item in value[:20]:
            _walk_json(item, out, depth + 1)


def _cookie_flags(headers: dict) -> set[str]:
    out: set[str] = set()
    raw = headers.get("set-cookie") or headers.get("Set-Cookie")
    if not raw:
        return out
    text = str(raw).lower()
    if "httponly" not in text:
        out.add("cookie:no-httponly")
    if "secure" not in text:
        out.add("cookie:no-secure")
    if "samesite" not in text:
        out.add("cookie:no-samesite")
    elif "samesite=none" in text and "secure" not in text:
        out.add("cookie:samesite-none-insecure")
    return out


def extract_signals(body: bytes, *, headers: dict | None = None,
                    json_keys: list[str] | None = None,
                    params: list[str] | None = None, url: str | None = None,
                    content_type: str = "") -> list[str]:
    """Return bounded, value-free signals for one response."""
    text = (body or b"").decode("utf-8", "replace")[:100_000]
    headers = headers or {}
    out: set[str] = set()

    for match in _INTERNAL_HOST_RE.finditer(text):
        host = match.group(0).lower()
        if host not in ("localhost.local", "localhost"):
            out.add("host:" + host)
    for match in _PRIVATE_IP_RE.finditer(text):
        out.add("host:" + match.group(0))

    paths: list[str] = []
    for match in _PATH_RE.finditer(text):
        norm = _norm_path(match.group(0))
        if norm and norm not in paths:
            paths.append(norm)
    for match in _URL_RE.finditer(text):
        from urllib.parse import urlsplit
        try:
            path = urlsplit(match.group(0)).path
        except ValueError:
            continue
        norm = _norm_path(path or "")
        if norm and norm not in paths:
            paths.append(norm)
    for norm in _query_paths(url):
        if norm not in paths:
            paths.append(norm)
    for norm in paths[:MAX_PATH_SIGNALS]:
        out.add("path:" + norm)

    keys = set(str(k).lower() for k in (json_keys or []))
    keys.update(str(k).lower() for k in (params or []))
    for match in _KEY_RE.finditer(text):
        keys.add(match.group(0).lower().replace("-", "_"))
    for key in keys:
        if key in SENSITIVE_KEYS:
            out.add("cred:" + key)

    for match in _ASSIGN_RE.finditer(text):
        out.add(_hash(match.group(2)))
    for match in _URL_USERINFO_RE.finditer(text):
        out.add(_hash(match.group(1)))
    for match in _JWT_RE.finditer(text):
        out.add(_hash(match.group(0)))
        header = match.group(0).split(".", 1)[0]
        try:
            padded = header + "=" * (-len(header) % 4)
            decoded = json.loads(base64.urlsafe_b64decode(padded))
            if isinstance(decoded, dict) and str(decoded.get("alg", "")).lower() == "none":
                out.add("jwt:alg-none")
        except (ValueError, TypeError):
            pass

    if "response_type=token" in text or "access_token=" in text:
        out.add("oauth:implicit")

    if "json" in (content_type or "").lower():
        try:
            data = json.loads(body[:65_536].decode("utf-8", "replace"))
            _walk_json(data, out)
        except (TypeError, ValueError):
            pass

    for name, value in headers.items():
        lname = str(name).lower()
        lvalue = str(value).strip().lower()
        if ("sha256" in lname or "fingerprint" in lname) and _HEX_RE.fullmatch(lvalue):
            out.add("secret-sha256:" + lvalue)
        if lname == "metadata-flavor" and lvalue == "google":
            out.add("cloud:gcp-metadata")
    out |= _cookie_flags(headers)

    return sorted(out)[:MAX_SIGNALS]
