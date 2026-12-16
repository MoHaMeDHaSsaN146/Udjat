"""Structural checks over one response body (Track D3).

A body regex can say "this string is present"; it cannot say "this published
URL omits a parameter", "this resource loads from another origin" or "this
JSON value is a suffix of the host that served it".  Those three questions
are structure, not text, and they are what several cards were missing.

The functions are pure: no transport, no project database, no state, and no
``urllib`` import — this package is transport-free by test, so the small
amount of URL parsing it needs is done here.
"""

from __future__ import annotations

import json
import re
from typing import Mapping

URL_SOURCES = ("html", "importScripts")

_URL_ATTR_RE = re.compile(
    r"""(?is)\b(?:href|src|action|formaction)\s*=\s*["']([^"']+)["']""")
_IMPORT_CALL_RE = re.compile(r"(?is)importScripts\s*\(([^)]*)\)")
_QUOTED_RE = re.compile(r"""["']([^"']+)["']""")
_ABSOLUTE_RE = re.compile(
    r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<netloc>[^/?#]*)")


def _import_urls(body: str) -> list[str]:
    """Every string argument of every ``importScripts(...)`` call.

    One call can name several files, which is exactly how a worker pulls a
    CDN chunk next to its own code.
    """
    found: list[str] = []
    for call in _IMPORT_CALL_RE.finditer(body or ""):
        for match in _QUOTED_RE.finditer(call.group(1)):
            value = match.group(1).strip()
            if value and value not in found:
                found.append(value)
    return found


def urls_in(body: str, source: str = "html") -> list[str]:
    """Every URL the body publishes through the declared sink, in order."""
    if source == "importScripts":
        return _import_urls(body)
    seen: list[str] = []
    for match in _URL_ATTR_RE.finditer(body or ""):
        value = match.group(1).strip()
        if value and value not in seen:
            seen.append(value)
    return seen


def _query_pairs(url: str) -> dict[str, str]:
    """The query of one URL as a lowercase name -> raw value mapping."""
    _, _, query = (url or "").partition("?")
    query = query.split("#", 1)[0]
    pairs: dict[str, str] = {}
    for part in query.split("&"):
        if not part:
            continue
        name, _, value = part.partition("=")
        pairs[name.lower()] = value
    return pairs


def missing_parameter(body: str, param: str, *, marker: str = "",
                      source: str = "html") -> list[str]:
    """Published URLs that omit ``param``, or carry it empty.

    ``marker`` narrows the set to the flow the card describes (for an OAuth
    page, ``authorize``); without one every extracted URL is considered.
    """
    found: list[str] = []
    for url in urls_in(body, source):
        if marker and marker.lower() not in url.lower():
            continue
        if not _query_pairs(url).get(param.lower()):
            found.append(url)
    return found


def _origin(url: str, base: str) -> tuple[str, str]:
    """``(scheme, netloc)`` for a URL, resolving a relative one to ``base``."""
    match = _ABSOLUTE_RE.match(base or "")
    base_origin = ((match.group("scheme").lower(),
                    match.group("netloc").lower()) if match else ("", ""))
    text = (url or "").strip()
    if text.startswith("//"):
        netloc = re.split(r"[/?#]", text[2:], maxsplit=1)[0]
        return base_origin[0] or "http", netloc.lower()
    match = _ABSOLUTE_RE.match(text)
    if match:
        return match.group("scheme").lower(), match.group("netloc").lower()
    return base_origin


def foreign_origins(body: str, base_url: str, *,
                    source: str = "html") -> list[str]:
    """Origins other than the one that served ``base_url``, in order."""
    base = _origin(base_url, base_url)
    if not base[1]:
        return []
    found: list[str] = []
    for url in urls_in(body, source):
        scheme, netloc = _origin(url, base_url)
        if not netloc or (scheme, netloc) == base:
            continue
        origin = f"{scheme}://{netloc}"
        if origin not in found:
            found.append(origin)
    return found


def host_of(url: str) -> str:
    """The hostname of an absolute URL, without a port or brackets."""
    match = _ABSOLUTE_RE.match(url or "")
    if not match:
        return ""
    netloc = match.group("netloc")
    if netloc.startswith("["):
        return netloc[1:].split("]", 1)[0]
    return netloc.split(":", 1)[0]


def json_value(body: str, path: str) -> tuple[bool, object]:
    """Resolve one dotted path in a JSON body: ``(found, value)``."""
    try:
        value: object = json.loads(body or "")
    except (ValueError, TypeError):
        return False, None
    for part in str(path).split("."):
        if not isinstance(value, Mapping) or part not in value:
            return False, None
        value = value[part]
    return True, value


def host_suffix_mismatch(value: object, host: str) -> bool:
    """True when ``value`` is not the host or a parent domain of it.

    A relying-party id of ``example.com`` is legitimate for
    ``login.example.com``; ``other.example`` is not.  An empty value is a
    mismatch: a policy that names no id cannot be checked.
    """
    hostname = (host or "").split(":")[0].strip(".").lower()
    text = str(value or "").strip().strip(".").lower()
    if not hostname or not text:
        return True
    return not (hostname == text or hostname.endswith("." + text))


__all__ = [
    "URL_SOURCES",
    "foreign_origins",
    "host_of",
    "host_suffix_mismatch",
    "json_value",
    "missing_parameter",
    "urls_in",
]
