"""Bounded request recorder for browser discovery.

The recorder is deliberately independent of Playwright: the browser adapter
only forwards ``request``/``response`` events, while this module decides what
counts as one same-origin XHR/fetch observation and how its input names are
represented.  Values are never stored; only names and the endpoint shape are
kept so a later approval form can prefill them without leaking credentials.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Iterable

log = logging.getLogger("udjat.browser.recorder")

MAX_REQUESTS = 500
MAX_PARAMS = 80
MAX_BODY_DEPTH = 3
IDENTIFIER_RE = re.compile(
    r"^(?:\d{1,18}|[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
    r"[89ab][0-9a-f]{3}-[0-9a-f]{12}|[0-9a-f]{12,64})$",
    re.IGNORECASE,
)


def _origin_parts(url: str) -> tuple[str, str, int | None] | None:
    try:
        parts = urllib.parse.urlsplit(url)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        if scheme not in ("http", "https") or not host:
            return None
        return scheme, host, parts.port
    except ValueError:
        return None


def same_origin(origin: str, url: str) -> bool:
    """Exact scheme/host/port match; default ports are normalised."""
    left = _origin_parts(origin)
    right = _origin_parts(url)
    if left is None or right is None:
        return False

    def port(value: tuple[str, str, int | None]) -> int:
        scheme, _host, number = value
        if number is not None:
            return number
        return 443 if scheme == "https" else 80

    return left[0] == right[0] and left[1] == right[1] and port(left) == port(right)


def _clean_name(value: Any) -> str:
    return str(value or "").strip()[:MAX_PARAMS]


def _flatten_json(value: Any, prefix: str = "", depth: int = 0) -> list[str]:
    if depth >= MAX_BODY_DEPTH or not isinstance(value, dict):
        return []
    names: list[str] = []
    for key, item in value.items():
        name = _clean_name(key)
        if not name:
            continue
        full = f"{prefix}.{name}" if prefix else name
        names.append(full)
        if isinstance(item, dict):
            names.extend(_flatten_json(item, full, depth + 1))
    return names


def _body_names(post_data: str | bytes | None, content_type: str = "") -> list[str]:
    if post_data is None:
        return []
    if isinstance(post_data, bytes):
        try:
            post_data = post_data.decode("utf-8", "replace")
        except (ValueError, AttributeError):
            return []
    text = str(post_data)
    if not text:
        return []
    ctype = (content_type or "").lower()
    if "json" in ctype or text.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            return []
        return _flatten_json(parsed)
    names = []
    try:
        pairs = urllib.parse.parse_qsl(text, keep_blank_values=True)
    except ValueError:
        return []
    for name, _value in pairs:
        name = _clean_name(name)
        if name and name not in names:
            names.append(name)
    return names


def _safe_url(url: str) -> str:
    """The request URL with query values removed, never with their contents."""
    try:
        parts = urllib.parse.urlsplit(url)
        names = _query_names(url)
        query = urllib.parse.urlencode({name: "" for name in names}) if names else ""
        return urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path, query, ""))
    except ValueError:
        return ""


def _query_names(url: str) -> list[str]:
    try:
        pairs = urllib.parse.parse_qsl(
            urllib.parse.urlsplit(url).query, keep_blank_values=True)
    except ValueError:
        return []
    names: list[str] = []
    for name, _value in pairs:
        name = _clean_name(name)
        if name and name not in names:
            names.append(name)
    return names


def _segments(path: str) -> list[str]:
    return [segment for segment in (path or "/").split("/") if segment]


def _path_shape(segments: list[str]) -> tuple[str, ...]:
    """A route shape with every identifier-shaped segment wildcarded."""
    return tuple("*" if IDENTIFIER_RE.match(segment) else segment
                 for segment in segments)


def _path_params(path: str, observed_paths: Iterable[str] = (),
                 repeated: bool = False) -> list[str]:
    """Names for path segments that are actually object selectors.

    A numeric/UUID/hex segment alone is not enough: ``challenge/8`` is a
    route literal, not an object ID.  A segment is a candidate only when the
    same route shape was observed with more than one identifier value, or when
    it is terminal (the common ``/profile/{id}`` shape).  Repeating the same
    value in the same shape marks it static.  Values are never retained.
    """
    segments = _segments(path)
    if not segments:
        return []
    paths = [path]
    for other in observed_paths or ():
        if other and other != path:
            paths.append(str(other))
    shape = _path_shape(segments)
    counts: dict[int, dict[str, int]] = {}
    for candidate in paths:
        candidate_segments = _segments(candidate)
        if len(candidate_segments) != len(segments):
            continue
        if _path_shape(candidate_segments) != shape:
            continue
        for index, segment in enumerate(candidate_segments):
            if IDENTIFIER_RE.match(segment):
                bucket = counts.setdefault(index, {})
                bucket[segment] = bucket.get(segment, 0) + 1
    names: list[str] = []
    last = len(segments) - 1
    for index, segment in enumerate(segments):
        if not IDENTIFIER_RE.match(segment):
            continue
        bucket = counts.get(index, {})
        variable = len(bucket) > 1
        repeated_same = repeated or (
            len(bucket) == 1 and next(iter(bucket.values())) > 1)
        # One unchanged value at an inner segment is a route literal.  The
        # terminal segment keeps the conventional object-ID shape, but a
        # value repeated unchanged is still route text, not a selector.
        if not variable and (index != last or repeated_same):
            continue
        previous = segments[index - 1] if index else ""
        name = previous if previous.lower().endswith("id") else "id"
        if name and name not in names:
            names.append(name)
    return names


@dataclass
class RecordedRequest:
    method: str
    url: str
    resource_type: str = "xhr"
    status: int = 0
    source_url: str = field(default="", repr=False)
    query: list[str] = field(default_factory=list)
    body: list[str] = field(default_factory=list)
    path_params: list[str] = field(default_factory=list)
    hits: int = 1
    content_type: str = ""

    @property
    def path(self) -> str:
        try:
            return urllib.parse.urlsplit(self.url).path or "/"
        except ValueError:
            return "/"

    @property
    def names(self) -> list[str]:
        out: list[str] = []
        for name in [*self.query, *self.body, *self.path_params]:
            if name and name not in out:
                out.append(name)
        return out


@dataclass
class EndpointObservation:
    """One endpoint shape, ready for the existing DB input API."""

    method: str
    path: str
    url: str
    query: list[str] = field(default_factory=list)
    body: list[str] = field(default_factory=list)
    path_params: list[str] = field(default_factory=list)
    statuses: list[int] = field(default_factory=list)

    @property
    def params(self) -> list[str]:
        out: list[str] = []
        for name in [*self.query, *self.body, *self.path_params]:
            if name and name not in out:
                out.append(name)
        return out

    @property
    def endpoint_path(self) -> str:
        """Path plus empty query names; values never enter DB identity."""
        if not self.query:
            return self.path or "/"
        return ((self.path or "/") + "?" +
                urllib.parse.urlencode({name: "" for name in self.query}))

    def observation(self, mode: str = "auth") -> dict:
        forms = []
        if self.body:
            forms.append({
                "action": self.url,
                "action_path": self.path,
                "method": "post",
                "fields": [{"name": name, "type": "text"} for name in self.body],
                "modes": {mode},
            })
        return {
            "forms": forms,
            "params": list(self.params),
        }

    def to_finding_raw(self, host: str, param: str) -> dict:
        """Finding-shaped evidence for the existing prefill reader."""
        raw = {
            "host": host,
            "path": self.path,
            "param": param,
            "url": self.url,
            "method": self.method.upper(),
            "source": "browser_discovery",
            "discovery_params": list(self.params),
        }
        if self.body:
            raw["post_fields"] = list(self.body)
            raw["form_method"] = self.method.lower()
        return raw


class RequestRecorder:
    """Record same-origin XHR/fetch request shapes.

    ``record`` is the unit-testable core.  ``on_request``/``on_response`` are
    thin Playwright adapters; every callback is exception-safe so a broken page
    event can never abort navigation.
    """

    def __init__(self, origin: str, max_requests: int = MAX_REQUESTS):
        self.origin = origin
        self.max_requests = max(1, int(max_requests))
        self.requests: list[RecordedRequest] = []
        self._statuses: dict[str, int] = {}
        self._by_key: dict[tuple[str, str, tuple[str, ...], tuple[str, ...]],
                          RecordedRequest] = {}

    def _refresh_path_params(self) -> None:
        """Re-evaluate path selectors after a new route value arrives."""
        paths = [item.path for item in self.requests]
        for item in self.requests:
            item.path_params = _path_params(
                item.path, paths, repeated=item.hits > 1)

    def record(self, method: str, url: str, resource_type: str = "xhr",
               post_data: str | bytes | None = None,
               content_type: str = "", status: int = 0) -> RecordedRequest | None:
        method = (method or "GET").upper()
        resource_type = (resource_type or "").lower()
        if resource_type not in ("xhr", "fetch"):
            return None
        if not same_origin(self.origin, url):
            return None
        query = _query_names(url)
        body = _body_names(post_data, content_type)
        path = urllib.parse.urlsplit(url).path or "/"
        key = (method, path, tuple(query), tuple(body))
        existing = self._by_key.get(key)
        if existing is not None:
            existing.hits = max(1, int(existing.hits)) + 1
            self._refresh_path_params()
            if status:
                existing.status = int(status)
            return existing
        if len(self.requests) >= self.max_requests:
            return None
        item = RecordedRequest(
            method=method, url=_safe_url(url), source_url=url,
            resource_type=resource_type, status=int(status or 0),
            query=query, body=body, content_type=content_type,
        )
        self.requests.append(item)
        self._by_key[key] = item
        self._refresh_path_params()
        if status:
            self._statuses[url] = int(status)
        return item

    # -- Playwright adapters ------------------------------------------
    def on_request(self, request) -> None:  # noqa: ANN001 - Playwright type
        try:
            method = str(getattr(request, "method", "GET"))
            url = str(getattr(request, "url", ""))
            kind = str(getattr(request, "resource_type", "") or "")
            try:
                post_data = request.post_data
            except Exception:
                post_data = None
            headers = {}
            try:
                headers = request.headers or {}
            except Exception:
                headers = {}
            content_type = str(headers.get("content-type") or "")
            self.record(method, url, kind, post_data, content_type)
        except Exception as exc:  # page events must never break the page
            log.debug("request recorder ignored an event: %s", exc)

    def on_response(self, response) -> None:  # noqa: ANN001 - Playwright type
        try:
            url = str(getattr(response, "url", ""))
            status = int(getattr(response, "status", 0) or 0)
            if not status:
                return
            self._statuses[url] = status
            safe = _safe_url(url)
            for item in self.requests:
                if item.url == safe or item.source_url == url:
                    item.status = status
        except Exception as exc:
            log.debug("response recorder ignored an event: %s", exc)

    def attach(self, page) -> None:  # noqa: ANN001 - Playwright type
        page.on("request", self.on_request)
        page.on("response", self.on_response)

    # -- aggregate -----------------------------------------------------
    def endpoints(self) -> list[EndpointObservation]:
        self._refresh_path_params()
        grouped: dict[tuple[str, str, tuple[str, ...], tuple[str, ...]],
                       EndpointObservation] = {}
        for item in self.requests:
            key = (item.method, item.path, tuple(item.query), tuple(item.body))
            row = grouped.get(key)
            if row is None:
                row = EndpointObservation(
                    method=item.method, path=item.path,
                    url=urllib.parse.urlunsplit((
                        *urllib.parse.urlsplit(self.origin)[:2],
                        item.path, "", "")),
                    query=list(item.query), body=list(item.body),
                    path_params=list(item.path_params),
                )
                grouped[key] = row
            if item.status and item.status not in row.statuses:
                row.statuses.append(item.status)
        return sorted(grouped.values(), key=lambda row: (
            row.path, row.method, tuple(row.query)))

    def summary(self) -> dict[str, int]:
        self._refresh_path_params()
        return {
            "requests": len(self.requests),
            "endpoints": len(self.endpoints()),
            "params": len({name for item in self.requests for name in item.names}),
        }


__all__ = [
    "EndpointObservation", "RequestRecorder", "RecordedRequest",
    "same_origin",
]
