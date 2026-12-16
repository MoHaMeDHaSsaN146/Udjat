"""Generic unauthenticated object-access detector (GET only).

The authorization matrix needs two sessions, an owner object and a peer, so it
can only speak about objects our accounts already own. This stage answers a
narrower and independent question for the whole GET inventory:

    does a route that names an object in its path or query return 2xx with no
    Authorization header at all?

Any identifier-shaped literal in the path (numeric/UUID) or in an id-named
query parameter is replayed anonymously. A route whose object is a template
placeholder is filled from identifiers already observed by earlier stages,
using the same affinity rule as the matrix, and replayed the same way. A 2xx
with a body is recorded as a *candidate*: no second account is required and no
mutation is performed. Candidates are evidence for review, never an automatic
confirmation; shared catalogues (posts, products, mechanics) are marked as
such because a public listing there is expected.

Safety contract: GET only, no Authorization header, no redirects, scope-checked
through ``app.scope``, a bounded request budget, a fixed minimum interval, and
a body cap. Routes that run work server-side on GET (``convert`` and similar
generators) are skipped.
"""
from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.parse
from pathlib import Path

from app import db, endpoint_capture, object_ids, scope

log = logging.getLogger(__name__)

MAX_ROUTES = 150
MAX_REQUESTS = 200
MAX_FINDINGS = 60
MAX_TEMPLATE_VALUES = 3
MAX_OBJECT_VALUES = 600
MAX_BODY = 200_000
TIMEOUT = 10
RATE = 4.0
MAX_ERRORS = 20

_API_ROUTE_RE = re.compile(
    r"^/(?:api|rest|graphql|v[1-9][0-9]*)(?:/|$)"
    r"|^/[a-z][a-z0-9_-]{2,31}/api(?:/|$)", re.I)
_DESTRUCTIVE_RE = re.compile(
    r"(?:^|/)(?:log-?out|sign-?out|logoff|delete|remove|destroy|revoke|reset|"
    r"unsubscribe|deactivate)(?:/|$)", re.I)
_AUTH_ROUTE_RE = re.compile(
    r"(?:^|/)(?:login|signin|sign-in|signup|sign-up|register|auth|otp|unlock|"
    r"verify|forget-password|reset-password|change-password|refresh)(?:/|$)",
    re.I)
# A GET that generates a file or converts media can modify server state.
_UNSAFE_GET_RE = re.compile(
    r"(?:^|/)(?:convert|export|download|generate|backup|print|pdf)(?:[-_/]|$)",
    re.I)
_SHARED_OBJECT_TYPES = frozenset({
    "post", "comment", "article", "review", "listing", "product",
    "catalog", "mechanic", "feed",
})
_VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{11,17}$", re.I)


def _default_opener(req, timeout=TIMEOUT):
    return scope.urlopen(req, timeout=timeout, follow_redirects=False)


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace") if raw else ""


def _request(opener, url: str, timeout: int = TIMEOUT) -> dict:
    """One anonymous GET; failures are data, never an exception."""
    req = urllib.request.Request(url, method="GET", headers={
        "User-Agent": "Mozilla/5.0 (Udjat unauth object check)",
        "Accept": "application/json, */*",
    })
    try:
        with opener(req, timeout=timeout) as resp:
            try:
                body = resp.read(MAX_BODY)
            except Exception as exc:
                body = getattr(exc, "partial", b"")[:MAX_BODY]
            return {"status": int(getattr(resp, "status", 0)
                                  or resp.getcode()),
                    "headers": {str(k).lower(): str(v)
                                for k, v in resp.headers.items()},
                    "body": body, "url": getattr(resp, "geturl",
                                                 lambda: url)()}
    except urllib.error.HTTPError as exc:
        try:
            try:
                body = exc.read(MAX_BODY) if exc.fp else b""
            except Exception as read_exc:
                body = getattr(read_exc, "partial", b"")[:MAX_BODY]
            return {"status": int(exc.code),
                    "headers": {str(k).lower(): str(v)
                                for k, v in (exc.headers or {}).items()},
                    "body": body, "url": url}
        finally:
            exc.close()
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"status": 0, "headers": {}, "body": b"", "url": url,
                "error": f"{type(exc).__name__}: {exc}"}


def _ok(resp: dict | None) -> bool:
    return bool(resp) and 200 <= int(resp.get("status") or 0) < 300


def _id_echo(text: str, value: str) -> bool:
    if not text or not value:
        return False
    if value.isdigit():
        return bool(re.search(r"(?<![0-9A-Za-z])" + re.escape(value)
                              + r"(?![0-9A-Za-z])", text))
    return value in text


def _looks_json(resp: dict, text: str) -> bool:
    ctype = str((resp.get("headers") or {}).get("content-type") or "").lower()
    if "json" in ctype:
        return True
    head = text.lstrip()[:1]
    return head in ("{", "[")


def _target_type(path: str) -> str:
    """Object type named by the route itself (last static segment)."""
    static = []
    for segment in str(path or "").split("/"):
        if not segment or object_ids.placeholders("/" + segment):
            continue
        if object_ids.id_value(segment) is not None:
            continue
        static.append(segment)
    return object_ids.singular(static[-1]) if static else ""


def _empty_json(text: str) -> bool:
    """A 2xx with no object in it is not evidence of an object read."""
    try:
        payload = json.loads(text)
    except (ValueError, UnicodeError):
        return False
    if payload is None or payload == "":
        return True
    if isinstance(payload, list):
        return not payload
    if isinstance(payload, dict):
        if not payload:
            return True
        if "count" in payload:
            try:
                if int(payload["count"]) == 0:
                    return True
            except (TypeError, ValueError):
                pass
        return all(value in (None, "", [], {}) for value in payload.values())
    return False


def _query_ids(url: str, route: str) -> list[dict]:
    parts = urllib.parse.urlsplit(url)
    out: list[dict] = []
    for key, value in urllib.parse.parse_qsl(parts.query, keep_blank_values=False):
        if not object_ids.is_id_field(key):
            continue
        normal = object_ids.id_value(value)
        if normal is None:
            continue
        out.append({"value": normal, "field": key,
                    "object_type": object_ids.type_from_field(key),
                    "route": route, "source": "query"})
    return out


def _vin_path_ids(path: str) -> list[dict]:
    """17-character VIN literals in a path, typed by the previous segment."""
    parts = [part for part in str(path or "").split("/") if part]
    out: list[dict] = []
    for index, part in enumerate(parts):
        if len(part) != 17 or not _VIN_RE.fullmatch(part):
            continue
        previous = parts[index - 1] if index else ""
        out.append({"value": part, "field": "path",
                    "object_type": object_ids.singular(previous),
                    "route": path, "source": "path"})
    return out


def _route_values(route: dict, values: list[dict]) -> list[dict]:
    """Identifier records this route can be replayed with."""
    path = str(route.get("route") or "/")
    url = str(route.get("url") or "")
    if not url:
        return []
    if object_ids.placeholders(path):
        out: list[dict] = []
        names = [name.strip("<>{}:").lower()
                 for name in object_ids.placeholders(path)]
        wants_vin = any("vin" in name for name in names)
        for row in values:
            if len(out) >= MAX_TEMPLATE_VALUES:
                break
            value = str(row.get("value") or "")
            # A VIN placeholder must receive a VIN-shaped value. Filling it
            # with a numeric object id yields an empty 200 and no evidence.
            if wants_vin and not _VIN_RE.match(value):
                continue
            if not object_ids.affinity(row.get("route") or "", path,
                                       row.get("object_type") or ""):
                continue
            if not object_ids.substitute_one(path, value):
                continue
            if any(item["value"] == value for item in out):
                continue
            out.append({"value": row["value"], "field": row.get("field") or "",
                        "object_type": row.get("object_type") or "",
                        "route": path, "source": "template"})
        return out
    found = (object_ids.path_ids(path) + _vin_path_ids(path)
             + _query_ids(url, path))
    seen: set[str] = set()
    out = []
    for row in found:
        if row["value"] in seen:
            continue
        seen.add(row["value"])
        out.append(row)
    return out


def _concrete_url(route: dict, row: dict) -> str:
    """The existing URL, or the template URL with exactly one value filled."""
    url = str(route.get("url") or "")
    if row.get("source") != "template":
        return url
    path = str(route.get("route") or "/")
    filled = object_ids.substitute_one(path, row["value"])
    if not filled:
        return ""
    new_path = filled[0][1]
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, new_path,
                                    parts.query, parts.fragment))


def _load_routes(project, limit: int) -> list[dict]:
    try:
        rows = db.list_get_endpoints(project.db_path, limit=max(limit, 400))
    except (OSError, ValueError) as exc:
        log.warning("unauth access: endpoint inventory unavailable: %s", exc)
        return []
    out: list[dict] = []
    for row in rows:
        path = str(row.get("path") or "/")
        if not _API_ROUTE_RE.match(path):
            continue
        if (_DESTRUCTIVE_RE.search(path) or _AUTH_ROUTE_RE.search(path)
                or _UNSAFE_GET_RE.search(path)):
            continue
        url = endpoint_capture.url_for(project, row)
        if not url:
            continue
        out.append({"id": row.get("id"), "hostname": row.get("hostname") or "",
                    "route": path, "url": url})
    return out


def _load_object_values(project) -> list[dict]:
    try:
        return db.list_object_ids(project.db_path, limit=MAX_OBJECT_VALUES)
    except (OSError, ValueError) as exc:
        log.warning("unauth access: stored object ids unavailable: %s", exc)
        return []


def run(project, *, opener=None, routes: list[dict] | None = None,
        object_values: list[dict] | None = None, timeout: int = TIMEOUT,
        max_routes: int = MAX_ROUTES, max_requests: int = MAX_REQUESTS,
        max_findings: int = MAX_FINDINGS, rate: float = RATE) -> dict:
    """Replay every object-bearing GET route with no Authorization header."""
    opener = opener or _default_opener
    summary = {"routes": 0, "candidates": 0, "requests": 0, "findings": 0,
               "object_values": 0, "skipped": [], "errors": [], "reason": "",
               "findings_list": []}
    rows = routes if routes is not None else _load_routes(project, max_routes)
    rows = [row for row in rows if str(row.get("url") or "")][:max_routes]
    summary["routes"] = len(rows)
    if not rows:
        summary["reason"] = "no GET inventory"
        return summary
    values = object_values if object_values is not None else _load_object_values(project)
    summary["object_values"] = len(values or [])

    seen: set[str] = set()
    findings: list[dict] = []
    interval = 1.0 / rate if rate > 0 else 0.0
    last = 0.0
    for route in rows:
        if summary["requests"] >= max_requests or len(findings) >= max_findings:
            break
        path = str(route.get("route") or "/")
        if not _API_ROUTE_RE.match(path):
            continue
        if (_DESTRUCTIVE_RE.search(path) or _AUTH_ROUTE_RE.search(path)
                or _UNSAFE_GET_RE.search(path)):
            summary["skipped"].append({"url": route.get("url"),
                                       "why": "unsafe or non-object route"})
            continue
        for row in _route_values(route, values or []):
            if summary["requests"] >= max_requests or len(findings) >= max_findings:
                break
            url = _concrete_url(route, row)
            if not url or url in seen:
                continue
            seen.add(url)
            wait = last + interval - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            resp = _request(opener, url, timeout=timeout)
            last = time.monotonic()
            summary["requests"] += 1
            if resp.get("error"):
                if len(summary["errors"]) < MAX_ERRORS:
                    summary["errors"].append(
                        f"{url}: {resp['error']}")
                continue
            status = int(resp.get("status") or 0)
            if not _ok(resp):
                continue
            text = _text(resp.get("body") or b"")
            if not text.strip():
                continue
            as_json = _looks_json(resp, text)
            echo = _id_echo(text, row["value"])
            ctype = str((resp.get("headers") or {}).get("content-type")
                        or "").lower()
            if "text/html" in ctype and not echo:
                # A SPA/page fallback is not evidence of an object read.
                continue
            if not as_json and not echo:
                continue
            if as_json and _empty_json(text):
                continue
            target = _target_type(path)
            object_type = target or str(row.get("object_type") or "")
            shared = target in _SHARED_OBJECT_TYPES
            evidence = (f"GET {url} with no Authorization header -> {status}; "
                        f"{'JSON body' if as_json else 'body'} "
                        f"{'echoes' if echo else 'does not echo'} "
                        f"identifier '{row['value']}'")
            if shared:
                evidence += "; identifier type is shared by design"
            finding = {
                "check": "unauth_object_candidate",
                "title": (f"Route returns an object without a session "
                          f"({object_type or 'object'} {row['value']})"),
                "url": url, "route": path, "status": status,
                "object_id": row["value"], "field": row.get("field") or "",
                "object_type": object_type, "source": row.get("source") or "",
                "echo": echo, "json": as_json, "shared_type": shared,
                "evidence": evidence,
                "raw": {"candidate": True, "requires_review": True,
                        "statuses": {"anonymous": status},
                        "object_id": row["value"], "field": row.get("field") or "",
                        "object_type": object_type,
                        "shared_type": shared,
                        "verification": {"echo": echo, "json": as_json}},
            }
            findings.append(finding)
            summary["candidates"] += 1
    summary["findings"] = len(findings)
    summary["findings_list"] = findings
    return summary


__all__ = ["run", "MAX_ROUTES", "MAX_REQUESTS", "MAX_FINDINGS"]
