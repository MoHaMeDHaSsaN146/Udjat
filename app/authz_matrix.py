"""Read-only GET authorization matrix over discovered routes.

The scanner could discover API routes and inject the operator session, but it
still had no way to connect an object returned to account A with the same
object requested as account B. This module supplies the two missing generic
primitives:

1. every successful authenticated GET body is mined for identifier-shaped
   fields and path identifiers, and each identifier is stored with the exact
   route and the session that received it (``app.object_ids`` owns the
   grammar);
2. identifiers owned by one session are replayed GET-only through a peer
   session bound to the same host. A peer 2xx that echoes the identifier and
   returns the owner's JSON shape is recorded as a BOLA *candidate* requiring
   review; a 401/403/404 is a denial; anything else is left unverified.

The matrix also replays each route anonymously. An anonymous 2xx that returns
the owner's identifier is recorded separately as unauthenticated object
access, never folded into BOLA.

Safety: GET only, scope-aware opener, a hard request budget, no destructive
route tokens, no redirect following, and no mutation path. No body, token or
credential is stored. The module is transport-injectable so the regression
tests exercise the real comparison logic against a local fixture server.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from app import db, endpoint_capture, object_ids, runtime, scope, sessions

log = logging.getLogger(__name__)

MAX_ROUTES = 50
MAX_IDS = 120
MAX_CANDIDATES = 30
MAX_REQUESTS = 240
MAX_BODY = 200_000
TIMEOUT = 10
RATE = 4.0
MAX_ERRORS = 20

_API_SEGMENT_RE = re.compile(
    r"(?:^|/)(?:api|rest|graphql|v[1-9][0-9]*)(?:/|$)", re.I)
_DESTRUCTIVE_RE = re.compile(
    r"(?:^|/)(?:log-?out|sign-?out|logoff|delete|remove|destroy|revoke|reset|"
    r"unsubscribe|deactivate)(?:/|$)", re.I)
_DENIED = (401, 403, 404)


def _default_opener(req, timeout=TIMEOUT):
    return scope.urlopen(req, timeout=timeout, follow_redirects=False)


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace") if raw else ""


def _json(raw: bytes):
    try:
        return json.loads(_text(raw))
    except (ValueError, UnicodeError):
        return None


def _request(opener: Callable, url: str, headers: dict | None = None,
             timeout: int = TIMEOUT) -> dict:
    """One bounded GET; every failure shape is data, never an exception."""
    merged = {"User-Agent": "Mozilla/5.0 (Udjat authz matrix)",
              "Accept": "application/json, */*"}
    merged.update(headers or {})
    req = urllib.request.Request(url, method="GET", headers=merged)
    try:
        with opener(req, timeout=timeout) as resp:
            try:
                body = resp.read(MAX_BODY)
            except Exception as exc:  # partial reads are still evidence
                body = getattr(exc, "partial", b"")[:MAX_BODY]
            status = int(getattr(resp, "status", 0) or resp.getcode())
            return {"status": status,
                    "headers": {str(k).lower(): str(v)
                                for k, v in resp.headers.items()},
                    "body": body, "url": getattr(resp, "geturl", lambda: url)()}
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
    except PermissionError as exc:
        return {"status": 0, "headers": {}, "body": b"", "url": url,
                "blocked": True, "error": f"{type(exc).__name__}: {exc}"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"status": 0, "headers": {}, "body": b"", "url": url,
                "error": f"{type(exc).__name__}: {exc}"}


def _ok(resp: dict | None) -> bool:
    return bool(resp) and 200 <= int(resp.get("status") or 0) < 300


def _denied(resp: dict | None) -> bool:
    return bool(resp) and int(resp.get("status") or 0) in _DENIED


def _id_echo(text: str, value: str) -> bool:
    if not text or not value:
        return False
    if value.isdigit():
        return bool(re.search(r"(?<![0-9A-Za-z])" + re.escape(value)
                              + r"(?![0-9A-Za-z])", text))
    return value in text


def _fingerprint(text: str, values: list[str]) -> str:
    normal = text
    for value in sorted(set(values), key=len, reverse=True):
        if value:
            normal = normal.replace(value, "<id>")
    normal = re.sub(r"\s+", " ", normal).strip().lower()
    return hashlib.sha256(normal.encode("utf-8", "replace")).hexdigest()


def _shape(payload, limit: int = 200) -> frozenset[str]:
    keys: set[str] = set()

    def walk(node, path: str, depth: int) -> None:
        if depth > 6 or len(keys) >= limit:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if not isinstance(key, str):
                    continue
                child = f"{path}.{key}" if path else key
                keys.add(child[:120])
                walk(value, child, depth + 1)
        elif isinstance(node, list):
            for item in node[:5]:
                walk(item, path + "[]", depth + 1)

    walk(payload, "", 0)
    return frozenset(keys)


def _similarity(owner: dict, peer: dict, values: list[str]) -> dict:
    """Shape/fingerprint comparison; never reads a secret, only structure."""
    owner_text = _text(owner.get("body") or b"")
    peer_text = _text(peer.get("body") or b"")
    owner_payload = _json(owner.get("body") or b"")
    peer_payload = _json(peer.get("body") or b"")
    owner_shape = _shape(owner_payload) if owner_payload is not None else frozenset()
    peer_shape = _shape(peer_payload) if peer_payload is not None else frozenset()
    owner_len = max(1, len(owner_text))
    ratio = len(peer_text) / owner_len
    shape_ok = bool(owner_shape) and owner_shape == peer_shape
    fingerprint_ok = _fingerprint(owner_text, values) == _fingerprint(
        peer_text, values)
    similar = fingerprint_ok or (shape_ok and 0.4 <= ratio <= 2.5)
    return {"fingerprint_match": fingerprint_ok, "shape_match": shape_ok,
            "length_ratio": round(ratio, 3), "similar": similar}


def _peers(project, session_name: str, bound_host: str) -> list[str]:
    """Other saved sessions bound to the same canonical host."""
    out: list[str] = []
    try:
        listed = sessions.list_sessions(project)
    except sessions.SessionError:
        return out
    current = sessions.canonical_host(bound_host)
    for item in listed:
        name = str(item.get("name") or "")
        if not name or name == session_name:
            continue
        if sessions.canonical_host(str(item.get("host") or "")) != current:
            continue
        out.append(name)
    return out[:2]


def _rank(route: dict) -> tuple:
    path = str(route.get("route") or "")
    if object_ids.placeholders(path):
        return (0, path)
    if object_ids.path_ids(path):
        return (1, path)
    if _API_SEGMENT_RE.search(path):
        return (2, path)
    return (3, path)


def _load_routes(project, limit: int) -> list[dict]:
    try:
        rows = db.list_get_endpoints(project.db_path, limit=max(limit * 10, 200))
    except (OSError, ValueError) as exc:
        log.warning("authz matrix: endpoint inventory unavailable: %s", exc)
        return []
    out: list[dict] = []
    for row in rows:
        path = str(row.get("path") or "/")
        if _DESTRUCTIVE_RE.search(path):
            continue
        url = endpoint_capture.url_for(project, row)
        if not url:
            continue
        out.append({"id": row.get("id"), "hostname": row.get("hostname") or "",
                    "route": path, "url": url})
    out.sort(key=_rank)
    return out[:limit]


def _headers_for(project, name: str, url: str) -> dict:
    try:
        parts = urllib.parse.urlsplit(url)
        return sessions.headers_for(project, name, parts.netloc,
                                    scheme=parts.scheme)
    except (sessions.SessionError, ValueError, OSError):
        return {}


def _finding(check: str, title: str, url: str, route: str, status: int,
             evidence: str, **raw) -> dict:
    return {"check": check, "category": "AUTHZ", "title": title, "url": url,
            "route": route, "status": status, "evidence": evidence,
            "raw": {**raw, "requires_review": True}}


def _record(record: dict, session: str, url: str, endpoint_id) -> dict:
    return {**record, "session": session, "url": url,
            "endpoint_id": endpoint_id}


def run(project, *, opener: Callable | None = None, scan_id: int | None = None,
        session_name: str | None = None, peers: list[str] | None = None,
        routes: list[dict] | None = None, timeout: int = TIMEOUT,
        max_routes: int = MAX_ROUTES, max_ids: int = MAX_IDS,
        max_candidates: int = MAX_CANDIDATES,
        max_requests: int = MAX_REQUESTS, rate: float = RATE) -> dict:
    """Mine object ids and evaluate the GET-only A/B/anonymous matrix."""
    opener = opener or _default_opener
    ctx = runtime.current.get() or {}
    session_name = str(session_name or ctx.get("session") or "").strip()
    if scan_id is None:
        try:
            scan_id = int(ctx.get("scan_id"))
        except (TypeError, ValueError):
            scan_id = None
    summary = {"session": session_name or None, "peers": [], "routes": 0,
               "object_ids": 0, "collection_checks": 0,
               "object_candidates": 0, "anonymous_checks": 0,
               "requests": 0, "findings": 0, "denied": 0, "unverified": 0,
               "errors": [], "skipped": [], "reason": ""}
    if not session_name:
        summary["reason"] = "no operator session bound to this run"
        return summary
    try:
        current = sessions.get_session(project, session_name)
    except sessions.SessionError as exc:
        summary["reason"] = f"session unavailable: {type(exc).__name__}"
        log.warning("authz matrix: %s", summary["reason"])
        return summary
    bound_host = str(current.get("host") or "")
    if peers is None:
        peers = _peers(project, session_name, bound_host)
    peers = [str(name) for name in peers or []
             if name and str(name) != session_name][:2]
    summary["peers"] = peers
    if not peers:
        summary["reason"] = "no peer session bound to the same host"
        return summary

    route_rows = routes if routes is not None else _load_routes(
        project, max_routes)
    route_rows = [row for row in route_rows if row.get("url")][:max_routes]
    summary["routes"] = len(route_rows)
    if not route_rows:
        summary["reason"] = "no GET route inventory"
        return summary

    cache: dict[tuple[str, str], dict | None] = {}
    last_request = [0.0]

    def fetch(name: str, url: str) -> dict | None:
        key = (name, url)
        if key in cache:
            return cache[key]
        if summary["requests"] >= max_requests:
            summary["skipped"].append(
                {"url": url, "why": "request budget exhausted"})
            return None
        wait = (1.0 / rate) - (time.monotonic() - last_request[0]) if rate > 0 else 0
        if wait > 0:
            time.sleep(min(wait, 1.0))
        headers = {"Accept": "application/json, */*"}
        if name:
            headers.update(_headers_for(project, name, url))
        resp = _request(opener, url, headers, timeout)
        last_request[0] = time.monotonic()
        summary["requests"] += 1
        cache[key] = resp
        if resp.get("blocked"):
            if len(summary["skipped"]) < MAX_ERRORS:
                summary["skipped"].append(
                    {"url": url, "why": "scope refused"})
        elif resp.get("error"):
            if len(summary["errors"]) < MAX_ERRORS:
                summary["errors"].append(
                    f"GET {url}: {resp['error']}"[:300])
        return resp

    observations: dict[tuple[str, str], dict] = {}
    collection_findings: list[dict] = []
    records: list[dict] = []
    seen_records: set[tuple] = set()
    owners = [session_name, *peers]

    for route in route_rows:
        if len(records) >= max_ids:
            break
        for name in owners:
            if summary["requests"] >= max_requests or len(records) >= max_ids:
                break
            resp = fetch(name, route["url"])
            if not _ok(resp):
                continue
            payload = _json(resp.get("body") or b"")
            # extract() already appends path identifiers; a non-JSON response
            # still yields the identifiers carried by the route itself.
            found = (object_ids.extract(payload, route=route["route"])
                     if payload is not None
                     else object_ids.path_ids(route["route"]))
            observations[(name, route["route"])] = {
                "resp": resp, "ids": found}
            for row in found:
                key = (route["route"], row["field"], row["value"], name)
                if key in seen_records:
                    continue
                seen_records.add(key)
                item = _record(row, name, route["url"], route.get("id"))
                records.append(item)
                summary["object_ids"] += 1
                try:
                    db.add_object_id(
                        project.db_path, scan_id=scan_id,
                        endpoint_id=route.get("id"),
                        host=str(route.get("hostname") or ""),
                        route=route["route"], url=route["url"],
                        session=name, field=row["field"],
                        object_type=row.get("object_type") or "",
                        value=row["value"], source=row["source"])
                except (OSError, ValueError) as exc:
                    if len(summary["errors"]) < MAX_ERRORS:
                        summary["errors"].append(
                            f"object id store failed: {type(exc).__name__}"[:300])
                if len(records) >= max_ids:
                    break

    # ---- collection replay: same route, peer session -------------------
    owner_routes: dict[tuple[str, str], list[dict]] = {}
    for row in records:
        owner_routes.setdefault((row["session"], row["route"]), []).append(row)
    collection_cap = max_candidates
    collection_checks = 0
    for (owner, route_path), owner_ids in sorted(owner_routes.items()):
        if collection_checks >= collection_cap:
            break
        source = next((row for row in route_rows
                       if row["route"] == route_path), None)
        if not source:
            continue
        owner_obs = observations.get((owner, route_path)) or {}
        owner_resp = owner_obs.get("resp")
        if not _ok(owner_resp):
            continue
        path_objects = bool(object_ids.placeholders(route_path)
                            or object_ids.path_ids(route_path))
        for peer in peers:
            if peer == owner:
                continue
            peer_obs = observations.get((peer, route_path)) or {}
            peer_resp = peer_obs.get("resp")
            if not peer_resp:
                continue
            collection_checks += 1
            if _denied(peer_resp):
                summary["denied"] += 1
                continue
            if not _ok(peer_resp):
                continue
            owner_keys = {(row["field"], row["value"]) for row in owner_ids}
            peer_keys = {(row["field"], row["value"])
                         for row in (peer_obs.get("ids") or [])}
            leaked = sorted(owner_keys & peer_keys)
            if not leaked:
                continue
            similar = _similarity(owner_resp, peer_resp,
                                  [value for _, value in leaked])
            if not similar["similar"]:
                summary["unverified"] += 1
                continue
            anon_resp = fetch("", source["url"])
            summary["anonymous_checks"] += 1
            anon_ok = _ok(anon_resp)
            anon_payload = _json((anon_resp or {}).get("body") or b"")
            anon_keys = set()
            if anon_ok and anon_payload is not None:
                anon_keys = {(row["field"], row["value"]) for row in
                             object_ids.extract(anon_payload,
                                                route=route_path)}
            anonymous_leak = bool(set(leaked) & anon_keys)
            fields = sorted({field for field, _ in leaked})[:5]
            values = [value for _, value in leaked][:5]
            if anonymous_leak:
                collection_findings.append(_finding(
                    "unauth_collection_access",
                    f"Unauthenticated caller reads {len(leaked)} object "
                    f"identifier(s) also returned to session {owner}",
                    source["url"], route_path, int(anon_resp.get("status") or 0),
                    f"GET {route_path} anonymously -> 200; {len(leaked)} "
                    f"identifier(s) from session {owner!r} are present "
                    f"({', '.join(fields)}); JSON shape matches the "
                    "authenticated response; no body stored",
                    owner_session=owner, peer_session=peer,
                    anonymous=True, fields=fields, object_ids=values,
                    statuses={"owner": int(owner_resp.get("status") or 0),
                              "peer": int(peer_resp.get("status") or 0),
                              "anonymous": int(anon_resp.get("status") or 0)},
                    verification=similar))
            else:
                collection_findings.append(_finding(
                    "bola_candidate" if path_objects
                    else "bola_collection_candidate",
                    f"Session {peer!r} reads {len(leaked)} object identifier(s) "
                    f"owned by session {owner!r}",
                    source["url"], route_path,
                    int(peer_resp.get("status") or 0),
                    f"GET {route_path} as session {peer!r} -> 200; "
                    f"{len(leaked)} identifier(s) first returned to session "
                    f"{owner!r} are present ({', '.join(fields)}); "
                    f"anonymous status "
                    f"{int((anon_resp or {}).get('status') or 0)}; JSON shape "
                    "matches the owner view; candidate only — requires review",
                    owner_session=owner, peer_session=peer,
                    anonymous=False, fields=fields, object_ids=values,
                    statuses={"owner": int(owner_resp.get("status") or 0),
                              "peer": int(peer_resp.get("status") or 0),
                              "anonymous": int((anon_resp or {}).get("status") or 0)},
                    verification=similar))

    # ---- object replay: substitute an owner id into a template route ----
    object_candidates: list[dict] = []
    seen_urls: set[tuple[str, str, str]] = set()
    for row in records:
        if len(object_candidates) >= max_candidates:
            break
        for route in route_rows:
            if len(object_candidates) >= max_candidates:
                break
            if not object_ids.placeholders(route["route"]):
                continue
            if not object_ids.affinity(row["route"], route["route"],
                                       row.get("object_type") or ""):
                continue
            for placeholder, concrete in object_ids.substitute_one(
                    route["route"], row["value"]):
                if concrete == row["route"]:
                    continue
                for peer in peers:
                    if peer == row["session"]:
                        continue
                    parts = urllib.parse.urlsplit(route["url"])
                    candidate_url = (f"{parts.scheme}://{parts.netloc}"
                                     + concrete)
                    key = (row["session"], peer, candidate_url)
                    if key in seen_urls:
                        continue
                    seen_urls.add(key)
                    object_candidates.append({
                        "owner": row["session"], "peer": peer,
                        "record": row, "url": candidate_url,
                        "route": concrete, "placeholder": placeholder,
                        "source_route": row["route"]})
                    if len(object_candidates) >= max_candidates:
                        break
    summary["object_candidates"] = len(object_candidates)

    for candidate in object_candidates:
        record = candidate["record"]
        value = str(record["value"])
        owner_resp = fetch(candidate["owner"], candidate["url"])
        peer_resp = fetch(candidate["peer"], candidate["url"])
        anon_resp = fetch("", candidate["url"])
        summary["anonymous_checks"] += 1
        if not _ok(owner_resp):
            summary["unverified"] += 1
            continue
        owner_text = _text(owner_resp.get("body") or b"")
        if not _id_echo(owner_text, value):
            summary["unverified"] += 1
            continue
        if not peer_resp:
            summary["unverified"] += 1
            continue
        if _denied(peer_resp):
            summary["denied"] += 1
            continue
        if not _ok(peer_resp):
            summary["unverified"] += 1
            continue
        peer_text = _text(peer_resp.get("body") or b"")
        if not _id_echo(peer_text, value):
            summary["unverified"] += 1
            continue
        similar = _similarity(owner_resp, peer_resp, [value])
        if not similar["similar"]:
            summary["unverified"] += 1
            continue
        anon_text = _text((anon_resp or {}).get("body") or b"")
        anonymous_leak = _ok(anon_resp) and _id_echo(anon_text, value)
        statuses = {"owner": int(owner_resp.get("status") or 0),
                    "peer": int(peer_resp.get("status") or 0),
                    "anonymous": int((anon_resp or {}).get("status") or 0)}
        if anonymous_leak:
            collection_findings.append(_finding(
                "unauth_object_access",
                f"Object identifier {record.get('object_type') or 'object'} "
                f"is readable without authentication",
                candidate["url"], candidate["route"],
                int((anon_resp or {}).get("status") or 0),
                f"GET {candidate['route']} anonymously -> 200; the identifier "
                f"returned to session {candidate['owner']!r} is present under "
                f"field {record['field']!r}; JSON shape matches the owner "
                "view; no body stored",
                owner_session=candidate["owner"],
                peer_session=candidate["peer"],
                object_field=record["field"],
                object_type=record.get("object_type") or "",
                object_id=value, source_route=candidate["source_route"],
                statuses=statuses, verification=similar))
        else:
            collection_findings.append(_finding(
                "bola_candidate",
                f"Session {candidate['peer']!r} reads a "
                f"{record.get('object_type') or 'object'} owned by session "
                f"{candidate['owner']!r}",
                candidate["url"], candidate["route"],
                int(peer_resp.get("status") or 0),
                f"GET {candidate['route']} as session {candidate['peer']!r} "
                f"-> 200; the identifier first returned to session "
                f"{candidate['owner']!r} under field {record['field']!r} is "
                f"present; anonymous status {statuses['anonymous']}; JSON "
                "shape matches the owner view; candidate only — requires "
                "review",
                owner_session=candidate["owner"],
                peer_session=candidate["peer"],
                object_field=record["field"],
                object_type=record.get("object_type") or "",
                object_id=value, source_route=candidate["source_route"],
                statuses=statuses, verification=similar))

    # ---- route-level anonymous replay (challenge 14) --------------------
    anonymous_cap = max(6, max_candidates // 2)
    n = 0
    for route in route_rows:
        if n >= anonymous_cap or summary["requests"] >= max_requests:
            break
        if not _API_SEGMENT_RE.search(route["route"]):
            continue
        owner_obs = observations.get((session_name, route["route"]))
        if not owner_obs or not _ok(owner_obs.get("resp")):
            continue
        anon_resp = fetch("", route["url"])
        summary["anonymous_checks"] += 1
        n += 1
        if not _ok(anon_resp):
            continue
        similar = _similarity(owner_obs["resp"], anon_resp, [])
        if not similar["shape_match"] and not similar["fingerprint_match"]:
            continue
        payload = _json(anon_resp.get("body") or b"")
        if payload is None or not isinstance(payload, (dict, list)):
            continue
        collection_findings.append(_finding(
            "unauth_route_access",
            "API route returns the authenticated response without a session",
            route["url"], route["route"],
            int(anon_resp.get("status") or 0),
            f"GET {route['route']} anonymously -> 200; JSON shape matches "
            f"the session {session_name!r} response; no body stored",
            owner_session=session_name,
            statuses={"owner": int(owner_obs["resp"].get("status") or 0),
                      "anonymous": int(anon_resp.get("status") or 0)},
            verification=similar))

    summary["collection_checks"] = collection_checks
    summary["findings"] = len(collection_findings)
    summary["findings_list"] = collection_findings
    log.info("authz matrix: %s", {key: summary[key] for key in
             ("session", "peers", "routes", "object_ids", "collection_checks",
              "object_candidates", "anonymous_checks", "requests", "findings",
              "denied", "unverified")})
    return summary


__all__ = ["run", "MAX_ROUTES", "MAX_IDS", "MAX_CANDIDATES", "MAX_REQUESTS"]
