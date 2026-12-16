"""Shared, transport-injectable context for capability modules.

A capability is one generic testing technique (object replay, mass
assignment, URL fetch, ...). The module owns the *logic*; the target-specific
route templates, field names and object ids live in a profile supplied by the
caller (``labs/<lab>/capabilities.json`` for a lab). No crAPI path or field
name belongs in this package.

The context is deliberately small: one bounded HTTP transport, an owner header
map, a peer header map and a profile. Every module is a pure function over the
context, which is what lets the regression tests drive the real comparison
logic against a local fixture without a live target.
"""
from __future__ import annotations

import json
import re
import shlex
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from typing import Callable

MAX_BODY = 200_000
TIMEOUT = 10
READ_ONLY = "read_only"
STATE_CHANGING = "state_changing"
INTENTS = frozenset({READ_ONLY, STATE_CHANGING})

_DENIED = (401, 403, 404)
_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}|<([A-Za-z_][A-Za-z0-9_]*)>|:([A-Za-z_][A-Za-z0-9_]*)")


def _set_cookies(headers) -> list[str]:
    """Every ``Set-Cookie`` value, in order.

    ``headers.items()`` yields each Set-Cookie separately, but the response
    dict below keeps only the last one per header name.  A probe that needs to
    see all of them (the cookie prefix rules) reads this list instead, so a
    second cookie can never disappear behind the first without a trace.
    """
    try:
        return [str(value) for value in (headers.get_all("Set-Cookie") or [])]
    except (AttributeError, TypeError):
        return []


@dataclass
class Result:
    """One capability observation. ``verdict`` is the only claim made."""

    capability: str
    category: str
    verdict: str          # confirmed | candidate | negative | blocked | dossier
    title: str
    evidence: str
    url: str = ""
    status: int = 0
    critical: bool = False
    raw: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "capability": self.capability,
            "category": self.category,
            "verdict": self.verdict,
            "title": self.title,
            "evidence": self.evidence,
            "url": self.url,
            "status": self.status,
            "critical": self.critical,
            "raw": self.raw,
        }


@dataclass
class Context:
    """Owner/peer transport plus the target profile."""

    base_url: str
    profile: dict = field(default_factory=dict)
    routes: list[dict] = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    peer_headers: dict = field(default_factory=dict)
    opener: Callable | None = None
    object_values: list[dict] = field(default_factory=list)
    project: object = None
    allow_state_change: bool = False
    allow_critical: bool = False
    max_requests: int = 40
    timeout: int = TIMEOUT
    requests: int = 0

    def __post_init__(self) -> None:
        if self.opener is None:
            from app import scope as _scope

            def _open(req, timeout=self.timeout):
                return _scope.urlopen(req, timeout=timeout,
                                      follow_redirects=False)
            self.opener = _open

    # -- transport -----------------------------------------------------
    def request(self, method: str, url: str, *, headers: dict | None = None,
                json_body=None, body: bytes | None = None,
                timeout: int | None = None,
                intent: str = STATE_CHANGING) -> dict:
        # The HTTP method alone does not describe intent: GraphQL reads are
        # POSTs, and so are password changes.  A probe declares the stronger
        # fact explicitly; anything undeclared stays state-changing and needs
        # the operator's approval.
        if intent not in INTENTS:
            raise ValueError(
                f"intent must be one of {sorted(INTENTS)}, not {intent!r}")
        if self.requests >= self.max_requests:
            return {"status": 0, "headers": {}, "body": b"", "url": url,
                    "error": "request budget exhausted"}
        self.requests += 1
        merged = {"User-Agent": "Mozilla/5.0 (Udjat capability)",
                  "Accept": "application/json, */*"}
        merged.update(headers or {})
        data = body
        if json_body is not None:
            data = json.dumps(json_body).encode()
            merged.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, method=method.upper(),
                                     headers=merged)
        if intent == READ_ONLY and method.upper() not in ("GET", "HEAD",
                                                          "OPTIONS"):
            # scope.urlopen routes this through mutation.readonly(), which
            # writes the same audit log as an approved request instead of
            # silently skipping the gate.
            req._udjat_mutation = "readonly"
        try:
            with self.opener(req, timeout=timeout or self.timeout) as resp:
                try:
                    raw = resp.read(MAX_BODY)
                except Exception as exc:  # partial reads are still evidence
                    raw = getattr(exc, "partial", b"")[:MAX_BODY]
                status = int(getattr(resp, "status", 0) or resp.getcode())
                return {"status": status,
                        "headers": {str(k).lower(): str(v)
                                    for k, v in resp.headers.items()},
                        "body": raw,
                        "set_cookies": _set_cookies(resp.headers),
                        "url": getattr(resp, "geturl", lambda: url)()}
        except urllib.error.HTTPError as exc:
            try:
                try:
                    raw = exc.read(MAX_BODY) if exc.fp else b""
                except Exception as read_exc:
                    raw = getattr(read_exc, "partial", b"")[:MAX_BODY]
                return {"status": int(exc.code),
                        "headers": {str(k).lower(): str(v)
                                    for k, v in (exc.headers or {}).items()},
                        "body": raw, "url": url,
                        "set_cookies": _set_cookies(exc.headers)}
            finally:
                exc.close()
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return {"status": 0, "headers": {}, "body": b"", "url": url,
                    "error": f"{type(exc).__name__}: {exc}"}

    def get(self, url: str, **kw) -> dict:
        return self.request("GET", url, **kw)

    def send(self, method: str, url: str, **kw) -> dict:
        return self.request(method, url, **kw)

    # -- profile lookup ------------------------------------------------
    def url(self, path: str) -> str:
        path = str(path or "")
        if path.lower().startswith(("http://", "https://")):
            return path
        return self.base_url.rstrip("/") + "/" + path.lstrip("/")

    def route(self, key: str, hints=(), methods=("GET",)) -> str:
        spec = (self.profile.get("routes") or {}).get(key)
        if spec:
            return spec if isinstance(spec, str) else str(spec.get("path") or "")
        if not hints:
            return ""
        methods = tuple(str(m).upper() for m in methods)
        for row in self.routes:
            method = str(row.get("method") or "").upper()
            if methods and method not in methods:
                continue
            path = str(row.get("path") or row.get("route") or "")
            if path and any(re.search(hint, path, re.I) for hint in hints):
                return path
        return ""

    def field(self, key: str, default: str = "") -> str:
        return str((self.profile.get("fields") or {}).get(key) or default)

    def value(self, key: str, default: str = "") -> str:
        return str((self.profile.get("objects") or {}).get(key) or default)

    def object_id(self, kind: str = "") -> str:
        direct = self.value(kind or "object")
        if direct:
            return direct
        for row in self.object_values:
            if not kind or kind.lower() in str(row.get("object_type") or "").lower():
                return str(row.get("value") or "")
        return ""

    def setting(self, key: str, default=None):
        return (self.profile.get("settings") or {}).get(key, default)


@dataclass
class IdentityRead:
    """Read one object identifier through the transport the target actually uses.

    REST APIs move the same object lookup between a path segment, a query
    parameter and a JSON body, and GraphQL-only services expose it through a
    single POST endpoint.  Guessing is what makes a detector report "blocked"
    for a route that is right there: the server already says which method it
    serves, in the ``Allow`` header of its 405.  The chosen transport is fixed
    on the first successful read and reused for the control and the peer, so
    a comparison can never mix two different routes.
    """

    ctx: Context
    route: str
    field: str = "id"
    kind: str = "path"            # path | query
    path_field: str = "id"        # body key when the path is replayed as POST
    graphql_route: str = ""
    graphql_query: str = ""
    graphql_variable: str = "id"
    label: str = ""
    chosen: str = ""
    INTENT = READ_ONLY

    def _url(self, ident: str) -> str:
        if self.kind == "query":
            separator = "&" if "?" in self.route else "?"
            return self.ctx.url(self.route + separator + self.field + "="
                                + urllib.parse.quote(str(ident), safe=""))
        return self.ctx.url(fill(self.route, ident))

    def url_for(self, ident: str) -> str:
        return self._url(ident)

    def _send(self, transport: str, ident: str, headers: dict) -> dict:
        if transport == "get":
            return self.ctx.get(self._url(ident), headers=headers)
        if transport == "post":
            if self.kind == "query":
                return self.ctx.send("POST", self.ctx.url(self.route),
                                     headers=headers, intent=self.INTENT,
                                     json_body={self.field: ident})
            return self.ctx.send("POST", self._url(ident), headers=headers,
                                 intent=self.INTENT,
                                 json_body={self.path_field: ident})
        if transport == "graphql":
            return self.ctx.send(
                "POST", self.ctx.url(self.graphql_route), headers=headers,
                intent=self.INTENT,
                json_body={"query": self.graphql_query,
                           "variables": {self.graphql_variable: ident}})
        raise ValueError(f"unknown transport {transport!r}")

    @staticmethod
    def _usable(resp: dict | None) -> bool:
        status = int((resp or {}).get("status") or 0)
        return status >= 200 and status not in (404, 405)

    def read(self, ident: str, headers: dict) -> dict:
        if self.chosen:
            return self._send(self.chosen, ident, headers)
        response = self._send("get", ident, headers)
        if self._usable(response):
            self.chosen, self.label = "get", "GET"
            return response
        status = int(response.get("status") or 0)
        allow = str((response.get("headers") or {}).get("allow", "")).lower()
        if status == 405 and "post" in allow:
            posted = self._send("post", ident, headers)
            if self._usable(posted):
                self.chosen, self.label = "post", "POST"
                return posted
            response = (posted if int(posted.get("status") or 0)
                        not in (404, 405) else response)
            status = int(response.get("status") or 0)
        if status in (404, 405) and self.graphql_route and self.graphql_query:
            graph = self._send("graphql", ident, headers)
            if self._usable(graph):
                self.chosen, self.label = "graphql", "POST (GraphQL)"
                return graph
            response = (graph if int(graph.get("status") or 0)
                        not in (404, 405) else response)
        return response


def owner_attribution(ctx: Context, owner: dict | None,
                      peer: dict | None) -> str:
    """The object's declared owner, when it names a different account than the peer.

    A route that answers the same object for any identifier is not object-bound,
    so an identifier echo cannot prove a replay.  The response can still name
    its owner: if the owner (read as the owner's session) reports account A,
    and the peer session reports B, then the peer received A's object.  This
    requires both accounts to be declared in the profile; a wrong or generic
    ``owner`` field stays unproven and returns an empty string.
    """
    owner_subject = ctx.value("owner_subject")
    peer_subject = ctx.value("peer_subject")
    if not owner_subject or not peer_subject or owner_subject == peer_subject:
        return ""
    key = ctx.field("owner", "owner")
    owner_name = find_key(payload(owner), key)
    peer_name = find_key(payload(peer), key)
    if not owner_name or owner_name != peer_name:
        return ""
    if owner_name == owner_subject:
        return owner_name
    return ""


def ok(resp: dict | None) -> bool:
    return bool(resp) and 200 <= int(resp.get("status") or 0) < 300


def denied(resp: dict | None) -> bool:
    return bool(resp) and int(resp.get("status") or 0) in _DENIED


def text(resp: dict | None) -> str:
    raw = (resp or {}).get("body") or b""
    return raw.decode("utf-8", "replace") if raw else ""


def payload(resp: dict | None):
    try:
        return json.loads(text(resp))
    except (ValueError, UnicodeError):
        return None


def field_names(node, limit: int = 200) -> set[str]:
    """Top-level and nested JSON field names, bounded."""
    out: set[str] = set()

    def walk(value, depth):
        if depth > 4 or len(out) >= limit:
            return
        if isinstance(value, dict):
            for key, child in value.items():
                if isinstance(key, str):
                    out.add(key)
                walk(child, depth + 1)
        elif isinstance(value, list):
            for item in value[:20]:
                walk(item, depth + 1)

    walk(node, 0)
    return out


def json_values(node, limit: int = 500) -> set[str]:
    """Scalar JSON values rendered as strings, bounded and depth-limited."""
    out: set[str] = set()

    def walk(value, depth):
        if depth > 5 or len(out) >= limit:
            return
        if isinstance(value, dict):
            for child in value.values():
                walk(child, depth + 1)
        elif isinstance(value, list):
            for child in value[:50]:
                walk(child, depth + 1)
        elif isinstance(value, bool):
            out.add("true" if value else "false")
        elif isinstance(value, (int, float)):
            out.add(str(int(value)) if isinstance(value, float)
                    and value.is_integer() else str(value))
        elif isinstance(value, str):
            out.add(value)

    walk(node, 0)
    return out


def find_key(node, name: str, limit: int = 200):
    """First scalar value stored under ``name`` anywhere in a JSON tree.

    Object responses wrap their fields in envelopes (``{"data": {...}}``,
    ``{"result": {...}}``), so a declared owner field cannot be read from the
    top level alone.  The walk is depth- and count-bounded; only a scalar is
    returned, never a sub-tree.
    """
    found: list[str] = []

    def walk(value, depth):
        if depth > 5 or len(found) >= limit:
            return
        if isinstance(value, dict):
            for key, child in value.items():
                if key == name and isinstance(child, (str, int, float, bool)):
                    found.append(str(child))
                    continue
                walk(child, depth + 1)
        elif isinstance(value, list):
            for child in value[:20]:
                walk(child, depth + 1)

    walk(node, 0)
    return found[0] if found else ""


def scalar_paths(node, limit: int = 400) -> list[tuple[str, str]]:
    """String scalars with a rendered path (``contacts[].value``).

    A PII value can sit under a field whose name says nothing (``type``/
    ``value`` pairs), so the value shape matters as much as the field name.
    The path names the location; the caller decides whether to report it.
    """
    out: list[tuple[str, str]] = []

    def walk(value, path, depth):
        if depth > 5 or len(out) >= limit:
            return
        if isinstance(value, dict):
            for key, child in value.items():
                walk(child, f"{path}.{key}" if path else str(key), depth + 1)
        elif isinstance(value, list):
            for child in value[:20]:
                walk(child, f"{path}[]", depth + 1)
        elif isinstance(value, str) and value:
            out.append((path or "$", value))

    walk(node, "", 0)
    return out


def carries_value(resp: dict | None, value: str) -> bool:
    """Does the response carry ``value`` as an exact scalar, not a substring?

    A raw-body substring test reads identifier ``7`` inside ``17.99`` or a
    date, which is how an object replay could be confirmed without the peer
    ever seeing the owner's object.  JSON responses must carry the identifier
    as a scalar; a non-JSON body needs token boundaries.
    """
    node = payload(resp)
    if node is not None:
        return str(value) in json_values(node)
    body = text(resp)
    if not body:
        return False
    pattern = rf"(?<![A-Za-z0-9_-]){re.escape(str(value))}(?![A-Za-z0-9_-])"
    return bool(re.search(pattern, body))


def absent_id(kind: str = "object") -> str:
    """An identifier no seeded object can have, for a soft-404 control."""
    return f"udjat-no-such-{kind}-{uuid.uuid4().hex[:10]}"


def nest_body(path: str, value):
    """Build a JSON body from a dotted field path.

    APIs differ on whether a parameter is top-level (``coupon_code``) or nested
    under an object (``coupon.code``); the profile declares which shape its
    endpoint takes.  A path with no dot returns the flat body unchanged, so an
    existing profile keeps its measured behaviour.
    """
    parts = [part for part in str(path or "").split(".") if part]
    if not parts:
        return {str(path or "value"): value}
    body = value
    for part in reversed(parts):
        body = {part: body}
    return body


def fill(template: str, value: str) -> str:
    """Fill exactly one placeholder; return '' when zero or several exist."""
    matches = list(_PLACEHOLDER_RE.finditer(str(template or "")))
    if len(matches) != 1:
        return ""
    match = matches[0]
    return str(template)[:match.start()] + urllib.parse.quote(str(value), safe="") + str(template)[match.end():]


def similar(owner: dict | None, peer: dict | None, marker: str = "") -> bool:
    """JSON shape overlap plus the owner's marker, without storing bodies."""
    left, right = payload(owner), payload(peer)
    if left is None or right is None:
        return bool(marker) and marker in text(owner) and marker in text(peer)
    if type(left) is not type(right):
        return False
    a, b = field_names(left), field_names(right)
    if not a or not b:
        return False
    overlap = len(a & b) / max(1, len(a | b))
    return overlap >= 0.5 and (not marker or marker in text(peer))


@dataclass
class ReadyRequest:
    """One operator-runnable request inside a dossier.

    Values that identify the operator's session are replaced by a placeholder;
    a dossier is committed and shared, so a live token must never be rendered
    into it.
    """

    method: str
    url: str
    headers: dict = field(default_factory=dict)
    body: object = None

    def redacted_headers(self) -> dict:
        hidden = ("authorization", "cookie", "x-auth-token", "x-api-key")
        return {key: ("<owner-session>" if str(key).lower() in hidden
                      else str(value))
                for key, value in self.headers.items()}

    def curl(self) -> str:
        parts = ["curl -i -X", self.method.upper(), shlex.quote(self.url)]
        for key, value in self.redacted_headers().items():
            parts += ["-H", shlex.quote(f"{key}: {value}")]
        if self.body is not None:
            raw = self.body if isinstance(self.body, str) else json.dumps(
                self.body, ensure_ascii=False)
            parts += ["--data", shlex.quote(raw)]
        return " ".join(parts)


def _render_dossier(ctx: Context, title: str, steps: list[str], reason: str,
                    requests: list[ReadyRequest], expected: str,
                    false_positive: str, limits: list[str]) -> str:
    lines = ["MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN", "",
             f"# {title}", ""]
    if reason:
        lines += [f"Withheld because: {reason}", ""]
    if requests:
        lines += ["## Request", ""]
        for index, request in enumerate(requests, 1):
            if len(requests) > 1:
                lines += [f"{index}.", ""]
            lines += ["```bash", request.curl(), "```", ""]
    else:
        lines += ["## Request", "", "(the URL is not derivable from the "
                  "current profile; fill it from the target's inventory)", ""]
    if steps:
        lines += ["## Steps", ""] + [f"{i}. {step}" for i, step in
                                    enumerate(steps, 1)] + [""]
    if expected:
        lines += ["## Expected if the target is weak", "", expected, ""]
    if false_positive:
        lines += ["## How to tell it apart from a false positive", "",
                  false_positive, ""]
    if limits:
        lines += ["## Limits and warnings", ""] + [f"- {item}" for item in limits] + [""]
    lines += ["## Human sign-off", "",
              "- [ ] target is in scope for this engagement",
              "- [ ] the account used is a declared test account",
              "- [ ] the resulting state change is acceptable / restorable",
              "- [ ] the response was compared with the false-positive check above",
              ""]
    return "\n".join(lines)


def dossier(capability: str, category: str, ctx: Context, title: str,
            steps: list[str], reason: str = "", *, requests: list[ReadyRequest]
            | None = None, expected: str = "", false_positive: str = "",
            limits: list[str] | None = None) -> Result:
    """Evidence-only result for a critical or state-changing capability.

    The operator gets a ready-to-run request, the weak-target response, the
    false-positive discriminator and the limits, because the agent will never
    send it (AGENTS.md section B).  Nothing here executes.
    """
    rendered = _render_dossier(ctx, title, steps, reason, requests or [],
                               expected, false_positive, limits or [])
    return Result(
        capability, category, "dossier", title,
        (reason or "operator approval required before this capability sends "
                   "a state-changing request")
        + "; ready-to-run dossier, no request sent",
        critical=True,
        raw={"requires_manual_verification": True, "steps": steps,
             "requests": [request.curl() for request in (requests or [])],
             "dossier": rendered,
             "allow_state_change": bool(ctx.allow_state_change),
             "allow_critical": bool(ctx.allow_critical)},
    )


__all__ = ["Context", "Result", "IdentityRead", "ReadyRequest", "ok",
           "INTENTS", "READ_ONLY", "STATE_CHANGING",
           "denied", "text", "payload", "field_names", "json_values",
           "find_key", "scalar_paths", "carries_value", "absent_id",
           "owner_attribution", "nest_body", "fill", "similar", "dossier",
           "MAX_BODY", "TIMEOUT"]
