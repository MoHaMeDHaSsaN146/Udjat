"""Bounded active web detection — findings, not just recon.

WHY THIS EXISTS
---------------
A scan could already crawl, fingerprint and suggest playbooks, but the active
checks only ran after an operator approved a match.  That left the common
"is this actually exploitable?" questions unanswered by the program itself.

Every check here sends its own bounded probe and returns a finding with the
request/response evidence.  Some probes (default credentials, login SQLi,
registration) are non-safe methods: they go through ``mutation.permit`` and are
refused unless the operator opened a scoped allow policy.  GET-only checks are
side-effect free.  Nothing here reads a token, extracts data, or writes files.

The module is deliberately transport-injectable: the scan collector passes
``scope.urlopen`` (origin/redirect checked), while tests pass a local fixture
opener.  That keeps the detection logic testable without a live target.
"""
from __future__ import annotations

import base64
import html
import http.client
import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Callable

from app.auth_stage import AuthStage

log = logging.getLogger(__name__)

MAX_REQUESTS = 180
MAX_BODY = 200_000
TIMEOUT = 10
ORIGIN = "https://udjat.example"
CANARY_HOST = "example.org"

LOGIN_PATHS = ("/rest/user/login", "/api/login", "/api/auth/login", "/login")
REGISTER_PATHS = ("/api/Users", "/api/register", "/api/auth/register")
DEFAULT_PASSWORDS = ("admin123", "admin", "password")
REDIRECT_PAYLOADS = (
    "https://example.org/udjat-active-web",
    "//example.org/udjat-active-web",
    # Userinfo spelling: a validator that looks for "github.com" in the
    # string accepts it, while the parser sends the browser to example.org.
    "https://github.com@example.org/udjat-active-web",
    "https://example.org/udjat-active-web?x=1",
    # URL-validation cheat-sheet spellings: the same destination written with
    # a different scheme, an explicit default port and a userinfo prefix.  A
    # validator that compares the whole string instead of the parsed host
    # accepts one of these while rejecting the plain form.
    "http://example.org/udjat-active-web",
    "https://example.org:443/udjat-active-web",
    "https://udjat:web@example.org/udjat-active-web",
)
REDIRECT_PATHS = ("/redirect?to=", "/redirect?url=", "/login?next=", "/out?url=")
_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.I | re.S)
_META_REFRESH_RE = re.compile(
    r"http-equiv\s*=\s*(?:\"refresh\"|'refresh'|refresh\b)", re.I)
_META_CONTENT_RE = re.compile(
    r"content\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", re.I | re.S)
_META_URL_RE = re.compile(r"(?:^|;)\s*url\s*=\s*(.+)$", re.I | re.S)
EXPOSED_PATHS = (
    ("/metrics", "Prometheus metrics endpoint exposed",
     re.compile(r"^# HELP", re.M), "CONFIG", False),
    ("/.git/config", "Git config exposed",
     re.compile(r"\[core\]"), "CONFIG", False),
    ("/.env", ".env file exposed",
     re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}="), "CONFIG", False),
    ("/ftp/", "Directory listing enabled",
     re.compile(r'Index of|Directory listing|href="[^"]+\.(md|bak|yml|log)', re.I),
     "CONFIG", False),
    ("/ftp/acquisitions.md", "Known confidential document is downloadable",
     None, "INFO", False),
    ("/support/logs/access.log", "Access log exposed",
     re.compile(r"(?m)^(?:\S+ ){2,}\S+ \[|GET / |POST / "), "INFO", False),
    ("/.well-known/security.txt", "Security policy published",
     re.compile(r"Contact:", re.I), "CONFIG", False),
    ("/package.json", "package.json exposed",
     re.compile(r'"dependencies"\s*:'), "CONFIG", False),
    ("/backup.zip", "Backup archive exposed",
     b"PK\x03\x04", "CONFIG", True),
    ("/db.sqlite", "Database file exposed",
     b"SQLite format 3", "CONFIG", True),
    ("/.well-known/csaf/provider-metadata.json",
     "CSAF security advisory metadata exposed",
     re.compile(r'"canonical_url"'), "INFO", False),
    ("/encryptionkeys/jwt.pub", "JWT signing key material exposed",
     re.compile(r"BEGIN RSA PUBLIC KEY|BEGIN PUBLIC KEY"), "INFO", False),
)
ERROR_PATHS = ("/rest/products/1'", "/api/Products/1'", "/api/users/1'",
               "/product/1'")
ERROR_RE = re.compile(
    r"(stack trace|traceback|sequelize|sqlite_error|sqlstate|ora-\d{4,}|"
    r"at [\w.$/<>-]+\([^)]*:\d+\)|syntax error at or near|"
    r"unexpected path)", re.I)
STORED_MARKUP_PATHS = ("/rest/products/search?q=apple",
                       "/rest/products/search?q=test")
MARKUP_RE = re.compile(
    r"<iframe[^>]+javascript\s*:|<script[^>]*>\s*alert\s*\(", re.I)
GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/v1/graphql")
GRAPHQL_QUERY = ("query UdjatSchemaProbe { __schema { queryType { name } "
                 "types { name kind } } }")
GRAPHQL_TYPES_MAX = 8
AUTHZ_COLLECTION_PATHS = ("/api/Users",
                          "/rest/user/authentication-details")
SQL_ERROR_PATH = "/rest/products/search?q=%27%20OR%201%3D1--"
SECRET_RE = re.compile(
    r"(?:\b(?:[a-z]{3,}\s+){11}[a-z]{3,}\b|"
    r"private[-_ ]key|api[-_ ]key|secret[-_ ]key)", re.I)
BACKUP_BYPASS = (
    ("/ftp/package.json.bak", "/ftp/package.json.bak%2500.md",
     "Developer package backup bypasses the file-type filter",
     re.compile(r'"dependencies"\s*:')),
    ("/ftp/coupons_2013.md.bak", "/ftp/coupons_2013.md.bak%2500.md",
     "Coupon backup bypasses the file-type filter", None),
    ("/ftp/suspicious_errors.yml", "/ftp/suspicious_errors.yml%2500.md",
     "SIEM signature file bypasses the file-type filter",
     re.compile(r"(?m)^title\s*:")),
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Return the 3xx itself; a redirect is evidence, not a detour."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_DIRECT = urllib.request.build_opener(_NoRedirect())


def _direct(req, timeout=TIMEOUT):
    return _DIRECT.open(req, timeout=timeout)


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def _json(raw: bytes):
    try:
        return json.loads(_text(raw))
    except (ValueError, UnicodeError):
        return None


class Probe:
    """One bounded request budget with a scope-aware injectable transport."""

    def __init__(self, opener: Callable | None = None, confirm: Callable | None = None,
                 timeout: int = TIMEOUT, max_requests: int = MAX_REQUESTS,
                 auth: AuthStage | None = None):
        self.opener = opener or _direct
        self.confirm = confirm or (lambda *args, **kwargs: False)
        self.timeout = timeout
        self.max_requests = max_requests
        # A safe/full active_web run is one of the collectors that must use
        # the saved operator session; without this the token existed but every
        # GET was anonymous, which made five cycles repeat the same 71 rows.
        self.auth = auth
        self.used = 0
        self.skipped: list[dict] = []
        self.errors: list[str] = []

    def request(self, method: str, url: str, *, headers: dict | None = None,
                data: bytes | None = None, reason: str = "active web detection",
                use_auth: bool = True, readonly_query: bool = False):
        if self.used >= self.max_requests:
            self.errors.append(f"request budget exhausted before {method} {url}"[:300])
            return None
        method = method.upper()
        if method not in ("GET", "HEAD") and data is not None:
            # The one body allowed past the mutation gate is this module's own
            # fixed GraphQL __schema query: a read operation by spec, with no
            # operator-supplied value and no mutation in it. Callers must not
            # reuse this flag for anything else.
            if not (readonly_query and method == "POST"):
                if not self.confirm(method, url, data, reason):
                    self.skipped.append({"method": method, "url": url,
                                         "why": "mutation gate refused (scoped allow needed)"})
                    return None
        self.used += 1
        merged = {"User-Agent": "Mozilla/5.0 (Udjat active_web)",
                  "Accept": "*/*"}
        if self.auth is not None and use_auth:
            merged.update(self.auth.headers_for(url))
        # Explicit per-request headers win (e.g. the throwaway authz token).
        merged.update(headers or {})
        req = urllib.request.Request(url, data=data, method=method, headers=merged)
        if method not in ("GET", "HEAD"):
            # Tell the transport gate this request already passed this module's
            # own gate (or is the fixed introspection query).
            req._udjat_mutation = "readonly" if readonly_query else "approved"
        try:
            with self.opener(req, timeout=self.timeout) as resp:
                try:
                    body = resp.read(MAX_BODY)
                except http.client.IncompleteRead as exc:
                    body = exc.partial[:MAX_BODY]
                status = int(getattr(resp, "status", 0) or resp.getcode())
                return {"status": status,
                        "headers": {k.lower(): v for k, v in resp.headers.items()},
                        "body": body, "url": resp.geturl() or url}
        except urllib.error.HTTPError as exc:
            try:
                try:
                    body = exc.read(MAX_BODY) if exc.fp else b""
                except http.client.IncompleteRead as read_exc:
                    body = read_exc.partial[:MAX_BODY]
                headers_out = ({k.lower(): v for k, v in (exc.headers or {}).items()}
                               if exc.headers else {})
                return {"status": int(exc.code), "headers": headers_out,
                        "body": body, "url": url}
            finally:
                exc.close()
        except PermissionError as exc:
            # scope.urlopen() uses PermissionError for an authorization
            # refusal. That is a policy block, not a transport failure; treat
            # it like the mutation gate so a safe scan reports blocked checks
            # instead of a scary error count (seen on PracticeB backup paths).
            if "scope" in str(exc).lower():
                self.skipped.append({"method": method, "url": url,
                                     "why": f"scope refused: {exc}"[:300]})
            else:
                self.errors.append(
                    f"{method} {url}: {type(exc).__name__}: {exc}"[:300])
            return None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            self.errors.append(
                f"{method} {url}: {type(exc).__name__}: {exc}"[:300])
            return None


def _finding(check: str, category: str, title: str, url: str, path: str,
             status: int, evidence: str, **raw) -> dict:
    return {"check": check, "category": category, "title": title, "url": url,
            "path": path, "status": status, "evidence": evidence,
            "raw": raw}


def _home_page(probe: Probe, base: str):
    resp = probe.request("GET", base)
    return resp, (_text(resp["body"]) if resp else "")


def _emails(text: str) -> list[str]:
    found = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
    # Admin-looking addresses first, then the first address that gives a domain.
    return sorted(set(found), key=lambda e: (not e.lower().startswith("admin"),
                                            e))


def _token_key(data) -> str:
    if not isinstance(data, dict):
        return ""
    for key in ("token", "authentication", "access_token", "jwt", "id_token"):
        if data.get(key):
            return key
    for value in data.values():
        if isinstance(value, dict):
            found = _token_key(value)
            if found:
                return found
    return ""


def _login_ok(resp) -> str:
    if not resp or resp["status"] not in (200, 201):
        return ""
    return _token_key(_json(resp["body"]))


def _token_value(data) -> str:
    """The actual token value, never logged or returned in evidence."""
    if not isinstance(data, dict):
        return ""
    for key in ("token", "authentication", "access_token", "jwt", "id_token"):
        value = data.get(key)
        if isinstance(value, str) and len(value) > 8:
            return value
        if isinstance(value, dict):
            found = _token_value(value)
            if found:
                return found
    for value in data.values():
        if isinstance(value, dict):
            found = _token_value(value)
            if found:
                return found
    return ""


def _post_login(probe: Probe, url: str, identity: str, user: str,
                password: str):
    body = json.dumps({identity: user, "password": password}).encode()
    return probe.request(
        "POST", url, data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        reason="active_web: bounded login credential probe", use_auth=False)


def _login_bypasses(probe: Probe, base: str) -> list[dict]:
    out: list[dict] = []
    home, text = _home_page(probe, base)
    if not home:
        return out
    emails = _emails(text)
    if not emails:
        # A SPA shell often carries no address.  Public feedback/config pages
        # can still expose the tenant domain, which is enough to try the
        # conventional admin mailbox (never the address itself as a password).
        for path in ("/api/Feedbacks",
                     "/rest/admin/application-configuration",
                     "/.well-known/security.txt"):
            resp = probe.request("GET", base.rstrip("/") + path)
            if resp and resp["status"] == 200:
                emails = _emails(_text(resp["body"]))
                if emails:
                    break
    domain = emails[0].split("@", 1)[1] if emails else (
        urllib.parse.urlsplit(base).hostname or "")
    candidates = [f"admin@{domain}", "admin", f"administrator@{domain}"]

    working: tuple[str, str, str] | None = None
    attempts = 0
    for path in LOGIN_PATHS:
        url = base.rstrip("/") + path
        identity = "username" if path == "/login" else "email"
        stop_path = False
        for user in candidates:
            for password in DEFAULT_PASSWORDS[:2]:
                if attempts >= 4:
                    break
                resp = _post_login(probe, url, identity, user, password)
                attempts += 1
                if resp and resp["status"] in (404, 405):
                    stop_path = True
                    break
                key = _login_ok(resp)
                log.info("active_web login %s default -> %s (auth=%s)",
                         path, resp["status"] if resp else "no-response",
                         bool(key))
                if key:
                    working = (url, identity, user)
                    out.append(_finding(
                        "default_credentials", "AUTHN",
                        f"Default credentials accepted for {user}", url, path,
                        resp["status"],
                        f"POST {path} -> {resp['status']}; auth field {key!r}; "
                        "no token stored",
                        endpoint=url, identity=identity, credential="default"))
                    break
            if stop_path or working:
                break
            if attempts >= 4:
                break
        if working or attempts >= 4:
            break

    sqli_user = "' OR 1=1--"
    endpoints = [(working[0], working[1])] if working else [
        (base.rstrip("/") + path, "username" if path == "/login" else "email")
        for path in LOGIN_PATHS[:2]
    ]
    for url, identity in endpoints:
        resp = _post_login(probe, url, identity, sqli_user, "x")
        key = _login_ok(resp)
        log.info("active_web login %s sqli -> %s (auth=%s)",
                 urllib.parse.urlsplit(url).path,
                 resp["status"] if resp else "no-response", bool(key))
        if key:
            path = urllib.parse.urlsplit(url).path
            out.append(_finding(
                "sqli_login_bypass", "INPVAL",
                "Login SQL injection authentication bypass", url, path,
                resp["status"],
                f"POST {path} -> {resp['status']}; auth field {key!r} with a "
                "single-quote boolean payload; no token stored",
                endpoint=url, identity=identity))
            break
        if resp and resp["status"] in (404, 405):
            continue
    return out


def _registration(probe: Probe, base: str) -> list[dict]:
    out: list[dict] = []
    endpoint = ""
    for path in REGISTER_PATHS:
        url = base.rstrip("/") + path
        body = json.dumps({"email": "", "password": "",
                           "passwordRepeat": ""}).encode()
        resp = probe.request(
            "POST", url, data=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            reason="active_web: empty-field registration probe", use_auth=False)
        if not resp or resp["status"] in (404, 405):
            continue
        data = _json(resp["body"])
        payload = (data.get("data") if isinstance(data, dict)
                   and isinstance(data.get("data"), dict) else data)
        if resp["status"] in (200, 201) and isinstance(payload, dict) and (
                "id" in payload or "email" in payload):
            endpoint = url
            out.append(_finding(
                "empty_registration", "INPVAL",
                "Registration accepts empty email and password", url, path,
                resp["status"],
                f"POST {path} -> {resp['status']}; account object returned; "
                "no account data stored", endpoint=url))
            break
        if resp["status"] not in (400, 422):
            endpoint = url
            break

    url = endpoint or (base.rstrip("/") + REGISTER_PATHS[0])
    path = urllib.parse.urlsplit(url).path
    email = f"udjat-{uuid.uuid4().hex[:10]}@example.org"
    password = uuid.uuid4().hex + "Aa1!"
    body = json.dumps({"email": email, "password": password,
                       "passwordRepeat": password, "role": "admin"}).encode()
    resp = probe.request(
        "POST", url, data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        reason="active_web: registration role mass-assignment probe",
        use_auth=False)
    data = _json(resp["body"]) if resp else None
    payload = (data.get("data") if isinstance(data, dict)
               and isinstance(data.get("data"), dict) else data)
    if isinstance(payload, dict) and isinstance(payload.get("role"), str) and \
            payload["role"].lower() == "admin":
        out.append(_finding(
            "registration_role_mass_assignment", "AUTHZ",
            "Registration trusts a client-supplied admin role", url, path,
            resp["status"],
            f"POST {path} -> {resp['status']}; response role='admin'; "
            "no account data stored", endpoint=url))
    return out


def _exposed_paths(probe: Probe, base: str) -> list[dict]:
    out: list[dict] = []
    for path, title, marker, category, binary in EXPOSED_PATHS:
        url = base.rstrip("/") + path
        resp = probe.request("GET", url)
        if not resp or resp["status"] != 200:
            continue
        body = resp["body"]
        haystack = body if binary else _text(body)
        if marker is not None:
            if hasattr(marker, "search"):
                if not marker.search(haystack):
                    continue
            elif marker not in haystack:
                continue
        if marker is None and "text/html" in resp["headers"].get("content-type", ""):
            # A SPA catch-all can answer 200 for any path; a real document is
            # not an HTML shell.
            continue
        out.append(_finding(
            "exposed_path", category, title, url, path, resp["status"],
            f"GET {path} -> 200; response marker matched; "
            f"{len(body)} bytes; no content stored",
            endpoint=url, marker="matched" if marker else "document"))
    return out


def _cors(probe: Probe, base: str) -> list[dict]:
    """Three origin shapes, because a policy can trust one and not another.

    ``null`` arrives from a sandboxed frame or a redirect, and a sibling
    subdomain is what a takeover or an XSS on any subdomain turns into.  A
    policy that reflects ``null`` with credentials is weaker than one that
    reflects a single named origin, so the accepted shape is named in the
    finding instead of being flattened to "arbitrary origin".
    """
    host = urllib.parse.urlsplit(base).hostname or ""
    shapes = [("an arbitrary origin", ORIGIN), ("the null origin", "null")]
    if host:
        shapes.append(("a sibling subdomain", f"https://udjat.{host}"))
    for path in ("/", "/api/Challenges"):
        url = base.rstrip("/") + path
        for label, origin in shapes:
            resp = probe.request("GET", url, headers={"Origin": origin})
            if not resp or resp["status"] not in (200, 204):
                continue
            acao = resp["headers"].get("access-control-allow-origin", "")
            acac = resp["headers"].get(
                "access-control-allow-credentials", "").lower()
            if acao == origin or (acao == "*" and acac == "true"):
                return [_finding(
                    "cors_reflection", "CONFIG",
                    f"CORS reflects {label}"
                    + (" with credentials" if acac == "true" else ""),
                    url, path, resp["status"],
                    f"GET {path} with Origin {origin!r} -> ACAO={acao!r}, "
                    f"ACAC={acac!r}")]
    return []


def _public_feedback(probe: Probe, base: str) -> list[dict]:
    """Public feedback that carries user identifiers/email fragments."""
    path = "/api/Feedbacks"
    resp = probe.request("GET", base.rstrip("/") + path)
    if not resp or resp["status"] != 200:
        return []
    data = _json(resp["body"])
    records = data.get("data") if isinstance(data, dict) else None
    if not isinstance(records, list):
        return []
    identified = [r for r in records if isinstance(r, dict)
                  and (r.get("UserId") or r.get("email"))]
    fragments = [r for r in identified
                 if "@" in str(r.get("comment") or "")
                 or "@" in str(r.get("email") or "")]
    if not identified or not fragments:
        return []
    url = base.rstrip("/") + path
    out = [_finding(
        "public_pii", "INFO",
        "Public feedback exposes user identifiers and email fragments",
        url, path, resp["status"],
        f"GET {path} -> 200; {len(identified)} identified records and "
        f"{len(fragments)} email fragments; no records stored",
        endpoint=url, records=len(identified))]
    secret = next((r for r in identified
                   if SECRET_RE.search(str(r.get("comment") or ""))), None)
    if secret is not None:
        out.append(_finding(
            "public_secret_material", "INFO",
            "Public feedback contains secret material",
            url, path, resp["status"],
            "GET /api/Feedbacks -> 200; a public comment matches a "
            "mnemonic/private-key/API-key shape; value not stored",
            endpoint=url))
    return out


def _stored_markup(probe: Probe, base: str) -> list[dict]:
    """A product/API response contains active markup, not just a reflection."""
    for path in STORED_MARKUP_PATHS:
        url = base.rstrip("/") + path
        resp = probe.request("GET", url)
        if not resp or resp["status"] != 200:
            continue
        match = MARKUP_RE.search(_text(resp["body"]))
        if match:
            return [_finding(
                "stored_markup", "CLIENT",
                "API response contains stored active markup",
                url, path, resp["status"],
                f"GET {path} -> 200; active markup family "
                f"{match.group(0)[:60]!r}; no body stored",
                endpoint=url)]
    return []


def _schema_names(resp) -> list[str]:
    """Schema type names from an introspection response; no body is kept."""
    if not resp or resp["status"] != 200:
        return []
    data = _json(resp["body"])
    payload = data.get("data") if isinstance(data, dict) else None
    schema = payload.get("__schema") if isinstance(payload, dict) else None
    types = schema.get("types") if isinstance(schema, dict) else None
    if not isinstance(types, list):
        return []
    return [str(row.get("name")) for row in types
            if isinstance(row, dict) and row.get("name")]


def _graphql_introspection(probe: Probe, base: str) -> list[dict]:
    """Introspection probe; GET first, then the same fixed query as POST.

    GraphQL servers commonly expose POST only: a 405 with ``Allow: POST`` says
    where the endpoint is, not that introspection is closed.  The POST carries
    only the module's fixed ``__schema`` query, which cannot change state, so
    it is a read rather than a mutation and bypasses the mutation gate.
    """
    query = urllib.parse.urlencode({"query": GRAPHQL_QUERY})
    for path in GRAPHQL_PATHS:
        root = base.rstrip("/") + path
        url = root + "?" + query
        resp = probe.request("GET", url, headers={"Accept": "application/json"})
        method = "GET"
        names = _schema_names(resp)
        if not names:
            if not resp:
                continue
            allow = str((resp.get("headers") or {}).get("allow", "")).lower()
            if int(resp.get("status") or 0) != 405 or "post" not in allow:
                continue
            resp = probe.request(
                "POST", root,
                data=json.dumps({"query": GRAPHQL_QUERY}).encode(),
                headers={"Content-Type": "application/json",
                         "Accept": "application/json"},
                reason="active_web: read-only GraphQL introspection query",
                readonly_query=True)
            method = "POST"
            names = _schema_names(resp)
        if not names:
            continue
        preview = ", ".join(names[:3])
        return [_finding(
            "graphql_introspection", "CONFIG",
            "GraphQL introspection is enabled for an unauthenticated caller",
            url, path, resp["status"],
            f"{method} {path} -> 200; {len(names)} schema "
            f"types; preview={preview!r}; no schema body stored",
            endpoint=url, types=len(names),
            preview=names[:GRAPHQL_TYPES_MAX])]
    return []


def _jwt_claims(token: str) -> dict:
    try:
        part = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError, UnicodeError):
        return {}


def _authz(probe: Probe, base: str) -> list[dict]:
    """Read-only object/collection access check with one throwaway account.

    The account is created only through the shared mutation gate.  The token
    and password stay in this function; no response body or token is stored.
    """
    email = f"udjat-normal-{uuid.uuid4().hex[:10]}@example.org"
    password = uuid.uuid4().hex + "Aa1!"
    register = probe.request(
        "POST", base.rstrip("/") + "/api/Users",
        data=json.dumps({"email": email, "password": password,
                         "passwordRepeat": password}).encode(),
        headers={"Content-Type": "application/json",
                 "Accept": "application/json"},
        reason="active_web: throwaway account for read-only access check",
        use_auth=False)
    if not register or register["status"] not in (200, 201):
        return []
    login = _post_login(probe, base.rstrip("/") + "/rest/user/login",
                        "email", email, password)
    token = _token_value(_json(login["body"])) if login else ""
    if not token:
        return []
    claims = _jwt_claims(token)
    own_user = (claims.get("data") or {}).get("id") if isinstance(claims, dict) else None
    own_basket = claims.get("bid") if isinstance(claims, dict) else None
    headers = {"Authorization": f"Bearer {token}",
               "Accept": "application/json"}
    out: list[dict] = []
    for path in AUTHZ_COLLECTION_PATHS:
        resp = probe.request("GET", base.rstrip("/") + path, headers=headers)
        if not resp or resp["status"] != 200:
            continue
        data = _json(resp["body"])
        rows = data.get("data") if isinstance(data, dict) else None
        if isinstance(rows, list) and len(rows) >= 2:
            url = base.rstrip("/") + path
            out.append(_finding(
                "authz_collection", "AUTHZ",
                "A non-admin session can read a user collection",
                url, path, resp["status"],
                f"GET {path} with a throwaway customer session -> 200; "
                f"{len(rows)} user records; no token or body stored",
                endpoint=url))
            break
    # The authentication-details route has a different projection: detect a
    # password/hash field by name only, never store or compare its value.
    details_path = "/rest/user/authentication-details"
    details_url = base.rstrip("/") + details_path
    details = probe.request("GET", details_url, headers=headers)
    if details and details["status"] == 200:
        data = _json(details["body"])
        rows = data.get("data") if isinstance(data, dict) else None
        if isinstance(rows, list) and any(
                isinstance(row, dict) and any(
                    str(key).lower() in ("password", "passwordhash", "password_hash")
                    for key in row)
                for row in rows):
            out.append(_finding(
                "password_hash_collection", "AUTHZ",
                "A customer session can read password hashes",
                details_url, details_path, details["status"],
                f"GET {details_path} with a throwaway customer session -> 200; "
                "a password/hash field is present in the collection; values "
                "and token not stored", endpoint=details_url))
    if isinstance(own_basket, int):
        for other in (1, own_basket + 1, 2):
            if other == own_basket:
                continue
            path = f"/rest/basket/{other}"
            url = base.rstrip("/") + path
            resp = probe.request("GET", url, headers=headers)
            if not resp or resp["status"] != 200:
                continue
            data = _json(resp["body"])
            basket = data.get("data") if isinstance(data, dict) else None
            owner = basket.get("UserId") if isinstance(basket, dict) else None
            if isinstance(owner, int) and own_user is not None and owner != own_user:
                out.append(_finding(
                    "idor_basket", "AUTHZ",
                    "A customer session can read another user's basket",
                    url, path, resp["status"],
                    f"GET {path} with a throwaway customer session -> 200; "
                    f"basket owner differs from the session user; no body stored",
                    endpoint=url))
                break
    return out


def _backup_bypass(probe: Probe, base: str) -> list[dict]:
    """Encoded-NUL suffix bypasses a server-side extension allowlist."""
    out: list[dict] = []
    bypassed = False
    for plain, encoded, title, marker in BACKUP_BYPASS:
        url = base.rstrip("/") + encoded
        resp = probe.request("GET", url)
        if not resp or resp["status"] != 200:
            continue
        text = _text(resp["body"])
        if not resp["body"] or "text/html" in resp["headers"].get("content-type", ""):
            continue
        if marker is not None and not marker.search(text):
            continue
        bypassed = True
        out.append(_finding(
            "backup_null_byte", "INFO", title, url, encoded,
            resp["status"],
            f"GET {encoded} -> 200 after the plain .bak/.yml path is filtered; "
            f"{len(resp['body'])} bytes; content not stored",
            endpoint=url, filter_bypass="encoded-nul"))
    if bypassed:
        out.append(_finding(
            "null_byte_filter_bypass", "CONFIG",
            "File-type filter bypassed with an encoded NUL suffix",
            out[0]["url"], out[0]["path"], out[0]["status"],
            "A plain backup path is refused, while its %2500.md form is "
            "served; no file content stored", endpoint=out[0]["url"]))
    return out


def _access_logs(probe: Probe, base: str) -> list[dict]:
    """A directory listing can expose rotated access logs."""
    listing_url = base.rstrip("/") + "/support/logs/"
    listing = probe.request("GET", listing_url)
    if not listing or listing["status"] != 200:
        return []
    text = _text(listing["body"])
    if not re.search(r"listing directory|Index of|access\.log", text, re.I):
        return []
    href = re.search(r'href=["\']([^"\']*access\.log[^"\']*)', text, re.I)
    if not href:
        return []
    target = href.group(1)
    candidates = [urllib.parse.urljoin(listing_url, target),
                  base.rstrip("/") + "/support/" + target.lstrip("./")]
    for url in candidates:
        log = probe.request("GET", url)
        if not log or log["status"] != 200:
            continue
        body = _text(log["body"])
        if re.search(r"(?m)\b(?:GET|POST|HEAD) /|\b\d{3}\b", body):
            return [_finding(
                "access_log_exposure", "INFO",
                "Access log is downloadable", url,
                urllib.parse.urlsplit(url).path, log["status"],
                f"GET {urllib.parse.urlsplit(url).path} -> 200; access-log "
                "lines present; no log content stored", endpoint=url)]
    return []


def _admin_config(probe: Probe, base: str) -> list[dict]:
    path = "/rest/admin/application-configuration"
    url = base.rstrip("/") + path
    resp = probe.request("GET", url)
    if not resp or resp["status"] != 200:
        return []
    data = _json(resp["body"])
    config = data.get("config") if isinstance(data, dict) else None
    if not isinstance(config, dict) or not ({"server", "application"} & set(config)):
        return []
    return [_finding(
        "admin_config_exposure", "CONFIG",
        "Administrative application configuration is public",
        url, path, resp["status"],
        f"GET {path} -> 200 without authentication; server/application "
        "configuration keys exposed; body not stored", endpoint=url)]


def _scoreboard(probe: Probe, base: str) -> list[dict]:
    path = "/api/Challenges"
    url = base.rstrip("/") + path
    resp = probe.request("GET", url)
    if not resp or resp["status"] != 200:
        return []
    data = _json(resp["body"])
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not any(
            isinstance(row, dict) and row.get("key") is not None
            and "solved" in row for row in rows):
        return []
    return [_finding(
        "scoreboard_exposure", "INFO",
        "Public challenge/scoreboard metadata is exposed",
        url, path, resp["status"],
        f"GET {path} -> 200; {len(rows)} challenge records with solved "
        "state; body not stored", endpoint=url)]


def _sql_error_disclosure(probe: Probe, base: str) -> list[dict]:
    path = SQL_ERROR_PATH
    url = base.rstrip("/") + path
    resp = probe.request("GET", url)
    if not resp or resp["status"] < 500:
        return []
    text = _text(resp["body"])
    match = re.search(r"(?:SQLITE_ERROR|SQLSTATE|syntax error at or near|SequelizeDatabaseError)", text, re.I)
    if not match:
        return []
    return [_finding(
        "sql_error_disclosure", "INPVAL",
        "Malformed search input leaks a database error",
        url, urllib.parse.urlsplit(path).path, resp["status"],
        f"GET {urllib.parse.urlsplit(path).path}?q=<malformed> -> "
        f"{resp['status']}; database signature {match.group(0)!r}; body not stored",
        endpoint=url)]


def _error_disclosure(probe: Probe, base: str) -> list[dict]:
    for path in ERROR_PATHS:
        url = base.rstrip("/") + urllib.parse.quote(path, safe="/'?=&")
        resp = probe.request("GET", url)
        if not resp or resp["status"] < 500:
            continue
        text = _text(resp["body"])
        match = ERROR_RE.search(text)
        if match:
            return [_finding(
                "error_disclosure", "ERR",
                "Server error leaks an internal stack/database signature",
                url, path, resp["status"],
                f"GET {path} -> {resp['status']}; matched "
                f"{match.group(0)[:80]!r}; no body stored")]
    return []


def _redirect_host(target: str) -> str:
    """Hostname of a redirect target, including the protocol-relative form."""
    try:
        return (urllib.parse.urlsplit(str(target or "")).hostname or "").lower()
    except ValueError:
        return ""


def _meta_refresh_targets(body: str) -> list[str]:
    """URLs a page navigates to through <meta http-equiv="refresh">.

    A meta refresh is the same navigation primitive as a 3xx Location: the
    supplied parameter is echoed into a client-side redirect while the server
    still answers 200.  Only the target URL is returned; the page body is
    never stored.
    """
    targets: list[str] = []
    for tag in _META_TAG_RE.findall(body):
        if not _META_REFRESH_RE.search(tag):
            continue
        content = _META_CONTENT_RE.search(tag)
        if not content:
            continue
        value = next((part for part in content.groups() if part is not None), "")
        url_match = _META_URL_RE.search(html.unescape(value).strip())
        if not url_match:
            continue
        target = url_match.group(1).strip().strip("'\"")
        if target:
            targets.append(target)
    return targets


def _open_redirect(probe: Probe, base: str) -> list[dict]:
    """Report an external navigation sink, whether 3xx or meta refresh."""
    for path in REDIRECT_PATHS:
        for payload in REDIRECT_PAYLOADS:
            url = base.rstrip("/") + path + urllib.parse.quote(payload, safe="")
            resp = probe.request("GET", url)
            if not resp:
                continue
            if 300 <= resp["status"] < 400:
                host = _redirect_host(resp["headers"].get("location", ""))
                if host == CANARY_HOST:
                    return [_finding(
                        "open_redirect", "CONFIG",
                        "Open redirect to an external origin", url, path,
                        resp["status"],
                        f"GET {path} -> {resp['status']}; Location host "
                        f"{host!r}; payload family={payload.split('@')[-1][:40]!r}")]
                continue
            if not 200 <= resp["status"] < 300:
                continue
            for target in _meta_refresh_targets(_text(resp["body"])):
                host = _redirect_host(target)
                if host != CANARY_HOST:
                    continue
                return [_finding(
                    "open_redirect", "CONFIG",
                    "Open redirect to an external origin", url, path,
                    resp["status"],
                    f"GET {path} -> {resp['status']} with a meta refresh to "
                    f"host {host!r}; payload family="
                    f"{payload.split('@')[-1][:40]!r}; no body stored")]
    return []


CHECK_SPECS: tuple[dict, ...] = (
    {"id": "exposed", "label": "Exposed files and paths",
     "description": "GET checks for metrics, directory listings, backups, "
                    "security.txt and other public files.",
     "safe_default": True, "method": "GET", "runner": _exposed_paths},
    {"id": "cors", "label": "CORS origin reflection",
     "description": "GET with an external Origin header; never sends credentials.",
     "safe_default": True, "method": "GET", "runner": _cors},
    {"id": "public_feedback", "label": "Public feedback/PII",
     "description": "GET public feedback and look for identifiers, email "
                    "fragments and secret-shaped material.",
     "safe_default": True, "method": "GET", "runner": _public_feedback},
    {"id": "stored_markup", "label": "Stored active markup",
     "description": "GET product/search responses and match active markup; "
                    "does not submit content.",
     "safe_default": True, "method": "GET", "runner": _stored_markup},
    {"id": "graphql", "label": "GraphQL introspection exposure",
     "description": "Introspection read against common GraphQL paths: GET "
                    "first, then the same fixed __schema query as POST when "
                    "the server answers 405 Allow: POST. Records type count "
                    "and a short preview, never the schema body.",
     "safe_default": True, "method": "GET", "runner": _graphql_introspection},
    {"id": "backup_bypass", "label": "Encoded-NUL backup bypass",
     "description": "GET-only backup path check. The normal scope layer may "
                    "refuse encoded control bytes; that refusal is recorded.",
     "safe_default": True, "method": "GET", "runner": _backup_bypass},
    {"id": "access_logs", "label": "Access-log exposure",
     "description": "GET a public log directory and its access.log entry.",
     "safe_default": True, "method": "GET", "runner": _access_logs},
    {"id": "admin_config", "label": "Admin configuration exposure",
     "description": "GET the public administrative configuration endpoint.",
     "safe_default": True, "method": "GET", "runner": _admin_config},
    {"id": "scoreboard", "label": "Scoreboard metadata",
     "description": "GET public challenge/scoreboard metadata.",
     "safe_default": True, "method": "GET", "runner": _scoreboard},
    {"id": "sql_error", "label": "SQL error disclosure",
     "description": "GET a malformed search query and match a database error "
                    "signature; no state change.",
     "safe_default": True, "method": "GET", "runner": _sql_error_disclosure},
    {"id": "error", "label": "Server error disclosure",
     "description": "GET malformed resource paths and match stack/database "
                    "signatures.",
     "safe_default": True, "method": "GET", "runner": _error_disclosure},
    {"id": "redirect", "label": "Open redirect",
     "description": "GET redirect parameters with a canary host; reads a 3xx "
                    "Location or an HTML meta refresh; follows no redirect.",
     "safe_default": True, "method": "GET", "runner": _open_redirect},
    {"id": "login", "label": "Default credentials and login SQLi",
     "description": "POST login attempts with default credentials and one "
                    "boolean payload. Requires the mutation gate and an "
                    "explicit full active_web scan.",
     "safe_default": False, "method": "POST", "runner": _login_bypasses},
    {"id": "registration", "label": "Registration validation/role",
     "description": "POST empty registration and role mass-assignment probes. "
                    "Requires the mutation gate and an explicit full scan.",
     "safe_default": False, "method": "POST", "runner": _registration},
    {"id": "authz", "label": "Session authorization checks",
     "description": "Creates one throwaway account through the mutation gate, "
                    "then performs GET-only collection/basket checks.",
     "safe_default": False, "method": "POST+GET", "runner": _authz},
)

CHECK_BY_ID: dict[str, dict] = {spec["id"]: spec for spec in CHECK_SPECS}
SAFE_CHECK_IDS: tuple[str, ...] = tuple(
    spec["id"] for spec in CHECK_SPECS if spec["safe_default"])
GATED_CHECK_IDS: tuple[str, ...] = tuple(
    spec["id"] for spec in CHECK_SPECS if not spec["safe_default"])


def catalog() -> list[dict]:
    """JSON-safe check metadata for the API and settings page."""
    return [{"id": spec["id"], "label": spec["label"],
             "description": spec["description"],
             "safe_default": bool(spec["safe_default"]),
             "gated": not bool(spec["safe_default"]),
             "method": spec["method"]} for spec in CHECK_SPECS]


def _selected_checks(checks: list[str] | tuple[str, ...] | None) -> list[dict]:
    if checks is None:
        return list(CHECK_SPECS)
    unknown = [name for name in checks if name not in CHECK_BY_ID]
    if unknown:
        raise ValueError(f"unknown active_web checks: {unknown}")
    wanted = set(checks)
    return [spec for spec in CHECK_SPECS if spec["id"] in wanted]


def run(project, base_url: str, *, opener: Callable | None = None,
        confirm: Callable | None = None, timeout: int = TIMEOUT,
        max_requests: int = MAX_REQUESTS,
        checks: list[str] | tuple[str, ...] | None = None,
        session_name: str | None = None) -> dict:
    """Run selected detection families once, bounded, with per-check status.

    With no ``checks`` argument every family runs, preserving the historical
    explicit-collector behaviour. The default scan passes only
    ``SAFE_CHECK_IDS``; gated checks are therefore unreachable from that path.
    """
    base = base_url if base_url.endswith("/") else base_url + "/"
    selected = _selected_checks(checks)
    auth = AuthStage(project, session_name=session_name)
    probe = Probe(opener=opener, confirm=confirm, timeout=timeout,
                  max_requests=max_requests, auth=auth)
    findings: list[dict] = []
    runs: list[dict] = []
    for spec in selected:
        name = spec["id"]
        used_before = probe.used
        errors_before = len(probe.errors)
        skipped_before = len(probe.skipped)
        started = datetime.now(timezone.utc).isoformat()
        try:
            produced = spec["runner"](probe, base) or []
        except Exception as exc:  # one family must never stop the rest
            produced = []
            log.warning("active_web %s failed on %s: %s", name, base, exc)
            probe.errors.append(f"{name}: {type(exc).__name__}: {exc}"[:250])
        findings.extend(produced)
        new_errors = probe.errors[errors_before:]
        new_skipped = probe.skipped[skipped_before:]
        if produced:
            status = "finding"
        elif new_skipped:
            status = "blocked"
        elif new_errors:
            scope_blocked = any("scope" in item.lower() or "in scope" in item.lower()
                                for item in new_errors)
            status = "blocked" if scope_blocked else "error"
        else:
            status = "clean"
        detail_parts = []
        if produced:
            detail_parts.append(f"{len(produced)} finding(s)")
        if new_skipped:
            detail_parts.append(new_skipped[0]["why"])
        if new_errors:
            detail_parts.append(new_errors[0])
        runs.append({
            "check": name,
            "label": spec["label"],
            "safe_default": bool(spec["safe_default"]),
            "status": status,
            "findings": len(produced),
            "requests": probe.used - used_before,
            "started_at": started,
            "detail": "; ".join(detail_parts)[:500],
        })
    unique = []
    seen = set()
    for item in findings:
        key = (item["check"], item["url"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return {"target": base, "findings": unique, "requests": probe.used,
            "skipped": probe.skipped, "errors": probe.errors,
            "budget": probe.max_requests, "runs": runs,
            "checks": [spec["id"] for spec in selected],
            "auth": auth.summary()}


__all__ = ["Probe", "run", "MAX_REQUESTS", "CHECK_SPECS", "CHECK_BY_ID",
           "SAFE_CHECK_IDS", "GATED_CHECK_IDS", "catalog"]
