"""Dual-mode observation: every discovered route is seen TWICE.

Operator rule (2026-10-24): a crawler that only ever sees the anonymous view
misses the pages that matter most on an authenticated target — the dashboard,
``/api/me``, the admin console behind a login wall. A route reachable only
after sign-in is invisible to an anonymous crawl, and a route the session can
see is exactly where "this page is mine" findings live. So any discovery stage
(crawler, content discovery / dirsearch-style probing, wayback, JS analysis)
must observe each route in BOTH modes:

    anonymous  — no cookies at all;
    authenticated — the operator's saved session for that host.

Rules this module enforces:

- Authenticated mode needs a bound operator session. It is never invented,
  guessed or replayed; without one, the route is recorded as *uncompared* and
  the missing mode is reported as a coverage limitation — never as "no
  difference".
- Cookies are attached only through ``sessions.jar_for`` (host-bound,
  ``https_only``-aware). A session for host A never travels to host B, and
  never over cleartext when the session forbids it.
- Redirects are NOT followed: the first-hop status and ``Location`` are the
  evidence (a 302 to ``/login`` is a login gate, not a detour).
- Response headers are stored with sensitive values redacted (cookies,
  authorization, API keys, CSRF tokens). The comparison is data the operator
  reads, so it must be safe to read.

Classification is deterministic and deliberately conservative:

    same          both modes returned the same final path and title
    auth-gated    anonymous was denied (401/403) or bounced to a login page,
                  authenticated returned a page — a login wall
    auth-diff     both returned a page but the final path or title differs —
                  candidate per-user content, needs review
    auth-blocked  anonymous sees the page, the session does not (expired or
                  role-limited session — never silently "fixed")
    anon-only     anonymous sees the page and authenticated also gets it but
                  with a non-2xx status, or anonymous got a non-login 3xx
    uncompared    no session bound: only the anonymous mode was observed
    unreachable   the anonymous observation failed at transport level

Everything here is evidence, never a verdict: a login wall is a *fact about
reachability*, not proof of an authorization flaw.
"""

from __future__ import annotations

import html
import http.client
import json
import logging
import re
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

from app import capture_hints, db, inputs, scope, sessions

log = logging.getLogger(__name__)

# Routes that END the operator's session when fetched. A crawl that follows a
# logout link destroys the very session it is supposed to observe, and every
# later page silently becomes the anonymous login screen (this happened on the
# first PracticeA run: /logout.php was discovered, fetched authenticated, and the
# rest of the crawl lost its session). Such routes are never requested with a
# session; the anonymous observation is still recorded.
DESTRUCTIVE_PATH_RE = re.compile(
    r"(?:^|/)(?:logout|log-out|signout|sign-out|logoff|log-off)"
    r"(?:\.php)?(?:/|$)|/session/(?:destroy|logout)", re.I)


def is_destructive(url: str) -> bool:
    return bool(DESTRUCTIVE_PATH_RE.search(urllib.parse.urlsplit(url).path or "/"))


MAX_PATHS_PER_HOST = 120
# 40 silently compared only the first 40 discovered routes; PracticeB's crawl
# produced 63. Keep a bound, but align it with the crawler's seed budget so a
# route discovered by the crawler is not invisible to the auth-vs-anon view.
MAX_BODY = 200_000
TIMEOUT = 10
USER_AGENT = "Udjat crawl-modes"
# A login target is usually a SCRIPT, not a clean segment: PracticeA redirects to
# `../../login.php`, and a PHP/ASP/.NET app uses `login.php`, `login.aspx`,
# `login.do`. Requiring `/` or end-of-path after the word missed every one of
# those (the PracticeA run labelled 20 login-walled routes "auth-diff"). A dot is a
# delimiter, like a slash; a hyphen is not, so `/login-help` stays unmatched.
LOGIN_HINT = re.compile(
    r"(?:^|/)(?:login|signin|sign-in|sign_in|auth|authenticate|session/new|sso)"
    r"(?:[./?#]|$)",
    re.I)
SENSITIVE_HEADER = re.compile(
    r"cookie|authorization|token|api[-_]?key|secret|csrf|session|set-cookie", re.I)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
# `content-disposition` is whitelisted on purpose: it names a download
# ("attachment; filename=users.csv") and carries no credential, while it is the
# only first-hand evidence that a route serves a FILE rather than a page.
# SENSITIVE_HEADER still applies first, so a token in the filename is redacted.
SAFE_HEADERS = re.compile(
    r"^(?:server|content-type|content-length|location|allow|content-disposition|"
    r"x-[a-z0-9-]+|"
    r"www-authenticate|docker-distribution-api-version|cache-control|"
    r"strict-transport-security|"
    r"access-control-(?:allow-(?:origin|credentials|methods|headers)|expose-headers)|"
    r"permissions-policy|referrer-policy|x-frame-options|content-security-policy|"
    r"vary)$",
    re.I)
# A cookie NAME is not a credential (PHPSESSID, JSESSIONID), but an app may
# stuff a secret in the name, so anything that looks like one is dropped whole.
COOKIE_SECRET_NAME = re.compile(r"token|secret|jwt|csrf|key|nonce", re.I)
COOKIE_NAME_SAFE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


def _header_items(headers) -> list[tuple[str, str]]:
    """Every (name, value) pair INCLUDING repeats, as sent.

    `dict(response.headers.items())` keeps only the last copy of a repeated
    header, so a response carrying two `Vary` or two `Access-Control-Allow-*`
    lines loses all but one before the matcher can see them. `HTTPMessage`
    (urllib) and `httpx.Headers` both yield repeats from `.items()`, so the
    list is built from that and the collapsed dict is derived from the list
    afterwards — never the other way round.
    """
    items = getattr(headers, "items", None)
    if not callable(items):
        return []
    try:
        return [(str(k), str(v)) for k, v in items()]
    except (OSError, ValueError):
        return []


def _set_cookie_values(headers) -> list[str]:
    """Every Set-Cookie value from a response header object.

    `get_all` is the only way to see repeated headers, but the header object is
    duck-typed in tests and in some adapters, so a plain `items()` scan is the
    fallback. A dict keeps only the last duplicate, which is why the fallback
    is second best and not first.
    """
    getter = getattr(headers, "get_all", None)
    if callable(getter):
        try:
            return [str(v) for v in (getter("Set-Cookie") or ())]
        except (OSError, ValueError):
            pass
    return [str(v) for k, v in headers.items()
            if str(k).lower() == "set-cookie"]


def cookie_facts(set_cookie_headers) -> list[dict]:
    """Name + security attributes of each Set-Cookie. VALUES ARE NEVER READ.

    WHY THIS EXISTS: the session cookie is the only first-hand evidence of two
    classes the tool could not see at all — a weak session identifier
    (`weak-session-id-probe`) and CSRF exposure (`SameSite` is the defence that
    makes a token-less form safe). `SENSITIVE_HEADER` redacts the whole header,
    so the value never reaches the record; what is kept is the name, whether
    the cookie is `Secure`/`HttpOnly`, and its `SameSite` policy.

    The name is dropped to `[redacted]` when it looks like a secret, and any
    name outside a conservative charset is dropped entirely: a cookie whose
    name cannot be printed safely is not worth the risk of printing it.
    """
    out: list[dict] = []
    for raw in set_cookie_headers or ():
        parts = [p.strip() for p in str(raw).split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        if not name or not COOKIE_NAME_SAFE.match(name):
            continue
        attrs: dict[str, str] = {}
        for part in parts[1:]:
            key, _, value = part.partition("=")
            attrs[key.strip().lower()] = value.strip()
        out.append({
            "name": ("[redacted]" if COOKIE_SECRET_NAME.search(name)
                     else name),
            "samesite": (attrs.get("samesite") or "").lower()[:10],
            "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
        })
    return out


class _FieldlessPostForms(HTMLParser):
    """POST forms whose only control is a submit button.

    `inputs.parse_forms` keeps a form only when it has at least one NAMED
    field, because a form with no fields cannot be filled in. That is right
    for its own purpose, but it makes a whole class of server action
    invisible: a form that submits *nothing* is a route that performs an
    action taking no input — "generate", "rotate", "refresh", "revoke",
    "logout". Those actions are where an identifier gets reissued, which is
    exactly what a weak-session-id check needs to find.

    Measured 2026-10-27 on PracticeA's weak_id module: the page is
    `<form method="post"><input type="submit" value="Generate" /></form>`,
    which parsed to ZERO forms, so the generator route looked inert and the
    only cookie the pipeline ever saw was the ordinary `PHPSESSID` set by the
    login page — a cookie that says nothing about identifier strength.
    """

    MAX_FORMS = 10

    def __init__(self, url: str):
        super().__init__()
        self.url = url
        self.forms: list[dict] = []
        self._current: dict | None = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            if self._current is not None:  # unclosed form: keep the outer one
                self._close()
            self._current = {
                "method": (attrs.get("method") or "get").strip().lower(),
                "action": (attrs.get("action") or "").strip(),
                "named": 0,
                "submit": 0,
            }
            return
        if self._current is None:
            return
        if tag in ("input", "textarea", "select", "button"):
            kind = (attrs.get("type")
                    or ("submit" if tag == "button" else "text")).lower()
            if attrs.get("name"):
                self._current["named"] += 1
            if kind == "submit":
                self._current["submit"] += 1

    def handle_endtag(self, tag):
        if tag == "form" and self._current is not None:
            self._close()

    def _close(self):
        form, self._current = self._current, None
        if form is None or len(self.forms) >= self.MAX_FORMS:
            return
        # A submit control is required: without one the form cannot be sent by
        # a user, so it is markup rather than an action.
        if form["method"] != "post" or form["named"] or not form["submit"]:
            return
        target = urllib.parse.urljoin(self.url, form["action"] or self.url)
        self.forms.append({"action_path": urllib.parse.urlsplit(target).path
                           or "/", "method": "post"})


def post_actions(body: bytes, url: str) -> list[dict]:
    """POST forms that submit no data — the generate/rotate/revoke shape."""
    parser = _FieldlessPostForms(url)
    try:
        parser.feed((body or b"").decode("utf-8", "replace")[:200_000])
        parser.close()
    except (ValueError, AssertionError):  # malformed markup is not an error
        return []
    return parser.forms


# A same-origin endpoint named at an AJAX call site. Only explicit call
# sites are read — harvesting every string literal in a bundle produces
# hundreds of fragments that are not routes.
_AJAX_REF_RE = re.compile(
    r"""\.open\(\s*['"][A-Za-z]+['"]\s*,\s*['"]([^'"\s]{1,200})['"]"""
    r"""|fetch\(\s*['"]([^'"\s]{1,200})['"]"""
    r"""|url\s*:\s*['"]([^'"\s]{1,200})['"]""", re.I)
_ENDPOINT_EXT_RE = re.compile(
    r"\.(?:php\d?|p?html?|aspx?|jspx?|cgi|do|action|json|ashx)$", re.I)


def script_refs(body: bytes, url: str, limit: int = 10) -> list[str]:
    """Absolute same-origin paths a script calls, resolved against its own URL.

    WHY THIS EXISTS: `get_user_data.php` on PracticeA's authorisation-bypass module
    is named only as `xhr.open('GET', 'get_user_data.php')` inside
    `authbypass.js`. Nothing else on the site links to it, so the crawl never
    reached it — and that endpoint is the whole finding: it returns every
    user's record to a non-admin session. A page is not where a missing
    authorization check shows up; the data endpoint behind it is.
    """
    try:
        text = (body or b"").decode("utf-8", "replace")[:200_000]
    except (UnicodeError, ValueError):
        return []
    parts = urllib.parse.urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    out: list[str] = []
    for match in _AJAX_REF_RE.finditer(text):
        raw = next((g for g in match.groups() if g), "")
        if not raw or raw.startswith(("data:", "javascript:", "#", "//")):
            continue
        if not _ENDPOINT_EXT_RE.search(urllib.parse.urlsplit(raw).path or ""):
            continue
        target = urllib.parse.urljoin(url, raw)
        resolved = urllib.parse.urlsplit(target)
        if f"{resolved.scheme}://{resolved.netloc}" != origin:
            continue
        path = resolved.path or "/"
        if path not in out:
            out.append(path)
        if len(out) >= limit:
            break
    return out


def _targets(url: str) -> tuple[str, str]:
    """(host, path) for one absolute URL, never including the query string."""
    parts = urllib.parse.urlsplit(url)
    host = parts.netloc.lower()
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, path


def _login_like(url: str) -> bool:
    return bool(url and LOGIN_HINT.search(urllib.parse.urlsplit(url).path or "/"))


def _title(body: bytes) -> str:
    match = TITLE_RE.search(body.decode("utf-8", "replace"))
    if not match:
        return ""
    text = re.sub(r"\s+", " ", html.unescape(match.group(1))).strip()
    return text[:200]


# Value-free structural COUNTS of a response body (never its content). The
# matcher's documentation-copy guard needs to tell "the artifact itself" from
# "a fragment quoted in a paragraph": a real /etc/passwd is several colon
# records laid out one per line, a real .git/config has section headers at line
# starts, a real OpenAPI YAML lists path entries. Prose that merely names those
# tokens has none of that layout.
_COLON_RECORD_RE = re.compile(
    r"^[A-Za-z0-9._\-]{1,64}:[^:\s]{0,256}:\d{1,6}:\d{1,6}:[^:]*:")
_INI_SECTION_RE = re.compile(r"^\s*\[[A-Za-z0-9_. \"\\-]+\]\s*$")
_SPEC_PATH_RE = re.compile(r"^\s{0,4}/[A-Za-z0-9_{}.\-/]+:\s*$")


def robots_directives(body: bytes, url: str, limit: int = 20) -> list[str]:
    """Disallow/Allow paths declared by a robots.txt, capped.

    G-16: the matcher could only see that /robots.txt EXISTS, so
    `robots-sensitive-path-disclosure-scan` fired on a 13-byte
    "User-agent: *" file. The claim is about a SENSITIVE path inside the file,
    and that content has to be recorded at capture time because the engine
    phase is offline by design. Paths are the document's own public content —
    nothing is fetched from them here.
    """
    if not str(url or "").lower().rstrip("/").endswith("robots.txt"):
        return []
    text = (body or b"")[:100_000].decode("utf-8", "replace")
    out: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition(":")
        if not sep or key.strip().lower() not in ("disallow", "allow"):
            continue
        path = value.strip()
        if path and path not in out:
            out.append(path[:200])
        if len(out) >= limit:
            break
    return out


def body_stats(body: bytes, limit: int = 200_000) -> dict[str, int]:
    """Counts only: line structure, not text. Safe to store with a capture."""
    text = (body or b"")[:limit].decode("utf-8", "replace")
    lines = [line for line in text.splitlines() if line.strip()]
    return {
        "lines": len(lines),
        "colon_records": sum(1 for line in lines
                             if _COLON_RECORD_RE.match(line)),
        "ini_sections": sum(1 for line in lines
                            if _INI_SECTION_RE.match(line)),
        "spec_paths": sum(1 for line in lines if _SPEC_PATH_RE.match(line)),
    }


_LINK_RE = re.compile(r"<a\b[^>]*?\bhref\s*=\s*[\"']([^\"'#]+)", re.I)
_SCRIPT_SRC_RE = re.compile(
    r"<script\b[^>]*?\bsrc\s*=\s*[\"']([^\"'#]+)", re.I)


def _same_origin_path(base_url: str, target: str) -> str:
    """A same-origin path only; query/fragment and foreign URLs are dropped."""
    try:
        base = urllib.parse.urlsplit(base_url)
        absolute = urllib.parse.urljoin(base_url, html.unescape(str(target)))
        parts = urllib.parse.urlsplit(absolute)
    except (TypeError, ValueError):
        return ""
    if (parts.scheme, parts.netloc) != (base.scheme, base.netloc):
        return ""
    path = parts.path or "/"
    return path if path.startswith("/") else "/" + path


def _text_shape(body: bytes) -> tuple[int, int]:
    """Visible-ish text length/token count; never the text itself."""
    text = (body or b"")[:200_000].decode("utf-8", "replace")
    text = re.sub(r"<script\b.*?</script>|<style\b.*?</style>", " ", text,
                  flags=re.I | re.S)
    text = re.sub(r"<[^>]+>", " ", text)
    text = " ".join(html.unescape(text).split())
    return len(text), len(text.split())


def content_summary(body: bytes, url: str, headers: dict | None,
                    forms: list | None, params: list | None,
                    title: str, content_type: str) -> dict:
    """Small, value-free shape of a response for anon/auth comparison.

    No body, no header values and no query strings are stored.  The summary is
    deliberately structural: it answers "did the signed-in page carry new
    links/forms/fields/scripts/headers?" without turning the dashboard into a
    body-diff tool.
    """
    text = (body or b"")[:200_000].decode("utf-8", "replace")
    links: list[str] = []
    for match in _LINK_RE.finditer(text):
        path = _same_origin_path(url, match.group(1))
        if path and path not in links:
            links.append(path)
        if len(links) >= 120:
            break
    scripts: list[str] = []
    for match in _SCRIPT_SRC_RE.finditer(text):
        path = _same_origin_path(url, match.group(1))
        if path and path not in scripts:
            scripts.append(path)
        if len(scripts) >= 60:
            break
    form_rows: list[str] = []
    field_names: list[str] = []
    for form in forms or ():
        if not isinstance(form, dict):
            continue
        action = str(form.get("action_path") or form.get("action") or "/")
        method = str(form.get("method") or "get").upper()
        form_rows.append(f"{method} {action}")
        for field in form.get("fields") or ():
            if isinstance(field, dict):
                name = str(field.get("name") or "")
                kind = str(field.get("type") or "text")
                if name:
                    field_names.append(f"{name}:{kind}")
    text_length, text_tokens = _text_shape(body)
    return {
        "title": str(title or "")[:200],
        "content_type": str(content_type or "")[:120],
        "length": len(body or b""),
        "links": sorted(set(links))[:120],
        "scripts": sorted(set(scripts))[:60],
        "forms": sorted(set(form_rows))[:60],
        "fields": sorted(set(field_names))[:120],
        "params": sorted({str(name) for name in (params or []) if name})[:120],
        "headers": sorted(str(name).lower() for name in (headers or {})
                          if not SENSITIVE_HEADER.search(str(name))),
        "json_keys": _json_keys(body or b"", content_type),
        "text_length": text_length,
        "text_tokens": text_tokens,
    }


def compare_content(anon: dict | None, auth: dict | None) -> dict:
    """Explain the anon/auth body difference without retaining either body."""
    if not anon or anon.get("error") or not auth or auth.get("error"):
        return {"available": False, "content_changed": False,
                "reason": "both observations are required"}
    left = anon.get("content_summary") or {}
    right = auth.get("content_summary") or {}
    if not left or not right:
        return {"available": False, "content_changed": False,
                "reason": "content summary unavailable"}

    def diff(key: str) -> tuple[list, list]:
        before = set(left.get(key) or [])
        after = set(right.get(key) or [])
        return sorted(after - before), sorted(before - after)

    added_links, removed_links = diff("links")
    added_scripts, removed_scripts = diff("scripts")
    added_forms, removed_forms = diff("forms")
    added_fields, removed_fields = diff("fields")
    added_headers, removed_headers = diff("headers")
    added_json, removed_json = diff("json_keys")
    title_changed = (left.get("title") or "") != (right.get("title") or "")
    changed = bool(title_changed or added_links or removed_links
                   or added_scripts or removed_scripts or added_forms
                   or removed_forms or added_fields or removed_fields
                   or added_headers or removed_headers or added_json
                   or removed_json
                   or left.get("length") != right.get("length")
                   or left.get("text_length") != right.get("text_length"))
    return {
        "available": True,
        "content_changed": changed,
        "title_changed": title_changed,
        "added_links": added_links[:40], "removed_links": removed_links[:40],
        "added_scripts": added_scripts[:20], "removed_scripts": removed_scripts[:20],
        "added_forms": added_forms[:20], "removed_forms": removed_forms[:20],
        "added_fields": added_fields[:40], "removed_fields": removed_fields[:40],
        "added_headers": added_headers[:30], "removed_headers": removed_headers[:30],
        "added_json_keys": added_json[:30], "removed_json_keys": removed_json[:30],
        "length_delta": int(right.get("length") or 0) - int(left.get("length") or 0),
        "text_length_delta": (int(right.get("text_length") or 0)
                              - int(left.get("text_length") or 0)),
    }


def _https_twin(url: str, project) -> str | None:
    """The https twin of an http URL, only when the scope allows the twin.

    A session declared https_only can never be sent over cleartext, so an
    endpoint recorded with the plain-http origin would keep answering
    "session-not-bound-to-host" even though the host serves the same page on
    TLS. This is the mirror of ``_https_fallback``, bounded to one hop.
    """
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http":
        return None
    host = parts.hostname or ""
    if not host:
        return None
    port = parts.port
    authority = f"[{host}]" if ":" in host else host
    if port and port not in (80, 443):
        authority = f"{authority}:{port}"
    candidate = urllib.parse.urlunsplit(
        ("https", authority, parts.path, parts.query, parts.fragment))
    try:
        scope.check_or_raise(candidate, project.project_dir)
    except (PermissionError, ValueError, UnicodeError):
        return None
    return candidate


def _https_fallback(url: str, project) -> str | None:
    """The http twin of an https URL, only when the scope allows that twin.

    Measured 2026-10-30: testaspnet.vulnweb.com answered on :80 and timed out
    on :443 for a whole scan, so 26 of 34 captures failed with URLError and
    every header-derived check (clickjacking, X-AspNet-Version, the login form)
    lost its evidence — which reads exactly like a code regression. A transport
    failure on https is not evidence that the route is down when the same route
    answers on http.
    """
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != 'https':
        return None
    candidate = urllib.parse.urlunsplit(
        ('http', parts.netloc, parts.path, parts.query, parts.fragment))
    try:
        scope.check_or_raise(candidate, project.project_dir)
    except (PermissionError, ValueError, UnicodeError):
        return None
    return candidate


PII_LABEL = re.compile(
    r"(?i)\b(account(?:\s*(?:number|no\.?|#))?|acct\.?|ssn|"
    r"social\s+security(?:\s+number)?|credit\s+card|card\s+number|"
    r"card|pan|routing(?:\s+number)?|iban)\b")
PII_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
PII_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
PII_ACCOUNT = re.compile(r"\b\d{6,17}\b")
#: Non-digit characters allowed between a PII label and its value. Markup
#: such as ``</strong>: `` fits; a sentence or table cell in between does not.
PII_GAP = 14


def _luhn(value: str) -> bool:
    digits = [int(ch) for ch in value if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def detect_pii(body, limit: int = 5, content_type: str = "") -> list[dict]:
    """Labeled PII in a response body, masked — never a bare digit run.

    A label word must sit next to the value, cards must pass Luhn and SSNs must
    be dash-separated, so an order id or a timestamp cannot become a finding.
    The stored value keeps only the last four digits.

    The value must also follow the label within PII_GAP non-digit characters:
    the old 80-character window matched any digit run anywhere after the word,
    so help-centre articles and a stylesheet produced 11 "labeled PII" rows in
    which no real account number existed (measured 2026-12-14 on bitoasis-vdp).
    Stylesheets, images and fonts are never parsed at all.
    """
    if not body:
        return []
    if content_type:
        ctype = content_type.lower()
        if "css" in ctype or ctype.startswith(("image/", "font/", "audio/",
                                               "video/")):
            return []
        if not any(part in ctype for part in ("html", "json", "text/")):
            return []
    text = (body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray))
            else str(body))[:400_000]
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for match in PII_LABEL.finditer(text):
        label = " ".join(match.group(1).split()).lower()
        window = text[match.end():match.end() + 80]
        gap = re.match(r"[^0-9]{0,%d}" % PII_GAP, window)
        if gap is None:
            continue
        tail = window[gap.end():]
        card = PII_CARD.match(tail)
        ssn = PII_SSN.match(tail)
        kind = value = ""
        if card and _luhn(card.group(0)):
            kind, value = "card", card.group(0)
        elif ssn:
            kind, value = "ssn", ssn.group(0)
        else:
            account = PII_ACCOUNT.match(tail)
            if account and any(word in label for word in
                               ("account", "acct", "routing", "iban")):
                kind, value = "account", account.group(0)
        if not kind:
            continue
        digits = re.sub(r"\D", "", value)
        if not digits or (kind, digits) in seen:
            continue
        seen.add((kind, digits))
        out.append({"kind": kind, "label": label,
                    "masked": "*" * max(0, len(digits) - 4) + digits[-4:]})
        if len(out) >= limit:
            break
    return out


def _directory_listing(body: bytes, content_type: str = "") -> bool:
    """True when the response is a served HTML index, not a page about one.

    The title alone is weak evidence: documentation can quote a listing. The
    page must also link at least two entries. Content-type is required so a
    JSON body that happens to contain the words is never promoted.
    """
    if not body or "html" not in (content_type or "").lower():
        return False
    head = body[:20000].lower()
    # Three real index generators, measured: Apache/nginx send
    # "Index of /...", Twisted sends "Directory listing for ..." and
    # serve-index (PracticeC /ftp/) sends "listing directory /ftp/".
    if (b"<title>index of " not in head
            and b"<title>directory listing for " not in head
            and b"<title>listing directory " not in head):
        return False
    return head.count(b"<a href=") >= 2


def capture(url: str, *, auth: bool, project, session: dict | None = None,
            max_body: int = MAX_BODY) -> dict:
    """One bounded first-hop GET; returns the observed evidence, never raises
    for ordinary transport/HTTP failures (those become ``error``)."""
    headers = {"User-Agent": USER_AGENT}
    parts = urllib.parse.urlsplit(url)
    if auth:
        auth_headers = sessions.headers_for(project, session["name"],
                                            parts.netloc, scheme=parts.scheme)
        if not auth_headers and parts.scheme == "http":
            twin = _https_twin(url, project)
            if twin is not None:
                return capture(twin, auth=auth, project=project,
                               session=session, max_body=max_body)
        if not auth_headers:
            return {"error": "session-not-bound-to-host", "final_url": url}
        headers.update(auth_headers)
    request = urllib.request.Request(url, headers=headers)
    status = None
    response_headers = {}
    header_items: list[tuple[str, str]] = []
    # A dict() of header items keeps only the LAST duplicate, and a page can
    # set several cookies at once, so the full list is read before the dict
    # collapses it. Only names/attributes survive (see cookie_facts).
    set_cookie_headers: list[str] = []
    body = b""
    try:
        with scope.urlopen(request, timeout=TIMEOUT,
                           follow_redirects=False) as response:
            status = getattr(response, "status", None)
            header_items = _header_items(response.headers)
            response_headers = dict(header_items)
            set_cookie_headers = _set_cookie_values(response.headers)
            body = response.read(max_body)
            final_url = response.geturl()
    except urllib.error.HTTPError as exc:
        status = exc.code
        header_items = (_header_items(exc.headers)
                        if exc.headers is not None else [])
        response_headers = dict(header_items)
        if exc.headers is not None:
            set_cookie_headers = _set_cookie_values(exc.headers)
        try:
            body = exc.read(max_body)
        except (OSError, ValueError):
            body = b""
        final_url = exc.geturl() if hasattr(exc, "geturl") else url
        exc.close()
    except (OSError, ValueError, TimeoutError, http.client.HTTPException) as exc:
        # Bounded to one hop, same path, scope-checked twin: http has no twin,
        # so this cannot loop. An authenticated capture keeps its session
        # rules, and jar_for still refuses an http downgrade for an https_only
        # session (the returned error says so) rather than following it.
        fallback = _https_fallback(url, project)
        if fallback is not None:
            return capture(fallback, auth=auth, project=project, session=session,
                           max_body=max_body)
        # G-27: the class name alone ("URLError") does not say whether it was
        # a timeout, a refused connection or a DNS failure, so diagnosing a
        # coverage loss from the log meant re-running curl by hand.
        if isinstance(exc, urllib.error.URLError) and exc.reason is not None:
            detail = str(exc.reason)
        else:
            detail = str(exc)
        return {"error": type(exc).__name__,
                "error_detail": (detail or type(exc).__name__).strip()[:200],
                "final_url": url}
    kept: dict[str, str] = {}
    for name, value in header_items:
        if not SAFE_HEADERS.match(name):
            continue
        key = name.lower()
        text = ("[redacted]" if SENSITIVE_HEADER.search(name)
                else str(value)[:300])
        if key not in kept:
            kept[key] = text
        elif kept[key] != "[redacted]":
            # Repeated header: keep EVERY copy instead of the last one.
            # RFC 7230 3.2.2 lets a recipient join field lines with ", " for
            # every header except Set-Cookie, which cookie_facts handles
            # separately from the raw list. Collapsing to one value lost a
            # second Vary / Access-Control-* line before the matcher saw it.
            kept[key] = (kept[key] + ", " + text)[:600]
    location = str(response_headers.get("Location")
                   or response_headers.get("location") or "")[:500]
    from app.playbook_engine import detect_body_formats, detect_quoted_formats
    content_type = str(response_headers.get("Content-Type")
                       or response_headers.get("content-type") or "")[:120]
    # Passive input extraction: forms (absolute action + name/type-only
    # fields) and the URL's own query parameter names. Values are never
    # recorded, so a prefilled login or CSRF token cannot leak through this.
    forms = inputs.parse_forms(body, url)
    params = inputs.query_params(url)
    # Client-side routes: a URL literal inside an inline script names a
    # parameter too. Union, order preserved, unknown names appended.
    for _name in inputs.inline_query_params(body):
        if _name.lower() not in {p.lower() for p in params}:
            params.append(_name)
    from app.signals import extract_signals
    signals = extract_signals(
        body, headers=response_headers, json_keys=_json_keys(body, content_type),
        params=params, url=url, content_type=content_type)
    return {
        "status": status,
        # Masked, labeled PII only (see detect_pii): the matcher and the
        # operator see that the page returned an account/SSN/card, never the
        # value itself.
        "pii": detect_pii(body, content_type=content_type),
        "final_url": final_url,
        "location": location,
        "title": _title(body),
        # Format ids only — never the body itself. The matcher's
        # `body:<id>` tokens come from here.
        "formats": detect_body_formats(body),
        # Ids whose markers appear ONLY inside a <pre>/<code> wrapper: a page
        # quoting a sample, which for an HTML-native format the content-type
        # guard cannot see (measured on the tomcat-manager decoy, 2026-10-28).
        # The route decides whether a paragraph is commentary: prose masking
        # applies on documentation routes and to HTML-native formats only.
        "quoted_formats": detect_quoted_formats(
            body, urllib.parse.urlsplit(final_url or url).path),
        # Field NAMES of a JSON response (no values): a documented field like
        # `chosen_discount` is structural evidence, while the ticket text next
        # to it stays out of the record.
        "json_keys": _json_keys(body, content_type),
        "content_type": content_type,
        # Structural, value-free anon/auth comparison.  The full body stays
        # in memory for this call and is never persisted.
        "content_summary": content_summary(
            body, final_url or url, kept, forms, params, _title(body),
            content_type),
        # A served index page is first-hand exposure evidence; the caller
        # turns it into a finding (PracticeC /ftp/ lists quarantine/).
        "directory_listing": _directory_listing(body, content_type),
        "length": len(body),
        "body_stats": body_stats(body),
        # G-16: robots.txt DISALLOW/ALLOW paths, capped. The matcher cannot
        # read a body, and "the file exists" is not the claim — a sensitive
        # path inside it is.
        "robots": robots_directives(body, final_url or url),
        "headers": kept,
        # Cookie NAMES and security attributes only — never a value. This is
        # the evidence a weak-session-id or CSRF suggestion needs and the
        # redacted `headers` block cannot carry.
        "cookies": cookie_facts(set_cookie_headers),
        "forms": forms,
        # POST actions that take no input at all (see _FieldlessPostForms).
        # The only evidence a route "generates" or "rotates" something.
        "post_actions": post_actions(body, url),
        # Endpoints this script calls. Only computed for script responses: an
        # HTML page's AJAX calls are inline-script territory, and reading
        # call sites out of prose would invent routes.
        "script_refs": (script_refs(body, final_url or url)
                        if ("javascript" in content_type.lower()
                            or (urllib.parse.urlsplit(final_url or url).path
                                .lower().endswith(".js")))
                        else []),
        "params": params,
        # Link hints — the ONLY values this module records, and only the
        # kinds app/capture_hints.py defines (internal hosts, route paths,
        # absolute file paths, credential-shaped KEY NAMES, object keys,
        # repository names, identifier names, HTML links, routing-rule paths).
        # A credential value never reaches this dict; see that module's
        # docstring for the grammar and the caps. Chain correlation
        # (app/chains.py) is the only consumer: it needs to know that this
        # page named the next service.
        "hints": capture_hints.extract(body, content_type, base_url=url),
        # Value-free correlation handles from app/signals.py: host/path facts,
        # credential KEY names, SHA-256 prefixes of secret-shaped values,
        # repository names, cookie flags and protocol facts. A hash is not a
        # credential; equality of two hashes proves the same secret value was
        # observed on both sides without either value entering the record.
        "signals": signals,
    }


def _json_keys(body: bytes, content_type: str, limit: int = 20) -> list[str]:
    """Top-level field names of a small JSON response; values are never read.

    Only identifier-shaped names (letters, digits, `_`, `-`, `.`) and only the
    first object's keys are kept, so the list cannot become a data dump.
    """
    if not body or "json" not in (content_type or "").lower():
        return []
    try:
        data = json.loads(body[:65_536].decode("utf-8", "replace"))
    except (TypeError, ValueError):
        return []
    if isinstance(data, list):
        data = next((item for item in data if isinstance(item, dict)), {})
    if not isinstance(data, dict):
        return []
    keep = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,40}")
    return [str(key) for key in list(data)[:limit]
            if keep.fullmatch(str(key))]


def classify(anon: dict | None, auth: dict | None) -> str:
    """Deterministic label for one route's two observations.

    Documented precedence: transport failure first, then the login-wall test,
    then content differences, then the order-dependent leftovers. The label
    names what was OBSERVED; none of them is an authorization verdict.
    """
    if anon is None:
        return "uncompared"
    if anon.get("error"):
        return "unreachable"
    anon_status = anon.get("status")
    if auth is None:
        return "uncompared"
    if auth.get("error"):
        return "auth-blocked"
    auth_status = auth.get("status")
    # Two modes returning the exact same response are the same observation,
    # even when that response is a 404. The old fallthrough called a 404/404
    # pair "anon-only" even though the anonymous mode did NOT see the page;
    # measured on PracticeB's /js/GET (both 404, same title and final URL).
    if (anon_status == auth_status
            and anon.get("final_url") == auth.get("final_url")
            and (anon.get("title") or "") == (auth.get("title") or "")):
        return "same"
    denied = anon_status in (401, 403)
    bounced = (isinstance(anon_status, int) and 300 <= anon_status < 400
               and _login_like(anon.get("location") or ""))
    if (denied or bounced) and isinstance(auth_status, int) and auth_status < 400:
        return "auth-gated"
    if (isinstance(anon_status, int) and anon_status < 400
            and isinstance(auth_status, int) and auth_status >= 400):
        return "auth-blocked"
    if (isinstance(anon_status, int) and anon_status < 400
            and isinstance(auth_status, int) and auth_status < 400):
        if (anon.get("final_url") != auth.get("final_url")
                or (anon.get("title") or "") != (auth.get("title") or "")):
            return "auth-diff"
        return "same"
    if denied or bounced or (isinstance(anon_status, int) and anon_status >= 400):
        return "auth-gated" if bounced else "anon-only"
    return "anon-only"


def compare_urls(project, urls: list[str], *, session: dict | None = None,
                 cap: int = MAX_PATHS_PER_HOST,
                 max_body: int = MAX_BODY) -> list[dict]:
    """Observe each URL anonymously and (when a session is bound) authenticated.

    Pure ordering, no persistence: the caller decides where the rows go.
    """
    from app.fuzzer.runner import RateLimiter
    limiter = RateLimiter(5)
    rows: list[dict] = []
    for url in urls[:cap]:
        host, path = _targets(url)
        limiter.wait()
        anon = capture(url, auth=False, project=project, max_body=max_body)
        auth = None
        if session is not None and not is_destructive(url):
            limiter.wait()
            auth = capture(url, auth=True, project=project, session=session,
                           max_body=max_body)
        rows.append({
            "host": host,
            "path": path,
            "url": url,
            "anon": anon,
            "auth": auth,
            "classification": classify(anon, auth),
            "content_diff": compare_content(anon, auth),
            "session_name": session["name"] if session else None,
            "role": session.get("role") if session else None,
        })
    return rows


def summary(rows: list[dict]) -> dict:
    """Counts by classification, plus WHY the failed rows failed.

    G-27's second half: ``capture`` has computed ``error_detail`` (the URLError
    reason rather than just the class name) since it was fixed, but nothing
    ever read it — the field was written and thrown away, so "unreachable" rows
    still arrived at the operator with no reason. The counts alone cannot tell
    a timeout from a refused connection, and that difference is the whole
    diagnosis.
    """
    counts: dict[str, int] = {}
    errors: dict[str, int] = {}
    for row in rows:
        label = row.get("classification", "uncompared")
        counts[label] = counts.get(label, 0) + 1
        for side in ("anon", "auth"):
            entry = row.get(side) or {}
            reason = entry.get("error_detail") or entry.get("error")
            if reason:
                key = str(reason).strip()[:120]
                errors[key] = errors.get(key, 0) + 1
    result = {"observed": len(rows), "auth_available": any(
        row.get("auth") is not None for row in rows), "by_class": counts,
        "content_changed": sum(1 for row in rows
                               if (row.get("content_diff") or {}).get("content_changed"))}
    if errors:
        result["by_error"] = dict(sorted(errors.items(),
                                         key=lambda kv: -kv[1]))
    return result


def record(project, scan_id: int | None, rows: list[dict],
           workdir: Path | None = None) -> dict:
    """Persist the comparison rows, and mirror them into the run directory.

    Persistence is what the dashboard reads; the JSON file is what the
    operator can diff or hand to another tool. Both always carry the same
    rows, so a page and a file can never disagree.
    """
    hosts = sorted({row["host"] for row in rows})
    for host in hosts:
        db.replace_crawl_modes(project.db_path, scan_id or 0, host,
                               [row for row in rows if row["host"] == host])
    result = summary(rows)
    result["hosts"] = hosts
    result["rows"] = rows
    if workdir is not None:
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scan_id": scan_id,
            "auth_available": result["auth_available"],
            "summary": result["by_class"],
            "content_changed": result.get("content_changed", 0),
            # G-27: the run directory is what gets handed to someone else; a
            # row that says "unreachable" without saying why is not a record.
            "errors": result.get("by_error", {}),
            "rows": rows,
        }
        (workdir / "crawl-modes.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    log.info("crawl-modes: %d routes observed, auth=%s, %s",
             len(rows), result["auth_available"], result["by_class"])
    return result


def endpoint_evidence(row: dict) -> dict:
    """The block attached to an endpoint finding's raw_json.

    Kept small and explicit so the matcher (``_response_tokens``) can promote
    header/status facts to first-hand evidence without guessing at JSON shape.
    """
    def side(entry):
        if entry is None:
            return None
        return {key: entry.get(key) for key in
                ("status", "final_url", "location", "title", "content_type",
                 "length", "body_stats", "headers", "formats", "json_keys",
                 "quoted_formats", "forms", "params", "hints", "error",
                 "error_detail",
                 # `cookies` and `signals` are first-hand evidence the matcher
                 # could not see at all: the capture computes them, then this
                 # whitelist dropped them, so a playbook asking for a cookie
                 # attribute could never match. Both are value-free by
                 # construction (cookie_facts never reads a value; signals are
                 # hashes or flag names) and both are bounded (cookie count by
                 # http.client's 100-header ceiling, signals by MAX_SIGNALS).
                 "cookies", "signals", "post_actions", "pii")}

    return {"modes": "anon+auth" if row.get("auth") is not None else "anon",
            "classification": row.get("classification"),
            "content_diff": row.get("content_diff"),
            "anon": side(row.get("anon")),
            "auth": side(row.get("auth"))}


def _attach(project, scan_id: int, rows: list[dict]) -> int:
    """Merge the observation into each route's endpoint finding.

    The response block is what the matcher reads (``_response_tokens``), so it
    must live on the finding the suggestion points at — never in a side table
    the scorer would have to trust separately.
    """
    if not rows or not scan_id:
        return 0

    def bare(host: str) -> str:
        # Comparison rows keep host:port (two services can share a path block);
        # findings and the hosts table use the bare hostname.
        return (urllib.parse.urlsplit("//" + str(host)).hostname
                or str(host)).lower()

    by_key: dict[tuple[str, str], dict] = {}
    for row in rows:
        by_key[(bare(row["host"]), row["path"])] = row
        by_key.setdefault((bare(row["host"]), row["path"].split("?")[0]), row)
    attached = 0
    stored_inputs: set[int] = set()
    for finding in db.endpoint_findings(project.db_path, scan_id):
        host = str(finding.get("hostname") or "").lower()
        path = str(finding.get("path") or "/")
        row = by_key.get((host, path)) or by_key.get((host, path.split("?")[0]))
        if row is None:
            continue
        # The dual-mode observation is also the structured inventory source:
        # forms/names are persisted per endpoint here, not only in the finding
        # blob, so the operator page lists every route the crawler reached.
        endpoint_id = finding.get("endpoint_id")
        if endpoint_id is not None and int(endpoint_id) not in stored_inputs:
            # urls_for_host() observes the route with the query string dropped
            # ("the mode question is about the route, not one specific
            # parameter set"), so a row for "/p" cannot speak for the endpoint
            # "/p?x=1". replace_endpoint_inputs() is delete-then-insert, so
            # writing that row here DELETED the parameter names the
            # registration-layer capture stored for the exact URL (measured:
            # endpoint_params held 0 rows for all 65 endpoints of scan 8 while
            # endpoint_captures still carried params ["doc"]). Only an
            # observation of the same URL may replace an endpoint's inputs.
            if str(row.get("path") or "") == path:
                stored_inputs.add(int(endpoint_id))
                try:
                    db.replace_endpoint_inputs(
                        project.db_path, int(endpoint_id),
                        {"anon": row.get("anon"), "auth": row.get("auth")},
                        discovery_source=str(finding.get("endpoint_source") or ""))
                except (OSError, ValueError, sqlite3.Error) as exc:
                    log.warning("input store failed for endpoint %s: %s",
                                endpoint_id, exc)
        try:
            raw = json.loads(finding.get("raw_json") or "{}")
        except (TypeError, ValueError):
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
        raw["response"] = endpoint_evidence(row)
        db.set_finding_raw(project.db_path, finding["id"],
                           json.dumps(raw, sort_keys=True))
        attached += 1
    return attached


def _advertised_urls(project, host: str, rows: list[dict], lines: list[str],
                     seen_urls: set[str], cap: int = 10) -> list[str]:
    """Same-origin routes the target itself ADVERTISED in the responses above.

    An actuator index, an OpenAPI document and a router dump all name routes in
    JSON, where the HTML crawler cannot see them as links. Fetching one is the
    same action class as following a link the server served: a bare GET, same
    origin, in scope, no payload. It is what makes the second hop of a chain
    observable at all — the target publishes `/actuator/heapdump`, so asking
    for it is not guessing a path, it is reading the target's own index.

    Bounded on purpose: 10 routes per host, page-shaped only, destructive
    paths refused by the same rule as every other fetch, and each URL fetched
    at most once per pass.
    """
    origin = ""
    for row in rows:
        if row.get("url"):
            parts = urllib.parse.urlsplit(row["url"])
            origin = f"{parts.scheme}://{parts.netloc}"
            break
    if not origin:
        return []
    out: list[str] = []
    for row in rows:
        for side in ("anon", "auth"):
            entry = row.get(side) or {}
            # `hints.paths` are paths the page itself advertises; `script_refs`
            # are endpoints its scripts call. Both are the target's own index,
            # so neither is guessing a path.
            advertised = list((entry.get("hints") or {}).get("paths") or ())
            advertised += list(entry.get("script_refs") or ())
            for path in advertised:
                if not isinstance(path, str) or not path.startswith("/"):
                    continue
                if "?" in path or "#" in path or len(path) > 120:
                    continue
                if _ASSET_EXT_RE.search(path):
                    continue
                url = origin + path
                if url in seen_urls or is_destructive(url):
                    continue
                if not scope.is_in_scope(url, lines):
                    continue
                seen_urls.add(url)
                out.append(url)
                if len(out) >= cap:
                    return out
    return out


def _record_advertised(project, scan_id: int | None, rows: list[dict]) -> int:
    """Make the advertised routes first-class: endpoint row + endpoint finding.

    ``compare_urls`` observes but persists nothing, and the crawler only writes
    endpoints for links it parsed from HTML. A route the target advertised in
    JSON therefore needs its own registration or the operator never sees it and
    the matcher never scores it. The response block is attached to the finding
    here so the evidence and the route cannot drift apart.
    """
    if not scan_id or not rows:
        return 0
    conn = db.get_conn(project.db_path)
    try:
        hosts = {str(r["hostname"]).lower(): int(r["id"])
                 for r in conn.execute("SELECT id, hostname FROM hosts")}
    finally:
        conn.close()
    added = 0
    for row in rows:
        host = (urllib.parse.urlsplit("//" + str(row.get("host") or "")).hostname
                or "").lower()
        host_id = hosts.get(host)
        url = str(row.get("url") or "")
        path = urllib.parse.urlsplit(url).path or "/"
        if host_id is None or not path:
            continue
        try:
            endpoint_id = db.add_endpoint(
                project.db_path, host_id, path, scan_id,
                source="advertised", method="GET", url=url)
            db.add_finding(
                project.db_path, scan_id, host_id, endpoint_id, "INFO",
                "endpoint", host + path,
                json.dumps({"sources": ["advertised"],
                            "url": url,
                            "response": endpoint_evidence(row)},
                           sort_keys=True))
            added += 1
        except (OSError, ValueError) as exc:
            log.warning("advertised route not recorded (%s): %s", path, exc)
    return added


def run(project, workdir: Path, on_item=None) -> list:
    """Collector entry point: observe every known route in both modes.

    Runs after discovery (depends on ``crawler``) and reads the project's
    endpoint table for each in-scope host, so dirsearch-style content
    discovery, wayback and JS-derived routes are covered by the same rule as
    the crawler's own links. Returns no findings of its own: the evidence is
    attached to the endpoint findings and persisted as comparison rows.
    """
    from app import runtime
    ctx = runtime.current.get()
    if ctx is None:
        raise RuntimeError("dual-mode observation requires a run context")
    session_name = ctx.get("session")
    session = None
    if session_name:
        session = sessions.get_session(project, session_name)
        session = {**session, "name": session_name}
    lines = ctx.get("scope") or scope.load_scope_lines(project.project_dir)
    # Discovery filter here; the fetches themselves are authorized per URL
    # against the full scope rule (which may pin a scheme and a port). Using
    # is_in_scope on a bare host emptied this list on a :8080 target.
    hosts = [host for host in (db.list_hostnames(project.db_path)
                               or [project.root_target])
             if scope.host_is_candidate(host, lines)][:10]
    all_rows: list[dict] = []
    for host in hosts:
        urls = urls_for_host(project, host)
        if not urls:
            continue
        rows = compare_urls(project, urls, session=session)
        # One follow-up hop for routes the target advertised in JSON. Without
        # it an actuator index or an API document is a dead end: the response
        # says which routes exist, and nothing ever asks for them.
        follow = _advertised_urls(project, host, rows, lines, set(urls))
        if follow:
            log.info("crawl-modes: following %d route(s) %s advertised",
                     len(follow), host)
            followed = compare_urls(project, follow, session=session)
            _record_advertised(project, ctx.get("scan_id"), followed)
            rows.extend(followed)
        for row in rows:
            if on_item and row["classification"] in (
                    "auth-gated", "auth-diff", "auth-blocked"):
                on_item({"type": "mode-diff", "host": row["host"],
                         "path": row["path"],
                         "classification": row["classification"],
                         "anon_status": (row["anon"] or {}).get("status"),
                         "auth_status": (row["auth"] or {}).get("status")})
        all_rows.extend(rows)
    result = record(project, ctx.get("scan_id"), all_rows, workdir)
    _attach(project, ctx.get("scan_id"), all_rows)
    return []



_ASSET_EXT_RE = re.compile(
    r"\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|pdf|zip|gz|"
    r"tar|mp4|webm|mp3|map|md|markdown)$", re.I)
_PAGE_HINT_RE = re.compile(
    r"(?:/|\.(?:php|asp|aspx|jsp|do|action|cgi|pl|py|json|xml|ya?ml))$", re.I)


def _is_page(path: str) -> bool:
    """True for an application route rather than a downloadable file."""
    return bool(_PAGE_HINT_RE.search(path)) and not _ASSET_EXT_RE.search(path)

def urls_for_host(project, host: str, extra: list[str] | None = None,
                  cap: int = MAX_PATHS_PER_HOST) -> list[str]:
    """The host's already-persisted endpoints plus this run's discovered ones.

    Discovery is not a crawler-only affair: content discovery (dirsearch-style
    probing), wayback and JS analysis all write endpoints into the project DB.
    Including them here is what makes the dual-mode rule cover those stages
    instead of only the crawler's own links.
    """
    seeds = [url for url in scope.seed_urls(host, project.project_dir)
             if urllib.parse.urlsplit(url).path in ("/", "")]
    # Prefer a seed that names a port: the bare-host rule would otherwise seed
    # :80/:443 and the probe would report a port nobody is listening on.
    seeds.sort(key=lambda url: urllib.parse.urlsplit(url).port is None)
    parts = urllib.parse.urlsplit(seeds[0]) if seeds else None
    scheme = parts.scheme if parts else "https"
    # The seed carries the rule's port; a service row carries the port the
    # endpoint was actually found on. Both matter on a non-standard port.
    default_origin = (f"{scheme}://{parts.netloc}" if parts
                      else f"{scheme}://{host}")
    urls: list[str] = []
    seen: set[str] = set()
    for path in (extra or []):
        absolute = path if "://" in path else default_origin + path
        if absolute not in seen:
            seen.add(absolute)
            urls.append(absolute)
    # Endpoints table only grows within a scan, so listing it after discovery
    # includes the other collectors' routes too. Query strings are dropped:
    # the mode question is about the route, not one specific parameter set.
    lines = scope.load_scope_lines(project.project_dir)
    dynamic: list[str] = []
    try:
        for item in db.list_endpoints_for_host(project.db_path, host):
            path = item.get("path") or "/"
            origin = default_origin
            from app import origins
            preferred = origins.origin_for(project, host)
            if preferred:
                origin = preferred
            elif item.get("service_id") is not None:
                origin = db.service_source(project.db_path,
                                           item["service_id"]) or origin
            clean = path.split("?")[0] or "/"
            if _ASSET_EXT_RE.search(clean):
                continue
            absolute = origin + clean
            if absolute not in seen and scope.is_in_scope(absolute, lines):
                seen.add(absolute)
                dynamic.append(absolute) if _is_page(clean) else urls.append(absolute)
    except (OSError, ValueError) as exc:  # missing endpoint table/older DB
        log.debug("crawl-modes: endpoint lookup skipped: %s", exc)
    # Pages first: a source-tree README storm must never starve the routes the
    # rule exists for (/vulnerabilities/sqli/ and friends). Assets are skipped
    # entirely — "same in both modes" for a .css is not information.
    return (dynamic + urls)[:cap]
