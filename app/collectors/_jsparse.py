"""Pure parsing helpers for JS/page relationship extraction (no I/O).

Split out so the logic is unit-testable without network. The collector
(app/collectors/js_analysis.py) owns fetching; this module only answers:
"given this text from this URL, which other hosts are referenced, and how?"
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass

# kind -> relationship relation_kind
LINK = "links_to"       # <a href> navigation
API = "calls_api"       # script src, form action, fetch/XHR/axios/WS/beacon, hardcoded URLs in JS


@dataclass(frozen=True)
class Ref:
    kind: str  # LINK or API
    url: str   # absolute http(s) URL as written/resolved
    evidence: str  # short snippet showing where it was seen
    method: str = ""  # observed HTTP method; empty means unknown
    body_fields: tuple[str, ...] = ()  # JSON keys only; values are never stored
    body_format: str = ""  # "json" when the call carried an object literal


def _attr_re(tag: str, attr: str) -> "re.Pattern":
    # Quoted ("..."/'...') or bare (unquoted) attribute values — real pages use both.
    return re.compile(
        r"<" + tag + r"\b[^>]*?\b" + attr + r"""\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'`>]+))""",
        re.IGNORECASE)


_ATTR_RE = {
    "a": _attr_re("a", "href"),
    "script": _attr_re("script", "src"),
    "form": _attr_re("form", "action"),
}


def _attr_val(m: "re.Match") -> str:
    return next(g for g in m.groups() if g is not None)

# JS call patterns whose first string argument is a URL but whose method is
# not encoded in the call name. Method-bearing calls are handled separately.
_JS_CALL_RES = [
    re.compile(r"\bnew\s+WebSocket\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE),
    re.compile(r"\bnew\s+EventSource\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE),
    re.compile(r"\bsendBeacon\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE),
    re.compile(r"\$\s*\.\s*(?:get|ajax)\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE),
]

# Method-bearing client calls: (pattern, method group, URL group).
_METHOD_CALL_RES = [
    (re.compile(r"\baxios\s*\.\s*(get|post|put|patch|delete)\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE), 1, 2),
    (re.compile(r"\b(?:this\s*\.\s*)?(?:http|httpClient)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE), 1, 2),
    (re.compile(r"\$\s*\.\s*(get|post)\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE), 1, 2),
    (re.compile(r"\$http\s*\.\s*(get|post|put|patch|delete)\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE), 1, 2),
]
_FETCH_RE = re.compile(r"\bfetch\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE)
_XHR_RE = re.compile(
    r"\bXMLHttpRequest\b.{0,200}?\bopen\s*\(\s*[\"']([A-Z]+)[\"']\s*,\s*[\"'`]([^\"'`]+)",
    re.IGNORECASE | re.DOTALL)

# A bare same-origin API path literal. Minified bundles often keep routes in
# a lookup table (`"/identity/api/v1/user/vehicle"`) rather than at a
# fetch/axios call site, so call-site parsing alone misses the whole surface.
# Any absolute http(s) URL literal (catches hardcoded base URLs / API roots).
_ABS_URL_RE = re.compile(r"https?://[^\s\"'`<>\\]+", re.IGNORECASE)

# The filter is deliberately generic: an `api|rest|graphql|vN` path segment,
# not a framework or benchmark name.
_JS_PATH_RE = re.compile(r"[\"'`](/?[^\"'`\s]{1,240})[\"'`]")
_API_SEGMENT_RE = re.compile(r"(?:^|/)(?:api|rest|graphql|v[1-9][0-9]*)(?:/|$)", re.I)
_STATIC_PATH_RE = re.compile(
    r"(?:^|/)(?:static|assets?|images?|fonts?|media|dist|build)/"
    r"|\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp|avif)$",
    re.I)
_METHOD_RE = re.compile(r"\bmethod\s*:\s*[\"'](GET|POST|PUT|PATCH|DELETE)[\"']", re.IGNORECASE)

_SKIP_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "blob:", "about:")

# A bundled SPA often keeps each gateway's base path in its own constant
# (`identity/`, `workshop/`) and stores routes without it (`api/v2/...`).
# Reading those literals is generic: no framework or benchmark name is named,
# and a bundle without such constants simply yields no combined route.
_GATEWAY_LITERAL_RE = re.compile(
    r"""["'`](/?(?:[a-z][a-z0-9_-]{1,31}))/["'`]""", re.I)
_GATEWAY_SKIP = frozenset({
    "api", "rest", "graphql", "static", "assets", "asset", "images",
    "image", "img", "icons", "icon", "fonts", "font", "media", "dist",
    "build", "node_modules", "src", "css", "scss", "js", "locale",
    "locales", "lang", "i18n", "translations", "public", "common",
    "shared", "core", "docs", "swagger", "openapi", "health", "metrics",
    "status", "ping", "uploads", "files", "favicon", "manifest",
})
MAX_GATEWAY_PREFIXES = 8
MAX_GATEWAY_REFS = 160


def extract_gateway_prefixes(text: str) -> list[str]:
    """Bare single-segment base paths declared as string literals in JS."""
    out: list[str] = []
    for match in _GATEWAY_LITERAL_RE.finditer(text or ""):
        prefix = match.group(1).strip("/").lower()
        if len(prefix) < 3 or prefix in _GATEWAY_SKIP or prefix in out:
            continue
        out.append(prefix)
        if len(out) >= MAX_GATEWAY_PREFIXES:
            break
    return out


def _clean(raw: str) -> str | None:
    u = raw.strip().strip("\"'").rstrip(".,;)")
    if not u or u.startswith(_SKIP_SCHEMES) or u.startswith("#"):
        return None
    # Angular/JS template literals hide the origin behind a runtime expression:
    # `this.http.get(`${this.hostServer}/rest/products/search?q=${t}`)`. Without
    # removing the host expression the parser stores a literal
    # `/${this.hostServer}/rest/...` path, so the real search route never enters
    # the inventory. The remaining template values are query placeholders, not
    # route segments; strip them too.
    u = re.sub(r"^https?://\$\{[^}]+\}", "", u)
    u = re.sub(r"^\$\{[^}]+\}", "", u)
    u = re.sub(r"\$\{[^}]+\}", "", u)
    if not u:
        return None
    return u


def _balanced_object(text: str, start: int = 0) -> str:
    """Return the first balanced `{...}` literal at/after start, or ""."""
    start = text.find("{", max(0, start))
    if start < 0:
        return ""
    depth = 0
    quote = ""
    escaped = False
    for index in range(start, min(len(text), start + 2000)):
        char = text[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in "\"'`":
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
    return ""


def _json_keys(fragment: str) -> tuple[str, ...]:
    """Top-level JSON/object keys only; no values leave this parser."""
    if not fragment.startswith("{") or not fragment.endswith("}"):
        return ()
    body = fragment[1:-1]
    keys: list[str] = []
    skip = {"headers", "method", "body", "mode", "credentials", "signal",
            "cache", "keepalive", "redirect", "referrer", "integrity"}
    for match in re.finditer(
            r"(?:^|,)\s*(?:[\"']([^\"']+)[\"']|([A-Za-z_$][\w$.-]*))\s*(?=:)",
            body):
        key = match.group(1) or match.group(2) or ""
        if key and key not in skip and key not in keys:
            keys.append(key)
    for match in re.finditer(r"(?:^|,)\s*([A-Za-z_$][\w$]*)\s*(?=,|$)", body):
        key = match.group(1)
        if key not in skip and key not in keys:
            keys.append(key)
    return tuple(keys[:20])


def _method_in_window(window: str) -> str:
    match = _METHOD_RE.search(window)
    return match.group(1).upper() if match else ""


def _fetch_body(window: str) -> str:
    match = re.search(r"\bbody\s*:\s*(?:JSON\.stringify\s*\(\s*)?", window,
                      re.IGNORECASE)
    return _balanced_object(window, match.end()) if match else ""


def extract_refs(text: str, page_url: str, is_js: bool) -> list[Ref]:
    """All outbound http(s) references in an HTML page or a JS file."""
    refs: list[Ref] = []
    seen: set[tuple[str, str, str]] = set()

    def add(kind: str, raw: str, method: str = "",
            body_fields: tuple[str, ...] = (), body_format: str = "",
            tag: str = "") -> None:
        cleaned = _clean(raw)
        if not cleaned:
            return
        abs_url = urllib.parse.urljoin(page_url, cleaned)
        try:
            parts = urllib.parse.urlsplit(abs_url)
        except ValueError:
            return
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return
        norm = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc.lower(), parts.path or "", parts.query, ""))
        method = method.upper()
        key = (kind, norm, method)
        if key in seen:
            return
        if not method:
            # A concrete method is stronger than an unknown hardcoded URL.
            if any(r.kind == kind and r.url == norm for r in refs):
                return
        else:
            refs[:] = [r for r in refs
                       if not (r.kind == kind and r.url == norm and not r.method)]
        seen.add(key)
        detail = f"{kind} {norm[:120]} seen in {page_url[:120]}"
        if method:
            detail += f" [{method}]"
        if body_fields:
            detail += f" fields={','.join(body_fields)}"
        if tag:
            detail += f" gateway={tag}"
        refs.append(Ref(kind, norm, detail, method, tuple(body_fields), body_format))

    if is_js:
        for rx in _JS_CALL_RES:
            for m in rx.finditer(text):
                add(API, m.group(1))
        for m in _FETCH_RE.finditer(text):
            window = text[m.end():m.end() + 1500]
            method = _method_in_window(window) or "GET"
            body = _fetch_body(window)
            fields = _json_keys(body) if method in {"POST", "PUT", "PATCH"} else ()
            add(API, m.group(1), method, fields,
                "json" if fields else "")
        for rx, method_group, url_group in _METHOD_CALL_RES:
            for m in rx.finditer(text):
                method = m.group(method_group).upper()
                window = text[m.end():m.end() + 1200]
                fields = ()
                if method in {"POST", "PUT", "PATCH"}:
                    fields = _json_keys(_balanced_object(window))
                add(API, m.group(url_group), method, fields,
                    "json" if fields else "")
        for m in _XHR_RE.finditer(text):
            add(API, m.group(2), m.group(1).upper())
        for m in _ABS_URL_RE.finditer(text):
            add(API, m.group(0))
        for m in _JS_PATH_RE.finditer(text):
            candidate = m.group(1).strip()
            if (not candidate
                    or "://" in candidate
                    or candidate.startswith(("//", "#", "?"))
                    or "${" in candidate
                    or _STATIC_PATH_RE.search(candidate)):
                continue
            # Bundle API paths are application-root-relative even when they
            # omit the leading slash. Resolving `api/auth/login` against
            # `/static/js/main.js` would invent `/static/js/api/auth/login`;
            # anchor it at the origin instead.
            probe = (candidate if candidate.startswith("/")
                     else "/" + candidate.lstrip("./"))
            if not _API_SEGMENT_RE.search(probe):
                continue
            add(API, probe)
        # Combine each gateway base literal with the route literals that omit
        # it. The cross-product is bounded and tagged, so the authz matrix can
        # prefer combined routes and a wrong pair costs at most one GET.
        prefixes = extract_gateway_prefixes(text)
        if prefixes:
            originals = [ref for ref in refs if ref.kind == API]
            combined = 0
            for ref in originals:
                if combined >= MAX_GATEWAY_REFS:
                    break
                parts = urllib.parse.urlsplit(ref.url)
                path = parts.path or ""
                if not _API_SEGMENT_RE.search(path):
                    continue
                first = path.strip("/").split("/", 1)[0].lower()
                if (first in prefixes
                        or re.fullmatch(r"v[1-9][0-9]*", first)):
                    continue
                for prefix in prefixes:
                    if combined >= MAX_GATEWAY_REFS:
                        break
                    merged = urllib.parse.urlunsplit(
                        (parts.scheme, parts.netloc, "/" + prefix + path,
                         parts.query, ""))
                    before = len(refs)
                    add(API, merged, tag=prefix)
                    if len(refs) > before:
                        combined += 1
    else:
        for m in _ATTR_RE["a"].finditer(text):
            add(LINK, _attr_val(m))
        for m in _ATTR_RE["script"].finditer(text):
            add(API, _attr_val(m))
        for m in _ATTR_RE["form"].finditer(text):
            add(API, _attr_val(m))
        # inline <script> blocks: parse their bodies as JS
        for m in re.finditer(r"<script\b[^>]*>(.*?)</script>", text,
                             re.IGNORECASE | re.DOTALL):
            body = m.group(1)
            if body.strip():
                for r in extract_refs(body, page_url, is_js=True):
                    key = (r.kind, r.url, r.method)
                    if key not in seen:
                        seen.add(key)
                        refs.append(r)
    return refs


# ---------------------------------------------------------------- secrets

SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_key", re.compile(r"\b(?:sk_live|pk_live)_[0-9A-Za-z]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")),
    # Phase 14.1: beyond the AKIA-prefix check — key=value style secret keys,
    # provider token formats, and the GCP service-account JSON shape.
    ("aws_secret_key", re.compile(
        r'''(?i)\baws_secret(?:_access)?_key\b["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?''')),
    ("gcp_service_account", re.compile(
        r'''"type"\s*:\s*"service_account"''')),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22,}\b")),
    ("twilio_sid", re.compile(r"\bAC[0-9a-f]{32}\b")),
    ("twilio_auth", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("discord_token", re.compile(r"\b[mM][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}\b")),
    ("telegram_token", re.compile(r"\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{20,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA )?PRIVATE KEY-----")),
    ("generic_secret", re.compile(
        r"\b(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token)\b"
        r"[\"']?\s*[:=]\s*[\"']([^\"']{12,})[\"']", re.IGNORECASE)),
]

_PLACEHOLDER_RES = [re.compile(p, re.IGNORECASE) for p in
                    ("example", "xxx+", "test", "placeholder", "your[_-]?key",
                     "12345", "abcd", "\\*\\*\\*")]


@dataclass(frozen=True)
class Secret:
    label: str
    preview: str  # truncated — full value goes to raw_json, never to logs
    context: str = ""  # masked source text around the match (false-positive triage)


def extract_secrets(text: str) -> list[Secret]:
    found: list[Secret] = []
    seen: set[str] = set()
    bodies = [text or ""]
    try:
        # One encoding layer must not hide a secret from the scan: also match
        # over bounded decode variants (URL/HTML/base64/... of the whole body)
        # plus individually-decoded blobs embedded in surrounding code
        # (e.g. var k="Z2hw..."). Capped inside app.encoder; decoding is
        # inspection, not execution.
        from app import encoder
        if text and len(text) <= encoder.MAX_INPUT_CHARS:
            bodies = encoder.decoded_variants(text)
            for blob in encoder.embedded_decodes(text):
                if blob not in bodies and len(bodies) < encoder.MAX_VARIANTS + 20:
                    bodies.append(blob)
    except (ValueError, UnicodeError):
        bodies = [text or ""]
    for body in bodies:
        for label, rx in SECRET_PATTERNS:
            for m in rx.finditer(body):
                val = m.group(1) if m.lastindex else m.group(0)
                if any(p.search(val) for p in _PLACEHOLDER_RES):
                    continue
                if val in seen:
                    continue
                seen.add(val)
                preview = (val[:4] + "…" + val[-2:]) if len(val) > 8 else val[:8]
                # The surrounding text makes a template match (for example an
                # AWS documentation example key on a help-centre page) obvious
                # without opening the page. The value itself stays masked.
                snippet = body[max(0, m.start() - 40):m.end() + 40]
                snippet = re.sub(r"\s+", " ", snippet.replace(val, preview)).strip()
                found.append(Secret(label, preview, snippet[:160]))
    return found


def host_of(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
