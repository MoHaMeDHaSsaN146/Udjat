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

# JS call patterns whose first string argument is a URL.
_JS_CALL_RES = [
    re.compile(r"\bfetch\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE),
    re.compile(r"\baxios\s*\.\s*(?:get|post|put|delete|patch|head|request)\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE),
    re.compile(r"\bnew\s+WebSocket\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE),
    re.compile(r"\bnew\s+EventSource\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE),
    re.compile(r"\bsendBeacon\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE),
    re.compile(r"\$\s*\.\s*(?:get|post|ajax)\s*\(\s*[\"'`]([^\"'`]+)", re.IGNORECASE),
    re.compile(r"\bXMLHttpRequest\b.{0,200}?\bopen\s*\(\s*[\"'][A-Z]+[\"']\s*,\s*[\"'`]([^\"'`]+)", re.IGNORECASE | re.DOTALL),
]

# Any absolute http(s) URL literal (catches hardcoded base URLs / API roots).
_ABS_URL_RE = re.compile(r"https?://[^\s\"'`<>\\]+", re.IGNORECASE)

_SKIP_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "blob:", "about:")


def _clean(raw: str) -> str | None:
    u = raw.strip().strip("\"'").rstrip(".,;)")
    if not u or u.startswith(_SKIP_SCHEMES) or u.startswith("#"):
        return None
    return u


def extract_refs(text: str, page_url: str, is_js: bool) -> list[Ref]:
    """All outbound http(s) references in an HTML page or a JS file."""
    refs: list[Ref] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, raw: str) -> None:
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
        # normalize: drop fragment, keep path+query (query kept — API calls differ by it)
        norm = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc.lower(), parts.path or "", parts.query, ""))
        key = (kind, norm)
        if key in seen:
            return
        seen.add(key)
        refs.append(Ref(kind, norm, f"{kind} {norm[:120]} seen in {page_url[:120]}"))

    if is_js:
        for rx in _JS_CALL_RES:
            for m in rx.finditer(text):
                add(API, m.group(1))
        for m in _ABS_URL_RE.finditer(text):
            add(API, m.group(0))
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
                    key = (r.kind, r.url)
                    if key not in seen:
                        seen.add(key)
                        refs.append(r)
    return refs


# ---------------------------------------------------------------- secrets

SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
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


def extract_secrets(text: str) -> list[Secret]:
    found: list[Secret] = []
    seen: set[str] = set()
    for label, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(1) if m.lastindex else m.group(0)
            if any(p.search(val) for p in _PLACEHOLDER_RES):
                continue
            if val in seen:
                continue
            seen.add(val)
            preview = (val[:4] + "…" + val[-2:]) if len(val) > 8 else val[:8]
            found.append(Secret(label, preview))
    return found


def host_of(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
