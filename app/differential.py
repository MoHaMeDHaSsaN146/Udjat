"""Deterministic response fingerprints and shape comparison.

Every probe in this repository currently answers "did the response change?"
in its own way: a substring, a status code, a length ratio.  That is how a
timestamp becomes a finding.  This module gives every probe one vocabulary:

    fp = fingerprint(Response(status, headers, body))
    cmp = compare(baseline_fp, probe_fp, markers=[canary])

``compare`` is deliberately conservative.  ``identical`` and ``same_shape``
mean *no evidence of a difference*; they never mean "the target is safe".
A marker, a new error signature, a login redirect or a denied status is
reported before any similarity threshold is consulted.

What is normalised away
-----------------------
Values that change between two identical requests: CSRF/nonce tokens, JWTs,
UUIDs, long hex/base64 blobs, e-mail addresses, ISO timestamps, epoch numbers,
and 4+ digit numbers.  Header names are kept for a small security-relevant
set.  Values that can carry credentials (``Cookie``, ``Authorization``,
``Set-Cookie``) are never stored; only Set-Cookie *names* survive.

What this module does not prove
-------------------------------
It is a shape comparator, not an oracle.  JSON scalar values are represented
by their types, so two objects with the same schema compare as ``identical``
even when they belong to different users.  A caller that needs a content
claim must use a marker, an oracle in :mod:`app.oracles`, or an explicit
field comparison.  No network, no database, no project state.
"""
from __future__ import annotations

import hashlib
import html
from html.parser import HTMLParser
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

MAX_BODY_BYTES = 512 * 1024
MAX_WORDS = 4000
MAX_TOKENS = 800
MAX_SCHEMA_DEPTH = 4
MAX_SCHEMA_KEYS = 200
MAX_HTML_TAGS = 400
MAX_TEXT_FIELD = 120

IDENTICAL_HAMMING = 0
IDENTICAL_JACCARD = 0.98
SAME_SHAPE_HAMMING = 6
SAME_SHAPE_JACCARD = 0.75
DIFFERENT_JACCARD = 0.45

LABELS = (
    "identical",
    "same_shape",
    "content_delta",
    "error",
    "login_page",
    "auth_redirect",
    "denied",
    "different_shape",
    "unrelated",
)

_WORD_RE = re.compile(r"[a-z0-9_]{2,}")
_TAG_RE = re.compile(r"<[^>]+>")
_TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")
_SCRIPT_RE = re.compile(r"(?is)<(script|style)\b[^>]*>.*?</\1>")
_COMMENT_RE = re.compile(r"(?s)<!--.*?-->")
_INPUT_TAG_RE = re.compile(r"(?is)<input\b[^>]*>")
_INPUT_VALUE_RE = re.compile(
    r"(?is)(\bvalue\s*=\s*[\"'])([^\"']*)([\"'])")
_CHARSET_RE = re.compile(r"(?i)charset\s*=\s*[\"']?([A-Za-z0-9._-]+)")

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
    r"[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_LONG_HEX_RE = re.compile(r"\b[0-9a-f]{16,}\b", re.IGNORECASE)
_B64_RE = re.compile(
    r"\b(?=[A-Za-z0-9+/_-]*[A-Za-z])(?=[A-Za-z0-9+/_-]*\d)"
    r"[A-Za-z0-9+/_-]{24,}={0,2}\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_EPOCH_RE = re.compile(r"\b(?:1[5-9]\d{8}|2\d{9})(?:\d{3})?\b")
_NUM_RE = re.compile(r"\b\d{4,}\b")
_KV_SECRET_RE = re.compile(
    r"(?i)\b("
    r"access[-_]?token|refresh[-_]?token|id[-_]?token|"
    r"api[-_]?key|client[-_]?secret|private[-_]?key|"
    r"password|passwd|secret|csrf|xsrf|nonce|token|"
    r"request[-_]?id|trace[-_]?id|session[-_]?id|authenticity_token"
    r")([\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9._~+/=-]{6,})"
)

_ERROR_FAMILIES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sql", re.compile(
        r"(?i)(sql syntax|mysql_|mysqli_|pg_query|postgresql.{0,40}error|"
        r"ora-\d{4,}|sqlite.{0,40}error|unclosed quotation mark|"
        r"odbc.{0,40}driver|sequelize.{0,40}error)")),
    # A graph, ORM or XML parser names its own engine.  These sit before the
    # generic language families because a Neo4j error also says "SyntaxError"
    # (the node family) and an XML stack trace says org.xml.sax (java).
    ("neo4j", re.compile(
        r"(?i)(neo\.clienterror|org\.neo4j|cypher\.(?:syntax|client))")),
    ("orm", re.compile(r"(?i)(org\.hibernate|hibernate\.|jpql|antlr)")),
    ("xml", re.compile(
        r"(?i)(saxparseexception|not well-formed|xmlsyntaxerror|"
        r"org\.xml\.sax)")),
    ("java", re.compile(
        r"(?i)(java\.lang\.|javax\.|org\.springframework|org\.apache\.|"
        r"at java\.|servlet\.service)")),
    ("php", re.compile(
        r"(?i)(fatal error:|parse error:|warning:{0,40}on line|"
        r"illuminate\\|symfony\\|laravel|thinkphp)")),
    ("python", re.compile(
        r"(?i)(traceback \(most recent call last\)|django\.|werkzeug|"
        r"flask\.|jinja2\.|fastapi)")),
    ("dotnet", re.compile(
        r"(?i)(system\.[a-z0-9_.]+exception|microsoft\.aspnet|asp\.net|"
        r"__viewstate|stacktrace)")),
    ("node", re.compile(
        r"(?i)(typeerror:|referenceerror:|syntaxerror:|"
        r"at object\.<anonymous>|node_modules)")),
    ("ruby", re.compile(r"(?i)(actioncontroller|activerecord|\.rb:\d+:in)")),
)

_SECURITY_HEADERS = frozenset({
    "content-type", "location", "server", "x-powered-by", "cache-control",
    "vary", "age", "x-cache", "cf-cache-status", "content-security-policy",
    "x-frame-options", "access-control-allow-origin", "www-authenticate",
    "referrer-policy", "permissions-policy", "cross-origin-opener-policy",
})

_LOGIN_PATH_RE = re.compile(
    r"(?i)(?:/|^)(?:login|log-in|signin|sign-in|auth|sso|session/new|"
    r"users/sign_in|account/login)(?:[/?#]|$)"
)
_PASSWORD_INPUT_RE = re.compile(
    r"(?is)<input\b[^>]*\btype\s*=\s*[\"']?password")
_LOGIN_TITLE_RE = re.compile(
    r"(?i)\b(?:sign[\s-]?in|log[\s-]?in|login|authentication)\b")
_LOGIN_FORM_ACTION_RE = re.compile(
    r"(?is)<form\b[^>]*\baction\s*=\s*[\"'][^\"']*"
    r"(?:login|signin|sign-in|auth)[^\"']*[\"']")


@dataclass(frozen=True)
class Response:
    """The minimal response surface a comparator needs.

    ``headers`` accepts a mapping or a sequence of ``(name, value)`` pairs so
    ``http.client``, ``urllib`` and test fixtures can all be passed directly.
    """

    status: int
    headers: Mapping[str, str] | Sequence[tuple[str, str]] = field(
        default_factory=dict)
    body: bytes | str = ""
    url: str = ""
    elapsed_ms: float | None = None


@dataclass(frozen=True)
class Fingerprint:
    status: int
    status_class: int
    content_type: str
    length: int
    length_bucket: int
    title: str
    simhash: int
    tokens: frozenset[str]
    json_schema: str | None
    error_signature: str | None
    login_page: bool
    redirect: str | None
    headers: Mapping[str, str]
    timing_ms: int | None

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe evidence.  Never contains credential header values."""
        return {
            "status": self.status,
            "status_class": self.status_class,
            "content_type": self.content_type,
            "length": self.length,
            "length_bucket": self.length_bucket,
            "title": self.title,
            "simhash": self.simhash,
            "tokens": sorted(self.tokens),
            "json_schema": self.json_schema,
            "error_signature": self.error_signature,
            "login_page": self.login_page,
            "redirect": self.redirect,
            "headers": dict(self.headers),
            "timing_ms": self.timing_ms,
        }


@dataclass(frozen=True)
class Comparison:
    label: str
    hamming: int
    similarity: float
    same_schema: bool
    same_status: bool
    new_error: str | None
    marker_seen: bool
    detail: str

    @property
    def same_shape(self) -> bool:
        return self.label in ("identical", "same_shape")

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "hamming": self.hamming,
            "similarity": round(self.similarity, 4),
            "same_schema": self.same_schema,
            "same_status": self.same_status,
            "new_error": self.new_error,
            "marker_seen": self.marker_seen,
            "detail": self.detail,
        }


class _HTMLTokenParser(HTMLParser):
    """Collect structural names only; attribute values are never kept."""

    _ATTRS = frozenset({
        "id", "class", "name", "action", "method", "type", "role",
    })

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tokens: set[str] = set()
        self.tags = 0

    def handle_starttag(self, tag: str, attrs) -> None:  # noqa: ANN001
        self._start(tag, attrs)

    def handle_startendtag(self, tag: str, attrs) -> None:  # noqa: ANN001
        self._start(tag, attrs)

    def _start(self, tag: str, attrs) -> None:  # noqa: ANN001
        if self.tags >= MAX_HTML_TAGS:
            return
        self.tags += 1
        tag = (tag or "").lower()[:40]
        if tag:
            self.tokens.add("tag:" + tag)
        for name, value in attrs:
            name = (name or "").lower()
            if name not in self._ATTRS:
                continue
            cleaned = _collapse(_mask(str(value or "")))[:80].lower()
            if not cleaned:
                continue
            if name == "class":
                for part in cleaned.split()[:8]:
                    self.tokens.add("class:" + part)
            else:
                self.tokens.add(name + ":" + cleaned)

    def error(self, message: str) -> None:  # pragma: no cover - parser hook
        return None


def _collapse(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _decode(body: bytes | str, content_type: str = "") -> str:
    if isinstance(body, str):
        return body[:MAX_BODY_BYTES]
    try:
        raw = bytes(body)[:MAX_BODY_BYTES]
    except (TypeError, ValueError):
        return ""
    encoding = "utf-8"
    match = _CHARSET_RE.search(content_type or "")
    if match:
        encoding = match.group(1)
    try:
        return raw.decode(encoding, "replace")
    except LookupError:
        return raw.decode("utf-8", "replace")


def _mask_password_inputs(text: str) -> str:
    """Blank the value attribute of a password field, in either order."""
    if "<input" not in text.lower():
        return text

    def replace_tag(match: re.Match[str]) -> str:
        tag = match.group(0)
        if _PASSWORD_INPUT_RE.search(tag):
            tag = _INPUT_VALUE_RE.sub(r"\1*\3", tag)
        return tag

    return _INPUT_TAG_RE.sub(replace_tag, text)


def _mask(text: str) -> str:
    """Replace volatile values with ``*``; never used to hide a marker."""
    if not text:
        return ""
    text = _mask_password_inputs(text)
    text = _KV_SECRET_RE.sub(r"\1\2*", text)
    text = _JWT_RE.sub("*", text)
    text = _UUID_RE.sub("*", text)
    text = _LONG_HEX_RE.sub("*", text)
    text = _B64_RE.sub("*", text)
    text = _EMAIL_RE.sub("*", text)
    text = _TS_RE.sub("*", text)
    text = _EPOCH_RE.sub("*", text)
    text = _NUM_RE.sub("*", text)
    return text


def _strip_noise(text: str) -> str:
    text = _COMMENT_RE.sub(" ", text)
    return _SCRIPT_RE.sub(" ", text)


def _header_items(headers) -> list[tuple[str, str]]:  # noqa: ANN001
    if headers is None:
        return []
    if hasattr(headers, "items"):
        items = list(headers.items())
    else:
        try:
            items = list(headers)
        except TypeError:
            return []
    out: list[tuple[str, str]] = []
    for name, value in items:
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            out.extend((str(name), str(part)) for part in value)
        else:
            out.append((str(name), str(value)))
    return out


def _kept_headers(headers) -> tuple[dict[str, str], set[str]]:  # noqa: ANN001
    grouped: dict[str, list[str]] = {}
    cookie_names: set[str] = set()
    for name, value in _header_items(headers):
        lowered = name.strip().lower()
        if not lowered:
            continue
        if lowered == "set-cookie":
            first = value.split(";", 1)[0]
            if "=" in first:
                cookie = first.split("=", 1)[0].strip()
                if cookie:
                    cookie_names.add(cookie[:60])
            continue
        if lowered not in _SECURITY_HEADERS:
            continue
        grouped.setdefault(lowered, []).append(value.strip())
    kept = {name: _mask(", ".join(values))
            for name, values in grouped.items()}
    return kept, cookie_names


def _try_json(content_type: str, text: str) -> tuple[bool, Any]:
    lowered = (content_type or "").lower()
    stripped = text.lstrip()
    if not ("json" in lowered or stripped.startswith("{")
            or stripped.startswith("[")):
        return False, None
    if "html" in lowered:
        return False, None
    try:
        return True, json.loads(text)
    except (ValueError, TypeError):
        return False, None


def _schema(value: Any, depth: int = 0) -> str:
    if depth >= MAX_SCHEMA_DEPTH:
        return "..."
    if isinstance(value, dict):
        parts = []
        for key in sorted(value, key=lambda item: str(item))[:MAX_SCHEMA_KEYS]:
            parts.append(f"{str(key)[:60]}:{_schema(value[key], depth + 1)}")
        return "{" + ",".join(parts) + "}"
    if isinstance(value, list):
        kinds = sorted({_schema(item, depth + 1) for item in value[:5]})
        return "[" + "|".join(kinds) + "]"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "num"
    if value is None:
        return "null"
    return "str"


def _json_tokens(value: Any, prefix: str = "", depth: int = 0,
                 out: set[str] | None = None) -> set[str]:
    if out is None:
        out = set()
    if depth > MAX_SCHEMA_DEPTH or len(out) >= MAX_TOKENS:
        return out
    if isinstance(value, dict):
        for key in sorted(value, key=lambda item: str(item))[:MAX_SCHEMA_KEYS]:
            name = (prefix + str(key)).lower()[:MAX_TEXT_FIELD]
            out.add("json:" + name)
            _json_tokens(value[key], name + ".", depth + 1, out)
            if len(out) >= MAX_TOKENS:
                break
    elif isinstance(value, list):
        for item in value[:5]:
            _json_tokens(item, prefix + "[].", depth + 1, out)
    return out


def _html_tokens(text: str) -> set[str]:
    parser = _HTMLTokenParser()
    try:
        parser.feed(text)
        parser.close()
    except Exception:  # malformed markup must never fail a scan
        return set()
    return parser.tokens


def _text_tokens(text: str) -> set[str]:
    words = _WORD_RE.findall((text or "").lower())[:MAX_WORDS]
    tokens = set(words)
    for left, right in zip(words, words[1:]):
        if len(tokens) >= MAX_TOKENS:
            break
        tokens.add(left + " " + right)
    return tokens


def _simhash(tokens: Iterable[str]) -> int:
    counts = Counter(tokens)
    if not counts:
        return 0
    vector = [0] * 64
    for token, count in counts.items():
        digest = hashlib.blake2b(
            str(token).encode("utf-8", "replace"), digest_size=8).digest()
        value = int.from_bytes(digest, "big")
        weight = min(count, 5)
        for bit in range(64):
            vector[bit] += weight if (value >> bit) & 1 else -weight
    result = 0
    for bit in range(64):
        if vector[bit] > 0:
            result |= 1 << bit
    return result


def _error_family(text: str) -> str | None:
    sample = (text or "")[:200_000]
    for family, pattern in _ERROR_FAMILIES:
        if pattern.search(sample):
            return family
    return None


def _title(text: str) -> str:
    match = _TITLE_RE.search(text or "")
    if not match:
        return ""
    return _collapse(_mask(_TAG_RE.sub(" ", html.unescape(match.group(1)))))[
        :MAX_TEXT_FIELD].lower()


def _is_login_page(text: str, url: str) -> bool:
    """A password field plus a login title, path or form action.

    A 200 login page is a session gate, not content.  The check is
deliberately narrow: a password input alone (a change-password form, a
modal) is not enough; one login-shaped signal must agree.
    """
    if not _PASSWORD_INPUT_RE.search(text or ""):
        return False
    if _LOGIN_PATH_RE.search(url or ""):
        return True
    if _LOGIN_TITLE_RE.search(_title(text)):
        return True
    return bool(_LOGIN_FORM_ACTION_RE.search(text or ""))


def canonical_text(response: Response) -> str:
    """Normalised text for debugging and tests; secrets are masked.

    JSON is rendered as its schema because scalar values are content, not
    shape.  Everything else is whitespace-collapsed, comment/script-stripped
    and masked.
    """
    content_type = ""
    headers, _ = _kept_headers(response.headers)
    content_type = headers.get("content-type", "")
    raw = _decode(response.body, content_type)
    ok, value = _try_json(content_type, raw)
    if ok:
        return _schema(value)
    return _collapse(_mask(_strip_noise(raw)))


def fingerprint(response: Response) -> Fingerprint:
    """Build the fixed-size comparable view of one response."""
    kept, cookie_names = _kept_headers(response.headers)
    if cookie_names:
        kept["set-cookie-names"] = ",".join(sorted(cookie_names))
    content_type = kept.get("content-type", "").split(";", 1)[0].strip().lower()
    raw = _decode(response.body, kept.get("content-type", ""))
    ok, value = _try_json(content_type, raw)
    title = _title(raw)
    error = _error_family(raw)
    login_page = _is_login_page(raw, response.url)

    if ok:
        schema = _schema(value)
        tokens = _json_tokens(value)
        canonical = schema
    else:
        schema = None
        cleaned = _strip_noise(raw)
        masked = _mask(cleaned)
        tokens = _text_tokens(masked) | _html_tokens(cleaned)
        canonical = _collapse(masked)

    # Keep the token set bounded and deterministic before hashing.
    if len(tokens) > MAX_TOKENS:
        tokens = set(sorted(tokens)[:MAX_TOKENS])
    length = len(canonical)
    timing = None
    if response.elapsed_ms is not None:
        try:
            timing = int(float(response.elapsed_ms))
        except (TypeError, ValueError, OverflowError):
            timing = None
    location = kept.get("location") or None
    if location and not (300 <= int(response.status or 0) < 400):
        location = None
    return Fingerprint(
        status=int(response.status or 0),
        status_class=int(response.status or 0) // 100,
        content_type=content_type,
        length=length,
        length_bucket=int(math.log2(max(length, 1))),
        title=title,
        simhash=_simhash(tokens),
        tokens=frozenset(tokens),
        json_schema=schema,
        error_signature=error,
        login_page=login_page,
        redirect=location,
        headers=kept,
        timing_ms=timing,
    )


def _is_login_location(location: str | None) -> bool:
    if not location:
        return False
    return bool(_LOGIN_PATH_RE.search(location))


def compare(baseline: Fingerprint, probe: Fingerprint, *,
            markers: Sequence[str] = (), baseline_body: str = "",
            probe_body: str = "") -> Comparison:
    """Classify the difference between two fingerprints.

    ``markers`` are exact strings; a marker that is present only in the probe
    body is a controlled content delta and is reported before similarity.
    Bodies are only used for that membership check and are never stored.
    """
    hamming = (baseline.simhash ^ probe.simhash).bit_count()
    union = baseline.tokens | probe.tokens
    intersection = baseline.tokens & probe.tokens
    similarity = (len(intersection) / len(union)) if union else 1.0
    same_schema = baseline.json_schema == probe.json_schema
    same_status = baseline.status == probe.status

    marker_seen = False
    for marker in markers:
        if not marker:
            continue
        if marker in probe_body and marker not in baseline_body:
            marker_seen = True
            break

    new_error = None
    if probe.error_signature and probe.error_signature != baseline.error_signature:
        new_error = probe.error_signature

    login_redirect = (_is_login_location(probe.redirect)
                      and not _is_login_location(baseline.redirect))
    login_page = probe.login_page and not baseline.login_page
    denied = (probe.status in (401, 403) and baseline.status not in (401, 403))

    if new_error:
        label = "error"
    elif login_page:
        label = "login_page"
    elif login_redirect:
        label = "auth_redirect"
    elif denied:
        label = "denied"
    elif marker_seen:
        label = "content_delta"
    elif not same_status:
        label = "unrelated"
    elif (hamming <= IDENTICAL_HAMMING
          and same_schema and similarity >= IDENTICAL_JACCARD):
        label = "identical"
    elif (same_schema and hamming <= SAME_SHAPE_HAMMING
          and similarity >= SAME_SHAPE_JACCARD):
        label = "same_shape"
    elif similarity >= DIFFERENT_JACCARD:
        # A schema change is itself a shape change; require enough shared
        # tokens so an unrelated page is still reported as unrelated.
        label = "different_shape"
    else:
        label = "unrelated"

    parts = [
        f"status {baseline.status}->{probe.status}",
        f"simhash {hamming}",
        f"tokens {similarity:.2f}",
        "schema=same" if same_schema else "schema=diff",
    ]
    if new_error:
        parts.append("new-error=" + new_error)
    if marker_seen:
        parts.append("marker=seen")
    if login_page:
        parts.append("login-page")
    if login_redirect:
        parts.append("login-redirect")
    if denied:
        parts.append("denied")
    return Comparison(
        label=label,
        hamming=hamming,
        similarity=similarity,
        same_schema=same_schema,
        same_status=same_status,
        new_error=new_error,
        marker_seen=marker_seen,
        detail="; ".join(parts),
    )
