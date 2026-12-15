"""js_analysis: fetch pages + same-domain JS, extract the attack-surface graph.

Populates `relationships` (calls_api | links_to | cors_allows) by pattern
matching over already-collected + freshly-fetched pages/JS — no LLM.

Hard Rule 6 respected strictly:
- Only same-root-domain URLs are ever FETCHED. Anything off-domain is
  recorded (unconfirmed host + edge) but never requested.
- Off-domain hosts enter `hosts` with status='unknown' plus an
  `external_ref` finding — flagged as unconfirmed assets, never silent.

Writes relationships + unconfirmed hosts directly (scan._persist only knows
hosts/endpoints/tech/findings). Returns findings for the rest.
"""

from __future__ import annotations

import hashlib
import json
import logging
import posixpath
import re
import sqlite3
import urllib.parse
import urllib.request
from app.scope import urlopen as target_urlopen, check_or_raise
from pathlib import Path

from app import adapters, db
from app.auth_stage import AuthStage
from app.collectors import _jsparse, _shell
from app.models import Finding, Project
from app.normalize import endpoint_path as _norm_path
from app.runtime import current

log = logging.getLogger(__name__)

MAX_PAGES = 40
MAX_JS = 15
# Bundled SPA entrypoints routinely exceed 300KB (PracticeC's main.js is
# 1.2MB), and a cap that cuts before the API table hides real routes such as
# /rest/products/search. Keep the read bounded, but large enough for the
# application's own bundle; JS bodies are never executed.
MAX_BYTES = 2_000_000
MAX_MAPS = 5
REQ_TIMEOUT = 15
KATANA_TIMEOUT = 300
KATANA_MAX_HOSTS = 10
MAX_SINKS_PER_HOST = 200
#: jsluice is a local NDJSON parser over bodies this collector already fetched
#: (stdin only, no target traffic). Two process spawns per file, so it runs on
#: the first files of the queue, not every one of them.
MAX_JSLUICE_FILES = 40
MAX_JSLUICE_REFS = 200
MAX_JSLUICE_SECRETS = 50


def parse_jsluice_urls(text: str) -> list[str]:
    """Pure parser: `jsluice urls -j` NDJSON -> unique raw URLs.

    The tool emits one line per syntactic occurrence (fetch call, string
    literal, ...), so the same URL repeats; order is first-seen.
    """
    urls: list[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        url = item.get("url") if isinstance(item, dict) else None
        if isinstance(url, str) and url and url not in urls:
            urls.append(url)
    return urls


def _mask_secret(value: str) -> str:
    """Never store a whole candidate secret; enough to locate it, not to use it."""
    if not value:
        return ""
    if len(value) <= 8:
        return value[:2] + "..."
    return value[:4] + "..." + value[-2:]


def parse_jsluice_secrets(text: str) -> list[dict]:
    """Pure parser: `jsluice secrets -j` NDJSON -> redacted candidate rows."""
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "").strip()
        if not kind:
            continue
        raw = ""
        data = item.get("data")
        if isinstance(data, dict):
            for value in data.values():
                if isinstance(value, str) and value:
                    raw = value
                    break
        elif isinstance(data, str):
            raw = data
        key = (kind, raw)
        if not raw or key in seen:
            continue
        seen.add(key)
        out.append({"label": kind, "preview": _mask_secret(raw),
                    "severity": item.get("severity")})
    return out


def _jsluice(body: str) -> tuple[list[str], list[dict]]:
    """Run jsluice locally on one already-fetched body (never a target call)."""
    if not body or _shell.which("jsluice") is None:
        return [], []
    text = body[:MAX_BYTES]
    urls_res = _shell.run(["jsluice", "urls", "-j"], timeout=30,
                          input_text=text)
    secrets_res = _shell.run(["jsluice", "secrets", "-j"], timeout=30,
                             input_text=text)
    urls = (parse_jsluice_urls(urls_res.stdout)
            if urls_res.returncode == 0 else [])
    secrets = (parse_jsluice_secrets(secrets_res.stdout)
               if secrets_res.returncode == 0 else [])
    return urls, secrets

# Client-side sink vocabulary. A hit is NOT exploitability and is never turned
# into a suggestion: this inventory answers the question the matcher could not
# ask at all (the entire library is server-side tokens) — did this page put
# data into a dangerous DOM/JS sink? Measured on PracticeC.shop 2026-10-28,
# where four declared classes live on /blog and the tool saw 15 JS files without
# ever looking inside them for sinks.
_SINK_PATTERNS = {
    "innerhtml": re.compile(r"\.innerHTML\s*\+?=", re.I),
    "outerhtml": re.compile(r"\.outerHTML\s*\+?=", re.I),
    "document-write": re.compile(r"document\.write(?:ln)?\s*\(", re.I),
    "eval": re.compile(r"\beval\s*\("),
    "function-ctor": re.compile(r"new\s+Function\s*\("),
    "location-assign": re.compile(
        r"(?:\blocation\s*=\s*[^=]|\blocation\.(?:href|assign|replace)\s*=\s*[^=])"),
    "proto-pollution": re.compile(r"__proto__|\[\s*['\"]prototype['\"]\s*\]"),
    # CVE-2019-11358 / EDB 52141: a deep jQuery merge is the sink that copies
    # an attacker-shaped __proto__ key onto Object.prototype.  This is an
    # inventory hit, not exploitability; the gadget still has to read the
    # polluted property into an executable DOM sink.
    "jquery-extend": re.compile(
        r"(?:\$|jQuery)\s*\.\s*extend\s*\(\s*true\s*,", re.I),
    "jquery-html": re.compile(
        r"(?:\$|jQuery)\s*\([^)]{0,120}\)\s*\.\s*html\s*\(", re.I),
    "postmessage-listener": re.compile(
        r"addEventListener\s*\(\s*['\"]message['\"]", re.I),
    # Framework escape hatches that mark a value as trusted HTML/script. A hit
    # is still inventory, but these were invisible before (measured
    # 2026-12-14 on bitoasis-vdp: Angular bypassSecurityTrustHtml is called
    # 2/3/1/1 times in the app chunks and no sink row mentioned it).
    "angular-bypass-security-trust": re.compile(
        r"bypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl|Svg)\s*\(",
        re.I),
    "react-dangerously-set-inner-html": re.compile(
        r"dangerouslySetInnerHTML"),
    "vue-v-html": re.compile(r"\bv-html\s*=", re.I),
    "svelte-raw-html": re.compile(r"\{@html\s"),
    "srcdoc": re.compile(r"\.srcdoc\s*="),
}

# Vendor/library fingerprints. A sink found only inside a library (a chart
# package, a chat widget, a replay SDK) is not the application's code: the
# old finding could not say which, so every triage pass had to disprove each
# row by hand (measured 2026-12-14: 17/17 js_sink rows on bitoasis-vdp were
# vendor code). The verdict is one extra field, never a silent drop.
_VENDOR_SIGNATURES = (
    ("lottie", re.compile(r"lottie|bodymovin", re.I)),
    ("sentry", re.compile(r"__SENTRY__|@sentry/|sentry\.min\.js|sentry[-_.]bundle", re.I)),
    ("rrweb", re.compile(r"rrweb", re.I)),
    ("tradingview", re.compile(r"charting_library|tradingview", re.I)),
    ("jquery", re.compile(
        r"jQuery v\d|jquery(?:[-.][\d.]+)?\.min\.js|jquery[-.]\d[\d.]*\.js", re.I)),
    ("zendesk", re.compile(r"zendesk|helpkit", re.I)),
    ("auth0", re.compile(r"auth0", re.I)),
)


def vendor_of(url: str, body: str) -> str:
    """Library name when the URL or the body head matches a known banner."""
    probe = str(url or "") + "\n" + str(body or "")[:6000]
    for name, rx in _VENDOR_SIGNATURES:
        if rx.search(probe):
            return name
    return ""


def _body_hash(body: str) -> str:
    """Whitespace-normalised SHA-256 of a file body.

    Two chunk files can carry the same service code (measured 2026-12-14:
    chunk-YQQF2ZVS.js and chunk-XQSZ2YL6.js on bitoasis-vdp), so every
    finding inside them was counted twice.
    """
    normalised = re.sub(r"\s+", " ", str(body or "")[:MAX_BYTES]).strip()
    return hashlib.sha256(normalised.encode("utf-8", "replace")).hexdigest()


_GRAPHQL_OP_RE = re.compile(
    r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)"
    r"\s*(?:\([^)]{0,400}\))?\s*(?:@[A-Za-z_][^{\n]{0,120})?\{")


def graphql_operations(text: str, limit: int = 200) -> list[dict]:
    """Operation inventory from JavaScript text.

    The real attack surface of a GraphQL target is the named operations in the
    client bundle; graphql_detect only probes paths (measured 2026-12-14:
    62 queries and 63 mutations were extracted by hand from the bitoasis
    bundles while the scanner reported none). ``interpolated`` marks a document
    that splices a template variable into the query text — a code smell, not a
    finding by itself.
    """
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for match in _GRAPHQL_OP_RE.finditer(str(text or "")):
        kind, name = match.group(1), match.group(2)
        if (kind, name) in seen:
            continue
        seen.add((kind, name))
        window = text[match.start():match.start() + 600]
        out.append({"kind": kind, "name": name,
                    "interpolated": "${" in window})
        if len(out) >= limit:
            break
    return out

# A message listener that never reads ``event.origin`` accepts a message from
# any window that can reach the page.  The listener and the check are two
# different statements, so this needs a window rather than one regex: the
# origin test may sit in a helper the listener calls, which is why a hit here
# is an inventory shape and not a finding.
_POSTMESSAGE_LISTENER = re.compile(
    r"addEventListener\s*\(\s*['\"]message['\"]", re.I)
_ORIGIN_READ = re.compile(r"\.origin\b")
_POSTMESSAGE_WINDOW = 500

# A session-shaped value written into web storage outlives the tab and is
# readable by any script on the origin, unlike an HttpOnly cookie.  Key and
# value are both searched: `setItem('cfg', token)` is the same sink as
# `setItem('token', value)`.
_STORAGE_WRITE = re.compile(
    r"(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*"
    r"(['\"])([^'\"]{1,80})\1\s*,\s*([^)]{0,200})\)", re.I)
_TOKEN_WORD = re.compile(
    r"(token|jwt|bearer|auth|session|credential|api[_-]?key|secret)", re.I)

# A postMessage call whose targetOrigin is the literal "*" hands the message to
# any window that has a reference to this one, so a page that also reads
# secrets from its own DOM leaks them across origins.  The receiving side is
# what a wildcard listener exposes; this is the sending side, and the two are
# separate bugs.
_POSTMESSAGE_WILDCARD = re.compile(
    r"\.postMessage\s*\([^;]{0,300}?,\s*(['\"])\*\1\s*[,)]", re.I)


def _message_listener_without_origin(body: str) -> int:
    """Listeners with no ``.origin`` read in the following window."""
    hits = 0
    for match in _POSTMESSAGE_LISTENER.finditer(body):
        window = body[match.end():match.end() + _POSTMESSAGE_WINDOW]
        if not _ORIGIN_READ.search(window):
            hits += 1
    return hits


def _storage_token_writes(body: str) -> int:
    """``setItem`` calls whose key or value names a session-shaped value."""
    hits = 0
    for match in _STORAGE_WRITE.finditer(body):
        key, value = match.group(2), match.group(3)
        if _TOKEN_WORD.search(key) or _TOKEN_WORD.search(value):
            hits += 1
    return hits


def sink_hits(body: str) -> dict[str, int]:
    """sink name -> number of textual hits in one page or script."""
    if not body:
        return {}
    hits = {name: len(pattern.findall(body))
            for name, pattern in _SINK_PATTERNS.items()
            if pattern.search(body)}
    listeners = _message_listener_without_origin(body)
    if listeners:
        hits["postmessage-no-origin"] = listeners
    storage = _storage_token_writes(body)
    if storage:
        hits["web-storage-token"] = storage
    wildcard = len(_POSTMESSAGE_WILDCARD.findall(body))
    if wildcard:
        hits["postmessage-wildcard-target"] = wildcard
    return hits
UA = "Mozilla/5.0 (Udjat phase4)"

# katana enhancement tier (Phase 14.1): JS-crawl + known-files +
# form-extraction. Flag names are verified against `katana -h` at runtime —
# if the installed version renamed them, the tier is skipped with a log
# line (re-verify on Kali) instead of failing the collector.
KATANA_REQUIRED_FLAGS = ("-jc", "-kf", "-fx")
KATANA_OPTIONAL_FLAGS = ("-silent", "-d", "-rl", "-cs")

# `//# sourceMappingURL=...` trailer comment inside a .js body.
SOURCEMAP_TRAILER_RE = re.compile(r"sourceMappingURL\s*=\s*([^\s*'\";]+)")

# Phase 17.9 source reconstruction (evidence only, never executed): bounded
# writes of sourcesContent under workdir/sourcemaps/<host>/. sourceRoot or
# `sources` entries trying to escape the store are refused and COUNTED —
# traversal never writes outside the project store, coverage stays explicit.
RECON_MAX_FILES = 100
RECON_MAX_FILE_BYTES = 200_000
RECON_TOTAL_BYTES = 2_000_000
_SAFE_HOST_RE = re.compile(r"[^A-Za-z0-9._-]")

# Well-known third-party SaaS/social/CDN/analytics domains. Virtually every
# site embeds a handful of these (share buttons, pixels, web fonts, JS
# CDNs) — they are not part of the target's attack surface, so recording
# them as "unconfirmed asset" findings is pure noise, not signal. Anything
# NOT in this list still gets recorded as before (Hard Rule 6 unaffected).
NOISE_DOMAINS = {
    "facebook.com", "facebook.net", "fbcdn.net", "instagram.com",
    "twitter.com", "x.com", "t.co", "linkedin.com", "licdn.com",
    "youtube.com", "youtu.be", "ytimg.com", "googlevideo.com",
    "tiktok.com", "pinterest.com", "snapchat.com", "reddit.com",
    "google.com", "google-analytics.com", "googletagmanager.com",
    "googleapis.com", "gstatic.com", "doubleclick.net", "googlesyndication.com",
    "recaptcha.net", "gravatar.com", "wp.com", "disqus.com",
    "hotjar.com", "clarity.ms", "addthis.com", "addtoany.com",
    "sharethis.com", "vimeo.com", "cloudflare.com", "cdn-cgi",
    "jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com", "bootstrapcdn.com",
    "fontawesome.com", "fonts.googleapis.com", "fonts.gstatic.com",
    "polyfill.io", "stripe.com", "paypal.com", "paypalobjects.com",
    "intercom.io", "zendesk.com", "crisp.chat", "tawk.to",
    "mailchimp.com", "hubspot.com", "segment.com", "amplitude.com",
    "sentry.io", "newrelic.com", "cloudfront.net", "akamai.net",
    "akamaihd.net", "wa.me", "whatsapp.com",
}


def _is_noise(hostname: str) -> bool:
    h = hostname.lower()
    return any(h == d or h.endswith("." + d) for d in NOISE_DOMAINS)


def _same_root(candidate: str, root: str) -> bool:
    c = candidate.lower()
    return c == root or c.endswith("." + root)


def _fetch(url: str, headers: dict[str, str] | None = None
           ) -> tuple[str, dict[str, str], str]:
    """Returns (final_url, lowercased headers, body head ≤ MAX_BYTES).

    ``headers`` carries the run's host-bound session material from the auth
    stage; without it a JS bundle behind a login wall is never fetched an
    authenticated copy, so its API routes stay invisible.

    Raises OSError / ValueError / TimeoutError on failure.
    """
    request_headers = {"User-Agent": UA}
    request_headers.update(headers or {})
    req = urllib.request.Request(url, headers=request_headers)
    with target_urlopen(req, timeout=REQ_TIMEOUT) as resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        final = resp.url
        body = resp.read(MAX_BYTES + 1)[:MAX_BYTES].decode("utf-8", "replace")
        return final, headers, body


def _base_for(host: str, cache: dict[str, str | None],
              base_url: str = "") -> str | None:
    """Concrete origin for this host, or None when nothing answers.

    A port-qualified project passes its recorded origin: probing 80/443 for a
    target served on :8080 always fails and silently yields zero pages.
    """
    if host in cache:
        return cache[host]
    base: str | None = None
    if base_url:
        parts = urllib.parse.urlsplit(base_url)
        if (parts.hostname or "").lower() == host.lower():
            base = base_url.rstrip("/")
    if base is None:
        for scheme in ("https", "http"):
            try:
                _fetch(f"{scheme}://{host}/")
                base = f"{scheme}://{host}"
                break
            except (OSError, ValueError, TimeoutError):
                continue
    cache[host] = base
    return base


def _katana_supported() -> set[str] | None:
    """Flags the installed katana actually supports, or None if absent.

    None = binary missing (warn-and-skip tier). Empty/absent required flags
    = version drift (warn-and-skip tier, re-verify flag names on Kali).
    """
    res = _shell.run(["katana", "-h"], timeout=20)
    if res.missing_binary:
        log.warning("katana not on PATH — js katana tier skipped (current behavior unchanged)")
        return None
    text = (res.stdout or "") + (res.stderr or "")
    return {f for f in KATANA_REQUIRED_FLAGS + KATANA_OPTIONAL_FLAGS if f in text}


def _via_katana(project: Project, root: str, bases: list[tuple[str, str]],
                proxy: str | None = None) -> list[tuple[str, str]] | None:
    """katana -jc -kf -fx discovery per host; None when the tier is unavailable.

    Every returned URL is same-root AND scope-checked — katana output is
    untrusted input, not authority. Usage errors (rc/usage text) also yield
    None (tier didn't run) rather than [] (ran clean).

    ``proxy`` is the metered loopback gateway; ``-dr`` and ``-proxy`` are the
    flags the bounded profile requires, so a command without them is refused
    by the shell gate before katana starts.
    """
    supported = _katana_supported()
    if supported is None:
        return None
    if any(f not in supported for f in KATANA_REQUIRED_FLAGS):
        log.warning("katana present but lacks %s — tier skipped (verify flags with `katana -h` on Kali)",
                    [f for f in KATANA_REQUIRED_FLAGS if f not in supported])
        return None
    found: list[tuple[str, str]] = []
    for host, base in bases[:KATANA_MAX_HOSTS]:
        # -kf takes a VALUE (all|robotstxt|sitemapxml). Writing `-kf -fx`
        # hands katana "-fx" as that value and it exits 2 with an empty
        # stderr — measured locally against katana 1.8.0.
        cmd = ["katana", "-u", base + "/", "-jc", "-kf", "all", "-fx", "-dr"]
        if proxy:
            cmd += ["-proxy", proxy]
        if "-silent" in supported:
            cmd.append("-silent")
        if "-d" in supported:
            # -kf all needs depth 3 to crawl robots.txt and sitemap.xml.
            cmd += ["-d", "3"]
        if "-rl" in supported:
            cmd += ["-rl", "5"]
        if "-cs" in supported:
            cmd += ["-cs", "^https?://" + re.escape(host) + r"(?::\d+)?/"]
        res = _shell.run(cmd, timeout=KATANA_TIMEOUT)
        if res.missing_binary or res.timed_out:
            continue
        if res.returncode not in (0, 1) or "flag provided but not defined" in (res.stderr or ""):
            log.warning("katana tier did not run for %s (rc=%s) — continuing without it",
                        host, res.returncode)
            continue
        for line in (res.stdout or "").splitlines():
            line = line.strip()
            if not line.startswith(("http://", "https://")):
                continue
            try:
                check_or_raise(line, project.project_dir)
            except (PermissionError, ValueError):
                continue
            target = _jsparse.host_of(line)
            if target and _same_root(target, root):
                found.append((target, line))
    return found


def _sourcemap_url(js_body: str, js_url: str) -> str | None:
    """Matching .map URL from the trailer comment, else the sibling guess.

    Returns None when neither exists as a candidate (caller still checks
    same-root + fetches bounded). Never raises.
    """
    try:
        trailers = SOURCEMAP_TRAILER_RE.findall(js_body[-2000:])
        if trailers:
            return urllib.parse.urljoin(js_url, trailers[-1].strip())
        parts = urllib.parse.urlsplit(js_url)
        if parts.path.lower().endswith(".js"):
            return urllib.parse.urlunsplit(
                (parts.scheme, parts.netloc, parts.path + ".map", "", ""))
    except ValueError:
        return None
    return None


def _sourcemap_paths(map_body: str, map_url: str) -> list[tuple[str, str]] | None:
    """Original (host, path) pairs from a source-map's `sources` array.

    Returns None when the body is not a valid source map at all (caller
    records nothing — a broken fetch is not a finding); an empty list for
    a valid-but-empty map. Bounded.
    """
    try:
        data = json.loads(map_body)
    except ValueError:
        return None
    sources = data.get("sources") if isinstance(data, dict) else None
    if not isinstance(sources, list):
        return None
    out: list[str] = []
    for src in sources[:200]:
        if not isinstance(src, str) or not src.strip():
            continue
        cleaned = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]*/", "/", src.strip())
        abs_url = urllib.parse.urljoin(map_url, cleaned)
        try:
            parts = urllib.parse.urlsplit(abs_url)
        except ValueError:
            continue
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        path = _norm_path(abs_url)
        if len(path) <= 500:
            out.append((_jsparse.host_of(abs_url), path))
    return out


def _safe_relative(source: str) -> str | None:
    """Traversal-safe relative store path for a reconstructed source, or None.

    Refuses absolute paths, drive letters, backslash tricks, null bytes and
    any `..` segment after normalization — such entries are counted, never
    written (a malicious map cannot escape workdir/sourcemaps/<host>/).
    """
    if not source or "\x00" in source:
        return None
    cleaned = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]*/", "", source.strip())
    cleaned = cleaned.replace("\\", "/").lstrip("/")
    if re.match(r"^[A-Za-z]:", cleaned):
        return None
    normalized = posixpath.normpath(cleaned)
    if normalized in (".", "..") or normalized.startswith("../") or "/../" in f"/{normalized}/":
        return None
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    if len("/".join(parts)) > 400:
        return None
    return "/".join(parts)


def reconstruct_sources(workdir: Path, host: str, map_url: str,
                        map_body: str) -> dict:
    """Write a map's sourcesContent into the project store as evidence.

    Bounded (file count/size/total) and traversal-safe. Returns explicit
    coverage counters: files, empty, oversized, traversal_skipped, total_cap,
    corrupt, sections_unsupported. Never executes or evaluates anything.
    """
    counts = {"files": 0, "empty": 0, "oversized": 0, "traversal_skipped": 0,
              "total_cap": 0, "corrupt": 0, "sections_unsupported": 0}
    try:
        data = json.loads(map_body)
    except ValueError:
        counts["corrupt"] = 1
        return counts
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        if isinstance(data, dict) and isinstance(data.get("sections"), list):
            counts["sections_unsupported"] = 1
        else:
            counts["corrupt"] = 1
        return counts
    sources = data.get("sources") or []
    contents = data.get("sourcesContent")
    if not isinstance(contents, list):
        return counts
    source_root = data.get("sourceRoot")
    if not isinstance(source_root, str):
        source_root = ""
    safe_host = _SAFE_HOST_RE.sub("_", (host or "unknown").lower())[:100] or "unknown"
    root = Path(workdir) / "sourcemaps" / safe_host
    written_total = 0
    pending: list[tuple[Path, str]] = []
    for index, content in enumerate(contents[:RECON_MAX_FILES]):
        if counts["files"] + len(pending) >= RECON_MAX_FILES:
            break
        if not isinstance(content, str) or not content:
            counts["empty"] += 1
            continue
        name = sources[index] if index < len(sources) else f"source-{index}.txt"
        if not isinstance(name, str):
            counts["traversal_skipped"] += 1
            continue
        combined = f"{source_root.rstrip('/')}/{name}" if source_root else name
        relative = _safe_relative(combined)
        if relative is None:
            counts["traversal_skipped"] += 1
            continue
        payload = content.encode("utf-8", "replace")
        if len(payload) > RECON_MAX_FILE_BYTES:
            counts["oversized"] += 1
            continue
        if written_total + len(payload) > RECON_TOTAL_BYTES:
            counts["total_cap"] += 1
            continue
        written_total += len(payload)
        pending.append((root / relative, content))
    if pending:
        try:
            for target, content in pending:
                target.parent.mkdir(parents=True, exist_ok=True)
                resolved = target.resolve()
                store = root.resolve()
                if not str(resolved).startswith(str(store)):
                    counts["traversal_skipped"] += 1
                    continue
                target.write_text(content, encoding="utf-8")
                counts["files"] += 1
        except OSError as exc:
            log.debug("sourcemap reconstruction write failed: %s", exc)
    return counts


def run(project: Project, workdir: Path) -> list[Finding]:
    root = project.root_target.lower()
    scan_id = db.current_scan_id(project.db_path)
    hosts = db.list_hostnames(project.db_path) or [root]
    endpoints = db.list_endpoints(project.db_path)
    auth = AuthStage(project)

    def fetch(url: str) -> tuple[str, dict[str, str], str]:
        """One JS/page fetch with the run's host-bound session attached."""
        return _fetch(url, headers=auth.headers_for(url))

    findings: list[Finding] = []
    seen_edges: set[tuple[int, int | None, str]] = set()
    seen_unconfirmed: set[str] = set()
    seen_ep: set[tuple[str, str]] = set()
    base_cache: dict[str, str | None] = {}
    host_id_cache: dict[str, int] = {}
    ep_count = 0
    maps_count = 0
    katana_count = 0

    def host_id(hostname: str) -> int:
        if hostname not in host_id_cache:
            # scan_id is set mid-scan; standalone runs fall back to the newest
            # scan row (documented; keeps first/last-seen honest).
            sid = scan_id
            if sid is None:
                sid = db.current_scan_id(project.db_path) or 0
            host_id_cache[hostname] = db.upsert_host(
                project.db_path, hostname, root if _same_root(hostname, root)
                else ".".join(hostname.split(".")[-2:]),
                sid, is_root=(hostname == root))
        return host_id_cache[hostname]

    def emit_endpoint(target_host: str, url: str, via: str,
                      ref: _jsparse.Ref | None = None) -> None:
        """Phase 14.1: same-root JS references are ALSO endpoint discovery.

        The graph deliberately drops self-edges (noise for the graph), but
        that same data is signal for endpoint discovery — it feeds
        param_discovery and the Fuzzer. Off-domain targets are never
        emitted (no silent scope expansion); persistence merges sources.
        """
        nonlocal ep_count
        try:
            parts = urllib.parse.urlsplit(url)
        except ValueError:
            return
        host = (parts.hostname or "").lower()
        if not host or not _same_root(host, root):
            return
        path = _norm_path(url)
        if len(path) > 500:
            return
        method = (ref.method if ref else "") or ""
        body_fields = tuple(ref.body_fields) if ref else ()
        body_format = (ref.body_format if ref else "") or ""
        key = (host, path, method)
        if key in seen_ep:
            return
        seen_ep.add(key)
        ep_count += 1
        raw = {"via": via}
        if method:
            raw["method"] = method
        if body_fields:
            raw["body_fields"] = list(body_fields)
            raw["body_format"] = body_format or "json"
        findings.append(Finding(
            hostname=host, category="INFO", kind="endpoint",
            value=f"{host}{path}", endpoint_path=path,
            endpoint_method=method or None, endpoint_source="js_analysis",
            raw_json=json.dumps(raw)))

    def record(source_host: str, ref: _jsparse.Ref,
               source_url: str = "") -> None:
        target = _jsparse.host_of(ref.url)
        if not target or target == source_host:
            return  # skip self-edges — they add noise, not signal
        if not _same_root(target, root) and _is_noise(target):
            return  # known third-party SaaS/social/CDN embed — not attack surface
        sid = host_id(source_host)
        if _same_root(target, root):
            tid: int | None = host_id(target)
        else:
            tid = db.upsert_unconfirmed_host(project.db_path, target, scan_id)
            if target not in seen_unconfirmed:
                seen_unconfirmed.add(target)
                findings.append(Finding(
                    hostname=target, category="INFO", kind="external_ref",
                    value=f"{target} referenced by {source_host} (unconfirmed asset)",
                    raw_json=json.dumps({"referred_by": source_host,
                                         "evidence": ref.evidence[:300]})))
        key = (sid, tid, ref.kind)
        if key in seen_edges:
            return
        seen_edges.add(key)
        try:
            db.add_relationship(project.db_path, sid, tid, ref.kind,
                                ref.evidence[:500], scan_id)
        except (OSError, ValueError) as exc:
            log.debug("relationship insert failed: %s", exc)
        # Host-level relationships answer "which host calls which".  The
        # page-level edge preserves the source page/script and the exact
        # target URL, so the unified graph can draw a real arrow instead of
        # collapsing every call into one host line.
        if source_url and _same_root(target, root):
            kind = ("websocket" if ref.url.lower().startswith(("ws://", "wss://"))
                    else ref.kind)
            try:
                db.add_endpoint_edge(
                    project.db_path, source_url=source_url,
                    target_url=ref.url, relation_kind=kind,
                    method=ref.method, evidence=ref.evidence[:500],
                    source_mode="auth" if auth.attached else "anon",
                    scan_id=scan_id)
            except (OSError, ValueError, sqlite3.Error) as exc:
                log.debug("page relationship insert failed: %s", exc)

    def handle_response(source_host: str, url: str, headers: dict, body: str) -> None:
        acao = headers.get("access-control-allow-origin", "")
        if acao:
            sid = host_id(source_host)
            skip_edge = False
            if acao.strip() == "*":
                tid = None
            else:
                origin_host = _jsparse.host_of(acao)
                if not origin_host:
                    tid = None
                elif _same_root(origin_host, root):
                    tid = host_id(origin_host)
                else:
                    if _is_noise(origin_host):
                        # Known tracker/social origin: the SOURCE's policy is
                        # still recorded below, but no misleading graph edge.
                        tid, skip_edge = None, True
                    else:
                        tid = db.upsert_unconfirmed_host(
                            project.db_path, origin_host, scan_id)
                        if origin_host not in seen_unconfirmed:
                            seen_unconfirmed.add(origin_host)
                            findings.append(Finding(
                                hostname=origin_host, category="INFO", kind="external_ref",
                                value=f"{origin_host} allowed by CORS on {source_host} "
                                      "(unconfirmed asset)",
                                raw_json=json.dumps({"referred_by": source_host,
                                                     "via": "cors",
                                                     "evidence": acao[:300]})))
            key = (sid, tid, "cors_allows")
            if not skip_edge and key not in seen_edges:
                seen_edges.add(key)
                try:
                    db.add_relationship(project.db_path, sid, tid, "cors_allows",
                                        f"Access-Control-Allow-Origin: {acao[:200]} "
                                        f"on {url[:200]}", scan_id)
                except (OSError, ValueError) as exc:
                    log.debug("cors relationship failed: %s", exc)
            acc = headers.get("access-control-allow-credentials", "")
            credited = acc.strip().lower() == "true"
            if acao.strip() == "*" and not credited:
                # A wildcard on a normal GET is a policy observation, not a
                # vulnerability: the browser refuses credentialed reads, and
                # the program excludes CORS on non-sensitive endpoints.  The
                # old code called every ACAO a cors_policy finding.
                findings.append(Finding(
                    hostname=source_host, category="INFO",
                    kind="cors_policy",
                    value=f"ACAO * without credentials on {source_host}",
                    raw_json=json.dumps({
                        "url": url[:300], "acao": "*",
                        "credentials": False, "impact": "none proven",
                        "note": "a browser blocks credentialed reads from a "
                                "wildcard origin",
                        "claim": {
                            "url": url[:1000], "method": "GET",
                            "header": {
                                "name": "access-control-allow-origin",
                                "value": "*"}}})))
            else:
                findings.append(Finding(
                    hostname=source_host, category="CONFIG",
                    kind="cors_policy",
                    value=f"CORS {acao[:120]} on {source_host}",
                    raw_json=json.dumps({"url": url[:300],
                                         "acao": acao[:300],
                                         "credentials": credited,
                                         "claim": {
                                             "url": url[:1000],
                                             "method": "GET",
                                             "header": {
                                                 "name": "access-control-"
                                                         "allow-origin",
                                                 "value": acao[:300]}}})))
            # ACAO:* COMBINED with Allow-Credentials:true is a distinct,
            # real misconfig: the browser will send cookies to any origin.
            if acao.strip() == "*" and credited:
                findings.append(Finding(
                    hostname=source_host, category="CONFIG",
                    kind="cors_credentialed_wildcard",
                    value=f"ACAO * with credentials allowed on {source_host}",
                    raw_json=json.dumps({"url": url[:300], "acao": acao[:50]})))

    # ---- seed URLs: homepages + known endpoints (same-root only) ----
    try:
        from app.scan import project_base_url
        base_url = project_base_url(project)
    except (ImportError, OSError, ValueError):
        base_url = ""
    seed_urls: list[tuple[str, str]] = []  # (serving_host, url)
    for h in hosts:
        if _same_root(h.lower(), root):
            base = _base_for(h.lower(), base_cache, base_url)
            if base:
                seed_urls.append((h.lower(), base + "/"))
    for ep in endpoints:
        if len(seed_urls) >= MAX_PAGES:
            break
        h = ep["hostname"].lower()
        if not _same_root(h, root):
            continue
        base = _base_for(h, base_cache, base_url)
        if base:
            seed_urls.append((h, base + ep["path"]))

    # Phase 14.1 katana tier (preferred JS discovery when available):
    # its URLs enter the same seed pipeline below — same record() graph
    # edges, same emit_endpoint() rows, same scope discipline.
    katana_bases = [(h.lower(), base_cache[h.lower()]) for h in hosts
                    if base_cache.get(h.lower())]
    seen_seed = {u for _, u in seed_urls}
    gateway = None
    proxy = None
    ctx = current.get() or {}
    # The gateway is the admission proof, so it must be started whenever the
    # binary exists — not only after a live-verified run that the gateway
    # itself had to admit first (the same closed circle crawler.py fixed on
    # 2026-10-31). Measured 2026-11-03: katana was installed, the gateway
    # started, but the declaration below was missing, so the shell gate saw no
    # declared gateway inside a run and refused every js_analysis crawl with
    # BUDGET BLOCKED.
    if _shell.which("katana"):
        try:
            from app.collectors import gateway as gateway_module
            gateway = gateway_module.start(
                project.project_dir, workdir,
                context={"project": project.name, "scan_id": ctx.get("scan_id")})
            proxy = gateway.proxy_url
            ctx['gateway_proxy'] = proxy
            log.info("js_analysis: metered gateway on %s — katana traffic is "
                     "scope-checked and budget-claimed per exchange", proxy)
        except OSError as exc:
            log.warning("js_analysis: metered gateway unavailable (%s); "
                        "katana tier stays blocked", exc)
    try:
        for target_host, kurl in (_via_katana(project, root, katana_bases, proxy) or []):
            if kurl not in seen_seed and len(seed_urls) < MAX_PAGES * 2:
                seen_seed.add(kurl)
                katana_count += 1
                seed_urls.append((target_host, kurl))
    finally:
        if gateway is not None:
            try:
                log.info("js_analysis: gateway stats %s", gateway.stats())
            except OSError:
                pass
            ctx.pop('gateway_proxy', None)
            gateway.close()
    if katana_count:
        log.info("js_analysis: katana tier contributed %d urls", katana_count)

    seen_sinks: set[tuple[str, str]] = set()
    sink_count = 0
    seen_bodies: set[str] = set()
    seen_graphql: set[tuple[str, str, str]] = set()
    graphql_count = 0

    def record_sinks(serving_host: str, url: str, body: str,
                     inline: bool, vendor: str = "") -> None:
        """One finding per (url, sink); inventory only, never a suggestion."""
        nonlocal sink_count
        for sink, hits in sink_hits(body).items():
            if sink_count >= MAX_SINKS_PER_HOST:
                return
            key = (url, sink)
            if key in seen_sinks:
                continue
            seen_sinks.add(key)
            sink_count += 1
            where = "inline script on" if inline else ""
            label = f"vendor:{vendor}/{sink}" if vendor else sink
            raw = {"sink": sink, "hits": hits, "url": url[:300],
                   "inline": inline}
            if vendor:
                raw["vendor"] = vendor
            findings.append(Finding(
                hostname=serving_host, category="INFO", kind="js_sink",
                value=f"{label} in {where} {url[:140]}".replace("  ", " "),
                raw_json=json.dumps(raw)))

    def record_graphql(serving_host: str, url: str, body: str) -> None:
        """One finding per (host, operation kind, operation name)."""
        nonlocal graphql_count
        for op in graphql_operations(body):
            key = (serving_host, op["kind"], op["name"])
            if key in seen_graphql:
                continue
            seen_graphql.add(key)
            graphql_count += 1
            label = f"{op['kind']} {op['name']}"
            findings.append(Finding(
                hostname=serving_host, category="INFO",
                kind="graphql_operation",
                value=f"{label} in {url[:120]}"[:300],
                raw_json=json.dumps({"kind": op["kind"], "name": op["name"],
                                     "interpolated": op["interpolated"],
                                     "url": url[:300]})))

    js_queue: list[tuple[str, str]] = []
    pages_done = 0
    for serving_host, url in seed_urls[:MAX_PAGES]:
        try:
            final, headers, body = fetch(url)
        except (OSError, ValueError, TimeoutError) as exc:
            log.debug("js_analysis fetch failed %s: %s", url, exc)
            continue
        pages_done += 1
        ctype = headers.get("content-type", "")
        handle_response(serving_host, final, headers, body)
        record_sinks(serving_host, final, body, True, vendor_of(final, body))
        record_graphql(serving_host, final, body)
        if "html" not in ctype and "text" not in ctype and ctype:
            continue
        is_js_body = ("javascript" in ctype
                      or urllib.parse.urlsplit(final).path.lower().endswith(".js"))
        for ref in _jsparse.extract_refs(body, final, is_js=is_js_body):
            record(serving_host, ref, final)
            rh = _jsparse.host_of(ref.url)
            # Only API-style refs (script/form/fetch/inline-JS) become
            # endpoints — plain navigation links stay the crawler's job.
            if ref.kind != _jsparse.LINK and rh and _same_root(rh, root):
                emit_endpoint(rh, ref.url, "js_ref", ref)
            rh = _jsparse.host_of(ref.url)
            if (ref.url.lower().endswith(".js") and rh and _same_root(rh, root)
                    and len(js_queue) < MAX_JS * 3):
                js_queue.append((serving_host, ref.url))
        for secret in _jsparse.extract_secrets(body):
            findings.append(Finding(
                hostname=serving_host, category="CONFIG", kind="js_secret",
                value=f"possible {secret.label} in page {url[:120]}",
                raw_json=json.dumps({"label": secret.label,
                                     "preview": secret.preview,
                                     "context": secret.context,
                                     "url": url[:300]})))

    # ---- same-root JS files only; off-domain JS is referenced, never fetched ----
    js_done = 0
    jsluice_done = 0
    jsluice_refs = 0
    jsluice_secrets = 0
    maps_done = 0
    map_coverage = {"files": 0, "empty": 0, "oversized": 0, "traversal_skipped": 0,
                    "total_cap": 0, "corrupt": 0, "sections_unsupported": 0}
    for serving_host, js_url in js_queue:
        if js_done >= MAX_JS:
            break
        jhost = _jsparse.host_of(js_url)
        if not jhost or not _same_root(jhost, root):
            continue
        try:
            final, headers, body = fetch(js_url)
        except (OSError, ValueError, TimeoutError) as exc:
            log.debug("js fetch failed %s: %s", js_url, exc)
            continue
        js_done += 1
        digest = _body_hash(body)
        if digest in seen_bodies:
            # Same body already parsed from another chunk URL: its findings
            # would be exact duplicates.
            log.debug("js_analysis: duplicate bundle body skipped: %s",
                      js_url[:150])
            continue
        seen_bodies.add(digest)
        handle_response(jhost, final, headers, body)
        record_sinks(jhost, final, body, False, vendor_of(js_url, body))
        record_graphql(jhost, js_url, body)
        for ref in _jsparse.extract_refs(body, final, is_js=True):
            record(jhost, ref, final)
            rh = _jsparse.host_of(ref.url)
            if rh and _same_root(rh, root):
                emit_endpoint(rh, ref.url, "js_ref", ref)
        if jsluice_done < MAX_JSLUICE_FILES:
            jsluice_done += 1
            jurls, jsecrets = _jsluice(body)
            for raw_url in jurls[:MAX_JSLUICE_REFS]:
                absolute = urllib.parse.urljoin(final, raw_url)
                rh = _jsparse.host_of(absolute)
                if rh and _same_root(rh, root):
                    emit_endpoint(rh, absolute, "jsluice")
                    try:
                        db.add_endpoint_edge(
                            project.db_path, source_url=final,
                            target_url=absolute, relation_kind="calls_api",
                            evidence="jsluice URL literal",
                            source_mode="auth" if auth.attached else "anon",
                            scan_id=scan_id)
                    except (OSError, ValueError, sqlite3.Error) as exc:
                        log.debug("jsluice page edge failed: %s", exc)
                    jsluice_refs += 1
            for secret in jsecrets[:MAX_JSLUICE_SECRETS]:
                findings.append(Finding(
                    hostname=jhost, category="CONFIG", kind="js_secret",
                    value=f"possible {secret['label']} in {js_url[:120]} "
                          "(jsluice)",
                    raw_json=json.dumps({"label": secret["label"],
                                         "preview": secret["preview"],
                                         "severity": secret["severity"],
                                         "url": js_url[:300],
                                         "detection_source": "jsluice"})))
                jsluice_secrets += 1
        # Phase 14.1: source maps expose original (unminified) paths.
        if maps_done < MAX_MAPS:
            map_url = _sourcemap_url(body, final)
            mhost = _jsparse.host_of(map_url) if map_url else ""
            if map_url and mhost and _same_root(mhost, root):
                try:
                    _, _, map_body = fetch(map_url)
                except (OSError, ValueError, TimeoutError) as exc:
                    log.debug("sourcemap fetch failed %s: %s", map_url, exc)
                    continue
                maps_done += 1
                parsed = _sourcemap_paths(map_body, map_url)
                if parsed is None:
                    map_coverage["corrupt"] += 1
                    log.debug("not a valid source map: %s", map_url[:150])
                    continue
                recon = reconstruct_sources(workdir, mhost, map_url, map_body)
                for key, value in recon.items():
                    map_coverage[key] += value
                map_paths = [(mh, mp) for mh, mp in parsed
                             if _same_root(mh, root)]
                for mh, mpath in map_paths:
                    emit_endpoint(mh, f"https://{mh}{mpath}", "js_sourcemap")
                maps_count += 1
                findings.append(Finding(
                    hostname=mhost, category="INFO", kind="js_sourcemap",
                    value=f"source map {map_url[:150]} exposes "
                          f"{len(map_paths)} original paths, "
                          f"{recon['files']} reconstructed",
                    raw_json=json.dumps({"map_url": map_url[:300],
                                         "paths": len(map_paths),
                                         "reconstructed": recon})))
        for secret in _jsparse.extract_secrets(body):
            findings.append(Finding(
                hostname=jhost, category="CONFIG", kind="js_secret",
                value=f"possible {secret.label} in {js_url[:120]}",
                raw_json=json.dumps({"label": secret.label,
                                     "preview": secret.preview,
                                     "context": secret.context,
                                     "url": js_url[:300]})))

    anomalies = {k: v for k, v in map_coverage.items()
                 if k not in ("files", "empty") and v}
    if anomalies:
        findings.append(Finding(
            hostname=root, category="INFO", kind="js_sourcemap_coverage",
            value="sourcemap coverage: " + ", ".join(
                f"{k}={v}" for k, v in sorted(map_coverage.items())),
            raw_json=json.dumps({"coverage": map_coverage})))
    (workdir / "js_analysis.txt").write_text(
        f"pages={pages_done} js_files={js_done} maps={maps_done} "
        f"katana_urls={katana_count} endpoints={ep_count} "
        f"edges={len(seen_edges)} unconfirmed={len(seen_unconfirmed)} "
        f"sinks={sink_count} jsluice_files={jsluice_done} "
        f"jsluice_refs={jsluice_refs} jsluice_secrets={jsluice_secrets} "
        f"sourcemap_coverage={json.dumps(map_coverage, sort_keys=True)}\n",
        encoding="utf-8")
    log.info("js_analysis: %d pages, %d js files, %d maps (%d katana urls), "
             "%d endpoints, %d edges, %d unconfirmed hosts, %d sinks, "
             "%d findings", pages_done, js_done, maps_done, katana_count,
             ep_count, len(seen_edges),
             len(seen_unconfirmed), sink_count, len(findings))
    return findings
