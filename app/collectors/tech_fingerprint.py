"""tech_fingerprint: header + body + asset + cookie signature matching.

httpx -tech-detect results (from live_hosts) are already stored as tech
findings — this module adds its own banner-grab pass for hosts that httpx
missed, plus body/header/cookie/asset checks, and (when installed) a second
engine: whatweb's plugin set.

Why the extra sources: searchsploit is only as precise as the version it is
asked about. A product name without a version ("nginx") matches every nginx
exploit ever published, while ``nginx 1.24.0`` from a banner or a versioned
asset narrows the query. Every fact is tagged with its source so the fusion
layer (``app.tech_fusion``) can prefer first-hand evidence and flag conflicts.
"""

from __future__ import annotations

import html
import json
import logging
import os
import re
import sqlite3
import time
import urllib.request
from urllib.parse import urlsplit
from app.scope import urlopen as target_urlopen
from pathlib import Path

from app import db, normalize
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)


def _env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.environ.get(name, default))
    except (TypeError, ValueError):
        value = default
    return max(low, min(high, value))


#: The httpx tier used to stop at 50 hosts with no way to ask for more. A
#: /24 lab or a large scope legitimately has more; the default is unchanged.
MAX_HTTPX_HOSTS = _env_int("UDJAT_TECH_MAX_HOSTS", 50, 1, 300)
MAX_WHATWEB_HOSTS = _env_int("UDJAT_WHATWEB_MAX_HOSTS", 20, 1, 100)
#: The whatweb tier ran once over up to 20 hosts with a 300 s timeout, so one
#: slow host held the whole scan for 4-6 minutes (measured 2026-12-13). It now
#: runs in small batches under one wall-clock budget; a skipped host is logged.
WHATWEB_BATCH = _env_int("UDJAT_WHATWEB_BATCH", 5, 1, 50)
WHATWEB_SECONDS = _env_int("UDJAT_WHATWEB_SECONDS", 120, 10, 600)

BODY_SIGNS = [
    ("WordPress", "wp-content"),
    ("WordPress", "wp-includes"),
    ("Drupal", "drupal.js"),
    ("Drupal", "/sites/default/files"),
    ("Joomla", "/media/jui/"),
    ("Django", "csrfmiddlewaretoken"),
    ("Laravel", "laravel_session"),
    ("Next.js", "_next/static"),
    ("Nuxt", "_nuxt/"),
    ("Angular", "ng-version"),
    # Angular CLI always emits these two bundle names, and a hardened server
    # that strips Server/X-Powered-By and serves a minimal shell leaves nothing
    # else to read. Measured 2026-11-07: PracticeC answered every request with
    # no Server and no X-Powered-By, the HTML was a 238-byte shell, and the
    # collector reported "0 tech" on a stack it could have named from the
    # artifact names it had already crawled.
    ("Angular", "polyfills.js"),
    ("Angular", "app-root"),
    ("Angular", "main-es2015"),
    ("React", "react-dom"),
    ("Vue.js", "vue.min.js"),
    ("Svelte", "svelte-"),
    ("Spring Boot", "whitelabel error page"),
    ("ASP.NET", "__viewstate"),
    ("jQuery", "jquery.min.js"),
    ("Bootstrap", "bootstrap.min.css"),
    ("phpMyAdmin", "phpmyadmin"),
]

#: WhatWeb plugin names that are request metadata or generic page facts, not
#: products. They would otherwise add dozens of "Title"/"IP"/"Country" rows.
_WHATWEB_NOISE = {
    "title", "ip", "country", "email", "html5", "script", "cookies",
    "meta-refresh", "redirectlocation", "uncommonheaders", "open-graph-protocol",
    "robots", "rss", "frame", "passwordfield", "strict-transport-security",
    "x-frame-options", "x-xss-protection", "content-security-policy",
    "content-type", "http-status", "httponly", "secure", "www-authenticate",
    "via-proxy", "powered-by", "meta-generator", "x-powered-by", "server",
    "request-config", "http_server", "httpserver",
    # CDN/WAF infrastructure plugins: owned by waf_detect / cdn_detect.
    "sucuri", "x-sucuri-id", "cloudflare", "akamai", "fastly",
    "cloudfront", "amazon cloudfront", "azure", "azure front door",
    "imperva", "incapsula", "f5", "big-ip", "varnish", "cdn",
    "maxcdn", "keycdn", "stackpath", "bunnycdn",
}

_META_TAG_RE = re.compile(r"<meta\b[^>]{0,600}>", re.IGNORECASE)
_ATTR_RE = re.compile(r'\b{name}\s*=\s*["\']([^"\']*)["\']', re.IGNORECASE)
_GENERATOR_PREFIXES = (
    ("typo3 cms", "TYPO3"), ("typo3", "TYPO3"),
    ("wordpress", "WordPress"), ("drupal", "Drupal"), ("joomla", "Joomla"),
    ("hugo", "Hugo"), ("ghost", "Ghost"), ("jekyll", "Jekyll"),
    ("gatsby", "Gatsby"), ("next.js", "Next.js"), ("nuxt", "Nuxt"),
    ("prestashop", "PrestaShop"), ("magento", "Magento"),
    ("mediawiki", "MediaWiki"), ("blogger", "Blogger"),
    ("wix.com", "Wix"), ("squarespace", "Squarespace"),
    ("webflow", "Webflow"), ("shopify", "Shopify"),
    ("opencart", "OpenCart"), ("umbraco", "Umbraco"),
)

#: Versioned static assets name the library and its exact release. The first
#: matching version is used per library; a page loading two jQuery releases is
#: rare and the banner/body evidence decides anyway.
_ASSET_SIGNS = (
    ("jQuery", re.compile(r"jquery[.-]?v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js", re.I)),
    ("jQuery UI", re.compile(r"jquery-ui[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)", re.I)),
    ("Bootstrap", re.compile(r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:js|css)\?v=(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Bootstrap", re.compile(r"bootstrap/(\d+\.\d+(?:\.\d+)?)/(?:css|js)/", re.I)),
    ("Vue.js", re.compile(r"vue(?:\.min)?\.js\?v=(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Vue.js", re.compile(r"vue@(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Angular", re.compile(r"angular(?:\.min)?\.js\?v=(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("React", re.compile(r"react@(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Font Awesome", re.compile(r"font-awesome/(\d+\.\d+(?:\.\d+)?)/", re.I)),
    ("Angular", re.compile(r"ng-version=[\"']([0-9][^\"']*)", re.I)),
    # wp-includes/js/jquery/jquery.min.js?ver=3.7.1 is jQuery's version, not
    # WordPress's. Only the other wp-includes assets carry the core version.
    ("jQuery", re.compile(r"wp-includes/js/jquery/jquery(?:\.min)?\.js\?ver=(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("WordPress", re.compile(r"wp-includes/(?!js/jquery/)[^\"'\s>]*[?&]ver=(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("jQuery", re.compile(r"jquery/(\d+\.\d+(?:\.\d+)?)/jquery", re.I)),
)

#: Cookies identify a framework with no request at all. Prefix entries match
#: at the start (Drupal's SSESS<hash>, F5's BIGipServer<pool>); the rest are
#: exact names. Generic names (SESS, sessionid, csrftoken) are deliberately
#: absent: they are shared by unrelated stacks and would create false facts.
_COOKIE_SIGNS = (
    ("phpsessid", "PHP", False),
    ("laravel_session", "Laravel", False),
    ("ci_session", "CodeIgniter", False),
    ("jsessionid", "Java", False),
    ("asp.net_sessionid", "ASP.NET", False),
    ("aspnet_sessionid", "ASP.NET", False),
    ("wp-settings", "WordPress", True),
    ("wordpress_", "WordPress", True),
    ("ssess", "Drupal", True),
    ("django_language", "Django", False),
    ("_shopify_s", "Shopify", False),
    ("_shopify_y", "Shopify", False),
)
# WAF/CDN cookies (F5 BIG-IP, Imperva, Cloudflare, Akamai, AWS ALB) are
# deliberately absent: waf_detect/cdn_detect own those observations, and
# duplicating them as tech products is a precision loss.


def _httpx_tech_recorded(project: Project, host: str) -> bool:
    """True when an earlier collector already stored httpx tech for this host."""
    try:
        rows = db.tech_for_host(project.db_path, host)
    except (OSError, ValueError, sqlite3.Error):
        return False
    return any("httpx" in str(row.get("detection_source") or "").lower()
               for row in rows)


def _via_httpx_td(targets: list[str], workdir: Path,
                  proxy: str | None = None) -> dict[str, list[str]] | None:
    """httpx -td technology detection. None = binary missing (caller keeps
    current behavior). Returns {host: [tech names]} — httpx's own JSON field
    is "tech" (list of strings); anything else on a line is ignored.

    ``targets`` may be bare hosts or full origins. A port-qualified project
    must pass its origin, otherwise httpx probes 80/443 and reports nothing
    for a target served on another port (measured on demo.example.test:8080).
    ``proxy`` is the metered loopback gateway; without it the command does not
    match the bounded profile and the shell gate refuses it (by design).
    """
    targets = targets[:MAX_HTTPX_HOSTS]
    if not targets:
        return {}
    infile = workdir / "tech_targets.txt"
    try:
        infile.write_text("\n".join(targets) + "\n", encoding="utf-8")
    except OSError as exc:
        log.warning("tech httpx tier: cannot stage targets: %s", exc)
        return None
    cmd = ["httpx", "-l", str(infile), "-silent", "-json", "-td", "-rl", "5"]
    if proxy:
        cmd += ["-http-proxy", proxy]
    res = _shell.run(cmd, timeout=300)
    if res.missing_binary:
        log.warning("httpx not on PATH — tech -td tier skipped (current behavior)")
        return None
    if res.returncode != 0 and (not res.stdout.strip()
                                or "no such option" in res.stderr.lower()):
        # Same foreign-binary class as live_hosts: exit != 0 with no usable
        # output means the -td tier is unavailable, degrade like missing.
        log.warning("httpx -td unusable (exit %d): %s — tier skipped",
                    res.returncode, res.stderr.strip()[:200])
        return None
    if res.timed_out:
        log.warning("httpx -td timed out — partial lines still parsed")
    found: dict[str, list[str]] = {}
    for line in (res.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        raw = str(obj.get("input") or obj.get("url") or obj.get("host") or "")
        host = (urlsplit(raw).hostname or raw.split(":")[0]).lower().rstrip(".")
        techs = obj.get("tech", [])
        if not host or not isinstance(techs, list):
            continue
        names = sorted({str(t).strip()[:200] for t in techs if str(t).strip()})
        if names:
            found[host] = names
    return found


def _whatweb_plugin_value(name: str, detail) -> list[str]:
    """Turn one WhatWeb plugin entry into ``Product version`` strings."""
    if not isinstance(detail, dict):
        return []
    name = str(name or "").strip()
    if name.lower() == "httpserver":
        # The generic server plugin repeats the banner; keep it only when its
        # string carries a version the banner did not (e.g. SimpleHTTP/0.6).
        out = []
        for raw in detail.get("string") or []:
            product, version = normalize.software_version(str(raw))
            if product and version:
                out.append(f"{product} {version}"[:200])
        return out
    if not name or name.lower() in _WHATWEB_NOISE:
        return []
    raw_versions = detail.get("version") or []
    if isinstance(raw_versions, (str, int, float)):
        raw_versions = [raw_versions]
    versions = [str(v).strip()[:80] for v in raw_versions if str(v).strip()]
    if versions:
        return [f"{name} {version}"[:200] for version in versions[:2]]
    return [name[:200]]


def parse_whatweb_json(text: str) -> dict[str, list[str]]:
    """whatweb --log-json text -> {host: [product version, ...]}."""
    try:
        data = json.loads(text or "")
    except ValueError:
        return {}
    entries = data if isinstance(data, list) else [data]
    found: dict[str, list[str]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        raw = str(entry.get("target") or entry.get("url") or "")
        host = (urlsplit(raw).hostname or "").lower().rstrip(".")
        if not host:
            continue
        plugins = entry.get("plugins")
        if not isinstance(plugins, dict):
            continue
        names: list[str] = []
        for name, detail in plugins.items():
            names.extend(_whatweb_plugin_value(name, detail))
        if names:
            bucket = found.setdefault(host, [])
            for name in names:
                if name not in bucket:
                    bucket.append(name)
    return found


def _via_whatweb(targets: list[str], workdir: Path) -> dict[str, list[str]] | None:
    """whatweb plugin/version detection, the second opinion to httpx -td.

    ``--proxy`` on whatweb takes ``host[:port]`` only: a full ``http://`` URL
    is accepted and silently scans nothing (measured 2026-12-05: exit 0, empty
    JSON). The shell profile therefore declares ``loopback_hostport`` and
    injects the run's gateway without its scheme. The JSON file is the
    parser's contract; absent/unparsable means "tier unavailable", never a
    negative fingerprint.

    Hosts are scanned in batches of WHATWEB_BATCH under one wall-clock budget
    (WHATWEB_SECONDS). A timed-out batch still contributes its partial JSON;
    hosts past the budget are logged as skipped, never silently dropped.
    """
    targets = targets[:MAX_WHATWEB_HOSTS]
    if not targets:
        return {}
    deadline = time.monotonic() + WHATWEB_SECONDS
    found: dict[str, list[str]] = {}
    batches = 0
    for index in range(0, len(targets), WHATWEB_BATCH):
        remaining = deadline - time.monotonic()
        if remaining < 5:
            log.warning("whatweb budget (%ss) reached — %d host(s) skipped "
                        "this run: %s", WHATWEB_SECONDS,
                        len(targets) - index, ", ".join(targets[index:])[:200])
            break
        outfile = workdir / f"whatweb-{batches + 1}.json"
        try:
            outfile.unlink(missing_ok=True)
        except OSError:
            pass
        batch = targets[index:index + WHATWEB_BATCH]
        cmd = ["whatweb", f"--log-json={outfile}", "--no-errors", "-q", *batch]
        res = _shell.run(cmd, timeout=max(5, int(min(remaining, 300))))
        if res.missing_binary:
            if batches == 0:
                log.info("whatweb not on PATH — second tech engine skipped")
                return None
            break
        batches += 1
        if res.timed_out:
            log.warning("whatweb batch %d timed out — parsing the partial "
                        "JSON it wrote", batches)
        if not outfile.is_file():
            log.warning("whatweb wrote no JSON (exit %d): %s",
                        res.returncode, res.stderr.strip()[:200])
            continue
        try:
            text = outfile.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            log.warning("whatweb JSON unreadable: %s", exc)
            continue
        for host, names in parse_whatweb_json(text).items():
            bucket = found.setdefault(host, [])
            for name in names:
                if name not in bucket:
                    bucket.append(name)
    if batches == 0:
        return None
    return found


def _probe(host: str, base_url: str = "") -> tuple[dict[str, str], str, list[str]]:
    """Returns (headers dict, body head, Set-Cookie values). Raises on fail.

    ``base_url`` is the project's concrete origin. When it belongs to this
    host it is tried first, so a target on :8080 is fingerprinted instead of
    probing the closed default ports and recording nothing.
    """
    candidates: list[str] = []
    if base_url:
        parts = urlsplit(base_url)
        if (parts.hostname or "").lower() == host.lower():
            candidates.append(base_url.rstrip("/") + "/")
    # A concrete origin is authoritative. If it fails, do not fall back to
    # ports 80/443: a port-qualified scope refuses those and that refusal
    # hides the real reachability error (measured on the :3000 PracticeC
    # target, where the base origin itself was fine).
    if not candidates:
        candidates += [f"https://{host}", f"http://{host}"]
    last: Exception | None = None
    for url in candidates:
        req = urllib.request.Request(
            url, headers={"User-Agent": "Mozilla/5.0 (Udjat phase1)"}
        )
        try:
            with target_urlopen(req, timeout=12) as resp:
                headers = {k.lower(): v for k, v in resp.headers.items()}
                # A dict keeps only the LAST Set-Cookie: each cookie is its
                # own header, and a session cookie can be followed by a CDN
                # one. Collect all of them for the cookie signatures.
                try:
                    cookies = list(resp.headers.get_all("Set-Cookie") or [])
                except AttributeError:
                    cookies = []
                body = resp.read(300_000).decode("utf-8", "replace")
                return headers, body, cookies
        except (OSError, ValueError, TimeoutError) as exc:
            last = exc
    raise last or OSError(f"no reachable origin for {host}")


def _attr(tag: str, name: str) -> str:
    match = re.search(rf'\b{re.escape(name)}\s*=\s*["\']([^"\']*)["\']',
                      tag, re.IGNORECASE)
    return html.unescape(match.group(1)).strip() if match else ""


def _generator_label(content: str) -> tuple[str, str | None]:
    """("WordPress", "6.4.2") from a meta generator value, or ("", None)."""
    text = " ".join(html.unescape(content or "").split()).strip()
    if not text or text.lower().startswith(("http://", "https://")):
        return "", None
    low = text.lower()
    for prefix, label in _GENERATOR_PREFIXES:
        if low == prefix or low.startswith(prefix + " ") or low.startswith(prefix + "/"):
            rest = text[len(prefix):].strip().lstrip("/:! ")
            match = re.match(r"[vV]?(\d[0-9A-Za-z._+-]*)", rest)
            return label, (match.group(1).rstrip(".,;") if match else None)
    product, version = normalize.software_version(text)
    if not product:
        return "", None
    return product.rstrip("!"), version


def _generator_findings(host: str, body: str) -> list[Finding]:
    out: list[Finding] = []
    for tag in _META_TAG_RE.findall(body or "")[:40]:
        if _attr(tag, "name").lower() != "generator":
            continue
        label, version = _generator_label(_attr(tag, "content"))
        if not label:
            continue
        value = f"{label} {version}" if version else label
        out.append(Finding(hostname=host, category="INFO", kind="tech",
                           value=value[:200],
                           raw_json=json.dumps({"software": value[:200],
                                                "source": "meta-generator"})))
    return out


def _asset_findings(host: str, body: str) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for label, pattern in _ASSET_SIGNS:
        for match in pattern.finditer(body or ""):
            version = match.group(1).rstrip(".,;")
            key = (label, version)
            if key in seen:
                continue
            seen.add(key)
            value = f"{label} {version}"
            out.append(Finding(hostname=host, category="INFO", kind="tech",
                               value=value[:200],
                               raw_json=json.dumps({"software": value[:200],
                                                    "source": "asset-version"})))
    return out


def _header_signature_findings(host: str, headers: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []

    def add(value: str) -> None:
        out.append(Finding(hostname=host, category="INFO", kind="tech",
                           value=value[:200],
                           raw_json=json.dumps({"software": value[:200],
                                                "source": "header-sign"})))

    generator = str(headers.get("x-generator", "") or "").strip()
    if generator:
        label, version = _generator_label(generator)
        if label:
            add(f"{label} {version}" if version else label)
    joomla = str(headers.get("x-joomla-version", "") or "").strip()
    if joomla:
        add(f"Joomla {joomla}")
    # Application-product headers only. WAF/CDN infrastructure headers
    # (`X-Sucuri-Id`, `X-Amz-Cf-Id`, `X-Served-By`, `X-Varnish`, ...) are
    # owned by waf_detect / cdn_detect: claiming them here duplicated another
    # stage's finding as a tech product, and the training lab correctly scored
    # that duplicate as a false positive (2026-12-05).
    for header_name, label in (
        ("x-drupal-cache", "Drupal"),
        ("x-drupal-dynamic-cache", "Drupal"),
        ("x-magento-vary", "Magento"),
        ("x-shopify-stage", "Shopify"),
    ):
        if str(headers.get(header_name, "") or "").strip():
            add(label)
    return out


def _cookie_findings(host: str, cookies: list[str]) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    for raw in cookies or []:
        name = str(raw or "").split(";", 1)[0].split("=", 1)[0].strip()
        low = name.lower()
        if not low:
            continue
        for marker, label, prefix in _COOKIE_SIGNS:
            matched = low.startswith(marker) if prefix else low == marker
            if matched and label not in seen:
                seen.add(label)
                out.append(Finding(hostname=host, category="INFO", kind="tech",
                                   value=label[:200],
                                   raw_json=json.dumps({"software": label[:200],
                                                        "source": "cookie-sign"})))
                break
    return out


def _version_header_findings(host: str, headers: dict[str, str]) -> list[Finding]:
    """G-18: ASP.NET states its version in its OWN headers.

    The banner grab read Server and X-Powered-By only. Measured on
    testaspnet.vulnweb.com 2026-10-30: `X-AspNet-Version: 2.0.50727` was served
    on every response, yet the tech row carried just the IIS banner, so the
    version-disclosure suggestion was admitted by the product word instead of
    by the header that proves it. Recorded here so the claim has first-hand
    evidence rather than a neighbour.
    """
    out: list[Finding] = []
    for header_name, label in (("x-aspnet-version", "ASP.NET"),
                               ("x-aspnetmvc-version", "ASP.NET MVC")):
        declared = str(headers.get(header_name, "") or "").strip()
        if not declared:
            continue
        value = f"{label} {declared}"[:200]
        out.append(Finding(hostname=host, category="INFO", kind="tech",
                           value=value,
                           raw_json=json.dumps({"software": value,
                                                "source": header_name})))
    return out


def _scope_refusal(exc: Exception) -> bool:
    """True for per-host scope refusals (out of scope or unverified CNAME)."""
    text = str(exc)
    return "NOT in scope" in text or "third-party CNAME" in text


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = db.scan_hostnames(project) or [project.root_target]
    findings: list[Finding] = []
    # The concrete origin (scheme/host/port) the project was created with.
    # Empty for legacy bare-host projects: the old scheme probing stays.
    try:
        from app.scan import project_base_url, project_start_url
        base_url = project_base_url(project)
        start_url = project_start_url(project)
    except (ImportError, OSError, ValueError):
        base_url = start_url = ""
    targets = []
    for host in hosts:
        parts = urlsplit(start_url) if start_url else None
        if parts and (parts.hostname or "").lower() == host.lower():
            targets.append(start_url.rstrip("/") + "/")
        else:
            targets.append(host)
    # httpx -td first (Wappalyzer DB), whatweb second (plugin set), then the
    # banner/body/header/cookie/asset pass. The per-(host, value) dedupe below
    # only removes exact repeats; complementary rows (a versioned banner and
    # a versionless catalogue hit) survive into tech_fusion, which merges them.
    # The shell owns the metered gateway for every bounded profile. A second
    # gateway started here would be undeclared and rejected.
    #
    # live_hosts already ran `httpx -td` over these same hosts and stored the
    # names, so asking again only spent a second metered request per host and
    # re-reported identical technology (P12). Hosts that already carry an
    # httpx-sourced tech row drop out of THIS tier; whatweb and the
    # banner/body pass still cover every host, and a project that never ran
    # live_hosts keeps the full tier (the check fails open to old behavior).
    td_targets = [t for t, h in zip(targets, hosts)
                  if not _httpx_tech_recorded(project, h)]
    td = _via_httpx_td(td_targets, workdir) or {}
    ww = _via_whatweb(targets, workdir) or {}
    skipped_hosts: list[str] = []
    for host in hosts:
        for source, table in (("httpx-td", td), ("whatweb", ww)):
            for tech in table.get(host.lower(), []):
                findings.append(
                    Finding(hostname=host, category="INFO", kind="tech",
                            value=tech,
                            raw_json=json.dumps({"software": tech,
                                                 "source": source}))
                )
        try:
            headers, body, cookies = _probe(host, start_url or base_url)
        except PermissionError as exc:
            # One out-of-scope host in the inventory must not kill the whole
            # pass (measured: support.<root> raised "NOT in scope" and ended
            # the collector twice).  A budget refusal still surfaces: only a
            # scope refusal is a per-host skip.
            if _scope_refusal(exc):
                skipped_hosts.append(host)
                log.warning("tech_fingerprint: skipped out-of-scope host %s", host)
                continue
            raise
        except (OSError, ValueError, TimeoutError) as exc:
            log.debug("tech probe failed %s: %s", host, exc)
            continue
        server = headers.get("server", "")
        powered = headers.get("x-powered-by", "")
        if server:
            findings.append(
                Finding(hostname=host, category="INFO", kind="tech",
                        value=f"{server}"[:200],
                        raw_json=json.dumps({"software": server, "source": "banner-grab"}))
            )
        if powered:
            findings.append(
                Finding(hostname=host, category="INFO", kind="tech",
                        value=f"{powered}"[:200],
                        raw_json=json.dumps({"software": powered, "source": "banner-grab"}))
            )
        findings.extend(_version_header_findings(host, headers))
        findings.extend(_header_signature_findings(host, headers))
        findings.extend(_generator_findings(host, body))
        findings.extend(_asset_findings(host, body))
        findings.extend(_cookie_findings(host, cookies))
        low = body.lower()
        for software, marker in BODY_SIGNS:
            if marker in low:
                findings.append(
                    Finding(hostname=host, category="INFO", kind="tech",
                            value=software,
                            raw_json=json.dumps({"software": software, "source": "body-sign"}))
                )
    if skipped_hosts:
        from app.runtime import mark_outcome
        mark_outcome("note", f"tech_fingerprint: skipped {len(skipped_hosts)} "
                             "out-of-scope host(s)")
    # dedupe per (host, value)
    seen: set[tuple[str, str]] = set()
    uniq: list[Finding] = []
    for f in findings:
        key = (f.hostname, f.value)
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    log.info("tech_fingerprint: %d tech facts on %d hosts (httpx=%d, whatweb=%d)",
             len(uniq), len(hosts), sum(len(v) for v in td.values()),
             sum(len(v) for v in ww.values()))
    return uniq
