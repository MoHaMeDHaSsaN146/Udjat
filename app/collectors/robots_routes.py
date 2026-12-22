"""robots_routes: read robots.txt/sitemap.xml and GET-test the routes they name.

The crawler already sees robots.txt as a seed, but its line parser kept the
literal pattern (`/en/register?*`), so wildcard/query rules were never turned
into real probe routes and sitemap indexes were only followed while the small
page budget allowed it.  This collector makes the intent explicit:

1. read `/robots.txt` for each in-scope host (https first, http fallback);
2. parse every `Allow` / `Disallow` rule and every `Sitemap` declaration;
3. normalize wildcard/query patterns to the concrete route they protect
   (`Disallow: /en/register?*` -> `/en/register`);
4. parse `sitemap.xml` (including one level of sitemap indexes);
5. send one bounded safe GET per discovered route and record the result.

Everything is GET-only, scope-checked through `app.scope.urlopen`, and bounded
by host count, routes per host, sitemap files and a run deadline.  No payload,
no method change, no mutation.
"""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

from app import db, runtime, scope
from app.models import Finding, Project
from app.normalize import endpoint_path
from app.scope import urlopen as target_urlopen

log = logging.getLogger(__name__)

UA = "Mozilla/5.0 (Udjat robots-routes)"
TIMEOUT = 8
SLEEP = 0.15
RUN_DEADLINE = 180.0
MAX_HOSTS = 20
MAX_RULES = 100
MAX_SITEMAP_FILES = 4
MAX_SITEMAP_LOCS = 200
MAX_TESTS_PER_HOST = 60
MAX_BODY = 400_000

_ASSET_RE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|otf|map|pdf|zip|gz|"
    r"mp4|mp3|avi|mov)(?:$|\?)",
    re.I,
)


def concrete_path(pattern: str) -> str | None:
    """Turn a robots.txt pattern into one concrete, testable path.

    Wildcards, end anchors and query strings describe classes of URLs; the
    route they protect is the literal path prefix before them.  `/` is the
    site root and is already crawled, so it is not returned.
    """
    value = str(pattern or "").strip()
    if not value:
        return None
    if value.startswith(("http://", "https://")):
        value = urllib.parse.urlsplit(value).path or "/"
    value = value.split("#", 1)[0].split("?", 1)[0]
    for marker in ("*", "$"):
        if marker in value:
            value = value.split(marker, 1)[0]
    if not value.startswith("/"):
        value = "/" + value
    if value == "/" or value.startswith("//"):
        return None
    return value[:300]


def parse_robots(text: str, robots_url: str = "") -> dict:
    """Parse robots.txt into rules and absolute sitemap URLs.

    Rules keep both the original pattern (for evidence) and the normalized
    `path` used for the GET test.  The parser is deliberately permissive:
    malformed lines are ignored, comments stripped, output capped.
    """
    rules: list[dict] = []
    sitemaps: list[str] = []
    agents: list[str] = []
    saw_rule = False
    for raw in str(text or "")[:200_000].splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "user-agent":
            if saw_rule:
                agents = []
                saw_rule = False
            if value:
                agents.append(value)
            continue
        if key in ("allow", "disallow"):
            saw_rule = True
            if not value:
                continue
            if len(rules) >= MAX_RULES:
                continue
            rules.append({
                "pattern": value[:300],
                "rule": key,
                "path": concrete_path(value),
                "agent": ", ".join(agents) or "*",
            })
            continue
        if key == "sitemap" and value:
            absolute = value
            if not absolute.lower().startswith(("http://", "https://")):
                absolute = urllib.parse.urljoin(robots_url, absolute)
            if absolute not in sitemaps and len(sitemaps) < MAX_SITEMAP_FILES:
                sitemaps.append(absolute)
    return {"rules": rules, "sitemaps": sitemaps}


def parse_sitemap(text: str, sitemap_url: str = "") -> dict:
    """Return {'kind': 'urlset'|'sitemapindex', 'locs': [absolute URL]}."""
    result = {"kind": "urlset", "locs": []}
    body = str(text or "").strip()
    if not body:
        return result
    try:
        root = ET.fromstring(body[:MAX_BODY])
    except ET.ParseError:
        return result
    tag = root.tag.split("}")[-1].lower()
    result["kind"] = "sitemapindex" if tag == "sitemapindex" else "urlset"
    locs: list[str] = []
    for element in root.iter():
        if element.tag.split("}")[-1].lower() != "loc" or not element.text:
            continue
        loc = urllib.parse.urljoin(sitemap_url, element.text.strip())
        if loc not in locs:
            locs.append(loc)
        if len(locs) >= MAX_SITEMAP_LOCS:
            break
    result["locs"] = locs
    return result


def robots_links(body: str) -> list[str]:
    """Concrete links (routes + sitemaps) for the crawler's link queue."""
    parsed = parse_robots(body if isinstance(body, str) else "")
    links = [rule["path"] for rule in parsed["rules"] if rule.get("path")]
    links += parsed["sitemaps"]
    return list(dict.fromkeys(links))


def _allowed(url: str, project: Project) -> bool:
    try:
        scope.check_or_raise(url, project.project_dir)
        return True
    except (PermissionError, ValueError):
        return False


def _bases_for(project: Project, host: str) -> list[str]:
    bases: list[str] = []
    try:
        seeds = scope.seed_urls(host, project.project_dir)
    except (OSError, ValueError):
        seeds = []
    for seed in seeds:
        try:
            parts = urllib.parse.urlsplit(seed)
        except ValueError:
            continue
        if parts.scheme in ("http", "https") and parts.netloc:
            base = f"{parts.scheme}://{parts.netloc}"
            if base not in bases:
                bases.append(base)
    if not bases:
        for scheme in ("https", "http"):
            base = f"{scheme}://{host}"
            if base not in bases and _allowed(base + "/", project):
                bases.append(base)
    return bases


def _request(url: str, limit: int = 60_000):
    """Safe GET through scope.urlopen. Returns (status, headers, body, failure)."""
    request = urllib.request.Request(
        url, headers={"User-Agent": UA}, method="GET")
    try:
        with target_urlopen(request, timeout=TIMEOUT) as response:
            body = response.read(limit).decode("utf-8", "replace")
            return (int(response.status),
                    {str(k).lower(): str(v) for k, v in response.headers.items()},
                    body, "")
    except urllib.error.HTTPError as exc:
        return (int(exc.code or 0),
                {str(k).lower(): str(v) for k, v in (exc.headers or {}).items()},
                "", "")
    except PermissionError as exc:
        return -1, {}, "", f"refused: {exc}"
    except (OSError, ValueError, TimeoutError) as exc:
        return -1, {}, "", f"{type(exc).__name__}: {exc}"


def _summary_finding(host: str, robots_url: str, robots_read: bool,
                     rules: list[dict], sitemaps: list[str], locs: int,
                     tested: list[dict], reachable: list[str]) -> Finding:
    payload = {
        "host": host,
        "robots_url": robots_url,
        "robots_read": robots_read,
        "rules": rules[:MAX_RULES],
        "sitemaps": sitemaps[:MAX_SITEMAP_FILES],
        "sitemap_locs": locs,
        "tested": tested[:MAX_TESTS_PER_HOST],
        "tested_count": len(tested),
        "reachable": reachable[:MAX_TESTS_PER_HOST],
        "reachable_count": len(reachable),
    }
    return Finding(
        hostname=host, category="INFO", kind="robots_routes",
        value=(f"{host}: {len(rules)} robots rule(s), {len(tested)} route(s) "
               f"tested, {len(reachable)} reachable"),
        raw_json=json.dumps(payload, ensure_ascii=False),
    )


def _run_host(project: Project, host: str, started: float) -> list[Finding]:
    findings: list[Finding] = []
    bases = _bases_for(project, host)
    if not bases:
        return findings
    robots_url = robots_base = ""
    robots_body = ""
    for base in bases:
        url = base + "/robots.txt"
        if not _allowed(url, project):
            continue
        status, _headers, body, failure = _request(url, limit=60_000)
        if failure or status != 200 or not body.strip():
            continue
        if "<html" in body[:200].lower():
            continue
        robots_url, robots_base, robots_body = url, base, body
        break

    parsed = parse_robots(robots_body, robots_url) if robots_body else {
        "rules": [], "sitemaps": []}
    rules = parsed["rules"]
    sitemaps = list(parsed["sitemaps"])
    if not sitemaps:
        for base in bases:
            candidate = base + "/sitemap.xml"
            if _allowed(candidate, project) and candidate not in sitemaps:
                sitemaps.append(candidate)
                break

    seen_sitemaps: set[str] = set()
    sitemap_queue = list(sitemaps)
    sitemap_urls: list[str] = []
    locs: list[str] = []
    fetched_maps = 0
    while (sitemap_queue and fetched_maps < MAX_SITEMAP_FILES
           and time.monotonic() - started <= RUN_DEADLINE):
        sitemap_url = sitemap_queue.pop(0)
        if sitemap_url in seen_sitemaps:
            continue
        seen_sitemaps.add(sitemap_url)
        if not _allowed(sitemap_url, project):
            continue
        status, _headers, body, failure = _request(sitemap_url, limit=MAX_BODY)
        fetched_maps += 1
        sitemap_urls.append(sitemap_url)
        if failure or status != 200 or not body.strip():
            continue
        sm = parse_sitemap(body, sitemap_url)
        if sm["kind"] == "sitemapindex":
            room = max(0, MAX_SITEMAP_FILES - fetched_maps - len(sitemap_queue))
            for child in sm["locs"][:room]:
                if child not in seen_sitemaps and child not in sitemap_queue:
                    sitemap_queue.append(child)
        else:
            for loc in sm["locs"]:
                if loc not in locs:
                    locs.append(loc)
        if sm["kind"] == "sitemapindex" and not sm["locs"]:
            break

    main_hostname = ""
    try:
        main_hostname = (urllib.parse.urlsplit(robots_base or bases[0]).hostname
                         or "").lower()
    except ValueError:
        main_hostname = ""

    candidates: list[dict] = []
    seen_urls: set[str] = set()

    def add_candidate(url: str, source: str, rule: str = "",
                      pattern: str = "", path: str | None = None,
                      sitemap_url: str = "") -> None:
        if len(candidates) >= MAX_TESTS_PER_HOST or not url:
            return
        try:
            parts = urllib.parse.urlsplit(url)
        except ValueError:
            return
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return
        target_host = (parts.hostname or "").lower()
        if target_host != main_hostname:
            from app import scope as _scope
            try:
                ctx = runtime.current.get()
                lines = ctx["scope"] if ctx else _scope.load_scope_lines(project.project_dir)
            except (OSError, ValueError):
                return
            if not _scope.host_is_candidate(target_host, lines):
                return
        if not _allowed(url, project):
            return
        clean = urllib.parse.urldefrag(url)[0]
        if clean in seen_urls:
            return
        seen_urls.add(clean)
        resolved_path = path or endpoint_path(clean)
        if not resolved_path or resolved_path == "/":
            return
        label = host if target_host == main_hostname else target_host
        candidates.append({
            "url": clean, "path": resolved_path, "source": source,
            "rule": rule, "pattern": pattern, "host": label,
            "sitemap_url": sitemap_url,
        })

    for rule in rules:
        route = rule.get("path")
        if route and robots_base:
            add_candidate(robots_base + route, "robots.txt",
                          rule=rule.get("rule", ""), pattern=rule.get("pattern", ""),
                          path=route)
    for loc in locs:
        if _ASSET_RE.search(urllib.parse.urlsplit(loc).path or ""):
            continue
        add_candidate(loc, "sitemap.xml", rule="loc", pattern=loc)

    tested: list[dict] = []
    reachable: list[str] = []
    for index, candidate in enumerate(candidates):
        if time.monotonic() - started > RUN_DEADLINE:
            break
        status, _headers, _body, failure = _request(candidate["url"], limit=2048)
        entry = {
            "path": candidate["path"], "url": candidate["url"],
            "source": candidate["source"], "rule": candidate["rule"],
            "status": int(status),
        }
        if candidate["pattern"]:
            entry["pattern"] = candidate["pattern"]
        if failure:
            entry["error"] = failure[:200]
        tested.append(entry)
        if not failure and int(status) not in (404, 410):
            reachable.append(candidate["path"])
            findings.append(Finding(
                hostname=candidate["host"], category="INFO", kind="endpoint",
                value=candidate["host"] + candidate["path"],
                endpoint_path=candidate["path"], endpoint_method="GET",
                endpoint_source=candidate["source"], service_url=candidate["url"],
                raw_json=json.dumps({
                    "sources": [candidate["source"]],
                    "url": candidate["url"],
                    "status": int(status),
                    "robots_rule": candidate["rule"],
                    "robots_pattern": candidate["pattern"],
                    "robots_url": robots_url,
                    "sitemap_url": candidate["sitemap_url"],
                    "tested_by": "robots_routes",
                }),
            ))
        if index + 1 < len(candidates):
            time.sleep(SLEEP)

    if robots_url or tested:
        findings.append(_summary_finding(
            host, robots_url, bool(robots_body), rules, sitemap_urls,
            len(locs), tested, reachable))
    return findings


def run(project: Project, workdir: Path) -> list[Finding]:
    """Read robots.txt/sitemap.xml and GET-test the routes they list."""
    findings: list[Finding] = []
    ctx = runtime.current.get()
    lines = (ctx["scope"] if ctx
             else scope.load_scope_lines(project.project_dir))
    try:
        all_hosts = [h for h in (db.scan_hostnames(project) or [project.root_target])
                     if scope.host_is_candidate(h, lines)]
    except (OSError, ValueError):
        all_hosts = [project.root_target]
    hosts = all_hosts[:MAX_HOSTS]
    started = time.monotonic()
    for host in hosts:
        if time.monotonic() - started > RUN_DEADLINE:
            log.info("robots_routes: deadline reached after %d host(s)", len(hosts))
            break
        try:
            findings.extend(_run_host(project, host, started))
        except PermissionError:
            continue
        except Exception as exc:  # noqa: BLE001 - one bad host must not kill the scan
            log.warning("robots_routes: %s failed: %s", host, exc)
    log.info("robots_routes: %d finding(s) over %d host(s)", len(findings), len(hosts))
    return findings
