"""live_hosts: httpx first, pure-Python HTTP fallback.

Reads hostnames already in project.db (written by subdomain_enum),
probes them, returns list[Finding(kind=live_host)]. scan.py flips
hosts.status from these findings.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.request
from app.scope import urlopen as target_urlopen
from pathlib import Path

from app import db
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
# Cache-relevant response headers captured at collection time so the scan-time
# cache-poisoning bridge can require a real cache signal instead of guessing.
CACHE_SIGNAL_HEADERS = frozenset({
    "cache-control", "age", "x-cache", "cf-cache-status", "x-proxy-cache",
    "cdn-cache", "x-varnish", "surrogate-control", "akamai-cache-status",
})


def _cache_headers(headers) -> dict[str, str]:
    """Case-insensitive subset of CACHE_SIGNAL_HEADERS with non-empty values."""
    try:
        items = headers.items()
    except AttributeError:
        return {}
    found: dict[str, str] = {}
    for name, value in items:
        key = str(name).strip().lower()
        if key in CACHE_SIGNAL_HEADERS and str(value).strip():
            found[key] = str(value).strip()[:120]
    return found


# A shared cache (CDN / reverse proxy) is what a cache-poisoning probe attacks.
# Measured 2026-10-30: testaspnet answers `Cache-Control: private`, and the
# bridge still queued cache-poisoning-probe on it — the "real cache signal"
# gate was passing on a header that proves the opposite.
_SHARED_DIRECTIVES = frozenset({"public", "s-maxage"})
_NON_SHARED_DIRECTIVES = frozenset({"private", "no-store", "no-cache"})


def _shared_cache_evidence(found: dict[str, str]) -> bool:
    """True only for evidence a SHARED cache could store this response.

    Any header other than Cache-Control (Age, X-Cache, CF-Cache-Status, ...)
    is already a statement by a cache. For Cache-Control the directives decide:
    `public`/`s-maxage` mean shared; `private`/`no-store` mean never shared
    (and win over `public` when both appear, because the stricter rule is the
    one caches implement); `max-age` alone is held to be shared.
    """
    for name in found:
        if name != "cache-control":
            return True
    text = found.get("cache-control", "").lower()
    if not text:
        return False
    names = {part.split("=", 1)[0].strip()
             for part in text.split(",") if part.strip()}
    if names & _NON_SHARED_DIRECTIVES:
        return bool(names & _SHARED_DIRECTIVES)
    return bool(names & _SHARED_DIRECTIVES) or "max-age" in names


def has_cache_signal(raw_json) -> bool:
    """True when this live_host row recorded evidence of a shared cache."""
    try:
        raw = json.loads(raw_json or "{}")
    except (TypeError, ValueError):
        return False
    if not isinstance(raw, dict):
        return False
    for name in ("cache_headers", "header", "headers"):
        body = raw.get(name)
        found = _cache_headers(body) if isinstance(body, dict) else {}
        if found and _shared_cache_evidence(found):
            return True
    return False


def _via_httpx(hosts: list[str], workdir: Path,
               proxy: str | None = None) -> list[Finding] | None:
    """Live-host probe through the metered gateway.

    The argv is the shape the shell gate admits: `-http-proxy` at the
    loopback gateway plus a request rate. Any other shape is refused by
    construction (126 "no enforceable shared per-request transport") —
    that refusal was correct, the command was not.
    """
    infile = workdir / "live_hosts_input.txt"
    infile.write_text("\n".join(hosts) + "\n", encoding="utf-8")
    cmd = ["httpx", "-l", str(infile), "-silent", "-json",
           "-status-code", "-title", "-td"]
    if proxy:
        cmd += ["-http-proxy", proxy, "-rl", "5"]
    res = _shell.run(cmd, timeout=600)
    if res.missing_binary:
        log.warning("httpx not on PATH — %s", res.stderr)
        return None
    if res.returncode != 0 and (not res.stdout.strip()
                                or "no such option" in res.stderr.lower()):
        # A foreign binary named "httpx" (e.g. the Python httpx CLI that
        # distro packages ship) rejects ProjectDiscovery flags — that must
        # fall back to the Python prober, not report an empty live-host set.
        log.warning("httpx unusable (exit %d): %s — Python fallback probe",
                    res.returncode, res.stderr.strip()[:200])
        return None
    findings: list[Finding] = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        host = str(obj.get("host", "") or obj.get("input", "")).lower()
        if not host:
            continue
        from app.scope import target_host
        try:
            host = target_host(host)
        except ValueError:
            continue
        code = obj.get("status_code", "")
        title = str(obj.get("title", "") or "")[:200]
        tech = obj.get("tech", [])
        payload = dict(obj)
        cache = _cache_headers(obj.get("header") or obj.get("headers") or {})
        if cache:
            payload["cache_headers"] = cache
        raw = json.dumps(payload)[:4000]
        findings.append(
            Finding(
                hostname=host, category="INFO", kind="live_host",
                value=f"{host} [{code}] {title}".strip(), raw_json=raw,
            )
        )
        for t in tech if isinstance(tech, list) else []:
            findings.append(
                Finding(hostname=host, category="INFO", kind="tech",
                        value=str(t)[:200],
                        raw_json=json.dumps({"software": str(t), "source": "httpx"}))
            )
    return findings


def _fetch(url: str) -> tuple[int, str, str, dict[str, str]]:
    """Returns (status, server_header, title, cache_headers).

    Raises OSError/ValueError on fail.
    """
    req = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0 (Udjat phase1)"}
    )
    with target_urlopen(req, timeout=12) as resp:
        body = resp.read(300_000).decode("utf-8", "replace")
        server = resp.headers.get("Server", "")
        cache = _cache_headers(resp.headers)
        m = _TITLE_RE.search(body)
        title = (m.group(1).strip()[:200] if m else "")
        return resp.status, server, " ".join(title.split()), cache


def _via_python(hosts: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for host in hosts:
        probed = False
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}"
            try:
                code, server, title, cache = _fetch(url)
            except (OSError, ValueError, TimeoutError) as exc:
                log.debug("probe %s failed: %s", url, exc)
                continue
            probed = True
            payload = {"url": url, "status": code, "server": server,
                       "title": title}
            if cache:
                # Only present when real cache headers were observed; an empty
                # key would itself feed the keyword matcher cache tokens.
                payload["cache_headers"] = cache
            raw = json.dumps(payload)
            findings.append(
                Finding(
                    hostname=host, category="INFO", kind="live_host",
                    value=f"{host} [{code}] {title}".strip(), raw_json=raw,
                )
            )
            if server:
                findings.append(
                    Finding(hostname=host, category="INFO", kind="tech",
                            value=f"server-header: {server}"[:200],
                            raw_json=json.dumps({"software": server, "source": "banner-grab"}))
                )
            break  # https worked — no need to try http
        if not probed:
            log.debug("host looks dead: %s", host)
    return findings


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = db.list_hostnames(project.db_path)
    if not hosts:
        hosts = [project.root_target]
    log.info("live_hosts: probing %d hostnames", len(hosts))

    from app import adapters, scope
    from app.runtime import current
    ctx = current.get()
    lines = ctx["scope"] if ctx else scope.load_scope_lines(project.project_dir)
    hosts = [h for h in hosts if scope.is_in_scope(h, lines)]
    sid = db.current_scan_id(project.db_path)
    if sid is not None:
        for host in hosts:
            db.set_host_status(project.db_path, host, "unknown", sid)
    gateway = None
    proxy = None
    try:
        if _shell.which("httpx") and adapters.live_verified("httpx"):
            try:
                from app.collectors import gateway as gateway_module
                gateway = gateway_module.start(
                    project.project_dir, workdir,
                    context={"project": project.name,
                             "scan_id": (ctx or {}).get("scan_id")})
                proxy = gateway.proxy_url
                log.info("live_hosts: metered gateway on %s", proxy)
            except OSError as exc:
                log.warning("live_hosts: metered gateway unavailable "
                            "(%s); httpx stays blocked", exc)
        findings = _via_httpx(hosts, workdir, proxy)
    finally:
        if gateway is not None:
            try:
                log.info("live_hosts: gateway stats %s", gateway.stats())
            except OSError:
                pass
    if findings is None:
        log.info("httpx missing — Python fallback probe")
        findings = _via_python(hosts)

    alive = {f.hostname for f in findings if f.kind == "live_host"}
    log.info("live_hosts: %d alive of %d probed", len(alive), len(hosts))
    return findings
