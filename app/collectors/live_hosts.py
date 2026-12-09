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
from urllib.parse import urlsplit
from app.scope import urlopen as target_urlopen
from pathlib import Path

from app import db
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

#: A metered gateway / CDN edge answers 502 with this short body when the
#: upstream cannot be reached.  It is not the target: 243 of 370 rows in the
#: TrueLayer round were this stub and they inflated the live inventory.
GATEWAY_STUB = b"upstream exchange failed"


class GatewayStub(OSError):
    """A 502 that is the proxy's placeholder, not a target response."""

    def __init__(self, status: int, size: int):
        super().__init__(f"gateway stub response: HTTP {status}, {size} bytes")
        self.status = status
        self.size = size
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
               proxy: str | None = None,
               base_url: str = "") -> list[Finding] | None:
    """Live-host probe through the metered gateway.

    The argv is the shape the shell gate admits: `-http-proxy` at the
    loopback gateway plus a request rate. Any other shape is refused by
    construction (126 "no enforceable shared per-request transport") —
    that refusal was correct, the command was not.
    """
    # httpx treats a bare hostname as ports 80/443. A project served on a
    # non-default port must send the recorded origin; otherwise the host the
    # crawler reaches on :3000 is reported dead here.
    targets: list[str] = []
    try:
        base_host = (urlsplit(base_url).hostname or "").lower() if base_url else ""
    except ValueError:
        base_host = ""
    for host in hosts:
        if base_url and base_host == host.lower():
            targets.append(base_url.rstrip("/") + "/")
        else:
            targets.append(host)
    infile = workdir / "live_hosts_input.txt"
    infile.write_text("\n".join(targets) + "\n", encoding="utf-8")
    cmd = ["httpx", "-l", str(infile), "-silent", "-json",
           "-status-code", "-title", "-td", "-rl", "5"]
    if proxy:
        cmd += ["-http-proxy", proxy]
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
        # httpx does not keep the body; a 24-byte 502 is the same proxy stub
        # the Python prober recognises byte-for-byte.
        try:
            stub_len = int(obj.get("content_length") or 0)
        except (TypeError, ValueError):
            stub_len = 0
        if code == 502 and stub_len == 24:
            findings.append(
                Finding(
                    hostname=host, category="INFO",
                    kind="live_host_unreachable",
                    value=f"{host} [gateway-stub] HTTP 502, 24 bytes",
                    raw_json=json.dumps({"status": 502, "bytes": 24,
                                         "signature": "upstream exchange failed",
                                         "source": "httpx"}),
                )
            )
            continue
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
    if not any(f.kind == "live_host" for f in findings):
        # Empty httpx output is not proof the target is down: a blocked or
        # unusable transport produces the same empty stream. Let the Python
        # prober confirm the origin / record the real reachability error.
        log.warning("httpx returned no live hosts (exit %d): %s",
                    res.returncode, res.stderr.strip()[:200])
        return None
    return findings


def _fetch(url: str) -> tuple[int, str, str, dict[str, str]]:
    """Returns (status, server_header, title, cache_headers).

    Raises OSError/ValueError on fail.
    """
    req = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0 (Udjat phase1)"}
    )
    with target_urlopen(req, timeout=12) as resp:
        raw = resp.read(300_000)
        if resp.status == 502 and len(raw) <= 64 and GATEWAY_STUB in raw:
            raise GatewayStub(resp.status, len(raw))
        body = raw.decode("utf-8", "replace")
        server = resp.headers.get("Server", "")
        cache = _cache_headers(resp.headers)
        m = _TITLE_RE.search(body)
        title = (m.group(1).strip()[:200] if m else "")
        return resp.status, server, " ".join(title.split()), cache


def _via_python(hosts: list[str], base_url: str = "") -> list[Finding]:
    """Fallback probe that honours a non-default project port.

    ``hosts`` comes from project.db and is normally a bare hostname, so
    ``https://host``/``http://host`` silently probes ports 443/80. That made a
    served project on :3000 look dead while the crawler was already fetching
    the same origin through ``base_url``. Prefer the recorded origin when it
    belongs to this host; keep the old scheme probing for legacy projects with
    no base URL.
    """
    try:
        base_host = (urlsplit(base_url).hostname or "").lower() if base_url else ""
    except ValueError:
        base_host = ""
    findings: list[Finding] = []
    for host in hosts:
        probed = False
        if base_url and base_host == host.lower():
            # A concrete project origin is authoritative. Falling back to
            # ports 80/443 both misses the real service and is refused by a
            # port-qualified scope; the old catch-all swallowed that refusal
            # and reported a live target as dead.
            candidates = [base_url.rstrip("/")]
        else:
            candidates = [f"https://{host}", f"http://{host}"]
        for url in dict.fromkeys(candidates):
            try:
                code, server, title, cache = _fetch(url)
            except GatewayStub as stub:
                findings.append(
                    Finding(
                        hostname=host, category="INFO",
                        kind="live_host_unreachable",
                        value=f"{host} [gateway-stub] {stub}",
                        raw_json=json.dumps({"url": url, "status": stub.status,
                                             "bytes": stub.size,
                                             "signature": "upstream exchange failed",
                                             "source": "python"}),
                    )
                )
                probed = True
                break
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
            if base_url and base_host == host.lower():
                from app.runtime import mark_outcome
                mark_outcome(
                    "partial",
                    f"project origin {base_url} was unreachable; "
                    "default ports were not probed",
                )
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
    try:
        from app.scan import project_base_url
        base_url = project_base_url(project)
    except (ImportError, OSError, ValueError):
        base_url = ""

    def _scoped_target(host: str) -> str:
        """Use the concrete origin when this host is the project's origin.

        A URL scope rule (http://host:3000) does not match a bare hostname,
        so filtering the DB hostname directly discarded the only live host
        before it was ever probed.
        """
        if base_url:
            try:
                base_host = (urlsplit(base_url).hostname or "").lower()
            except ValueError:
                base_host = ""
            if base_host == host.lower():
                return base_url
        return host

    def _in_scope(host: str) -> bool:
        target = _scoped_target(host)
        if scope.is_in_scope(target, lines):
            return True
        # Legacy host-only scopes (=host) do not match a URL; keep them
        # working when the concrete origin is not the rule that was stored.
        return target != host and scope.is_in_scope(host, lines)

    hosts = [h for h in hosts if _in_scope(h)]
    if not hosts:
        from app.runtime import mark_outcome
        mark_outcome("partial", "no hostname survived the URL scope check")
        log.warning("live_hosts: no hostname survived the URL scope check")
        return []
    sid = db.current_scan_id(project.db_path)
    if sid is not None:
        for host in hosts:
            db.set_host_status(project.db_path, host, "unknown", sid)
    # The shell attaches this run's metered gateway to the bounded httpx
    # profile. Do not start a second gateway here: it would not be declared
    # in runtime and the gate would correctly reject the command as pointing
    # at an unknown listener. With no gateway, the shell falls back through
    # the same profile or this collector falls back to the Python prober.
    findings = _via_httpx(hosts, workdir, base_url=base_url)
    if findings is None:
        log.info("httpx missing — Python fallback probe")
        findings = _via_python(hosts, base_url)

    alive = {f.hostname for f in findings if f.kind == "live_host"}
    log.info("live_hosts: %d alive of %d probed", len(alive), len(hosts))
    return findings
