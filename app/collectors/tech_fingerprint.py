"""tech_fingerprint: header + body signature matching (no LLM, no cost).

httpx -tech-detect results (from live_hosts) are already stored as tech
findings — this module adds its own banner-grab pass for hosts that httpx
missed, plus body-keyword checks (wp-content, drupal, ...).

Phase 14.7: when httpx itself is present, this module ALSO runs httpx -td
(technology detection, Wappalyzer DB) over its hosts and merges those
results with the banner/body findings — every missed fingerprint is a
missed CVE match downstream. Absent httpx = current behavior, unchanged.
"""

from __future__ import annotations

import json
import logging
import urllib.request
from urllib.parse import urlsplit
from app.scope import urlopen as target_urlopen
from pathlib import Path

from app import db
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)

MAX_HTTPX_HOSTS = 50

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
    # else to read. Measured 2026-11-07: Juice Shop answered every request with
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


def _via_httpx_td(targets: list[str], workdir: Path,
                  proxy: str | None = None) -> dict[str, list[str]] | None:
    """httpx -td technology detection. None = binary missing (caller keeps
    current behavior). Returns {host: [tech names]} — httpx's own JSON field
    is "tech" (list of strings); anything else on a line is ignored.

    ``targets`` may be bare hosts or full origins. A port-qualified project
    must pass its origin, otherwise httpx probes 80/443 and reports nothing
    for a target served on another port (measured on demo.testfire.net:8080).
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


def _probe(host: str, base_url: str = "") -> tuple[dict[str, str], str]:
    """Returns (headers dict, body head). Raises OSError/ValueError on fail.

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
    # hides the real reachability error (measured on the :3000 Juice Shop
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
                body = resp.read(300_000).decode("utf-8", "replace")
                return headers, body
        except (OSError, ValueError, TimeoutError) as exc:
            last = exc
    raise last or OSError(f"no reachable origin for {host}")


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


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = db.list_hostnames(project.db_path) or [project.root_target]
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
    # 14.7 merge: httpx -td first (Wappalyzer DB), banner/body after —
    # the per-(host, value) dedupe below unites them; a versioned banner
    # row ("nginx/1.24") and an httpx-td row ("nginx") complement rather
    # than duplicate each other downstream (software_version splits them).
    # The shell owns the metered gateway for the bounded httpx profile. A
    # second gateway started here would be undeclared and rejected; let the
    # shell inject the proxy, or fall through to the banner/body probe.
    td = _via_httpx_td(targets, workdir) or {}
    for host in hosts:
        for tech in td.get(host.lower(), []):
            findings.append(
                Finding(hostname=host, category="INFO", kind="tech",
                        value=tech,
                        raw_json=json.dumps({"software": tech, "source": "httpx-td"}))
            )
        try:
            headers, body = _probe(host, start_url or base_url)
        except PermissionError:
            # A budget/scope refusal is NOT a dead host. PermissionError is an
            # OSError subclass, so the catch-all below swallowed it and the
            # collector reported "0 tech, partial" with no reason at all —
            # measured 2026-10-31: with the crawler running, tech_fingerprint
            # dropped from 3 findings to 0 while the control scan without the
            # crawler still found 3. A refusal must surface, exactly as the
            # crawler's own Python pass already insists.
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
        low = body.lower()
        for software, marker in BODY_SIGNS:
            if marker in low:
                findings.append(
                    Finding(hostname=host, category="INFO", kind="tech",
                            value=software,
                            raw_json=json.dumps({"software": software, "source": "body-sign"}))
                )
    # dedupe per (host, value)
    seen: set[tuple[str, str]] = set()
    uniq: list[Finding] = []
    for f in findings:
        key = (f.hostname, f.value)
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    log.info("tech_fingerprint: %d tech facts on %d hosts", len(uniq), len(hosts))
    return uniq
