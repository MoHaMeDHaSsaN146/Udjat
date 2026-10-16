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
    ("React", "react-dom"),
    ("jQuery", "jquery.min.js"),
    ("Bootstrap", "bootstrap.min.css"),
    ("phpMyAdmin", "phpmyadmin"),
]


def _via_httpx_td(hosts: list[str], workdir: Path) -> dict[str, list[str]] | None:
    """httpx -td technology detection. None = binary missing (caller keeps
    current behavior). Returns {host: [tech names]} — httpx's own JSON field
    is "tech" (list of strings); anything else on a line is ignored."""
    targets = hosts[:MAX_HTTPX_HOSTS]
    if not targets:
        return {}
    infile = workdir / "tech_targets.txt"
    try:
        infile.write_text("\n".join(targets) + "\n", encoding="utf-8")
    except OSError as exc:
        log.warning("tech httpx tier: cannot stage targets: %s", exc)
        return None
    res = _shell.run(["httpx", "-l", str(infile), "-silent", "-json", "-td"],
                     timeout=300)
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
        host = str(obj.get("host", "") or obj.get("input", "")).lower().rstrip(".")
        techs = obj.get("tech", [])
        if not host or not isinstance(techs, list):
            continue
        names = sorted({str(t).strip()[:200] for t in techs if str(t).strip()})
        if names:
            found[host] = names
    return found


def _probe(host: str) -> tuple[dict[str, str], str]:
    """Returns (headers dict, body head). Raises OSError/ValueError on fail."""
    req = urllib.request.Request(
        f"https://{host}", headers={"User-Agent": "Mozilla/5.0 (Udjat phase1)"}
    )
    try:
        with target_urlopen(req, timeout=12) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(300_000).decode("utf-8", "replace")
            return headers, body
    except (OSError, ValueError, TimeoutError):
        req = urllib.request.Request(
            f"http://{host}", headers={"User-Agent": "Mozilla/5.0 (Udjat phase1)"}
        )
        with target_urlopen(req, timeout=12) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(300_000).decode("utf-8", "replace")
            return headers, body


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = db.list_hostnames(project.db_path) or [project.root_target]
    findings: list[Finding] = []
    # 14.7 merge: httpx -td first (Wappalyzer DB), banner/body after —
    # the per-(host, value) dedupe below unites them; a versioned banner
    # row ("nginx/1.24") and an httpx-td row ("nginx") complement rather
    # than duplicate each other downstream (software_version splits them).
    td = _via_httpx_td(hosts, workdir) or {}
    for host in hosts:
        for tech in td.get(host.lower(), []):
            findings.append(
                Finding(hostname=host, category="INFO", kind="tech",
                        value=tech,
                        raw_json=json.dumps({"software": tech, "source": "httpx-td"}))
            )
        try:
            headers, body = _probe(host)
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
