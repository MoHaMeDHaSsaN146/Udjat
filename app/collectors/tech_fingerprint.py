"""tech_fingerprint: header + body signature matching (no LLM, no cost).

httpx -tech-detect results (from live_hosts) are already stored as tech
findings — this module adds its own banner-grab pass for hosts that httpx
missed, plus body-keyword checks (wp-content, drupal, ...).
"""

from __future__ import annotations

import json
import logging
import urllib.request
from pathlib import Path

from app import db
from app.models import Finding, Project

log = logging.getLogger(__name__)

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


def _probe(host: str) -> tuple[dict[str, str], str]:
    """Returns (headers dict, body head). Raises OSError/ValueError on fail."""
    req = urllib.request.Request(
        f"https://{host}", headers={"User-Agent": "Mozilla/5.0 (Udjat phase1)"}
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(300_000).decode("utf-8", "replace")
            return headers, body
    except (OSError, ValueError, TimeoutError):
        req = urllib.request.Request(
            f"http://{host}", headers={"User-Agent": "Mozilla/5.0 (Udjat phase1)"}
        )
        with urllib.request.urlopen(req, timeout=12) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(300_000).decode("utf-8", "replace")
            return headers, body


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = db.list_hostnames(project.db_path) or [project.root_target]
    findings: list[Finding] = []
    for host in hosts:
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
