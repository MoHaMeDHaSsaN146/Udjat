"""osint_emails: registrant + homepage emails (free core) + theHarvester.

Always-runs core, no binary needed:
- WHOIS/RDAP: free rdap.org endpoint (redirects to the right registry),
  stdlib urllib, no key. Only non-privacy-redacted registrant/admin/tech
  emails are kept.
- Homepage scrape: a small fixed set of pages on project.root_target ONLY
  (/, /contact, /about, /team, /privacy) — never a discovered subdomain —
  so it stays within Hard Rule 6's operator-supplied target. Scope-checked
  anyway for uniformity with every other requesting collector.
Optional layer: theHarvester if installed (new optional Prerequisite, pip)
merged + deduped; absent -> plain log + skip, like every optional tool.
"""

from __future__ import annotations
from app.budget_http import provider_urlopen

import json
import logging
import re
import urllib.request
from pathlib import Path

from app import db, scope
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)

TIMEOUT = 20
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
REDACTED = ("redacted", "privacy", "whoisguard", "domainsbyproxy",
            "withheld", "not disclosed", "abuse@")
PLACEHOLDER_LOCAL = ("example@", "your@email", "youremail@", "test@",
                     "email@", "mail@", "info@example", "user@example")
BINARY_SUFFIX = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js",
                 ".ico", ".webp", ".woff", ".mp4")


def _clean(candidates: list[str]) -> list[str]:
    out: list[str] = []
    for raw in candidates:
        email = raw.strip().strip(".,;:()<>\"'").lower()
        if not email or "@" not in email or email in out:
            continue
        local, _, domain = email.partition("@")
        if not local or not domain or "." not in domain:
            continue
        if any(r in email for r in REDACTED):
            continue
        if any(email.startswith(p) for p in PLACEHOLDER_LOCAL):
            continue
        if email.endswith(BINARY_SUFFIX):
            continue
        out.append(email)
    return sorted(out)


def _rdap_emails(root: str) -> list[str]:
    req = urllib.request.Request(f"https://rdap.org/domain/{root}",
                                 headers={"User-Agent": "Udjat osint",
                                          "Accept": "application/json"})
    try:
        with provider_urlopen(req, timeout=TIMEOUT) as resp:
            data = json.loads(resp.read(500_000).decode("utf-8", "replace"))
    except (OSError, ValueError, TimeoutError) as exc:
        log.debug("osint_emails: RDAP failed for %s: %s", root, exc)
        return []
    found: list[str] = []

    def walk(node) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "email" and isinstance(value, str):
                    found.append(value)
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    return _clean(found)


def _fetch_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Udjat osint)"})
    try:
        with scope.urlopen(req, timeout=TIMEOUT) as resp:
            ctype = resp.headers.get("Content-Type", "")
            if "html" not in ctype and "text" not in ctype and ctype:
                return ""
            return resp.read(500_000).decode("utf-8", "replace")
    except (OSError, ValueError, TimeoutError) as exc:
        log.debug("osint_emails: fetch failed %s: %s", url, exc)
        return ""


def _theharvester(root: str, workdir: Path) -> list[str]:
    res = _shell.run(["theHarvester", "-d", root, "-b", "all",
                      "-f", str(workdir / "harvester")], timeout=900)
    if res.missing_binary:
        log.info("osint_emails: theHarvester not installed (pip install "
                 "theHarvester) — free core results stand alone")
        return []
    if res.returncode != 0:
        log.debug("osint_emails: theHarvester rc=%d", res.returncode)
        return []
    found: list[str] = []
    for suffix in (".json",):
        path = workdir / ("harvester" + suffix)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        if isinstance(data, dict):
            for key in ("emails", "hosts"):
                items = data.get(key, [])
                if isinstance(items, list):
                    found.extend(str(i) for i in items if "@" in str(i))
    return _clean(found)


def run(project: Project, workdir: Path) -> list[Finding]:
    root = project.root_target.lower()
    try:
        scope.check_or_raise(root, project.project_dir)
    except PermissionError as exc:
        log.warning("osint_emails refusing out-of-scope root: %s", exc)
        return []
    seen: set[str] = set()
    findings: list[Finding] = []

    def add(email: str, source: str) -> None:
        if email in seen:
            return
        seen.add(email)
        findings.append(Finding(
            hostname=root, category="INFO", kind="email_found", value=email,
            raw_json=json.dumps({"email": email, "source": source})))

    for email in _rdap_emails(root):
        add(email, "rdap")
    base = None
    for scheme in ("https", "http"):
        if _fetch_text(f"{scheme}://{root}/"):
            base = f"{scheme}://{root}"
            break
    if base:
        for path in ("/", "/contact", "/about", "/team", "/privacy"):
            for email in _clean(EMAIL_RE.findall(_fetch_text(base + path))):
                add(email, "homepage")
    for email in _theharvester(root, workdir):
        add(email, "theharvester")
    log.info("osint_emails: %d addresses", len(findings))
    return findings
