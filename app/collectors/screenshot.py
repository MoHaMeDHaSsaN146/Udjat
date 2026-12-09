"""screenshot: gowitness renders each live host (Active -> scope-checked).

gowitness was a declared Prerequisite since Phase 1 and is only wired up
here — verified by grep before writing a line. Missing binary -> the
declared Playwright fallback (operator-approved 2026-12-09; Playwright is
already installed on Kali). The fallback receives the same header profile
and one bounded page load. Screenshots land under
projects/<name>/runs/<ts>/screenshots/<host>.png; the gallery page serves
them back via a traversal-guarded FileResponse (never a static mount over
runs/, which would also expose project.db files).
"""

from __future__ import annotations

import json
import logging
import re
import urllib.request
from app.scope import urlopen as target_urlopen
from pathlib import Path

from app import db, scope
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)

MAX_HOSTS = 30
SAFE_NAME = re.compile(r"[^a-z0-9_.-]+")


def _shot_flags(url: str, dest: Path) -> list[str] | None:
    """Pick gowitness single-shot flags by probing --help (v1 vs v2 CLI)."""
    probe = _shell.run(["gowitness", "--help"], timeout=30)
    if probe.missing_binary:
        return None
    text = (probe.stdout + probe.stderr).lower()
    if "destination" in text:
        return ["gowitness", "single", "--url", url, "--destination", str(dest)]
    return ["gowitness", "single", "-u", url, "-P", str(dest)]


def _playwright_shot(url: str, dest: Path, headers: dict[str, str]) -> bool:
    """One headless page load. False when Playwright/chromium is unavailable."""
    try:
        from playwright.sync_api import Error as PlaywrightError, sync_playwright
    except ImportError:
        log.warning("screenshot: Playwright is not importable on this host")
        return False
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(extra_http_headers=headers or {})
                page.goto(url, timeout=30_000, wait_until="domcontentloaded")
                page.screenshot(path=str(dest))
            finally:
                browser.close()
    except PlaywrightError as exc:
        log.warning("screenshot: Playwright failed for %s: %s", url, exc)
        return False
    return dest.exists() and dest.stat().st_size > 0


def run(project: Project, workdir: Path) -> list[Finding]:
    try:
        alive = [h["hostname"] for h in db.host_finding_summary(project.db_path)
                 if h["status"] == "alive"]
    except (OSError, ValueError):
        alive = []
    hosts = (alive or db.list_hostnames(project.db_path)
             or [project.root_target])[:MAX_HOSTS]
    shot_dir = workdir / "screenshots"
    shot_dir.mkdir(parents=True, exist_ok=True)
    findings: list[Finding] = []
    rel_base = shot_dir.relative_to(project.project_dir).as_posix()
    for host in hosts:
        try:
            scope.check_or_raise(host, project.project_dir)
        except PermissionError as exc:
            log.warning("screenshot refusing out-of-scope host: %s", exc)
            continue
        base = None
        for scheme in ("https", "http"):
            req = urllib.request.Request(
                f"{scheme}://{host}/",
                headers={"User-Agent": "Mozilla/5.0 (Udjat screenshot)"})
            try:
                with target_urlopen(req, timeout=12):
                    base = f"{scheme}://{host}"
                    break
            except (OSError, ValueError, TimeoutError):
                continue
        if base is None:
            continue
        dest = shot_dir / (SAFE_NAME.sub("-", host.lower()) + ".png")
        flags = _shot_flags(base, dest)
        if flags is None:
            log.warning("screenshot: gowitness not on PATH — Playwright fallback")
            try:
                from app import headers as header_profiles
                profile = header_profiles.project_headers(project)
            except (OSError, ValueError):
                profile = {}
            if not _playwright_shot(base, dest, profile):
                continue
        else:
            res = _shell.run(flags, timeout=300)
            if res.returncode != 0 or not dest.exists() or dest.stat().st_size == 0:
                log.warning("screenshot: gowitness failed for %s (rc=%d): %s",
                            host, res.returncode, (res.stderr or "")[:200])
                continue
        rel = f"{rel_base}/{dest.name}"
        findings.append(Finding(
            hostname=host, category="INFO", kind="screenshot",
            value=rel,
            raw_json=json.dumps({"host": host, "url": base, "path": rel})))
    log.info("screenshot: %d shots", len(findings))
    return findings
