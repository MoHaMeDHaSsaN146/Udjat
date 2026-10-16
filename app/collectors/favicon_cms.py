"""favicon_cms: favicon hashing + CMS signatures (active -> scope-checked).

Two cheap checks sharing the homepage round-trip where possible:
- Favicon: fetch /favicon.ico, mmh3(base64(content)) Shodan-style hash.
  KNOWN_HASHES below holds ONLY hashes verified live against vendor sites
  (Jenkins/Grafana, verified 2026-10-15) — never guessed values. It is a
  living, operator-extendable list: fetch any product's favicon.ico, hash
  it the same way, add the row. A match -> tech_stack row (watchlist CVE
  matching) + kind=favicon_match finding. Every fetched favicon also yields
  a kind=favicon_hash finding (the raw hash, useful for operator correlation
  without polluting the watchlist with unknown software names).
- CMS: lightweight signatures (meta generator, known paths/asset markers)
  for WordPress/Joomla/Drupal/Magento — same style as tech_fingerprint.py,
  deliberately NOT CMSeeK (heavy transitive deps against this tool's
  "free and light" principle). Match with version -> tech_stack row +
  kind=cms finding (CONFIG: a fingerprinted CMS+version feeds CVE matching).
Active (renders nothing, but probes the target) -> scope.check_or_raise per
host, same discipline as screenshot/port_scan.
"""

from __future__ import annotations

import base64
import json
import logging
import re
import urllib.error
import urllib.request
from app.scope import urlopen as target_urlopen
from pathlib import Path

from app import db, scope
from app.models import Finding, Project

log = logging.getLogger(__name__)

UA = "Mozilla/5.0 (Udjat favicon-cms)"
TIMEOUT = 12
MAX_HOSTS = 30

# hash -> (product, source-note). VERIFIED entries only (see module docstring).
KNOWN_HASHES: dict[int, tuple[str, str]] = {
    1928290: ("Jenkins", "jenkins.io/favicon.ico verified 2026-10-15"),
    1884118115: ("Grafana", "grafana.com/favicon.ico verified 2026-10-15"),
    2123863676: ("Grafana", "grafana.com fav32.png verified 2026-10-15"),
}

# product -> ([body markers], [path probes], version regex or None)
CMS_SIGNS: dict[str, tuple[list[str], list[str], str | None]] = {
    "WordPress": (["wp-content/", "wp-includes/", "wp-json/"],
                  ["/wp-login.php"],
                  r"WordPress\s+([0-9][\w.~-]*)"),
    "Joomla": (["/media/jui/", "joomla", "option=com_"],
               ["/administrator/"],
               r"Joomla!? ?([0-9][\w.~-]*)"),
    "Drupal": (["drupal.js", "/sites/default/files", "Drupal.settings"],
               [],
               r"Drupal\s+([0-9][\w.~-]*)"),
    "Magento": (["/static/version", "Magento_", "mage/cookies"],
                ["/customer/account/login/"],
                r"Magento\s+([0-9][\w.~-]*)"),
}


def favicon_hash(content: bytes) -> int:
    """Shodan-style hash. Raises ImportError without mmh3, ValueError if empty."""
    if not content:
        raise ValueError("empty favicon")
    try:
        import mmh3
    except ImportError:
        raise ImportError("pip install mmh3 for favicon hashing")
    return mmh3.hash(base64.encodebytes(content).decode())


def _get(url: str) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with target_urlopen(req, timeout=TIMEOUT) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, resp.read(500_000)
    except urllib.error.HTTPError as exc:
        return exc.code, {}, b""
    except (OSError, ValueError, TimeoutError):
        return -1, {}, b""


def detect_cms(body: str, code: int, probe_200s: list[str]) -> list[tuple[str, str | None]]:
    """Pure signature match (unit-testable). Returns [(product, version?)]."""
    low = body.lower()
    out: list[tuple[str, str | None]] = []
    for product, (markers, _paths, version_re) in CMS_SIGNS.items():
        hits = sum(1 for m in markers if m.lower() in low)
        path_hit = bool(probe_200s)
        if hits >= 2 or (hits >= 1 and path_hit):
            version = None
            if version_re:
                m = re.search(version_re, body)
                version = m.group(1)[:30] if m else None
            out.append((product, version))
    return out


def run(project: Project, workdir: Path) -> list[Finding]:
    try:
        alive = [h["hostname"] for h in db.host_finding_summary(project.db_path)
                 if h["status"] == "alive"]
    except (OSError, ValueError):
        alive = []
    hosts = (alive or db.list_hostnames(project.db_path)
             or [project.root_target])[:MAX_HOSTS]
    findings: list[Finding] = []
    try:
        import mmh3  # noqa: F401 - availability probe for the hash half
        have_mmh3 = True
    except ImportError:
        log.warning("favicon_cms: mmh3 missing (pip install mmh3) — hash half skipped")
        have_mmh3 = False
    for host in hosts:
        try:
            scope.check_or_raise(host, project.project_dir)
        except PermissionError as exc:
            log.warning("favicon_cms refusing out-of-scope host: %s", exc)
            continue
        base = None
        home_body = ""
        for scheme in ("https", "http"):
            code, _, body = _get(f"{scheme}://{host}/")
            if code != -1:
                base, home_body = f"{scheme}://{host}", body.decode("utf-8", "replace")
                break
        if base is None:
            continue
        probe_200s: list[str] = []
        if have_mmh3:
            code, _, icon = _get(base + "/favicon.ico")
            if code == 200 and icon:
                try:
                    digest = favicon_hash(icon)
                except (ValueError, ImportError):
                    digest = None
                if digest is not None:
                    findings.append(Finding(
                        hostname=host, category="INFO", kind="favicon_hash",
                        value=f"favicon mmh3:{digest} on {host}",
                        raw_json=json.dumps({"host": host, "mmh3": digest})))
                    if digest in KNOWN_HASHES:
                        product, note = KNOWN_HASHES[digest]
                        findings.append(Finding(
                            hostname=host, category="INFO", kind="favicon_match",
                            value=f"{product} (favicon match, {note})",
                            raw_json=json.dumps({"software": product,
                                                 "source": "favicon",
                                                 "note": note})))
                        findings.append(Finding(
                            hostname=host, category="INFO", kind="tech",
                            value=product,
                            raw_json=json.dumps({"software": product,
                                                 "source": "favicon"})))
        for product, (_markers, paths, _ver) in CMS_SIGNS.items():
            for probe in paths[:2]:
                code, _, _ = _get(base + probe)
                if code == 200:
                    probe_200s.append(probe)
                    break
        for product, version in detect_cms(home_body, 200, probe_200s):
            value = product + (f" {version}" if version else "")
            findings.append(Finding(
                hostname=host, category="CONFIG", kind="cms",
                value=f"{value} on {host}",
                raw_json=json.dumps({"software": product, "version": version,
                                     "source": "cms-sign"})))
            findings.append(Finding(
                hostname=host, category="INFO", kind="tech",
                value=value,
                raw_json=json.dumps({"software": product, "version": version,
                                     "source": "cms-sign"})))
    log.info("favicon_cms: %d findings", len(findings))
    return findings
