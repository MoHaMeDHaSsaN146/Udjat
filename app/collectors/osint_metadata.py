"""osint_metadata: document metadata from already-crawled endpoints.

Reads db.list_endpoints (crawler/wayback_urls populated it by Tier 2),
filters to document extensions, downloads a bounded number (newest/
first-seen first) **from URLs this project's own crawl already discovered
— never a new host** (so no scope check beyond what the crawler already
enforced). exiftool if present (broadest coverage), else pypdf (already a
dependency since Phase 7 — PDF-only fallback; DOCX/XLSX metadata is
SKIPPED without exiftool and logged as such, never silently claimed).
GPS coordinates, when present, are called out specifically in the value —
a real, common, often-embarrassing finding, not a blob footnote.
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

DOC_EXTS = (".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls")
MAX_DOCS = 20
MAX_BYTES = 10_000_000
TIMEOUT = 30
UA = "Mozilla/5.0 (Udjat metadata)"


def _download(url: str, dest: Path) -> bool:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with target_urlopen(req, timeout=TIMEOUT) as resp:
            if int(resp.headers.get("Content-Length", "0") or 0) > MAX_BYTES:
                return False
            data = resp.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                return False
            dest.write_bytes(data)
            return True
    except (OSError, ValueError, TimeoutError) as exc:
        log.debug("osint_metadata: download failed %s: %s", url, exc)
        return False


def _exiftool(path: Path) -> dict | None:
    res = _shell.run(["exiftool", "-j", "-G", str(path)], timeout=120)
    if res.missing_binary:
        return None
    if res.returncode != 0:
        return None
    try:
        data = json.loads(res.stdout)
    except ValueError:
        return None
    return data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else None


def _pypdf_meta(path: Path) -> dict | None:
    try:
        from pypdf import PdfReader
    except ImportError:
        return None
    try:
        info = PdfReader(str(path)).metadata
    except (ValueError, KeyError, OSError):
        return None
    if not info:
        return None
    return {str(k).lstrip("/"): str(v) for k, v in info.items() if v}


def _gps(meta: dict) -> str | None:
    lat = meta.get("GPSLatitude") or meta.get("Composite:GPSLatitude")
    lon = meta.get("GPSLongitude") or meta.get("Composite:GPSLongitude")
    pos = meta.get("GPSPosition") or meta.get("Composite:GPSPosition")
    if lat and lon:
        return f"{lat}, {lon}"
    return str(pos) if pos else None


def _interesting(meta: dict) -> dict:
    keep = {}
    for key in ("Author", "Creator", "Producer", "Title", "Software",
                "EXIF:Artist", "EXIF:Software", "PDF:Author", "PDF:Producer",
                "CreatorTool", "Application", "Company", "LastModifiedBy"):
        if meta.get(key):
            keep[key] = str(meta[key])[:200]
    return keep


def run(project: Project, workdir: Path) -> list[Finding]:
    try:
        exif = _shell.run(["exiftool", "-ver"], timeout=30)
        have_exiftool = not exif.missing_binary and exif.returncode == 0
    except (OSError, ValueError):
        have_exiftool = False
    if not have_exiftool:
        log.info("osint_metadata: exiftool absent — pypdf PDF-only fallback "
                 "(DOCX/XLSX metadata skipped, not silently claimed)")
    endpoints = [e for e in db.list_endpoints(project.db_path, limit=500)
                 if e["path"].lower().split("?")[0].endswith(DOC_EXTS)]
    if not endpoints:
        log.info("osint_metadata: no document endpoints discovered")
        return []
    try:
        alive = {h["hostname"] for h in db.host_finding_summary(project.db_path)
                 if h["status"] == "alive"}
    except (OSError, ValueError):
        alive = set()
    findings: list[Finding] = []
    docs_dir = workdir / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    for i, ep in enumerate(endpoints[:MAX_DOCS]):
        host = ep["hostname"]
        base = None
        for scheme in ("https", "http"):
            try:
                req = urllib.request.Request(f"{scheme}://{host}/",
                                             headers={"User-Agent": UA})
                with target_urlopen(req, timeout=TIMEOUT):
                    base = f"{scheme}://{host}"
                    break
            except (OSError, ValueError, TimeoutError):
                continue
        if base is None:
            continue
        if host not in alive:
            log.debug("osint_metadata: %s not confirmed alive, trying anyway", host)
        dest = docs_dir / f"doc{i}{Path(ep['path'].split('?')[0]).suffix.lower()[:5] or '.bin'}"
        if not _download(base + ep["path"], dest):
            continue
        meta = _exiftool(dest) if have_exiftool else None
        source = "exiftool"
        if meta is None:
            if dest.suffix == ".pdf":
                meta = _pypdf_meta(dest)
                source = "pypdf"
            if meta is None:
                if dest.suffix != ".pdf":
                    log.info("osint_metadata: %s skipped (needs exiftool)", dest.name)
                continue
        gps = _gps(meta or {})
        interesting = _interesting(meta or {})
        if gps:
            value = f"GPS coordinates in {ep['path']} on {host}: {gps}"
        elif interesting:
            shown = "; ".join(f"{k}={v}" for k, v in list(interesting.items())[:4])
            value = f"metadata in {ep['path']} on {host}: {shown}"
        else:
            value = f"metadata checked, nothing notable: {ep['path']} on {host}"
        findings.append(Finding(
            hostname=host, category="INFO", kind="doc_metadata", value=value[:400],
            endpoint_path=ep["path"],
            raw_json=json.dumps({"path": ep["path"], "source": source,
                                 "meta": interesting, "gps": gps})))
    log.info("osint_metadata: %d documents with metadata", len(findings))
    return findings
