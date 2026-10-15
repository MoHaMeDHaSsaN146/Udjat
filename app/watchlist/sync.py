"""Exploit-DB / NVD / CISA KEV sync (Phase 5).

Pure data matching — no AI, no cost, nothing to curate:
1. searchsploit (local Exploit-DB copy): `-u` refresh once per run, then one
   query per fingerprint. Missing binary (e.g. this Windows dev box) skips
   this source with a clear log — the scan never depends on it.
2. NVD CVE API 2.0 (free, key optional via NVD_API_KEY): queried by software
   keyword inside a lastMod window, so each sync only asks "what's new since
   I last checked". Client-side match requires the software name in the CVE
   description, plus the version string when we know one (precision-first).
3. CISA KEV feed (free, fetched once per run): any matched CVE present in
   KEV gets is_kev=1 — the "actually exploited in the wild" interrupt signal.

Re-syncs are idempotent (UNIQUE guards in store.py) and every row's
last_checked advances only after its own sources were attempted.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from app.collectors import _shell
from app.watchlist import store

log = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
NVD_SLEEP = 0.7 if NVD_API_KEY else 6.0  # 50/30s with key, 5/30s without
FIRST_SYNC_WINDOW_DAYS = 30


def _nvd_get(params: dict) -> dict | None:
    qs = urllib.parse.urlencode(params)
    req = urllib.request.Request(
        f"{NVD_API_URL}?{qs}",
        headers={"User-Agent": "Udjat/watchlist",
                 **({"apiKey": NVD_API_KEY} if NVD_API_KEY else {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        # NVD throttles aggressively without a key — one polite retry.
        if exc.code == 429:
            log.warning("NVD rate-limited, waiting 35s once for %s",
                        params.get("keywordSearch"))
            time.sleep(35)
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return json.loads(resp.read().decode("utf-8", "replace"))
            except (OSError, ValueError, TimeoutError) as exc2:
                log.warning("NVD retry failed (%s): %s",
                            params.get("keywordSearch"), exc2)
                return None
        log.warning("NVD request failed (%s): HTTP %s",
                    params.get("keywordSearch"), exc.code)
        return None
    except (OSError, ValueError, TimeoutError) as exc:
        log.warning("NVD request failed (%s): %s", params.get("keywordSearch"), exc)
        return None


def _nvd_window(since_iso: str | None) -> tuple[str, str]:
    # 3-day overlap on every poll: a CVE that gains its CPE data a few days
    # after publication is still caught on the next pass (deduped by UNIQUE).
    OVERLAP = timedelta(days=3)

    def fmt(dt: datetime) -> str:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.000")

    end = datetime.now(timezone.utc)
    if since_iso:
        try:
            start = datetime.fromisoformat(since_iso)
            if start.tzinfo is None:
                start = start.replace(tzinfo=timezone.utc)
            if start > end:
                start = end - timedelta(days=1)
        except ValueError:
            start = end - timedelta(days=FIRST_SYNC_WINDOW_DAYS)
    else:
        start = end - timedelta(days=FIRST_SYNC_WINDOW_DAYS)
    return fmt(start - OVERLAP), fmt(end)


def _cve_severity(cve: dict) -> str | None:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(key, [])
        if items and isinstance(items, list):
            data = items[0].get("cvssData", {})
            sev = data.get("baseSeverity")
            score = data.get("baseScore")
            if sev:
                return str(sev)
            if score is not None:
                return f"score {score}"
    return None


def _cpe_products(cve: dict) -> set[str]:
    """Vendor/product tokens from the CVE's CPE configuration (NVD 2.0)."""
    out: set[str] = set()
    for conf in cve.get("configurations", []) or []:
        if not isinstance(conf, dict):
            continue
        for node in conf.get("nodes", []) or []:
            if not isinstance(node, dict):
                continue
            for m in node.get("cpeMatch", []) or []:
                if not isinstance(m, dict):
                    continue
                parts = str(m.get("criteria", "")).split(":")
                # cpe:2.3:<part>:<vendor>:<product>:<version>:...
                if len(parts) >= 6:
                    for token in (parts[3], parts[4]):
                        token = token.lower()
                        if token and token != "*":
                            out.add(token)
    return out


def _cve_matches(cve: dict, software: str, version: str | None) -> bool:
    """Client-side precision filter on one NVD item (unit-testable).

    CPE-gated, no exceptions: the software must appear as a vendor or product
    token in the CVE's structured configuration. Pure description mentions
    ("reported by X", "file named y/X.js") are NOT matches — the first live
    run proved they generate dozens of junk alerts. CVEs without CPE data
    are skipped (counted, logged); the 3-day poll overlap gives them another
    chance once NVD attributes them.
    """
    soft = software.lower()
    if not any(soft in p or p in soft for p in _cpe_products(cve)):
        return False
    if version:
        blob = (" ".join(d.get("value", "") for d in cve.get("descriptions", [])
                         if isinstance(d, dict))
                + " " + json.dumps(cve.get("configurations", [])).lower())
        if version.lower() not in blob:
            return False
    return True


def _sync_nvd_row(row: dict, since_iso: str | None) -> tuple[int, list[str], int]:
    """Returns (new alerts, matched CVE ids, CVEs skipped for lack of CPEs)."""
    software = row["software_name"]
    version = row.get("version")
    start, end = _nvd_window(since_iso or row.get("last_checked"))
    data = _nvd_get({"keywordSearch": software, "resultsPerPage": "20",
                     "lastModStartDate": start, "lastModEndDate": end})
    if not data:
        return 0, [], 0
    new, matched, skipped = 0, [], 0
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            continue
        if not _cpe_products(cve):
            skipped += 1
            continue
        if not _cve_matches(cve, software, version):
            continue
        matched.append(cve_id)
        descs = [d.get("value", "") for d in cve.get("descriptions", [])
                 if d.get("lang") == "en"] or [d.get("value", "") for d in
                 cve.get("descriptions", []) if isinstance(d, dict)]
        title = (descs[0][:300] if descs else cve_id)
        if store.add_alert(row["id"], "nvd", cve_id, title,
                           _cve_severity(cve)) is not None:
            new += 1
    return new, matched, skipped


def _sync_searchsploit_row(row: dict) -> int:
    query = row["software_name"] + (f" {row['version']}" if row.get("version") else "")
    res = _shell.run(["searchsploit", "-j", query], timeout=120)
    if res.missing_binary:
        return 0
    if res.returncode != 0 or not res.stdout.strip():
        return 0
    try:
        data = json.loads(res.stdout)
    except ValueError:
        log.debug("searchsploit -j unparsable for %r", query)
        return 0
    new = 0
    results = data.get("RESULTS_EXPLOIT", []) if isinstance(data, dict) else []
    for hit in results if isinstance(results, list) else []:
        if not isinstance(hit, dict):
            continue
        edb = str(hit.get("EDB-ID", "")).strip()
        if not edb:
            continue
        if store.add_alert(row["id"], "exploitdb", f"EDB-{edb}",
                           str(hit.get("Title", ""))[:300], None) is not None:
            new += 1
    return new


def fetch_kev() -> set[str]:
    """CISA KEV catalog -> set of CVE ids. Empty set on any failure."""
    req = urllib.request.Request(KEV_URL, headers={"User-Agent": "Udjat/watchlist"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except (OSError, ValueError, TimeoutError) as exc:
        log.warning("KEV fetch failed: %s", exc)
        return set()
    vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else []
    return {str(v.get("cveID", "")).upper() for v in vulns
            if isinstance(v, dict) and v.get("cveID")}


def sync_all(progress=None) -> dict:
    """One full pass over every fingerprint. Never raises."""
    store.init_db()
    rows = store.list_tech()
    summary: dict = {"tech": len(rows), "exploitdb_new": 0, "nvd_new": 0,
                     "kev_marked": 0, "cpe_skipped": 0, "errors": []}

    ss = _shell.run(["searchsploit", "-u"], timeout=600)
    if ss.missing_binary:
        log.warning("searchsploit not on PATH — exploitdb source skipped (%s)",
                    (ss.stderr or "")[:120])
        have_ss = False
    else:
        have_ss = True
        if ss.returncode != 0:
            log.warning("searchsploit -u exited %d", ss.returncode)

    kev = fetch_kev()
    log.info("KEV catalog: %d entries", len(kev))

    for i, row in enumerate(rows):
        if len(row["software_name"]) < 2:
            continue
        if progress:
            try:
                progress(i + 1, len(rows),
                         f"{row['software_name']} {row.get('version') or ''}".strip())
            except (OSError, ValueError, RuntimeError) as exc:
                log.warning("sync progress callback failed (ignored): %s", exc)
        try:
            if have_ss:
                summary["exploitdb_new"] += _sync_searchsploit_row(row)
        except (OSError, ValueError) as exc:
            summary["errors"].append(f"searchsploit {row['software_name']}: {exc}")
        try:
            new, matched, skipped = _sync_nvd_row(row, row.get("last_checked"))
            summary["nvd_new"] += new
            summary["cpe_skipped"] += skipped
            for cve_id in matched:
                if cve_id.upper() in kev:
                    summary["kev_marked"] += store.mark_kev(row["id"], cve_id)
            store.mark_checked(row["id"])
        except (OSError, ValueError) as exc:
            summary["errors"].append(f"nvd {row['software_name']}: {exc}")
        time.sleep(NVD_SLEEP)
    log.info("watchlist sync done: %s", summary)
    return summary
