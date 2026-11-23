"""Exploit-DB / NVD / CISA KEV / OSV.dev / EPSS sync (Phase 5 + 14.5).

Pure data matching — no AI, no cost, nothing to curate:
1. searchsploit (local Exploit-DB copy): `-u` refresh once per run, then one
   query per fingerprint. Missing binary (e.g. this Windows dev box) skips
   this source with a clear log — the scan never depends on it.
2. NVD CVE API 2.0 (key via UDJAT_NVD_API_KEY, legacy NVD_API_KEY, or
   data/nvd_key): queried by software
   keyword inside a lastMod window, so each sync only asks "what's new since
   I last checked". Client-side match requires the software name in the CVE
   description, plus the version string when we know one (precision-first).
3. CISA KEV feed (free, fetched once per run): any matched CVE present in
   KEV gets is_kev=1 — the "actually exploited in the wild" interrupt signal.
4. OSV.dev (14.5; free, no key): per fingerprint across the npm/PyPI/Go
   ecosystems — far more accurate than NVD for language packages. A miss
   (no such package in that ecosystem) is just an empty answer, and version
   ranges are evaluated client-side exactly like NVD bounds.
5. EPSS (14.5; free, fetched once per run like KEV): exploitation
   probability stamped onto CVE alerts as a triage signal next to KEV.

Re-syncs are idempotent (UNIQUE guards in store.py) and every row's
last_checked advances only after its own sources were attempted.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from app import nvd_feed
from app.collectors import _shell
from app.watchlist import store

log = logging.getLogger(__name__)
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
OSV_API_URL = "https://api.osv.dev/v1/query"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
OSV_ECOSYSTEMS = ("npm", "PyPI", "Go")
# The NVD key, the 6-second spacing, the 50/30s window, the two-hour floor and
# the cross-process lock all live in app.nvd_feed; this module must not make
# its own request.
NVD_SLEEP = 6.0
OSV_SLEEP = 1.0  # free tier is generous; this is politeness, not a limit
FIRST_SYNC_WINDOW_DAYS = 30


def _nvd_get(params: dict) -> dict | None:
    try:
        return nvd_feed.client().get(params)
    except nvd_feed.NvdError as exc:
        log.warning("NVD request skipped (%s): %s",
                    params.get("keywordSearch"), exc)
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
    """Match vulnerable product CPEs and structured inclusive/exclusive bounds."""
    from packaging.version import Version, InvalidVersion
    import re
    canonical = lambda text: re.sub(r'[^a-z0-9]', '', text.lower())
    def walk(node):
        if isinstance(node, dict):
            if 'criteria' in node:
                yield node
            for value in node.values():
                yield from walk(value)
        elif isinstance(node, list):
            for value in node:
                yield from walk(value)
    for match in walk(cve.get('configurations', [])):
        if match.get('vulnerable') is False:
            continue
        parts = str(match.get('criteria', '')).split(':')
        if len(parts) < 6 or canonical(parts[4]) != canonical(software):
            continue
        if not version:
            # Version unknown: possible applicability; the alert is not proof.
            return True
        try:
            installed = Version(version)
            if parts[5] not in ('*', '-') and installed != Version(parts[5]):
                continue
            valid = True
            for key, compare in (
                ('versionStartIncluding', lambda a,b:a>=b),
                ('versionStartExcluding', lambda a,b:a>b),
                ('versionEndIncluding', lambda a,b:a<=b),
                ('versionEndExcluding', lambda a,b:a<b)):
                if match.get(key) and not compare(installed, Version(match[key])):
                    valid = False
            if valid:
                return True
        except InvalidVersion:
            log.warning('unsupported version syntax for %s: %s; not asserting applicability', software, version)
    return False


def match_items(row: dict, items: list[dict]) -> tuple[int, list[str], int]:
    """Match raw NVD ``vulnerabilities`` items against one watchlist row.

    The single matcher used by the per-row sync and by the gateway's
    first-load/refresh path, so a CVE stored by the feed becomes an alert by
    exactly the same rule that a sync uses.
    """
    software, version = row['software_name'], row.get('version')
    new, matched, skipped = 0, [], 0
    for item in items:
        cve = item.get('cve', {}) if isinstance(item, dict) else {}
        if not cve.get('id'):
            continue
        if not _cpe_products(cve):
            skipped += 1
            continue
        if not _cve_matches(cve, software, version):
            continue
        matched.append(cve['id'])
        descs = [d.get('value', '') for d in cve.get('descriptions', [])
                 if d.get('lang') == 'en']
        title = (descs[0] if descs else cve['id'])[:300]
        if store.add_alert(row['id'], 'nvd', cve['id'], title,
                           _cve_severity(cve)) is not None:
            new += 1
    return new, matched, skipped


def ingest(items: list[dict]) -> dict:
    """Feed raw NVD items into every watchlist row; returns alert counts."""
    total = {"rows": 0, "alerts": 0, "skipped": 0}
    for row in store.list_tech():
        new, matched, skipped = match_items(row, items)
        total["alerts"] += new
        total["skipped"] += skipped
        if matched:
            total["rows"] += 1
    return total


def _sync_nvd_row(row: dict, since_iso: str | None) -> tuple[int, list[str], int]:
    """Exhaust all pages/windows; raise on source failure to retain watermark."""
    software, version = row['software_name'], row.get('version')
    start, end = _nvd_window(since_iso or row.get('last_checked'))
    begin, stop = datetime.fromisoformat(start), datetime.fromisoformat(end)
    new, matched, skipped = 0, [], 0
    while begin < stop:
        finish = min(begin + timedelta(days=120), stop)
        offset = 0
        while True:
            data = _nvd_get({'keywordSearch':software, 'resultsPerPage':2000,
                             'startIndex':offset, 'lastModStartDate':begin.isoformat(timespec='milliseconds'),
                             'lastModEndDate':finish.isoformat(timespec='milliseconds')})
            if data is None:
                raise RuntimeError(f'NVD sync failed for {software}; last_checked unchanged')
            items = data.get('vulnerabilities', [])
            page_new, page_matched, page_skipped = match_items(row, items)
            new += page_new
            matched.extend(page_matched)
            skipped += page_skipped
            total = int(data.get('totalResults', len(items)))
            offset += len(items)
            if offset >= total:
                break
            if not items:
                raise RuntimeError('NVD returned an incomplete empty page')
        begin = finish
    return new, list(dict.fromkeys(matched)), skipped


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
        store.record_feed('kev','*','error')
        log.warning("KEV fetch failed: %s", exc)
        return set()
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        store.record_feed('kev','*','error')
        return set()
    vulns = data.get("vulnerabilities", [])
    catalog = {str(v.get("cveID", "")).upper() for v in vulns
               if isinstance(v, dict)
               and re.fullmatch(r"CVE-\d{4}-\d{4,}", str(v.get("cveID", "")), re.I)}
    store.refresh_kev_membership(catalog)
    store.record_feed('kev','*','success', dataset_date=data.get("dateReleased"),
                      version=data.get("catalogVersion"))
    return catalog


def _osv_post(payload: dict) -> dict | None:
    """One OSV.dev query. None = transport failure (caller retains watermark)."""
    req = urllib.request.Request(
        OSV_API_URL,
        data=json.dumps(payload).encode(),
        headers={"User-Agent": "Udjat/watchlist", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        log.warning("OSV request failed: HTTP %s", exc.code)
        return None
    except (OSError, ValueError, TimeoutError) as exc:
        log.warning("OSV request failed: %s", exc)
        return None


def _osv_matches(affected: list, version: str | None) -> bool:
    """Client-side range check mirroring the NVD bound discipline.

    affected = OSV "affected" entries for OUR package+ecosystem. No known
    installed version -> possible applicability (same rule as NVD). Ranges
    are [introduced, fixed) windows; an explicit "versions" list is an
    exact-membership check. Unparseable versions never assert (log + skip).
    """
    from packaging.version import Version, InvalidVersion
    if not isinstance(affected, list) or not affected:
        return False
    if not version:
        return True
    try:
        installed = Version(version)
    except InvalidVersion:
        log.warning("unsupported version syntax for OSV check: %s; not asserting", version)
        return False
    for entry in affected:
        if not isinstance(entry, dict):
            continue
        for known in entry.get("versions", []) or []:
            try:
                if installed == Version(str(known)):
                    return True
            except InvalidVersion:
                continue
        for rng in entry.get("ranges", []) or []:
            if not isinstance(rng, dict):
                continue
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            introduced: str | None = None
            for event in rng.get("events", []) or []:
                if not isinstance(event, dict):
                    continue
                if "introduced" in event:
                    introduced = str(event["introduced"])
                if "fixed" in event:
                    fixed = str(event["fixed"])
                    try:
                        low_ok = introduced in (None, "0") or installed >= Version(introduced)
                        if low_ok and installed < Version(fixed):
                            return True
                    except InvalidVersion:
                        continue
                    introduced = None
            if introduced not in (None, "0"):
                try:
                    if installed >= Version(introduced):
                        return True  # window never fixed upstream
                except InvalidVersion:
                    continue
    return False


def _osv_severity(vuln: dict) -> str | None:
    for sev in vuln.get("severity", []) or []:
        if isinstance(sev, dict) and sev.get("score") is not None:
            return f"score {sev['score']}"
    return None


def _sync_osv_row(row: dict) -> tuple[int, list[str]]:
    """Query npm/PyPI/Go for one fingerprint. Raises on source failure so
    the row's watermark is retained (same discipline as _sync_nvd_row)."""
    from app.watchlist import store as _store
    software = (row["software_name"] or "").strip()
    version = (row.get("version") or "").strip() or None
    if len(software) < 2 or " " in software:
        return 0, []  # not a package id in any ecosystem — nothing to ask
    new, matched = 0, []
    for eco in OSV_ECOSYSTEMS:
        payload: dict = {"package": {"name": software, "ecosystem": eco}}
        if version:
            payload["version"] = version
        data = _osv_post(payload)
        time.sleep(OSV_SLEEP)
        if data is None:
            _store.mark_feed_error_for_tech(row['id'],'osv')
            raise RuntimeError(f"OSV sync failed for {software} ({eco}); "
                               "last_checked unchanged")
        vulns = data.get("vulns", []) if isinstance(data, dict) else []
        for vuln in vulns if isinstance(vulns, list) else []:
            if not isinstance(vuln, dict) or not vuln.get("id"):
                continue
            mine = [a for a in vuln.get("affected", []) or []
                    if isinstance(a, dict)
                    and str((a.get("package") or {}).get("name", "")).lower()
                    == software.lower()
                    and str((a.get("package") or {}).get("ecosystem", ""))
                    == eco]
            if not mine or not _osv_matches(mine, version):
                continue
            vid = str(vuln["id"])
            matched.append(vid)
            _store.record_feed('osv',vid,'success',dataset_date=vuln.get('modified'),
                               version=vuln.get('schema_version'))
            summary = str(vuln.get("summary", "") or "")
            details = str(vuln.get("details", "") or "")
            title = (summary or details or vid)[:300]
            if _store.add_alert(row["id"], "osv", vid, title,
                                _osv_severity(vuln)) is not None:
                new += 1
    return new, list(dict.fromkeys(matched))


def fetch_epss(cve_ids: set[str]) -> dict[str, tuple[float, float | None]]:
    """FIRST EPSS scores for CVE ids (batched, 100/request). Empty on failure.

    Enrichment only — a failure never blocks watermarks, it just means no
    triage signal this pass.
    """
    ids = sorted({c.upper() for c in cve_ids
                  if isinstance(c, str) and re.fullmatch(r"CVE-\d{4}-\d{4,}", c, re.I)})
    out: dict[str, tuple[float, float | None]] = {}
    for i in range(0, len(ids), 100):
        chunk = ids[i:i + 100]
        qs = urllib.parse.urlencode({"cve": ",".join(chunk)})
        req = urllib.request.Request(f"{EPSS_API_URL}?{qs}",
                                     headers={"User-Agent": "Udjat/watchlist"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except (OSError, ValueError, TimeoutError, urllib.error.HTTPError) as exc:
            for identifier in chunk:
                store.record_feed('epss',identifier,'error')
            log.warning("EPSS fetch failed: %s", exc)
            return out
        observed = set()
        for row in (data.get("data", []) if isinstance(data, dict) else []) or []:
            if not isinstance(row, dict) or not row.get("cve"):
                continue
            try:
                score = float(row["epss"])
                pct = float(row["percentile"]) if row.get("percentile") is not None else None
            except (TypeError, ValueError):
                continue
            identifier = str(row["cve"]).upper()
            if identifier not in chunk or not math.isfinite(score) or not 0 <= score <= 1:
                continue
            if pct is not None and (not math.isfinite(pct) or not 0 <= pct <= 1):
                pct = None
            observed.add(identifier)
            store.record_feed('epss', identifier, 'success', dataset_date=row.get("date"),
                version='api-' + str(data.get('version', 'unknown'))
                        + ' model-' + str(data.get('model_version', 'unknown')))
            out[identifier] = (score, pct)
        for identifier in set(chunk) - observed:
            store.record_feed('epss', identifier, 'missing')
        time.sleep(1.0)
    return out


def sync_all(progress=None) -> dict:
    """One full pass over every fingerprint. Never raises."""
    store.init_db()
    rows = store.list_tech()
    nvd_allowed, nvd_next = nvd_feed.due()
    nvd_done = False
    summary: dict = {"tech": len(rows), "exploitdb_new": 0, "nvd_new": 0,
                      "osv_new": 0, "kev_marked": 0, "epss_updated": 0,
                      "cpe_skipped": 0, "errors": [],
                      "nvd_skipped": (None if nvd_allowed else
                                      f"two-hour floor until {nvd_next}")}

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
    epss_cves: set[str] = set()
    conn = store.get_conn()
    try:
        for alert in conn.execute("SELECT tech_watchlist_id, identifier FROM alerts WHERE is_kev=0").fetchall():
            if alert['identifier'].upper() in kev:
                summary['kev_marked'] += store.mark_kev(alert['tech_watchlist_id'], alert['identifier'])
    finally:
        conn.close()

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
        except (OSError, ValueError, RuntimeError) as exc:
            summary["errors"].append(f"searchsploit {row['software_name']}: {exc}")
        row_ok = True
        matched_cves: list[str] = []
        if nvd_allowed:
            try:
                new, matched, skipped = _sync_nvd_row(row, row.get("last_checked"))
                summary["nvd_new"] += new
                summary["cpe_skipped"] += skipped
                matched_cves += [c for c in matched if c.upper().startswith("CVE-")]
                nvd_done = True
            except (OSError, ValueError, RuntimeError) as exc:
                summary["errors"].append(f"nvd {row['software_name']}: {exc}")
                row_ok = False
        try:
            new, matched = _sync_osv_row(row)
            summary["osv_new"] += new
            matched_cves += [c for c in matched if c.upper().startswith("CVE-")]
        except (OSError, ValueError, RuntimeError) as exc:
            summary["errors"].append(f"osv {row['software_name']}: {exc}")
            row_ok = False
        for cve_id in dict.fromkeys(matched_cves):
            if cve_id.upper() in kev:
                summary["kev_marked"] += store.mark_kev(row["id"], cve_id)
            epss_cves.add(cve_id.upper())
        if row_ok:
            # When the NVD branch is skipped by the two-hour floor, the 3-day
            # overlap in _nvd_window covers the gap on the next NVD run.
            store.mark_checked(row["id"])
    nvd_errors = [e for e in summary["errors"] if e.startswith("nvd ")]
    if nvd_done and not nvd_errors:
        nvd_feed.mark_run(last_mod_end=datetime.now(timezone.utc))
    if epss_cves:
        for cve_id, (score, pct) in fetch_epss(epss_cves).items():
            summary["epss_updated"] += store.set_epss(cve_id, score, pct)
    log.info("watchlist sync done: %s", summary)
    return summary
