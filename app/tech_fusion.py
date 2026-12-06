"""One product, one row: fuse technology observations from every engine.

The collectors write one ``tech_stack`` row per observation, so the same nginx
arrives as ``nginx/1.24.0`` (banner), ``nginx`` (httpx -td) and ``NGINX``
(whatweb). Downstream consumers must not see three products, and must not lose
the one row that carries the version: ``searchsploit`` is only as good as the
version it is asked about.

Rules (deliberately conservative):

* group by ``(host, canonical product)``. Aliases collapse only well-known
  spellings (``Microsoft-IIS`` / ``IIS``, ``ASP.NET`` / ``ASPNET``,
  ``Vue.js`` / ``VueJS``) - never different products (``jQuery`` vs
  ``jQuery UI``, ``MySQL`` vs ``MariaDB``).
* the reported version is the one from the strongest *direct* source
  (banner/meta/asset/whatweb before a catalogue hit), tie-broken by
  specificity (more numeric parts) and then by the longer string.
* two different versions from versioned sources are a CONFLICT: the row keeps
  the best one, says so, and its confidence is capped at qualitative so a
  probe is never restricted on a contested fingerprint.
* confidence follows ``app.tech_confidence``: 0.9 for two independent engines,
  0.7 for one technology-signature engine, 0.4 for weak inference. The same
  engine repeated is never independence.
* ``1.24`` and ``1.24.0`` are the same version (trailing zero groups are
  specificity, not disagreement).

This module is read-only: callers keep writing their own tables.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from app import normalize

WEAK = 0.4
QUALITATIVE = 0.7
TWO_ENGINES = 0.9

#: Detection sources that are a technology-signature engine rather than a
#: generic banner token. One shared definition: tech_confidence imports it.
QUALITATIVE_SOURCES = {
    'httpx-td', 'body-sign', 'saas_tool_detect', 'nuclei-tech',
    'meta-generator', 'asset-version', 'header-sign', 'cookie-sign',
    'whatweb',
}

#: Direct evidence first. A catalogue hit (httpx -td) can name a product but
#: often omits the patch level; a banner, a generator meta tag or a versioned
#: asset is first-hand. Ties are broken by specificity, not by this table.
_SOURCE_RANK = {
    'banner-grab': 6,
    'whatweb': 5,
    'meta-generator': 5,
    'asset-version': 5,
    'header-sign': 4,
    'x-aspnet-version': 4,
    'x-aspnetmvc-version': 4,
    'httpx-td': 3,
    'httpx': 3,
    'nuclei-tech': 2,
    'body-sign': 2,
    'cookie-sign': 1,
    'saas_tool_detect': 1,
}

_ALIASES = {
    'microsoft-iis': 'iis',
    'microsoft iis': 'iis',
    'internet information services': 'iis',
    'iis': 'iis',
    'apache httpd': 'apache',
    'apache': 'apache',
    'httpd': 'apache',
    'aspnet': 'asp.net',
    'asp.net': 'asp.net',
    'vuejs': 'vue.js',
    'vue.js': 'vue.js',
    'vue': 'vue.js',
    'nextjs': 'next.js',
    'next.js': 'next.js',
    'nodejs': 'node.js',
    'node.js': 'node.js',
    'jquery-ui': 'jquery ui',
    'jquery ui': 'jquery ui',
    'microsoft sql server': 'mssql',
    'sql server': 'mssql',
    'mssql': 'mssql',
    'postgres': 'postgresql',
    'postgresql': 'postgresql',
    'mariadb': 'mariadb',
    'mysql': 'mysql',
    'angularjs': 'angular',
    'angular': 'angular',
}

_LABELS = {
    'iis': 'IIS',
    'apache': 'Apache',
    'asp.net': 'ASP.NET',
    'vue.js': 'Vue.js',
    'next.js': 'Next.js',
    'node.js': 'Node.js',
    'jquery': 'jQuery',
    'jquery ui': 'jQuery UI',
    'mssql': 'Microsoft SQL Server',
    'postgresql': 'PostgreSQL',
    'mariadb': 'MariaDB',
    'mysql': 'MySQL',
}

_EMPTY = {'', '-', 'unknown', 'n/a', 'none'}


def _split_embedded(name: str, version: str) -> tuple[str, str]:
    """Separate a version embedded in the software name, when the row has none."""
    raw = str(name or '').strip()
    version = str(version or '').strip()
    if not raw:
        return '', version
    parsed_name, embedded = normalize.software_version(raw)
    if embedded and not version:
        raw, version = parsed_name, embedded
    elif not version:
        # A multi-word product ("jQuery UI 1.13.2") does not fit the
        # conservative single-token splitter; a trailing numeric token is
        # still unambiguously a version, never part of the product name.
        match = re.match(r'^(.*?)[\s/]+[vV]?(\d[0-9A-Za-z._+-]*)$', raw)
        if match and match.group(1).strip():
            raw, version = match.group(1).strip(), match.group(2)
    raw = re.sub(r'\s*\([^)]*\)\s*$', '', raw).strip().rstrip('!').strip()
    return raw, version


def _product_of(name: str, version: str) -> tuple[str, str, str]:
    """(canonical key, display name, version) for one observation."""
    raw, version = _split_embedded(name, version)
    token = ' '.join(raw.lower().split())
    if token in _EMPTY:
        return '', '', version
    key = _ALIASES.get(token, token)
    return key, raw, version


def _version_key(value: str) -> str:
    """A comparable version: ``v`` prefix and ``(Ubuntu)`` suffix removed."""
    text = str(value or '').strip().lstrip('vV')
    match = re.match(r'\d+(?:[._-]\d+)*(?:[A-Za-z0-9._+-]*)', text)
    return (match.group(0) if match else text).rstrip('.,;')


def _numeric(value: str) -> str:
    match = re.match(r'\d+(?:\.\d+)*', value or '')
    return match.group(0) if match else ''


def _same_version(left: str, right: str) -> bool:
    """``1.24`` and ``1.24.0`` agree; ``1.24`` and ``1.25`` do not."""
    left, right = _numeric(left), _numeric(right)
    if not left or not right:
        return left == right
    if left == right:
        return True
    short, long = sorted((left, right), key=len)
    if not long.startswith(short + '.'):
        return False
    return set(long[len(short) + 1:].split('.')) <= {'0'}


def _specificity(value: str) -> int:
    numeric = _numeric(value)
    return len(numeric.split('.')) if numeric else 0


def _rank(observation: dict) -> tuple:
    return (_SOURCE_RANK.get(observation['source'], 1),
            _specificity(observation['version']),
            len(observation['version']))


def fuse_rows(rows) -> list[dict]:
    """Fuse observation dicts into one row per ``(host, product)``.

    Each input needs ``host`` (or ``hostname``), ``software_name`` (or
    ``software``), optional ``version`` and ``detection_source`` (or
    ``source``). Unknown products are kept; empty names are dropped.
    """
    groups: dict[tuple[str, str], list[dict]] = {}
    for row in rows or ():
        if not isinstance(row, dict):
            try:
                row = dict(row)
            except (TypeError, ValueError):
                continue
        host = str(row.get('host') or row.get('hostname') or '').strip()
        host = host.lower().rstrip('.')
        if not host:
            continue
        key, display, version = _product_of(
            row.get('software_name') or row.get('software') or '',
            row.get('version') or '')
        if not key:
            continue
        source = str(row.get('detection_source') or row.get('source')
                     or 'unknown').strip().lower() or 'unknown'
        groups.setdefault((host, key), []).append({
            'host': host, 'name': display, 'version': _version_key(version),
            'source': source,
        })

    out: list[dict] = []
    for (host, key), observations in groups.items():
        versions = [obs['version'] for obs in observations if obs['version']]
        distinct: list[str] = []
        for version in versions:
            if not any(_same_version(version, seen) for seen in distinct):
                distinct.append(version)
        conflict = len(distinct) > 1
        versioned = [obs for obs in observations if obs['version']]
        best = max(versioned, key=_rank) if versioned else None
        engines = sorted({obs['source'] for obs in observations})
        if len(engines) >= 2:
            confidence = TWO_ENGINES
        elif set(engines) & QUALITATIVE_SOURCES:
            confidence = QUALITATIVE
        else:
            confidence = WEAK
        if conflict:
            confidence = min(confidence, QUALITATIVE)

        label = _LABELS.get(key) or (best or observations[0])['name'] or key
        evidence = '; '.join(
            f"{obs['source']} reported {obs['name']}"
            + (f" {obs['version']}" if obs['version'] else '')
            for obs in observations)[:400]
        out.append({
            'host': host,
            'software': label,
            'product': key,
            'version': best['version'] if best else '',
            'sources': engines,
            'engines': engines,
            'confidence': confidence,
            'conflict': conflict,
            'versions': sorted(distinct),
            'evidence': evidence,
        })
    out.sort(key=lambda item: (item['host'], item['product']))
    return out


def fuse_db(project_db: Path, since_iso: str | None = None,
            hostname: str | None = None) -> list[dict]:
    """Read ``tech_stack`` and fuse it. Missing table/column -> empty list."""
    sql = ("SELECT h.hostname AS host, t.software_name, t.version, "
           "COALESCE(t.detection_source, '') AS detection_source "
           "FROM tech_stack t JOIN hosts h ON h.id = t.host_id")
    where: list[str] = []
    params: list[str] = []
    if since_iso:
        where.append("t.detected_at >= ?")
        params.append(since_iso)
    if hostname:
        where.append("h.hostname = ?")
        params.append(hostname)
    if where:
        sql += " WHERE " + " AND ".join(where)
    try:
        conn = sqlite3.connect(str(project_db))
        conn.row_factory = sqlite3.Row
        try:
            rows = [dict(row) for row in conn.execute(sql, params).fetchall()]
        finally:
            conn.close()
    except (OSError, sqlite3.Error):
        return []
    return fuse_rows(rows)


def labels_by_host(project_db: Path) -> dict[str, list[str]]:
    """Fused ``product [version]`` labels per host, for the graph/report."""
    out: dict[str, list[str]] = {}
    for row in fuse_db(project_db):
        label = row['software'] + (f" {row['version']}" if row['version'] else '')
        out.setdefault(row['host'], []).append(label)
    return out
