"""Decision 7: confidence-scored technology observations and probe-family gating.

ADDITIVE layer over the existing tech_stack rows (schema untouched): every
observation carries source (provenance), version, service, time, a weighted
confidence and a human-readable evidence string. The scores rank confidence -
they are NOT a statistical probability and are never summed without
explanation.

Documented, testable initial scores (AGENTS.md decision 7):
- weak inference (generic banner/header token, unknown source): 0.4
- one qualitative indicator (a technology-signature engine): 0.7
- two independent confirmations (distinct engines, e.g. httpx -td AND the
  local body-signature matcher): 0.9

Independence is per data source: the same engine (or a wrapper repeating the
same source) counting twice is NOT independence. PIN_THRESHOLD = 0.85, so
only two independent engines may restrict probes.

Restriction model: probes are grouped into families per category (e.g. the
rdbms category has mutually exclusive mysql/mssql/postgresql/oracle/sqlite
families). A service whose profile pins one family gets only that family's
probe arguments from an already-authorized check (sqlmap's --dbms=... narrows
its technique set); unknown/weak/conflict profiles get the bounded generic
probes, and mutually exclusive claims at qualitative strength mark the
category 'conflict' until resolved - never last-write-wins, never silent
score summing. This layer never overrides Phase 16's applies_to: a playbook
with a tech constraint that is unknown/mismatched stays suppressed (fail
closed); the generic fallback applies only to probe selection inside a
generic check that already passed scope/approval. Prior/tier statistics from
Phase 16 are deliberately NOT input here - a prior is not a fingerprint.

Chosen alternative (c): reuse the existing httpx -td / local signature
signals; no python-Wappalyzer or Wappalyzer/webappanalyzer dataset is
imported (licence claims for those datasets were not established). A future
import requires a real LICENSE audit of the exact version/dataset first.
"""

from __future__ import annotations

from contextlib import closing
from pathlib import Path

from app import services
from app.tech_fusion import QUALITATIVE_SOURCES

WEAK = 0.4
QUALITATIVE = 0.7
TWO_ENGINES = 0.9
PIN_THRESHOLD = 0.85

# detection_source values that count as a technology-signature engine. A
# generic header/banner token is weak inference; these are direct signature
# matches. One definition in tech_fusion, shared by the confidence layer and
# the fusion layer so a new source cannot score in one place and not the other.

# Mutually exclusive members per category. Aliases are the normalized
# (lowercase, whitespace-collapsed) software_name values observed in
# tech_stack. Software outside these maps is kept as an observation but is
# not used for restriction yet.
FAMILIES: dict[str, dict[str, tuple]] = {
    'rdbms': {
        'mysql': ('mysql', 'mariadb', 'percona server'),
        'mssql': ('microsoft sql server', 'mssql', 'sql server'),
        'postgresql': ('postgresql', 'postgres'),
        'oracle': ('oracle database',),
        'sqlite': ('sqlite', 'sqlite3'),
    },
}

# playbook -> the family pin its command builder may append. Only checks
# whose tool actually supports a technology restriction are listed; the
# others stay generic (probe_family returns an empty pin).
PROBE_FAMILIES: dict[str, dict] = {
    'sqlmap-injection-probe': {
        'category': 'rdbms',
        'pins': {
            'mysql': ('--dbms=MySQL',),
            'mssql': ('--dbms=MSSQL',),
            'postgresql': ('--dbms=PostgreSQL',),
            'oracle': ('--dbms=Oracle',),
            'sqlite': ('--dbms=SQLite',),
        },
    },
}


def _normalize(name: str) -> str:
    return ' '.join((name or '').lower().split())


def _family_of(name: str, category: str) -> str | None:
    token = _normalize(name)
    for family, aliases in FAMILIES[category].items():
        if token in aliases:
            return family
    return None


def observations(db_path: Path, service_id: int) -> list[dict]:
    """Enriched, read-only observations for one service."""
    out = []
    for row in services.tech_for_service(db_path, service_id):
        source = (row.get('detection_source') or '').strip().lower() or 'unknown'
        weight = QUALITATIVE if source in QUALITATIVE_SOURCES else WEAK
        version = row.get('version') or ''
        evidence = f"{source} reported {row['software_name']}" + (f" {version}" if version else '')
        out.append({
            'software': row['software_name'],
            'version': version,
            'source': source,
            'service_id': service_id,
            'detected_at': row.get('detected_at') or '',
            'confidence': weight,
            'evidence': evidence,
        })
    return out


def family_confidence(observations: list[dict], category: str) -> dict:
    """Per-family confidence from engine independence (no unexplained sums)."""
    claims: dict[str, dict] = {}
    for obs in observations:
        family = _family_of(obs['software'], category)
        if family is None:
            continue
        entry = claims.setdefault(family, {'engines': {}, 'evidence': []})
        entry['engines'][obs['source']] = max(
            entry['engines'].get(obs['source'], 0.0), obs['confidence'])
        entry['evidence'].append(obs['evidence'])
    out = {}
    for family, entry in claims.items():
        engines = entry['engines']
        confidence = TWO_ENGINES if len(engines) >= 2 else next(iter(engines.values()))
        out[family] = {'confidence': confidence, 'engines': sorted(engines),
                       'evidence': entry['evidence']}
    return out


def service_profile(db_path: Path, service_id: int) -> dict:
    """Per-category state: pinned / weak / unknown / conflict, with claims."""
    obs = observations(db_path, service_id)
    profile = {}
    for category in FAMILIES:
        claims = family_confidence(obs, category)
        contested = {f: c for f, c in claims.items() if c['confidence'] >= QUALITATIVE}
        if len(contested) >= 2:
            state, family = 'conflict', None
            confidence = max(c['confidence'] for c in contested.values())
        elif len(contested) == 1:
            family = next(iter(contested))
            confidence = contested[family]['confidence']
            state = 'pinned' if confidence >= PIN_THRESHOLD else 'weak'
        elif claims:
            family = max(claims, key=lambda f: claims[f]['confidence'])
            confidence = claims[family]['confidence']
            state = 'weak'
        else:
            state, family, confidence = 'unknown', None, 0.0
        profile[category] = {'state': state, 'family': family,
                             'confidence': confidence, 'claims': claims}
    return profile


def service_for(db_path: Path, hostname: str, url: str) -> int | None:
    """Read-only service id for hostname+URL. Never creates hosts/services rows."""
    try:
        host, port, scheme = services.identity(url)
    except (ValueError, TypeError):
        return None
    if not hostname:
        return None
    if _normalize(hostname).removeprefix('www.') != host.removeprefix('www.'):
        return None
    with closing(services.connect(db_path)) as con:
        row = con.execute('SELECT id FROM hosts WHERE hostname=? OR hostname=?',
                          (host, 'www.' + host)).fetchone()
        if row is None:
            return None
        svc = con.execute(
            'SELECT id FROM services WHERE host_id=? AND port=? AND scheme=?',
            (row[0], port, scheme)).fetchone()
        return svc[0] if svc else None


def probe_family(playbook_id: str, db_path: Path, finding: dict, url: str) -> dict:
    """What an already-authorized check may append for probe restriction.

    Returns {'mode', 'args', 'note', ...}. Unknown checks and unknown/weak/
    conflict profiles return bounded generic probes (empty args) with an
    explicit note; only a pinned family (two independent engines) restricts.
    """
    spec = PROBE_FAMILIES.get(playbook_id)
    if spec is None:
        return {'mode': 'generic', 'args': [], 'family': None, 'confidence': 0.0,
                'note': 'probe family: generic (no technology restriction registered)'}
    service_id = finding.get('service_id')
    if not isinstance(service_id, int):
        service_id = service_for(db_path, str(finding.get('hostname') or ''), url)
    if service_id is None:
        return {'mode': 'generic', 'args': [], 'family': None, 'confidence': 0.0,
                'note': 'probe family: generic (service identity unresolved)'}
    prof = service_profile(db_path, service_id)[spec['category']]
    if prof['state'] == 'pinned':
        family = prof['family']
        claim = prof['claims'][family]
        return {'mode': 'pinned', 'args': list(spec['pins'].get(family, ())),
                'family': family, 'confidence': prof['confidence'],
                'note': (f"probe family: {spec['category']} pinned {family} "
                         f"(confidence {prof['confidence']:.1f}; engines: "
                         f"{', '.join(claim['engines'])})")}
    if prof['state'] == 'conflict':
        return {'mode': 'conflict', 'args': [], 'family': None,
                'confidence': prof['confidence'],
                'note': (f"probe family: generic (conflicting "
                         f"{spec['category']} claims: "
                         f"{', '.join(sorted(prof['claims']))} — specialty "
                         f"suppressed until resolved)")}
    return {'mode': 'generic', 'args': [], 'family': prof['family'],
            'confidence': prof['confidence'],
            'note': f"probe family: generic ({spec['category']} {prof['state']})"}
