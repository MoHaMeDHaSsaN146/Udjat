"""Adapter contracts (Phase 17 decision 6): bounded probes, pinned snapshots,
explicit drift policy — never a silent flag-drop.

Every executable the scanners shell out to is declared here with:
- ONE bounded help/version probe per tool (not a blanket ``-h``: for
  hakoriginfinder ``-h`` is a host value, not help),
- the flag tokens the adapter depends on for scope/rate/safety/output,
- an identity fingerprint so a foreign binary on PATH (the Python ``httpx``
  CLI vs ProjectDiscovery's) is an explicit compatibility failure.

Policy (AGENTS.md decision 6): before a scan each unique executable is probed
and compared with the approved snapshot (tool/version/platform/digest). The
snapshot is never replaced automatically — drift is recorded as *observed*
and waits for review (``approve``). Non-impactful drift warns and the adapter
runs with the pinned capabilities; a missing required flag disables the
adapter explicitly (coverage degraded) — a protection/scope/rate flag is
never dropped and silently retried. Live acceptance only exists when
``record_live_acceptance`` says so; absence is reported, never claimed as
"tested live".

This module owns the introspection vocabulary that ``_shell.budget_blocked``
reuses: help probes are local, must never count as target traffic, and are
exempt from both the budget gate and the contract-disable gate.
"""

from __future__ import annotations

import hashlib
import json
import logging
import platform
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)

# Tokens that mean "local introspection, not target traffic". Shared with
# app.collectors._shell (budget gate) and the contract-disable gate below.
INTROSPECTION_TOKENS = ('-h', '--help', '-V', '--version', '-version', '-ver',
                        '-help', '-Help', 'version')

MAX_PROBE_BYTES = 65536
_CACHE_TTL = 600.0


@dataclass(frozen=True)
class Contract:
    name: str                       # canonical executable token used in cmds
    probe: tuple                    # argv after the binary (explicit per tool)
    identity: str                   # regex proving the intended tool is on PATH
    required: tuple = ()            # flag/output tokens that must appear in help
    bins: tuple = ()                # alternate names (which() order)
    budget: str = 'gateway'         # 'gateway' | 'local' (see _shell policy)
    note: str = ''
    # A version banner the help output does not carry. Measured 2026-10-30:
    # katana's `-h` has no banner at all, so the first decimal in it was a flag
    # default (`-pcst … default 0.85`) and the snapshot recorded katana 1.8.0 as
    # "0.85". Only tools whose version flag was actually observed get this.
    version_probe: tuple = ()
    # Some tools print their usage and then exit non-zero (Go's flag package
    # exits 2 for an undefined help flag). The exit code is NOT the security
    # property here — the identity regex and the required-flag check are, and
    # both still run. Opt-in per contract so no other tool's verdict moves.
    # Measured 2026-10-30: hakrawler defines `-h` as "custom headers", so the
    # probe exited 2 with "flag needs an argument: -h" and the contract
    # disabled the binary on every scan of the box (G-20).
    help_exit_ok: bool = False


CONTRACTS: dict[str, Contract] = {c.name: c for c in (
    # --- collectors -------------------------------------------------------
    Contract('subfinder', ('-h',), r'(?i)\bsubfinder\b', ('-silent',),
             note='PD passive enum; -silent keeps the line parser clean'),
    Contract('httpx', ('-h',),
             r'(?i)(projectdiscovery|multi-purpose http toolkit|tech-detect)',
             ('-silent', '-json', '-td'),
             note='ProjectDiscovery httpx only; the Python httpx CLI is an explicit impostor',
             version_probe=('-version',)),
    Contract('dnsx', ('-h',), r'(?i)\bdnsx\b', ('-silent',),
             note='resolver output is line-parsed; -silent removes banners'),
    Contract('naabu', ('-h',), r'(?i)\bnaabu\b', ('-silent', '-json', '-top-ports'),
             note='port scan output is JSONL-consumed; -top-ports is the bounded default'),
    Contract('nmap', ('-h',), r'(?i)\bnmap\b', ('--script',),
             note='--script carries the version/detection evidence; vuln script stays opt-in'),
    Contract('katana', ('-h',), r'(?i)\bkatana\b', ('-dr', '-cs', '-rl'),
             note='crawler requires disable-redirects, scope regex and rate; missing => python fallback',
             version_probe=('-version',)),
    Contract('hakrawler', ('-help',), r'(?i)\bhakrawler\b', ('-dr',),
             note='-dr (disable redirects) is the scope-safety flag for the '
                  'parallel crawler; -h is a HEADER value here, so the probe '
                  'must be -help, and Go prints usage then exits 2',
             help_exit_ok=True),
    Contract('nuclei', ('-h',), r'(?i)\bnuclei\b', ('-rl',),
             note='-jsonl already has a documented -json fallback: only the rate flag is required'),
    Contract('arjun', ('-h',), r'(?i)\barjun\b', ('--stable',),
             note='param_discovery uses --stable; missing => built-in miner fallback'),
    Contract('x8', ('--help',), r'(?i)\bx8\b',
             ('-u', '-w', '-X', '-O', '-x'),
             note='metered parameter discovery; -x is the gateway transport'),
    Contract('jsluice', ('-h',), r'(?i)jsluice', budget='local',
             note='local NDJSON parser over already-downloaded JS; no target traffic'),
    Contract('graphql-cop', ('--help',), r'(?i)graphql.?cop',
             ('-t', '-o', '-x'),
             note='audits endpoints graphql_detect confirmed; -x is the metered transport'),
    Contract('testssl.sh', ('--help',), r'(?i)testssl',
             ('--jsonfile-pretty', '--proxy', '--quiet'),
             note='TLS configuration audit; --proxy host:port is the metered transport'),
    Contract('sslyze', ('--help',), r'(?i)sslyze',
             ('--json_out', '--https_tunnel'),
             note='TLS fallback engine; --https_tunnel is the metered transport'),
    Contract('paramspider', ('--help',), r'(?i)paramspider', budget='local',
             note='passive archive query only, no target traffic'),
    Contract('feroxbuster', ('--help',), r'(?i)feroxbuster',
             ('-w', '--json', '-p'),
             note='read-only path discovery; -p is the metered transport'),
    Contract('dirsearch', ('--help',), r'(?i)dirsearch',
             ('--format', '-w', '--proxy'),
             note='path discovery fallback; --proxy is the metered transport'),
    Contract('nikto', ('-Help',), r'(?i)nikto',
             ('-maxtime', '-useproxy'),
             note='read-only web-server scan; -useproxy is the metered transport'),
    Contract('droopescan', ('--help',), r'(?i)droopescan', ('scan', '-u'),
             note='CMS enumeration; requests env proxy is the metered transport'),
    # Critical INPVAL tool: registered so the operator sees it and the
    # preflight can report it, but deliberately no bounded profile exists, so
    # no code path can execute it automatically. sqlmap remains the approved
    # detector; ghauri is a manual alternative.
    Contract('ghauri', ('--help',), r'(?i)ghauri', ('--batch', '--proxy'),
             note='critical SQLi detection; manual operator use only'),
    Contract('theHarvester', ('-h',), r'(?i)theharvester', ('-b',),
             note='-b selects the free source set; the free core always runs'),
    Contract('waymore', ('-h',), r'(?i)\bwaymore\b', note='passive archive query'),
    Contract('waybackurls', ('-h',), r'(?i)waybackurls', note='passive archive query'),
    Contract('wafw00f', ('-h',), r'(?i)wafw00f', note='waf_detect has a header-heuristic fallback'),
    Contract('whatweb', ('--help',), r'(?i)whatweb', ('--log-json', '-q'),
             note='second technology engine; --log-json is the parser contract '
                  'and its host:port --proxy is the metered transport'),
    Contract('gowitness', ('--help',), r'(?i)gowitness',
             note='no fallback: screenshot is skipped when absent'),
    Contract('asnmap', ('-h',), r'(?i)\basnmap\b', note='asn lookup for dns_recon'),
    Contract('hakoriginfinder', ('-help',), r'(?i)hakorigin',
             note='-h here means a host value, NOT help — the probe must never be -h'),
    Contract('gato', ('--help',), r'(?i)\bgato\b',
             note='needs GITHUB_TOKEN; skipped when absent'),
    # --- checks -----------------------------------------------------------
    Contract('sqlmap', ('--help',), r'(?i)\bsqlmap\b',
             ('--batch', '--level', '--risk', '--technique'),
             note='detection caps are code-enforced; these flags must exist or the adapter is disabled'),
    Contract('dalfox', ('--help',), r'(?i)\bdalfox\b',
             note='v3 scan/--cookies vs v2 url/--cookie ladder handles command drift; identity still required'),
    Contract('commix', ('--help',), r'(?i)\bcommix\b', ('--batch', '--technique'),
             note='--technique=rt + --batch keep the run bounded and non-interactive'),
    Contract('smuggler.py', ('-h',), r'(?i)smuggler', bins=('smuggler.py', 'smuggler'),
             note='python script or wrapper; -h is its documented usage flag'),
    # --- fuzzer / watchlist ----------------------------------------------
    Contract('ffuf', ('-h',), r'(?i)\bffuf\b', ('-rate', '-of'),
             note='-of json is the parser contract, -rate the pacing contract'),
    Contract('searchsploit', ('-h',), r'(?i)searchsploit', ('-j',),
             note='local exploit-db query; -j JSON is the parser contract; its '
                  'usage exits 2, so the exit code is not the verdict (G-20 rule)',
             help_exit_ok=True),
    # --- local / passive (budget-allowlisted) -----------------------------
    Contract('gitleaks', ('version',), r'(?i)gitleaks', budget='local',
             note='local repo scan'),
    Contract('noseyparker', ('--version',), r'(?i)noseyparker', budget='local',
             note='local secret scan'),
    Contract('trufflehog', ('--version',), r'(?i)trufflehog', budget='local',
             note='local secret scan; verification is off by default'),
    Contract('wpscan', ('--version',), r'(?i)wpscan',
             ('--url', '--format', '--proxy', '--enumerate'),
             note='read-only WordPress enumeration; --proxy is the metered transport'),
    Contract('alterx', ('-h',), r'(?i)alterx', budget='local',
             note='local permutation generator'),
    Contract('gotator', ('-h',), r'(?i)gotator', budget='local',
             note='local permutation generator'),
    Contract('exiftool', ('-ver',), r'^\s*\d+\.\d+', budget='local',
             note='local metadata reader; -ver prints just the version'),
    Contract('git', ('--version',), r'(?i)git version',
             note='clone fetch for github_recon; budget-gated like other target-facing fetches'),
)}

# Which executables each collector shells out to (pre-scan preflight input).
# Kept consistent with app.scan.COLLECTOR_BINS by tests/test_adapters.py.
COLLECTOR_ADAPTERS: dict[str, tuple] = {
    'subdomain_enum': ('subfinder', 'alterx', 'gotator', 'dnsx'),
    'live_hosts': ('httpx',),
    'dns_enum': ('dnsx',),
    'crawler': ('hakrawler', 'katana'),
    'js_analysis': ('katana', 'jsluice'),
    'graphql_scan': ('graphql-cop',),
    'tls_scan': ('testssl.sh', 'sslyze'),
    'content_discovery': ('feroxbuster', 'dirsearch'),
    'nikto_scan': ('nikto',),
    'cms_scan': ('droopescan',),
    'port_scan': ('naabu', 'nmap'),
    'param_discovery': ('arjun', 'x8', 'paramspider'),
    'waf_detect': ('wafw00f',),
    'tech_fingerprint': ('httpx', 'whatweb'),
    'nuclei_scan': ('nuclei',),
    'wayback_urls': ('waymore', 'waybackurls'),
    'screenshot': ('gowitness',),
    'dns_recon': ('dnsx', 'asnmap'),
    'osint_emails': ('theHarvester',),
    'osint_metadata': ('exiftool',),
    'cdn_bypass': ('hakoriginfinder',),
    'github_actions_audit': ('gato',),
    'github_recon': ('git', 'gitleaks', 'noseyparker', 'trufflehog'),
    'wpscan': ('wpscan',),
}

# Tool checks that shell out to an adapter (run_check precondition).
CHECK_ADAPTERS: dict[str, tuple] = {
    'sqlmap-injection-probe': ('sqlmap',),
    'dalfox-xss-probe': ('dalfox',),
    'command-injection-probe': ('commix',),
    'http-smuggling-probe': ('smuggler.py',),
}

# A-30: verdict-marker contracts pinned with the SAME snapshot machinery as
# the help-text contract. The literals below are the sentinels the checks'
# decide() functions key on; test_a30_markers.py asserts each still exists in
# app/checks.py, so silent marker drift fails the suite. A live snapshot is
# only "pinned" while the recorded marker digest matches this table.
MARKER_CONTRACTS: dict[str, tuple[str, ...]] = {
    'sqlmap': ('do not appear to be injectable', 'not injectable',
               'injectable'),
    'dalfox': ('[V]', 'not vulnerable', 'no xss'),
    'commix': ('appears to be injectable', 'is vulnerable to',
               'do not appear to be injectable', 'not injectable'),
    'smuggler.py': ('vulnerable', 'not vulnerable'),
}

_LOCK = threading.RLock()
_cache: dict[str, dict] = {}
_disabled: set[str] = set()


def _legacy_snapshot_path() -> Path:
    """The pre-2026-11 shared store (kept read-only as the migration source)."""
    from app.config import DATA_DIR
    return DATA_DIR / 'adapter_snapshots.json'


def snapshot_path() -> Path:
    """Per-host snapshot file.

    Measured 2026-10-31: the store lived inside the repo, which the Kali box
    mounts over the VM, so each host overwrote the other's approved snapshot.
    Katana's approved entry was the linux binary while ``observed`` was the
    win32 one, ``pending_review`` never cleared, and every run reported drift
    it could not fix. One file per platform ends that: neither host can now
    claim, or erase, the other's verified toolchain.
    """
    from app.config import DATA_DIR
    return DATA_DIR / f'adapter_snapshots.{_platform()}.json'


def _note_matches_this_host(note: str) -> bool:
    """False when the note names another platform in its own text."""
    low = (note or '').lower()
    if _platform().lower().startswith('win'):
        return not any(token in low for token in ('linux', 'darwin'))
    return not any(token in low for token in ('win32', 'windows'))


def _migrate_legacy_snapshot(path: Path) -> dict | None:
    """Carry this host's own entries out of the shared file, once.

    Only same-platform snapshots move: an entry approved for another host is
    what caused the endless drift, and its binary is not necessarily here.
    The legacy file is never modified, so nothing is lost.
    """
    legacy = _legacy_snapshot_path()
    if path == legacy or path.exists() or not legacy.exists():
        return None
    if legacy.parent != path.parent:
        return None          # alternate/test stores never read the real one
    try:
        data = json.loads(legacy.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get('tools'), dict):
        return None
    here = _platform()
    tools: dict[str, dict] = {}
    for name, entry in data['tools'].items():
        if not isinstance(entry, dict):
            continue
        approved = entry.get('approved') if isinstance(entry.get('approved'), dict) else None
        observed = entry.get('observed') if isinstance(entry.get('observed'), dict) else None
        approved = approved if (approved or {}).get('platform') == here else None
        observed = observed if (observed or {}).get('platform') == here else None
        note = entry.get('live_verified') or ''
        keep_note = bool(note) and _note_matches_this_host(note)
        if not (approved or observed or keep_note):
            continue
        tools[name] = {'approved': approved, 'observed': observed,
                       'pending_review': bool(entry.get('pending_review')) and bool(observed),
                       'live_verified': note if keep_note else ''}
    return {'version': 1, 'platform': here, 'migrated_from': legacy.name, 'tools': tools}


def _empty_entry() -> dict:
    return {'approved': None, 'observed': None, 'pending_review': False,
            'live_verified': ''}


def _load() -> dict:
    path = snapshot_path()
    migrated = _migrate_legacy_snapshot(path)
    if migrated is not None:
        try:
            _save(migrated)
        except OSError as exc:
            log.error('could not write the per-host adapter snapshot (%s)', exc)
        return migrated
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(data, dict) or not isinstance(data.get('tools'), dict):
            raise ValueError('bad snapshot shape')
        for entry in data['tools'].values():
            if not isinstance(entry, dict):
                raise ValueError('bad snapshot entry')
        return data
    except FileNotFoundError:
        return {'version': 1, 'tools': {}}
    except (OSError, ValueError) as exc:
        log.error('adapter snapshot unreadable (%s); starting a fresh file', exc)
        try:
            path.rename(path.with_suffix(f'.corrupt-{int(time.time())}.json'))
        except OSError:
            pass
        return {'version': 1, 'tools': {}}


def _save(data: dict) -> None:
    path = snapshot_path()
    # One fixed `.tmp` name meant two runs writing this file at the same time
    # wrote the same path: the first ``replace`` consumed it and the second
    # raised FileNotFoundError, which killed the whole scan during adapter
    # probing (measured 2026-12-13 running coindcx-vdp and bitoasis-vdp
    # together). A per-writer name makes the write atomic per process.
    tmp = path.with_suffix(f'.{time.time_ns()}.tmp')
    try:
        tmp.write_text(json.dumps(data, indent=1, sort_keys=True), encoding='utf-8')
        tmp.replace(path)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _platform() -> str:
    return f'{sys.platform}-{platform.machine()}'


def _digest(text: str) -> str:
    return hashlib.sha256(text.replace('\r\n', '\n').rstrip().encode('utf-8')).hexdigest()


def marker_digest(name: str) -> str:
    """A-30: digest of one tool's pinned verdict-marker literals."""
    markers = MARKER_CONTRACTS.get(name)
    return _digest('\n'.join(markers)) if markers else ''


def marker_pin_status(name: str) -> str:
    """A-30: 'no-snapshot' | 'unpinned' | 'pinned' | 'markers-changed'."""
    with _LOCK:
        entry = _load()['tools'].get(name, {})
        approved = entry.get('approved') or {}
        recorded = approved.get('marker_digest')
    if not approved:
        return 'no-snapshot'
    if not recorded:
        return 'unpinned'
    return 'pinned' if recorded == marker_digest(name) else 'markers-changed'


_IP_ADDRESS = re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])')


def _inside_ip(text: str, start: int, end: int) -> bool:
    """True when this span is one octet-run of an address, not a version.

    Measured 2026-10-31: httpx and hakrawler were snapshotted with version
    "127.0.0" because the first decimals in their help text were an example
    proxy address, so the store claimed a release that does not exist.
    """

    return any(m.start() <= start and end <= m.end()
               for m in _IP_ADDRESS.finditer(text))


def _version(text: str, prefer_label: bool = False) -> str:
    """First real version token, or the one a version banner names.

    `prefer_label` is for dedicated version output: `Current version: v1.8.0`
    wins over an incidental decimal elsewhere on the line. IP octets are never
    versions (see `_inside_ip`).
    """
    if prefer_label:
        labelled = re.search(
            r'(?im)\bversion\b[^0-9v]{0,12}v?(\d+\.\d+(?:\.\d+)?)', text)
        if labelled and not _inside_ip(text, labelled.start(1), labelled.end(1)):
            return labelled.group(1)
    for match in re.finditer(r'(?im)\bv?(\d+\.\d+(?:\.\d+)?)\b', text):
        if not _inside_ip(text, match.start(1), match.end(1)):
            return match.group(1)
    return ''

def is_introspection(cmd) -> bool:
    return len(cmd) == 2 and cmd[1] in INTROSPECTION_TOKENS


PROBE_TAIL_CHARS = 240


def _failure_tail(stderr: str) -> str:
    """Last meaningful line of a failed probe's stderr, for its disable reason.

    Measured 2026-10-30 (G-25): arjun's probe exited 1 and the operator-facing
    reason was "help output is not trustworthy", while the stderr said
    ``SyntaxError: invalid syntax`` from a python2 shebang. Diagnosing that
    needed a shell on the box; one bounded line would have said it outright.

    Bounded on purpose: a disable reason is displayed and stored, so it stays a
    single line of at most PROBE_TAIL_CHARS. It is the tool's own help-time
    stderr — local introspection, never target traffic.
    """
    lines = [line.strip() for line in (stderr or '').splitlines() if line.strip()]
    if not lines:
        return ''
    return f': {lines[-1][:PROBE_TAIL_CHARS]}'


def blocked_by_contract(cmd) -> str | None:
    """Return the disabled adapter stem if cmd must not spawn, else None."""
    if not cmd:
        return None
    stem = Path(cmd[0]).stem.lower()
    if not is_introspection(cmd) and stem in disabled_names():
        return stem
    return None


def probe(contract: Contract, timeout: int = 15) -> dict:
    """Run the contract's bounded help probe. Local only, no target traffic."""
    from app.collectors import _shell

    names = contract.bins or (contract.name,)
    path = next((p for b in names for p in [_shell.which(b)] if p), None)
    if path is None:
        return {'status': 'missing', 'detail': f'{names[0]} not on PATH'}
    try:
        res = _shell.run([path, *contract.probe], timeout=timeout)
    except (OSError, ValueError) as exc:
        return {'status': 'probe-failed', 'detail': f'probe could not run: {exc}'}
    if res.missing_binary:
        return {'status': 'missing', 'detail': f'{contract.bins[0]} not on PATH'}
    if res.timed_out:
        return {'status': 'timeout', 'detail': f'probe exceeded {timeout}s'}
    if res.returncode != 0 and not contract.help_exit_ok:
        return {'status': 'probe-failed', 'returncode': res.returncode,
                'detail': f'probe exited {res.returncode}; help output is not trustworthy'
                          + _failure_tail(res.stderr)}
    text = (res.stdout or '') + '\n' + (res.stderr or '')
    if not text.strip():
        return {'status': 'probe-failed', 'detail': 'probe returned no output'}
    truncated = len(text) > MAX_PROBE_BYTES
    text = text[:MAX_PROBE_BYTES]
    if re.search(contract.identity, text) is None:
        return {'status': 'incompatible',
                'detail': f"output does not identify {contract.name!r} — foreign binary on PATH?"}
    missing = [token for token in contract.required if token not in text]
    version = _version(text)
    if contract.version_probe:
        # Bounded introspection only: same gate as the help probe, no target
        # traffic, and a failure leaves the help-derived value untouched.
        try:
            vres = _shell.run([path, *contract.version_probe],
                              timeout=min(timeout, 10))
        except (OSError, ValueError):
            vres = None
        if (vres is not None and not vres.missing_binary and not vres.timed_out
                and vres.returncode == 0):
            vtext = (vres.stdout or '') + '\n' + (vres.stderr or '')
            version = _version(vtext, prefer_label=True) or version
    snapshot = {'version': version, 'path': str(path), 'platform': _platform(),
                'digest': _digest(text), 'recorded_at': _now(), 'truncated': truncated,
                'marker_digest': marker_digest(contract.name)}
    return {'status': 'ok', 'snapshot': snapshot, 'missing': missing, 'output': text}


def _verify_one(contract: Contract, force: bool = False) -> dict:
    now = time.time()
    with _LOCK:
        cached = _cache.get(contract.name)
        if not force and cached and now - cached['at'] < _CACHE_TTL:
            return dict(cached['verdict'])
    result = probe(contract)
    status = result['status']
    with _LOCK:
        data = _load()
        entry = data['tools'].setdefault(contract.name, _empty_entry())
        if status == 'ok':
            observed = dict(result['snapshot'])
            approved = entry.get('approved')
            if approved is None:
                if result['missing']:
                    entry['observed'] = observed
                    entry['pending_review'] = True
                    verdict = {'verdict': 'drift-unsafe',
                               'detail': f"first probe already lacks required flag token(s) "
                                         f"{result['missing']}; refusing to pin a "
                                         f"contract-violating snapshot"}
                else:
                    entry['approved'] = observed
                    verdict = {'verdict': 'first-seen',
                               'detail': f"snapshot recorded: {contract.name} "
                                         f"{observed['version'] or '?'} at {observed['path']}"}
            elif approved.get('digest') == observed['digest'] and not result['missing']:
                approved['last_seen'] = observed['recorded_at']
                verdict = {'verdict': 'ok',
                           'detail': f"{contract.name} {observed['version'] or '?'} "
                                     f"at {observed['path']}"}
            else:
                entry['observed'] = observed
                entry['pending_review'] = True
                if result['missing']:
                    verdict = {'verdict': 'drift-unsafe',
                               'detail': f"help changed and required flag token(s) "
                                         f"{result['missing']} are gone; approved snapshot kept"}
                else:
                    verdict = {'verdict': 'drift-warn',
                               'detail': 'help digest changed; pinned capabilities kept; '
                                         'awaiting review'}
            _save(data)
        else:
            verdict = {'verdict': status, 'detail': result.get('detail', '')}
        _cache[contract.name] = {'at': now, 'verdict': dict(verdict)}
    return verdict


def verify(names, force: bool = False) -> dict:
    """Probe + snapshot-compare without policy side effects (no disabling)."""
    out: dict[str, dict] = {}
    for name in dict.fromkeys(names):
        contract = CONTRACTS.get(name)
        if contract is None:
            raise ValueError(f'no adapter contract registered for {name!r}')
        out[name] = _verify_one(contract, force=force)
    return out


def ensure(names, force: bool = False) -> dict:
    """verify() + drift policy: unsafe verdicts disable the adapter explicitly."""
    verdicts = verify(names, force=force)
    for name, verdict in verdicts.items():
        kind = verdict['verdict']
        stem = Path(name).stem.lower()
        detail = verdict.get('detail', '')
        if kind in ('ok', 'first-seen'):
            _persist_disable(stem, False)
            log.info('adapter contract: %s — %s', name, detail)
        elif kind == 'drift-warn':
            _persist_disable(stem, False)
            log.warning('adapter contract: %s — %s', name, detail)
        elif kind == 'missing':
            log.info('adapter contract: %s not installed (fallbacks apply if declared)',
                     name)
        else:
            newly = stem not in disabled_names()
            _persist_disable(stem, True, detail)
            log.error('adapter contract: %s DISABLED (%s) — coverage degraded', name, kind)
            if newly:
                from app.runtime import mark_outcome
                mark_outcome('partial', f'adapter {name} disabled: {detail}')
    return verdicts


def ensure_collectors(collector_names) -> dict:
    """Pre-scan preflight: probe every unique executable the selected set uses."""
    names: list[str] = []
    for collector in collector_names:
        for binary in COLLECTOR_ADAPTERS.get(collector, ()):
            if binary not in names:
                names.append(binary)
    return ensure(names)


def approve(name: str) -> dict:
    """Promote the observed snapshot to approved (explicit operator review)."""
    with _LOCK:
        data = _load()
        entry = data['tools'].get(name)
        observed = (entry or {}).get('observed')
        if not observed:
            raise ValueError(f'no observed snapshot for {name!r} to approve')
        observed = dict(observed, approved_at=_now())
        entry['approved'] = observed
        entry['observed'] = None
        entry['pending_review'] = False
        data['tools'][name] = entry
        _save(data)
        _cache.pop(name, None)
    log.info('adapter contract: snapshot approved for %s (%s)', name,
             observed.get('version') or '?')
    return observed


_TEMPLATE_MARKERS = re.compile(r'<[^<>\n]{1,40}>')
_TEMPLATE_COUNTS = re.compile(r'(?i)\b[NM]\s+(exchanges|endpoints|requests|hosts)\b')


def _template_reason(evidence: str) -> str:
    """Why this note is a fill-in template rather than evidence, else ''.

    Measured 2026-10-31: ``--accept-live`` was handed the usage text itself —
    ``ran on <host> <date>: N exchanges metered, M endpoints`` — and recorded it
    verbatim, which would have admitted three adapters to the metered gateway
    on a claim no run ever produced. The note is the only thing that admits a
    tool, so a template has to be refused rather than stored.
    """
    if _TEMPLATE_MARKERS.search(evidence):
        return 'it still contains an angle-bracket placeholder'
    if _TEMPLATE_COUNTS.search(evidence):
        return 'it uses an N/M counter instead of measured numbers'
    if re.search(r'(?i)\b(TBD|TODO|FIXME)\b', evidence):
        return 'it still contains a TBD/TODO marker'
    return ''


def _contract_name(name: str) -> str | None:
    """Resolve a contract name or any registered binary stem to its contract."""
    stem = Path(name).stem.lower()
    for cname, contract in CONTRACTS.items():
        if stem == cname.lower():
            return cname
        if stem in {Path(b).stem.lower() for b in (contract.name, *contract.bins)}:
            return cname
    return None


def record_live_acceptance(names, evidence: str) -> None:
    """Record REAL live verification. Deliberately explicit: nothing sets this
    automatically, so no report can claim live coverage without evidence."""
    evidence = (evidence or '').strip()
    if not evidence:
        raise ValueError('live acceptance needs an evidence note (where/when/what was run)')
    reason = _template_reason(evidence)
    if reason:
        raise ValueError(
            'live acceptance note is a template, not evidence: ' + reason +
            '. Write where it ran, on which host, how many exchanges were metered '
            'and how many endpoints came back — real values only.')
    with _LOCK:
        data = _load()
        for name in names:
            if name not in CONTRACTS:
                raise ValueError(f'no adapter contract registered for {name!r}')
            entry = data['tools'].setdefault(name, _empty_entry())
            entry['live_verified'] = evidence[:200]
        _save(data)


def live_verified(name: str) -> bool:
    """A-42 admission half: does this tool carry an operator live-acceptance note?

    Resolves by contract name or any registered binary stem (e.g. the
    'smuggler' binary maps to the 'smuggler.py' contract), so the _shell
    budget gate can ask with the plain executable stem.
    """
    cname = _contract_name(name)
    if cname is None:
        return False
    with _LOCK:
        data = _load()
    return bool((data['tools'].get(cname) or {}).get('live_verified'))


def revoke_live_acceptance(names) -> list[str]:
    """Withdraw recorded live acceptance; the gateway closes again at once.

    Needed because one wrong note admits a tool on every later run, and
    withdrawing it must not mean hand-editing the snapshot file (measured
    2026-10-31: a usage template was recorded for three tools and had to be
    removed by hand).
    """
    revoked: list[str] = []
    with _LOCK:
        data = _load()
        for name in names:
            cname = _contract_name(name)
            if cname is None:
                raise ValueError(f'no adapter contract registered for {name!r}')
            entry = data['tools'].get(cname)
            if entry is None:
                continue
            entry['live_verified'] = ''
            revoked.append(cname)
        _save(data)
    log.info('adapter live acceptance revoked for %s', ', '.join(revoked) or '(none)')
    return revoked


# Tools that actually touch a target. When none of them is installed, the honest
# message is "this host does not scan", not seven separate "missing" lines that
# read like seven fixable breakages (measured 2026-10-31: the Windows editing
# host had none of them and every scan reported `partial` without saying why).
SCAN_TOOLCHAIN = ('httpx', 'katana', 'hakrawler', 'wafw00f', 'arjun',
                  'sqlmap', 'dalfox', 'nuclei', 'naabu', 'subfinder')


def scan_host_note(verdicts: dict) -> str:
    """One line when this box has no scanning toolchain at all, else ''."""
    verdicts = verdicts or {}
    missing = [name for name in SCAN_TOOLCHAIN
               if (verdicts.get(name) or {}).get('verdict') == 'missing']
    if len(missing) < len(SCAN_TOOLCHAIN):
        return ''
    return ('no scanning toolchain on this host — every scan started here reports '
            'partial; run the scan on the Kali host that has it (this host is for '
            'editing only)')


def report() -> list[dict]:
    with _LOCK:
        data = _load()
    rows = []
    for name, contract in CONTRACTS.items():
        entry = data['tools'].get(name) or {}
        approved = entry.get('approved') or {}
        rows.append({
            'name': name,
            'budget': contract.budget,
            'required': list(contract.required),
            'approved_version': approved.get('version', ''),
            'approved_path': approved.get('path', ''),
            'pending_review': bool(entry.get('pending_review')),
            'live_verified': entry.get('live_verified', ''),
        })
    return rows


def live_claim() -> str:
    """Honest one-liner: never claims adapters were tested live without a note."""
    verified = [(r['name'], r['live_verified']) for r in report() if r['live_verified']]
    if not verified:
        return ('no adapter is live-verified on this installation — contract checks '
                'run local help probes only, not live target tests')
    listed = ', '.join(f'{name} ({note})' for name, note in verified)
    return f'live-verified adapters: {listed}; all others are local-help-verified only'


def disabled_names() -> list[str]:
    with _LOCK:
        return sorted(_disabled | _persisted_disabled())


def contract_disabled(names) -> dict:
    """Pure lookup (no probing): which of these adapters are disabled NOW?

    Used by the check runner and fuzzer so an operator run can never spawn a
    tool the scan-time preflight disabled. The installation-local disable set is
    populated by ensure() and survives process restarts until a safe preflight."""
    out: dict[str, str] = {}
    for name in dict.fromkeys(names):
        stem = Path(name).stem.lower()
        if stem in disabled_names():
            out[name] = stem
    return out


def reset() -> None:
    """Clear memory only; persisted disable decisions survive restart simulation."""
    with _LOCK:
        _cache.clear()
        _disabled.clear()



def disabled_path() -> Path:
    """Installation-local state, alongside help snapshots; never a Git artifact."""
    return snapshot_path().with_name('adapter_disabled.sqlite3')


def _known_stems() -> set[str]:
    return {Path(binary).stem.lower() for contract in CONTRACTS.values()
            for binary in (contract.name, *contract.bins)}


def _persisted_disabled(strict: bool = False) -> set[str]:
    from contextlib import closing
    import sqlite3
    path = disabled_path()
    if not path.exists():
        return set()
    try:
        if path.is_symlink():
            raise ValueError('disabled state must not be a symlink')
        with closing(sqlite3.connect(path.absolute().as_uri()+'?mode=ro', uri=True, timeout=5)) as con:
            if con.execute('PRAGMA user_version').fetchone()[0] != 1:
                raise ValueError('unknown disabled-state schema')
            stems = {row[0] for row in con.execute('SELECT tool FROM adapter_disabled')}
        if not stems <= _known_stems():
            raise ValueError('unknown adapter in disabled state')
        return stems
    except (OSError, ValueError, sqlite3.Error) as exc:
        if strict:
            raise RuntimeError('adapter disable state unreadable; repair it before enabling tools') from exc
        log.error('adapter disable state unreadable; registered adapters remain blocked')
        return _known_stems()


def _persist_disable(stem: str, disabled: bool, reason: str = '') -> None:
    """Transactional across processes; enabling requires readable committed state."""
    from contextlib import closing
    import sqlite3
    with _LOCK:
        if disabled:
            _disabled.add(stem)
        path = disabled_path()
        if not disabled and not path.exists():
            _disabled.discard(stem)
            return
        _persisted_disabled(strict=True)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with closing(sqlite3.connect(path, timeout=15)) as con:
                con.execute('BEGIN IMMEDIATE')
                try:
                    con.execute('CREATE TABLE IF NOT EXISTS adapter_disabled(tool TEXT PRIMARY KEY,reason TEXT NOT NULL,disabled_at TEXT NOT NULL)')
                    con.execute('PRAGMA user_version=1')
                    if disabled:
                        con.execute('INSERT INTO adapter_disabled VALUES(?,?,?) ON CONFLICT(tool) DO UPDATE SET reason=excluded.reason,disabled_at=excluded.disabled_at',
                                    (stem, reason[:500], _now()))
                    else:
                        con.execute('DELETE FROM adapter_disabled WHERE tool=?', (stem,))
                    con.commit()
                except BaseException:
                    con.rollback()
                    raise
        except (OSError, sqlite3.Error) as exc:
            raise RuntimeError('adapter disable decision could not be saved; tool remains blocked') from exc
        if not disabled:
            _disabled.discard(stem)
