"""The ONLY place subprocess.run may be called. Every collector uses this."""

from __future__ import annotations

import logging
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from app import adapters

log = logging.getLogger(__name__)


@dataclass
class ShellResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    missing_binary: str | None = None
    # True when argv is a local help/version probe (adapters.is_introspection).
    # Such a command says nothing about target coverage, so its exit code must
    # not be reported as lost coverage. Measured 2026-10-30 (G-24): hakrawler
    # defines -h as "custom headers", so the crawler's preflight asked for the
    # wrong flag, Go's flag package exited 2, and every scan logged
    # "crawler partial: tool exited 2: Usage of hakrawler" while the crawler
    # itself was working fine. The adapter contract already judges these probes
    # by identity and required flags, which is the real property.
    introspection: bool = False

    def __post_init__(self):
        from app.runtime import mark_outcome
        if self.missing_binary:
            mark_outcome("partial", f"missing tool: {self.missing_binary}; fallback coverage may differ")
        elif self.timed_out or (self.returncode > 1 and not self.introspection):
            mark_outcome("partial", f"tool exited {self.returncode}: {self.stderr[:200]}")


# A-42 (operator-approved). Admission is stated per CLASS because a command
# can prove two different things:
#   1. a VERDICT tool matches its bounded profile AND carries the operator's
#      live acceptance (adapters.record_live_acceptance — evidence note
#      required), or
#   2. a tool whose profile declares `transport_only` matches that profile
#      and its transport points at the gateway THIS run started. No note is
#      involved: the transport is the proof, and without a live gateway the
#      profile does not match at all (fail-closed).
# The profiles pin the code-enforced bounded shape of the INPVAL checks:
# one URL, bounded level/risk, single thread, plus the callers' hard timeouts
# (SQLMAP_TIMEOUT / DALFOX_TIMEOUT / COMMIX_TIMEOUT / SMUGGLER_TIMEOUT in
# app.checks — those live in code, not in argv). Anything else stays blocked.
BOUNDED_PROFILES: dict[str, dict] = {
    # A-11 carries the request (and the operator cookie) in a file via `-r`,
    # so a bounded sqlmap command legitimately has no `-u`. Requiring `-u`
    # rejected the exact shape the check builds: every run answered BUDGET
    # BLOCKED and silently fell back to the in-house probe (measured
    # 2026-11-03). The two forms are alternatives, not both required.
    # The old profile pinned --level=1/--risk=1 while the check itself builds
    # level 3/risk 2 (an explicit operator choice), so every real command
    # failed its own profile and answered BUDGET BLOCKED (measured
    # 2026-11-04). Depth is a RANGE now: 1-5/1-2 are exactly the values the
    # check accepts, and risk 3 (write-shaped tests) stays impossible.
    #
    # sqlmap has no proxy env convention, only `--proxy`, so the profile
    # declares the flag and the shell spine attaches this run's gateway. A
    # future proxy-flag tool needs the same declaration and no branch.
    'sqlmap': {'required': ('-p', '--batch', '--threads=1'),
               'required_any': (('-u', '-r'),),
               'range_flags': {'--level': (1, 5), '--risk': (1, 2)},
               'loopback_flag': '--proxy',
               'transport_only': True,
               'gateway_max_exchanges': 1500,
               'forbidden': ('--dump', '--dump-all', '--file-read', '--file-write',
                             '--file-dest', '--os-shell', '--os-pwn', '--os-cmd',
                             '--sql-shell', '--sql-query', '--sql-file', '--eval')},
    # Dalfox is a verdict tool: it needs BOTH the operator's live-acceptance
    # note (the verdict half) and the loopback metered gateway (the transport
    # half). `transport_only` is deliberately absent: that branch would drop
    # the acceptance requirement and let dalfox send its payloads outside the
    # shared budget. Measured 2026-11-08: the old profile had no proxy flag.
    'dalfox': {'required': ('-p',), 'subcommands': ('scan', 'url'),
               'loopback_flag': '--proxy',
               'gateway_max_exchanges': 400,
               'gateway_max_seconds': 240,
               'forbidden': ()},
    # ffuf is a fuzzer engine, not a verdict: every request it makes must
    # ride the metered gateway (`-x`). `-request` could smuggle a second raw
    # target and `-replay-proxy` would send matches to a host the scope
    # check never saw, so both stay forbidden.
    'ffuf': {'required': ('-u', '-w', '-rate', '-mc', '-o'),
             'loopback_flag': '-x',
             'transport_only': True,
             'gateway_max_exchanges': 20000,
             'gateway_max_seconds': 3700,
             'forbidden': ('-request', '-replay-proxy')},
    # wafw00f is target-facing HTTP with a documented proxy flag (-p/--proxy),
    # so it belongs to the transport-proof class instead of being refused. It
    # reports observations (which WAF answered), not an exploit verdict.
    # Measured 2026-11-07: wafw00f was installed on the host and every scan
    # still reported 'BUDGET BLOCKED' because no profile declared its flag.
    'wafw00f': {'required': ('-p',),
                'loopback_flag': '-p',
                'transport_only': True,
                'gateway_max_exchanges': 80,
                'forbidden': ()},
    'commix': {'required': ('--batch', '--level=1', '--technique=rt'),
               'forbidden': ('--os-cmd', '--os-shell', '--upload', '--file-write')},
    'smuggler': {'required': ('-u',), 'forbidden': ()},
    # Crawlers carry no detection verdict, so A-42's live acceptance would be
    # the wrong proof. Their admission rests on the transport instead: the
    # command must route through the loopback metering gateway, which
    # scope-checks every exchange and claims a shared budget permit before the
    # first byte leaves. `loopback_flag` is verified below — a proxy anywhere
    # else is not a metered transport.
    'katana': {'required': ('-u', '-proxy', '-dr', '-cs', '-rl', '-silent'),
               'loopback_flag': '-proxy',
               # A crawler claims no verdict, so the verified transport is its
               # whole admission proof (see budget_blocked).
               'transport_only': True,
               'forbidden': ('-hl', '-headless')},
    # httpx was refused for the right reason: no metered transport, so its
    # requests could bypass the shared budget and scope checks. The profile
    # below is the transport proof — the loopback gateway proxy is mandatory
    # and every request is read-only. httpx reports observations, not an
    # exploit verdict, so it belongs with the crawler class: transport-only
    # admission, no live-acceptance note. Requiring a note here made a
    # missing gateway look like a broken binary and left live_hosts and
    # tech_fingerprint permanently partial on an otherwise served project.
    'httpx': {'required': ('-l', '-silent', '-json', '-td', '-http-proxy', '-rl'),
              'loopback_flag': '-http-proxy',
              'transport_only': True,
              'forbidden': ('-screenshot',)},
    # hakrawler has no proxy flag at all: its transport is the environment
    # (HTTP(S)_PROXY). The profile therefore pins the bounded crawl shape and
    # requires the proxy variables to be the same loopback gateway katana gets
    # as `-proxy` — a proxy anywhere else is not a metered transport.
    'hakrawler': {'required': ('-d', '-dr', '-t'),
                  'proxy_env': ('HTTP_PROXY', 'HTTPS_PROXY',
                                'http_proxy', 'https_proxy'),
                  'transport_only': True,
                  'forbidden': ('-insecure', '-subs')},
    # whatweb's --proxy takes host[:port] only. A full http:// URL is
    # accepted and silently scans nothing (measured 2026-12-05: exit 0, empty
    # JSON), so the spine strips the scheme from the same gateway instead of
    # letting a second, unmetered transport exist. `loopback_hostport` is the
    # only difference from every other transport profile.
    'whatweb': {'required': ('-q',),
                'loopback_flag': '--proxy',
                'loopback_hostport': True,
                'transport_only': True,
                'gateway_max_exchanges': 400,
                'gateway_max_seconds': 300,
                'forbidden': ('--proxy-user',)},
    # wpscan --proxy accepts a full protocol://host:port URL and every request
    # is a read-only enumeration GET. Credential-shaped flags stay forbidden:
    # this collector never guesses a password and never sprays.
    'wpscan': {'required': ('--url', '--format', '--output', '--stealthy',
                            '--disable-tls-checks', '--enumerate'),
               'loopback_flag': '--proxy',
               'transport_only': True,
               'gateway_max_exchanges': 800,
               'gateway_max_seconds': 300,
               'forbidden': ('--passwords', '--wordlist', '--username',
                             '--password', '--api-token')},
    # x8 is parameter discovery, not a verdict: it reports reflection-style
    # page differences. Every request must ride the metered gateway (`-x`),
    # so the transport is the whole admission proof. Raw-request and replay
    # flags are forbidden because they could carry a second, unscanned target
    # (or resend found parameters outside the budget).
    'x8': {'required': ('-u', '-w', '-X', '-O', '-o', '-x'),
           'loopback_flag': '-x',
           'transport_only': True,
           'gateway_max_exchanges': 900,
           'gateway_max_seconds': 300,
           'forbidden': ('-r', '--request', '--replay-proxy', '--replay-once',
                         '--save-responses', '-H', '--headers', '-b', '--body')},
    # graphql-cop is a read-only GraphQL configuration auditor. The target is
    # always an endpoint graphql_detect already confirmed, and `-x` is the
    # gateway. Tor and custom wordlists would change the transport/targets
    # behind the scope check, so both stay forbidden.
    'graphql-cop': {'required': ('-t', '-o', '-x'),
                    'loopback_flag': '-x',
                    'transport_only': True,
                    'gateway_max_exchanges': 400,
                    'gateway_max_seconds': 240,
                    'forbidden': ('-T', '--tor', '-w', '--wordlist',
                                  '-H', '--header')},
    # testssl.sh is a TLS handshake auditor: no verdict, no mutation. Its
    # --proxy takes host:port only (a full http:// URL is not accepted), so
    # the spine strips the scheme from the same gateway URL. `--quiet` and
    # `--color 0` keep the JSON parser's stdout clean.
    'testssl': {'required': ('--quiet', '--color', '--jsonfile-pretty',
                             '--proxy'),
                'loopback_flag': '--proxy',
                'loopback_hostport': True,
                'transport_only': True,
                'gateway_max_exchanges': 200,
                'gateway_max_seconds': 300,
                'forbidden': ('--file', '--dir')},
    # sslyze's --https_tunnel is a full proxy URL (HTTP CONNECT). It is the
    # TLS fallback when testssl.sh is absent; --targets_in/--cert/--key would
    # add targets or credentials the scope check never saw.
    'sslyze': {'required': ('--json_out', '--https_tunnel'),
               'loopback_flag': '--https_tunnel',
               'transport_only': True,
               'gateway_max_exchanges': 300,
               'gateway_max_seconds': 300,
               'forbidden': ('--targets_in', '--cert', '--key')},
    # feroxbuster is read-only path discovery; -p/--proxy is the metered
    # transport. Replay/raw-request flags could send traffic the scope check
    # never saw, so they stay forbidden.
    'feroxbuster': {'required': ('-u', '-w', '--json', '-o', '-p'),
                    'loopback_flag': '-p',
                    'transport_only': True,
                    'gateway_max_exchanges': 2000,
                    'gateway_max_seconds': 300,
                    'forbidden': ('--replay-proxy', '--request', '--data',
                                  '--data-json', '--client-cert', '--client-key')},
    # dirsearch fallback: same discovery class, `--proxy` transport only.
    'dirsearch': {'required': ('-u', '-w', '--format=json', '-o', '--proxy'),
                 'loopback_flag': '--proxy',
                 'transport_only': True,
                 'gateway_max_exchanges': 2000,
                 'gateway_max_seconds': 300,
                 'forbidden': ('--proxy-file', '--proxy-auth', '--stdin',
                               '--raw', '--request')},
    # droopescan has no proxy flag; its requests.Session honours the standard
    # proxy environment, so the profile pins exactly those variables to the
    # same gateway. `-e p,v` keeps the request count bounded.
    'droopescan': {'required': ('scan', '-u'),
                   'proxy_env': ('HTTP_PROXY', 'HTTPS_PROXY',
                                 'http_proxy', 'https_proxy'),
                   'transport_only': True,
                   'gateway_max_exchanges': 600,
                   'gateway_max_seconds': 300,
                   'forbidden': ('-U', '--url-file')},
    # nikto is a read-only web-server configuration scanner. It has no JSON
    # writer on this Debian build (checked 2026-12-06: -Format json produced no
    # file), so the collector parses its text lines instead.
    'nikto': {'required': ('-h', '-nointeractive', '-ask', '-maxtime',
                           '-useproxy'),
              'loopback_flag': '-useproxy',
              'transport_only': True,
              'gateway_max_exchanges': 1500,
              'gateway_max_seconds': 300,
              'forbidden': ('-update', '-dbcheck', '-Cg')},
}

#: Target-facing tools whose CLI accepts a custom request header, and the
#: flag that carries it.  Each flag was checked against the installed binary's
#: own help output on Kali (2026-12-07).  A tool that is not listed still runs;
#: the missing header is reported instead of silently dropping it.
HEADER_FLAGS = {
    'httpx': '-H',
    'katana': '-H',
    'nuclei': '-H',
    'ffuf': '-H',
    'whatweb': '--header',
    # Added 2026-12-09 from the installed binaries' own help output.  Only a
    # flag that takes "Name: value" belongs here; wpscan's --headers takes a
    # JSON document, so it is deliberately absent and stays fail-closed.
    'sqlmap': '--headers',
    'arjun': '--headers',
    'commix': '--headers',
    'hakrawler': '-h',          # -h is "custom headers" here, not help
    'gobuster': '-H',
    'dirsearch': '-H',
    'feroxbuster': '-H',
    'x8': '-H',
    'dalfox': '--header',
}

#: Tools whose header flag takes a FILE of headers instead of a "Name: value"
#: argument. wafw00f was checked on Kali (2026-12-15):
#:   -H HEADERS, --headers=HEADERS   Pass custom headers via a text file
#: so the profile is written to a 0600 temp file for that child only and
#: deleted as soon as it exits.
HEADER_FILE_FLAGS = {'wafw00f': '-H'}
_HEADER_FILES: set[str] = set()
_HEADER_FILES_LOCK = threading.Lock()


def _write_header_file(pairs):
    """Write the headers to a 0600 temp file, one "Name: value" per line."""
    try:
        import tempfile
        fd, path = tempfile.mkstemp(prefix='udjat-headers-', suffix='.txt')
        try:
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                os.chmod(path, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                for header_name, value in pairs.items():
                    handle.write(f'{header_name}: {value}\n')
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
    except (OSError, ValueError) as exc:
        return '', f'could not write the header file: {exc}'
    with _HEADER_FILES_LOCK:
        _HEADER_FILES.add(path)
    return path, None


def _cleanup_header_files(cmd) -> None:
    """Delete any header temp file this command was given."""
    for token in list(cmd or ()):
        if not isinstance(token, str):
            continue
        with _HEADER_FILES_LOCK:
            known = token in _HEADER_FILES
            if known:
                _HEADER_FILES.discard(token)
        if known:
            try:
                os.unlink(token)
            except OSError:
                pass

#: Binaries admitted WITHOUT a metered transport: they read only local files or
#: third-party passive sources and never send a request to the target. One
#: source of truth, so `budget_blocked` and the adapter-policy test cannot
#: disagree about which binaries the gateway policy applies to.
PASSIVE_EXEMPT = frozenset({
    'gitleaks', 'noseyparker', 'trufflehog', 'exiftool',
    'alterx', 'gotator', 'jsluice', 'paramspider',
    # No proxy flag exists and none is needed: no target request is sent.
    'subfinder',
})

#: Binaries that never send an HTTP request to the target: DNS, port, TLS and
#: local parsers.  The RoE header is an HTTP-header rule, so these are the
#: documented exception rather than a silent gap.
NO_HTTP_TOOLS = frozenset({
    'subfinder', 'dnsx', 'naabu', 'nmap', 'massdns', 'amass',
    'testssl', 'testssl.sh', 'sslyze', 'tlsx', 'cdncheck',
    'paramspider', 'waymore', 'waybackurls', 'gau', 'searchsploit',
    'jsluice', 'exiftool',
})

#: Backwards-compatible union.  The gate below does NOT use this as an
#: allow-list any more: an unlisted binary is refused when the profile is
#: required (fail-closed), because "not in the list" was the silent gap.
HTTP_TOOLS = frozenset(HEADER_FLAGS) | NO_HTTP_TOOLS

_LOOPBACK_PROXY = re.compile(r'^http://(?:127\.0\.0\.1|localhost|\[::1\]):\d{1,5}$')
_LOOPBACK_HOSTPORT = re.compile(r'^(?:127\.0\.0\.1|localhost|\[::1\]):\d{1,5}$')


def _flag_values(cmd, flag: str) -> list[str]:
    """Every value of `flag`, for both `--flag=value` and `--flag value`.

    Duplicates are returned, never collapsed: two different `--level` values
    are ambiguous, and reading only the first let `--level=1 ... --level=6`
    pass a range that the command obviously exceeds.
    """
    values: list[str] = []
    for index, token in enumerate(cmd):
        if token == flag and index + 1 < len(cmd):
            values.append(cmd[index + 1])
        elif token.startswith(flag + '='):
            values.append(token.split('=', 1)[1])
    return values


def _bounded_profile(cmd, env=None) -> bool:
    """True when cmd is the pinned bounded detection shape for its binary.

    ``env`` carries the transport for tools that have no proxy flag: an
    environment proxy is only a metered transport when it points at the same
    loopback gateway, which is why the check is made here and not trusted from
    the caller.
    """
    if not cmd:
        return False
    profile = BOUNDED_PROFILES.get(Path(cmd[0]).stem.lower())
    if profile is None:
        return False
    tokens = set(cmd)
    if not set(profile.get('required', ())) <= tokens:
        return False
    # Some tools have equivalent bounded shapes (sqlmap -u URL vs -r FILE);
    # a group passes when at least one of its flags is present.
    for group in profile.get('required_any', ()):
        if not tokens & set(group):
            return False
    # Depth is bounded by a RANGE, not one hardcoded value: sqlmap's check
    # legitimately asks for level 3/risk 2, and a profile that only accepts
    # level 1/risk 1 blocks the command it was written for.
    for flag, bounds in (profile.get('range_flags') or {}).items():
        values = _flag_values(cmd, flag)
        if len(values) != 1:
            return False
        try:
            value = int(values[0])
        except (TypeError, ValueError):
            return False
        if not int(bounds[0]) <= value <= int(bounds[1]):
            return False
    flag = profile.get('loopback_flag')
    if flag:
        try:
            value = cmd[cmd.index(flag) + 1]
        except (ValueError, IndexError):
            return False
        pattern = (_LOOPBACK_HOSTPORT if profile.get('loopback_hostport')
                   else _LOOPBACK_PROXY)
        if pattern.match(value) is None:
            return False
    env_keys = profile.get('proxy_env')
    if env_keys:
        values = {str((env or {}).get(k) or '').strip() for k in env_keys}
        values.discard('')
        if not values or any(_LOOPBACK_PROXY.match(v) is None for v in values):
            return False
    subcommands = profile.get('subcommands')
    if subcommands and not tokens & set(subcommands):
        return False
    if tokens & set(profile.get('forbidden', ())):
        return False
    return True


def _project_header_flags(cmd):
    """Attach this project's header profile to a target-facing command.

    Returns ``(cmd, warning, level)``.  Admission is fail-closed: a
    target-facing binary is admitted only when its header flag is known, or
    when it is declared ``NO_HTTP_TOOLS``.  Anything else is refused when the
    selected profile is required; with an optional profile it runs and the
    warning says the header was not applied.  Values never appear in the
    warning.
    """
    if not cmd or adapters.is_introspection(cmd):
        return cmd, None, None
    ctx = _run_ctx() or {}
    project = ctx.get('project')
    if project is None:
        return cmd, None, None
    try:
        from app import headers as header_store
        problem = header_store.project_problem(project)
        pairs = {} if problem else header_store.project_headers(project)
        required = header_store.project_required(project)
    except (OSError, ValueError) as exc:
        return cmd, f'HEADER PROFILE: could not resolve the selected profile: {exc}', 'partial'
    name = Path(cmd[0]).stem.lower()
    if name in NO_HTTP_TOOLS:
        # The rule is about HTTP headers; a DNS/TLS/local tool never sends one.
        return cmd, None, None
    if problem:
        if required:
            return None, (f'HEADER PROFILE: {problem}; {name} was not run because '
                          'the selected profile is required'), 'blocked'
        return cmd, (f'HEADER PROFILE: {problem} (optional profile; running '
                     'without it)'), 'note'
    if not pairs:
        return cmd, None, None
    listed = ', '.join(pairs)
    file_flag = HEADER_FILE_FLAGS.get(name)
    if file_flag:
        if file_flag in cmd:
            return cmd, None, None
        path, error = _write_header_file(pairs)
        if error:
            if required:
                return None, (f'HEADER NOT APPLIED: {name} cannot carry the required '
                              f'header(s) {listed}: {error}; it was not run (fail-closed)'), 'blocked'
            return cmd, (f'HEADER NOT APPLIED: {name} cannot carry the optional '
                         f'header(s) {listed}: {error}'), 'note'
        return list(cmd) + [file_flag, path], None, None
    flag = HEADER_FLAGS.get(name)
    if flag:
        if flag in cmd:
            return cmd, None, None
        cmd = list(cmd)
        for header_name, value in pairs.items():
            cmd += [flag, f'{header_name}: {value}']
        return cmd, None, None
    if required:
        return None, (f'HEADER NOT APPLIED: {name} has no verified header flag '
                      f'for the required header(s) {listed}; it was not run '
                      '(fail-closed)'), 'blocked'
    return cmd, (f'HEADER NOT APPLIED: {name} cannot carry the optional '
                 f'header(s) {listed}; its requests run without them'), 'note'


def _run_ctx():
    """The bound run context, or None, without importing app.runtime.

    Deliberately a module lookup: this gate is called from tests that patch
    the subprocess module, and importing runtime there runs
    platform.win32_ver() against the mock and raises. In a real scan runtime
    is already loaded, because the scan is what established the context.
    """
    import sys
    runtime = sys.modules.get('app.runtime')
    if runtime is None:
        return None
    try:
        return runtime.current.get()
    except (AttributeError, ValueError):
        return None


def _declared_gateway() -> str:
    """The gateway this run actually started, if it declared one.

    A loopback regex proves "a proxy on this machine", not "OUR gateway":
    a command aimed at another local listener would satisfy the profile
    while bypassing the scope check and shared budget. The exact match ties
    the command to the budget of the run it belongs to.
    """
    return str((_run_ctx() or {}).get('gateway_proxy') or '').strip()


def _in_run() -> bool:
    """True when a scan context is bound (so a budget exists to protect)."""
    return _run_ctx() is not None


def _points_at_gateway(cmd, env, profile, expected: str) -> bool:
    """Does this command's transport target the gateway the run declared?"""
    flag = profile.get('loopback_flag')
    if flag:
        try:
            value = cmd[cmd.index(flag) + 1]
        except (ValueError, IndexError):
            return False
        if profile.get('loopback_hostport'):
            expected = expected.split('://', 1)[-1].rstrip('/')
        return value == expected
    env_keys = profile.get('proxy_env') or ()
    values = {str((env or {}).get(k) or '').strip() for k in env_keys}
    values.discard('')
    return bool(values) and all(value == expected for value in values)


class TransportUnavailable(RuntimeError):
    """A profile needs the metered gateway and this run cannot provide one."""


def _start_metering(cmd, env):
    """Attach the run's metered gateway to a transport-profile command.

    This is the ONLY place a transport is attached. A tool joins by
    declaring `loopback_flag` or `proxy_env` in BOUNDED_PROFILES; the spine
    then starts the run's gateway (or reuses the one already declared) and
    injects its URL. There is no per-tool branch, so a future adapter with
    the same transport needs no change here.

    Outside a run nothing is injected: the profile then fails closed, which
    is the honest answer because there is no project scope to meter.
    """
    if not cmd or adapters.is_introspection(cmd):
        return list(cmd), env, None
    profile = BOUNDED_PROFILES.get(Path(cmd[0]).stem.lower()) or {}
    flag = profile.get('loopback_flag')
    env_keys = profile.get('proxy_env')
    if not flag and not env_keys:
        return list(cmd), env, None
    expected = _declared_gateway()
    meter = None
    if not expected:
        ctx = _run_ctx() or {}
        project_dir = getattr(ctx.get('project'), 'project_dir', None)
        if project_dir is None:
            return list(cmd), env, None
        from app.collectors import gateway as gateway_module
        try:
            meter = gateway_module.metered(
                project_dir, Path(project_dir) / 'gateway',
                context={'tool': Path(cmd[0]).stem.lower(),
                         'scan_id': ctx.get('scan_id')},
                max_exchanges=int(profile.get('gateway_max_exchanges', 400)),
                max_seconds=float(profile.get('gateway_max_seconds', 900)))
            expected = meter.__enter__().proxy_url
        except OSError as exc:
            raise TransportUnavailable(
                f'metered gateway unavailable for {Path(cmd[0]).stem}: {exc}') from exc
    cmd = list(cmd)
    if flag and flag not in cmd:
        value = expected
        if profile.get('loopback_hostport'):
            value = expected.split('://', 1)[-1].rstrip('/')
        cmd += [flag, value]
    if env_keys:
        env = dict(env or {})
        for key in env_keys:
            env[key] = expected
    return cmd, env, meter


def budget_blocked(cmd, env=None):
    """No installed binary is evidence that its requests share our bucket.

    Introspection is local (help/version tokens, shared vocabulary in
    app.adapters). Passive/local tools are explicitly enumerated; unsupported
    target-facing adapters fail visibly until gateway integration. A-42 adds
    the composed exemption: a bounded-profile detection command passes ONLY
    with a recorded live acceptance for its tool; either half alone stays
    blocked. The crawler profile (katana) is the transport half of the same
    rule: it is admitted only when every request it makes is forced through
    the scope-checking, budget-claiming loopback gateway, verified by the
    profile's loopback flag rather than by a claim in a docstring.

    A crawler therefore needs the transport proof and NOT a live-acceptance
    note: the note is the proof for a tool that reports a verdict, and a
    crawler reports none. Requiring both made admission circular — the note
    needed a run through the gateway, and the gateway needed the note.
    """
    if not cmd:
        return False
    name = Path(cmd[0]).stem.lower()
    if adapters.is_introspection(cmd):
        return False
    # ``subfinder`` is in PASSIVE_EXEMPT because it never sends an HTTP
    # request to the target — it asks public CT/API sources. It has no proxy
    # flag, so before that entry every scan refused it with 126 and fell back
    # to crt.sh alone, losing the largest passive source on every program
    # (measured 2026-12-13 on coindcx.com: 44 hostnames with subfinder vs 10
    # through the fallback).
    if name in PASSIVE_EXEMPT:
        return False
    profile = BOUNDED_PROFILES.get(name) or {}
    # Admission proof is per CLASS, because the two classes claim different
    # things. A detection tool claims a VERDICT, and a verdict is only
    # trustworthy after someone watched it run — so it needs the operator's
    # live-acceptance note. A crawler claims no verdict at all: what must hold
    # is that its traffic is scope-checked and budget-claimed, and the
    # transport is the proof.
    #
    # Asking a crawler for a live-acceptance note as well was a bug, not a
    # policy: the note can only be earned by a run whose traffic already went
    # through the gateway, and the gateway only started for a tool that already
    # had the note. That circle blocked every crawler forever, while the
    # comment above BOUNDED_PROFILES described the intended rule. Measured
    # 2026-10-31: katana and hakrawler installed, contracts approved, and every
    # scan still reported "BUDGET BLOCKED: adapter has no enforceable shared
    # per-request transport".
    # Only a CRAWLER is admitted by transport alone; httpx keeps the note
    # (its comment above says so: a profile alone still does not admit it).
    transport_proof = bool(profile.get('transport_only'))
    if transport_proof:
        # Fail-closed: without a running gateway the crawler command carries no
        # proxy flag at all, so this profile does not match and it stays
        # blocked — the same refusal as before, for a reason that is now true.
        if not _bounded_profile(cmd, env):
            return True
        # The run must also SAY which gateway it started. A loopback proxy is
        # not necessarily ours, and admitting "some listener on this machine"
        # inside a scan would be a new hole: measured 2026-10-31, a command
        # aimed at http://127.0.0.1:1 passed the profile when nothing declared
        # a gateway.
        #
        # The requirement is scoped to a RUN, because that is what it protects:
        # the exact-match check ties a command to the budget of the scan it
        # belongs to. Outside a run there is no budget to tie it to, and the
        # loopback profile is the whole proof — which is also what the profile
        # was designed to mean, and what the httpx/hakrawler contract tests
        # assert.
        expected = _declared_gateway()
        if expected:
            return not _points_at_gateway(cmd, env, profile, expected)
        if _in_run():
            return True
        return not _bounded_profile(cmd, env)
    if not (_bounded_profile(cmd, env) and adapters.live_verified(name)):
        return True
    # A verdict tool may ALSO carry a metered transport (dalfox). In a run,
    # a caller-supplied loopback proxy must still be the gateway this run
    # declared: the loopback regex alone could point at another local listener
    # and bypass the scope check and shared budget. Outside a run there is no
    # declared gateway to match, so the bounded profile remains the proof.
    if profile.get('loopback_flag') or profile.get('proxy_env'):
        if _in_run():
            expected = _declared_gateway()
            if not expected or not _points_at_gateway(cmd, env, profile, expected):
                return True
    return False


def which(tool: str) -> str | None:
    return shutil.which(tool)


def _blocked_note(cmd: list[str]) -> str:
    """Name the missing binary inside a budget refusal.

    Without this, an uninstalled tool and a policy refusal are the same
    message ("no enforceable shared per-request transport"), which is how a
    previous round concluded the crawler binaries were installed and merely
    unrecognised. Measured 2026-10-30: with katana on PATH the gate still
    refuses, so the two facts must be reported separately.
    """
    binary = Path(cmd[0]).stem
    if which(cmd[0]) is None:
        return (f' (note: {binary} is not on PATH either — this host has no '
                f'scanning toolchain; run the scan where it is installed)')
    return ''


#: No shell-out may run forever. A binary that blocks on a dead target used to
#: block the caller for as long as its own retry logic allowed — ffuf against an
#: unresolvable host was given timeout=3600 and a test inherited that hour
#: (measured 2026-11-07). The clamp makes "no timeout" a bug that fails fast
#: instead of a hang, and keeps every legitimate long run (ffuf's 3600) intact.
MAX_SHELL_TIMEOUT = 3600.0
DEFAULT_SHELL_TIMEOUT = 180.0


def _clamp_timeout(value) -> float:
    """A positive, bounded timeout for subprocess.run — never None, never 0."""
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return DEFAULT_SHELL_TIMEOUT
    if seconds <= 0:
        return DEFAULT_SHELL_TIMEOUT
    return min(seconds, MAX_SHELL_TIMEOUT)


def _kill_group(proc) -> None:
    """Kill the child and every process in its group (POSIX), else the child.

    S2: a child that leaves grandchildren holding the pipes made
    subprocess.run(timeout=...) block after killing the child itself.
    """
    if hasattr(os, 'killpg'):
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


def run(
    cmd: list[str],
    timeout: int = 180,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    tty: bool = False,
) -> ShellResult:
    """Run cmd, capturing output. Missing binary -> structured result, no raise.

    env: extra/override variables merged over os.environ for the child only
    (never mutates the parent process env — collectors run in threads).
    tty: give the child a POSIX pseudo-terminal on stdin. sqlmap treats a
    pipe as a targets stream and silently replaces `-r` targets with STDIN
    (measured 2026-11-08); a TTY keeps the request-file target and cookies.
    """
    if not cmd:
        raise ValueError("empty command")
    timeout = _clamp_timeout(timeout)
    disabled = adapters.blocked_by_contract(cmd)
    if disabled:
        return ShellResult(126, '', f'ADAPTER CONTRACT: {disabled} disabled — its help probe failed identity/required-flag checks; coverage degraded')
    try:
        cmd, env, meter = _start_metering(cmd, env)
    except TransportUnavailable as exc:
        return ShellResult(126, '', f'BUDGET BLOCKED: {exc}; coverage incomplete'
                           + _blocked_note(cmd))
    cmd, header_warning, header_level = _project_header_flags(cmd)
    if header_level == 'blocked':
        log.warning("%s", header_warning)
        try:
            from app.runtime import mark_outcome
            mark_outcome('partial', header_warning)
        except (ImportError, ValueError):
            pass
        return ShellResult(126, '', header_warning)
    if header_warning:
        log.warning("%s", header_warning)
        if header_level:
            try:
                from app.runtime import mark_outcome
                mark_outcome(header_level, header_warning)
            except (ImportError, ValueError):
                pass
    try:
        if budget_blocked(cmd, env):
            return ShellResult(126, '', 'BUDGET BLOCKED: adapter has no enforceable shared per-request transport; coverage incomplete' + _blocked_note(cmd))
        if which(cmd[0]) is None:
            return ShellResult(
                returncode=127,
                stdout="",
                stderr=f"binary not found: {cmd[0]} — install it, collector will skip",
                missing_binary=cmd[0],
            )
        tty_fds: tuple[int, int] | None = None
        try:
            import os as _os

            child_env = dict(_os.environ)
            if env:
                child_env.update(env)
            run_kwargs = {}
            if tty:
                if input_text is not None:
                    raise ValueError("tty=True cannot be combined with input_text")
                master_fd, slave_fd = _os.openpty()
                tty_fds = (master_fd, slave_fd)
                run_kwargs["stdin"] = slave_fd
            elif input_text is None:
                # A scanner must never read the caller's stdin. Tools such as
                # dalfox treat a pipe as an extra target list, so a runner that
                # feeds its script on stdin (ssh bash -s, here-doc wrappers)
                # would be parsed as target text. An explicit DEVNULL keeps the
                # tool's own args authoritative.
                run_kwargs["stdin"] = subprocess.DEVNULL
            run_kwargs.setdefault("stdin", None)
            popen_kwargs = dict(
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8", errors="replace",
                cwd=str(cwd) if cwd else None,
                env=child_env,
                start_new_session=True,
            )
            if run_kwargs.get("stdin") is not None:
                popen_kwargs["stdin"] = run_kwargs["stdin"]
            elif input_text is not None:
                popen_kwargs["stdin"] = subprocess.PIPE
            proc = subprocess.Popen(cmd, **popen_kwargs)
            try:
                stdout, stderr = proc.communicate(input=input_text, timeout=timeout)
            except subprocess.TimeoutExpired:
                _kill_group(proc)
                try:
                    stdout, stderr = proc.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    stdout, stderr = '', ''
                return ShellResult(returncode=124, stdout=stdout or "",
                                   stderr=stderr or "", timed_out=True)
            return ShellResult(
                returncode=proc.returncode,
                stdout=stdout or "",
                stderr=stderr or "",
                introspection=adapters.is_introspection(cmd),
            )
        finally:
            if tty_fds is not None:
                for fd in tty_fds:
                    try:
                        _os.close(fd)
                    except OSError:
                        pass
    finally:
        _cleanup_header_files(cmd)
        if meter is not None:
            meter.__exit__(None, None, None)


def run_streaming(
    cmd: list[str],
    on_line: Callable[[str], None] | None = None,
    timeout: int = 180,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> ShellResult:
    """Same contract as run(), but calls on_line(line) as each stdout line
    arrives — lets live collectors (subfinder, hakrawler, ffuf -v, ...) push
    results to the UI the moment the tool prints them, instead of only after
    the whole process exits. Still returns the full ShellResult at the end
    (stdout/stderr fully captured) so every existing caller keeps working.
    on_line failures are swallowed (never kill the scan over a UI hiccup).
    """
    if not cmd:
        raise ValueError("empty command")
    disabled = adapters.blocked_by_contract(cmd)
    if disabled:
        return ShellResult(126, '', f'ADAPTER CONTRACT: {disabled} disabled — its help probe failed identity/required-flag checks; coverage degraded')
    try:
        cmd, env, meter = _start_metering(cmd, env)
    except TransportUnavailable as exc:
        return ShellResult(126, '', f'BUDGET BLOCKED: {exc}; coverage incomplete'
                           + _blocked_note(cmd))
    cmd, header_warning, header_level = _project_header_flags(cmd)
    if header_level == 'blocked':
        log.warning("%s", header_warning)
        try:
            from app.runtime import mark_outcome
            mark_outcome('partial', header_warning)
        except (ImportError, ValueError):
            pass
        return ShellResult(126, '', header_warning)
    if header_warning:
        log.warning("%s", header_warning)
        if header_level:
            try:
                from app.runtime import mark_outcome
                mark_outcome(header_level, header_warning)
            except (ImportError, ValueError):
                pass
    try:
        if budget_blocked(cmd, env):
            return ShellResult(126, '', 'BUDGET BLOCKED: adapter has no enforceable shared per-request transport; coverage incomplete' + _blocked_note(cmd))
        if which(cmd[0]) is None:
            return ShellResult(
                returncode=127, stdout="", stderr=f"binary not found: {cmd[0]} — install it, collector will skip",
                missing_binary=cmd[0],
            )
        try:
            import os as _os

            child_env = dict(_os.environ)
            if env:
                child_env.update(env)
            proc = subprocess.Popen(
                cmd, cwd=str(cwd) if cwd else None, env=child_env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, bufsize=1, encoding="utf-8", errors="replace",
                start_new_session=True,
            )
        except OSError as exc:
            return ShellResult(returncode=127, stdout="", stderr=str(exc), missing_binary=cmd[0])

        out_lines: list[str] = []
        err_lines: list[str] = []

        def _pump_stdout() -> None:
            assert proc.stdout is not None
            for line in proc.stdout:
                out_lines.append(line)
                if on_line is not None:
                    stripped = line.rstrip("\n")
                    if stripped:
                        try:
                            on_line(stripped)
                        except (OSError, ValueError, RuntimeError):
                            pass

        def _pump_stderr() -> None:
            assert proc.stderr is not None
            for line in proc.stderr:
                err_lines.append(line)

        t_out = threading.Thread(target=_pump_stdout, daemon=True)
        t_err = threading.Thread(target=_pump_stderr, daemon=True)
        t_out.start()
        t_err.start()
        start = time.monotonic()
        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_group(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass  # already killed; returncode stays None -> reported as -1
        t_out.join(timeout=max(0, timeout - (time.monotonic() - start)) + 2)
        t_err.join(timeout=2)
        return ShellResult(
            returncode=proc.returncode if proc.returncode is not None else -1,
            stdout="".join(out_lines), stderr="".join(err_lines), timed_out=timed_out,
            introspection=adapters.is_introspection(cmd),
        )
    finally:
        _cleanup_header_files(cmd)
        if meter is not None:
            meter.__exit__(None, None, None)
