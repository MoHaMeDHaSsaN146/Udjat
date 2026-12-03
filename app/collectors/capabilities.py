"""Capability collector: run the generic modules against the current project.

The modules live in ``app/capabilities`` and contain no lab-specific path or
field name. This collector supplies the missing half:

* a profile from ``labs/<lab>/capabilities.json`` (host-matched, or
  ``UDJAT_CAPABILITY_PROFILE``);
* the owner and peer header maps from the session store;
* the route inventory and object ids from the project DB;
* the safety switches.

It is off unless ``UDJAT_CAPABILITIES`` is set, because some capabilities are
state-changing or authentication-critical. Values:

``1``/``on``/``all``   every module
``name,name``          only the named modules
``off`` (default)      nothing

``UDJAT_CAPABILITY_STATE=allow`` enables state-changing requests;
``UDJAT_CAPABILITY_CRITICAL=allow`` enables AUTHN claims. Neither is implied by
the other. ``UDJAT_CAPABILITY_BASE_URL`` overrides the profile origin and
``UDJAT_SSRF_CALLBACK`` supplies the operator canary URL.
"""
from __future__ import annotations

import importlib
import json
import logging
import os
import urllib.parse
from pathlib import Path

from app import accounts, capabilities, db, scope, sessions
from app.capabilities.base import Context
from app.models import Finding, Project
from app.runtime import current as run_context

log = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parents[2]
MODE_ENV = "UDJAT_CAPABILITIES"
PROFILE_ENV = "UDJAT_CAPABILITY_PROFILE"
BASE_ENV = "UDJAT_CAPABILITY_BASE_URL"
STATE_ENV = "UDJAT_CAPABILITY_STATE"
CRITICAL_ENV = "UDJAT_CAPABILITY_CRITICAL"
CALLBACK_ENV = "UDJAT_SSRF_CALLBACK"
MAX_REQUESTS_ENV = "UDJAT_CAPABILITY_MAX_REQUESTS"

_ALWAYS = ("unauth_object_read", "coupon_sqli", "jwt_alg_none")


def _flag(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip().lower()


def _enabled() -> bool:
    return _flag(MODE_ENV, "off") not in ("", "0", "off", "no", "false")


def _allowed(name: str) -> bool:
    return _flag(name) in ("1", "on", "allow", "yes", "true")


def _anonymous(name: str) -> bool:
    """A module that is safe and useful without an owner session."""
    try:
        module = importlib.import_module(f"app.capabilities.{name}")
    except Exception:  # an unknown name must not stop the collector
        return False
    return bool(getattr(module, "ANONYMOUS", False))


def _needs_peer(name: str) -> bool:
    """Does this module compare two accounts?

    A missing peer used to drop every capability except the three anonymous
    one-shot modules, which made one saved session produce almost no coverage.
    A module that never reads ``ctx.peer_headers`` does not need a second
    account; a module that does is flagged ``NEEDS_PEER`` and stays out.
    Unknown modules are treated as peer-dependent (fail closed).
    """
    try:
        module = importlib.import_module(f"app.capabilities.{name}")
    except Exception:
        return True
    return bool(getattr(module, "NEEDS_PEER", False))


def _selected() -> list[str] | None:
    raw = _flag(MODE_ENV, "off")
    if raw in ("1", "on", "all", "yes", "true"):
        return None
    names = [part.strip() for part in raw.split(",") if part.strip()]
    return names or None


def _opener(req, timeout=10):
    return scope.urlopen(req, timeout=timeout, follow_redirects=False)


def _profile_for(base_host: str) -> tuple[Path | None, dict]:
    override = os.environ.get(PROFILE_ENV, "").strip()
    if override:
        candidates = [Path(override)]
    else:
        candidates = sorted((ROOT / "labs").glob("*/capabilities.json"))
    fallback: tuple[Path | None, dict] = (None, {})
    for path in candidates:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            log.warning("capabilities: ignoring %s: %s", path, exc)
            continue
        hosts = [str(host).lower() for host in data.get("hosts") or [] if host]
        if not hosts:
            if not fallback[1]:
                fallback = (path, data)
            continue
        if any(host in base_host for host in hosts):
            return path, data
    return fallback


def _origin(project: Project, profile: dict) -> str:
    raw = (os.environ.get(BASE_ENV, "").strip()
           or str(profile.get("base_url") or "")
           or str(project.root_target or ""))
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    parts = urllib.parse.urlsplit(raw)
    if not parts.hostname:
        return ""
    return f"{parts.scheme}://{parts.netloc}"


def _sessions(project: Project, host: str):
    listed = sessions.list_sessions(project)
    if not listed:
        return None, None
    by_name = {str(row.get("name") or ""): row for row in listed}
    # Declared test accounts win: they carry the role the capability layer needs
    # (owner vs peer) and are bound to this project's target, which a plain
    # session is not.  A project with no accounts keeps the old behaviour.
    owner = peer = None
    try:
        account_owner, account_peer = accounts.pair(project, host)
    except (OSError, ValueError, KeyError):
        account_owner = account_peer = None
    if account_owner and account_owner.get("session"):
        owner = by_name.get(str(account_owner["session"]))
    if account_peer and account_peer.get("session"):
        peer = by_name.get(str(account_peer["session"]))
    preferred = str((run_context.get() or {}).get("session") or "")
    if owner is None:
        owner = next((row for row in listed if row.get("name") == preferred), None)
    if owner is None:
        owner = next((row for row in listed
                      if sessions.canonical_host(row.get("host") or "") == sessions.canonical_host(host)),
                     None)
    if peer is None:
        peer = next((row for row in listed if row is not owner and sessions.canonical_host(
            row.get("host") or "") == sessions.canonical_host(host)), None)
    return owner, peer


def _headers(project: Project, session: dict | None, host: str, scheme: str) -> dict:
    if not session:
        return {}
    try:
        return sessions.headers_for(project, str(session.get("name") or ""),
                                    host, scheme)
    except sessions.SessionError as exc:
        log.warning("capabilities: session %s unavailable: %s",
                    session.get("name"), exc)
        return {}


def _routes(project: Project, default_scheme: str) -> list[dict]:
    try:
        rows = db.list_endpoints(project.db_path, limit=300)
    except (OSError, ValueError) as exc:
        log.warning("capabilities: endpoint inventory unavailable: %s", exc)
        return []
    out = []
    for row in rows:
        path = str(row.get("path") or "/")
        scheme = str(row.get("scheme") or default_scheme or "http").lower()
        host = str(row.get("hostname") or "")
        if not host:
            continue
        port = row.get("port")
        netloc = host
        if port:
            try:
                port_num = int(port)
            except (TypeError, ValueError):
                port_num = 0
            if port_num and not ((scheme == "http" and port_num == 80)
                                 or (scheme == "https" and port_num == 443)):
                netloc = f"{host}:{port_num}"
        out.append({"method": str(row.get("method") or "GET").upper(),
                    "path": path, "url": f"{scheme}://{netloc}{path}"})
    return out


def _findings(results, base_host: str) -> list[Finding]:
    out: list[Finding] = []
    for item in results:
        if item.verdict not in ("confirmed", "candidate"):
            continue
        url = str(item.url or "")
        parts = urllib.parse.urlsplit(url)
        hostname = parts.hostname or base_host
        raw = {
            "capability": item.capability,
            "verdict": item.verdict,
            "evidence": item.evidence,
            "status": item.status,
            "critical": bool(item.critical),
            **(item.raw or {}),
        }
        out.append(Finding(
            hostname=hostname,
            category=item.category,
            kind=f"capability_{item.verdict}",
            value=str(item.title or "")[:200],
            endpoint_path=(parts.path or None),
            service_url=url or None,
            endpoint_method=None,
            raw_json=json.dumps(raw, ensure_ascii=False)[:4000],
        ))
    return out


def run(project: Project, workdir: Path) -> list[Finding]:
    if not _enabled():
        log.info("capabilities: disabled; set %s=on to run the capability layer",
                 MODE_ENV)
        return []
    origin = _origin(project, {})
    profile_path, profile = _profile_for(
        urllib.parse.urlsplit(origin).hostname or str(project.root_target or ""))
    origin = _origin(project, profile)
    if not origin:
        log.warning("capabilities: no target origin")
        return []
    parts = urllib.parse.urlsplit(origin)
    host, scheme = parts.netloc, parts.scheme

    owner, peer = _sessions(project, host)
    owner_headers = _headers(project, owner, host, scheme)
    peer_headers = _headers(project, peer, host, scheme)

    profile = dict(profile)
    objects = dict(profile.get("objects") or {})
    callback = os.environ.get(CALLBACK_ENV, "").strip()
    if callback:
        objects["callback_url"] = callback
    if owner:
        try:
            token = sessions.get_session(project, str(owner.get("name") or "")) \
                .get("bearer") or ""
            if token:
                objects["token"] = str(token)
        except sessions.SessionError:
            pass
    profile["objects"] = objects

    names = _selected() or capabilities.available()
    if not owner_headers:
        names = [name for name in names
                 if name == "unauth_object_read" or _anonymous(name)]
    elif not peer_headers:
        names = [name for name in names
                 if name in _ALWAYS or not _needs_peer(name)]
    if not names:
        log.info("capabilities: no owner/peer session, so only the anonymous "
                 "module can run; nothing selected")
        return []

    try:
        values = db.list_object_ids(project.db_path, limit=200)
    except (OSError, ValueError) as exc:
        log.warning("capabilities: stored object ids unavailable: %s", exc)
        values = []

    context = Context(
        origin, profile=profile, routes=_routes(project, scheme),
        headers=owner_headers, peer_headers=peer_headers, opener=_opener,
        object_values=values, project=project,
        allow_state_change=_allowed(STATE_ENV),
        allow_critical=_allowed(CRITICAL_ENV),
        max_requests=max(1, int(os.environ.get(MAX_REQUESTS_ENV, "80") or 80)),
    )
    results = []
    for name in names:
        try:
            module = importlib.import_module(f"app.capabilities.{name}")
            results.extend(module.run(context))
        except Exception as exc:  # one module must not stop the collector
            log.warning("capabilities: module %s failed: %s: %s", name,
                        type(exc).__name__, exc)
    findings = _findings(results, host)
    counts: dict[str, int] = {}
    for item in results:
        counts[item.verdict] = counts.get(item.verdict, 0) + 1
    log.info("capabilities: profile=%s modules=%s requests=%s verdicts=%s "
             "findings=%s state=%s critical=%s",
             profile_path or "none", len(names), context.requests, counts,
             len(findings), context.allow_state_change, context.allow_critical)
    for item in results:
        log.debug("capabilities: %s %s %s", item.capability, item.verdict,
                  item.title)
    return findings


__all__ = ["run"]
