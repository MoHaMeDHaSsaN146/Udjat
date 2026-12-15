"""browser_discovery: opt-in managed-browser route discovery.

The collector opens the project's own start page with the saved operator
session, follows only same-origin fragment anchors exposed by the DOM, and
records every same-origin XHR/fetch request while the SPA settles.  Endpoint
shapes and parameter names are persisted through the existing ``add_endpoint``
and ``replace_endpoint_inputs`` APIs; no schema is added here.

It is intentionally not in the default plan: a browser is noisier and needs a
valid session.  Select it explicitly with ``--collectors browser_discovery``.
Nothing in this module names a target, a lesson, or an application route.
"""

from __future__ import annotations

import json
import logging
import urllib.parse
from pathlib import Path

from app import db, runtime, scope, sessions
from app.browser.config import (
    BrowserOptions, Config, LoggingOptions, Pacing, ReportOptions, Runs,
    Timeouts, Instrumentation,
)
from app.browser.discovery import DiscoveryNavigator
from app.browser.guard import NetworkGuard
from app.browser.manager import BrowserManager
from app.browser.recorder import RequestRecorder
from app.browser.session import material_for_url, storage_for_url
from app.models import Finding, Project

log = logging.getLogger(__name__)

#: Coverage gates from the spike's stop rule.  A smaller surface is reported
#: as incomplete instead of silently looking like a successful discovery.
MIN_OPENED = 20
MIN_PARAMS = 10
SUMMARY_NAME = "browser-discovery.json"
SETTLE_MS = 450
MAX_LINKS = 140


def _ctx() -> dict:
    return runtime.current.get() or {}


def _scan_id() -> int | None:
    value = _ctx().get("scan_id")
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _start_url(project: Project) -> str:
    from app.scan import project_base_url, project_start_url

    url = project_start_url(project) or project_base_url(project)
    if not url:
        root = str(project.root_target or "").strip()
        url = root if "://" in root else f"http://{root}"
    return url


def _session_name(project: Project, start_url: str) -> str:
    """The bound session, or the first saved session valid for this origin."""
    ctx_name = str(_ctx().get("session") or "").strip()
    if ctx_name:
        return ctx_name
    parts = urllib.parse.urlsplit(start_url)
    authority = parts.netloc.lower()
    try:
        wanted = sessions.canonical_host(sessions.normalize_host(authority))
    except sessions.SessionError:
        wanted = sessions.canonical_host(authority)
    for meta in sessions.list_sessions(project):
        try:
            bound = sessions.canonical_host(str(meta.get("host") or ""))
        except sessions.SessionError:
            continue
        if bound == wanted:
            return str(meta.get("name") or "")
    return ""


def _scope_allowlist(project: Project, host: str) -> tuple[str, ...]:
    """Guard hosts derived from the operator's scope file (origin is always kept).

    An authenticated SPA calls its API on another hostname inside the same
    scope; without that host the guard aborts every API request and the
    session collapses.  Only host-level scope rules translate: rules with
    paths, networks or a universal match stay fail-closed, and deny rules
    (``!host``) stay deny in the guard.
    """
    entries: list[str] = []
    try:
        lines = scope.load_scope_lines(project.project_dir)
    except (OSError, ValueError, TypeError):
        lines = []
    for line in lines:
        try:
            rule = scope.parse_rule(line)
        except (ValueError, UnicodeError):
            continue
        if rule.network is not None or rule.universal or rule.path is not None:
            continue
        if not rule.host:
            continue
        entry = rule.host
        if rule.wildcard or rule.children:
            entry = "*." + entry
        if rule.port is not None:
            entry = f"{entry}:{rule.port}"
        if rule.deny:
            entry = "!" + entry
        entries.append(entry)
    return tuple(dict.fromkeys(entries))


def _config(origin: str, allowlist: tuple[str, ...] = (),
            max_rps: float = 8.0) -> Config:
    origin_host = urllib.parse.urlsplit(origin).hostname or ""
    return Config(
        path=Path("browser-discovery"),
        allowlist=tuple(dict.fromkeys((origin_host,) + tuple(allowlist))),
        methods=("GET", "HEAD", "POST"),
        pacing=Pacing(delay_ms=15, max_rps=max(0.1, min(8.0, float(max_rps))),
                      max_pages=1),
        timeouts=Timeouts(navigation_ms=20_000, settle_ms=SETTLE_MS),
        runs=Runs(confirmations=1, parallel_pages=1),
        instrumentation=Instrumentation(),
        browser=BrowserOptions(headless=True),
        logging=LoggingOptions(level="WARNING", dir="data/browser-discovery"),
        report=ReportOptions(dir="data/browser-discovery", json_name="",
                              markdown_name=""),
    )


def _raw_for(observation, host: str, param: str) -> dict:
    raw = observation.to_finding_raw(host, param)
    raw["query_params"] = list(observation.query)
    raw["body_params"] = list(observation.body)
    raw["path_params"] = list(observation.path_params)
    return raw


def _findings(project: Project, observations: list, host: str) -> list[Finding]:
    findings: list[Finding] = []
    for observation in observations:
        for param in observation.params:
            raw = _raw_for(observation, host, param)
            findings.append(Finding(
                hostname=host,
                category="INFO",
                kind="discovered_param",
                value=f"{host}{observation.path} ? {param}",
                endpoint_path=observation.endpoint_path,
                endpoint_source="browser_discovery",
                endpoint_method=observation.method,
                service_url=observation.url,
                raw_json=json.dumps(raw, ensure_ascii=False)[:8000],
            ))
    return findings


#: Read-only inventory of web storage: key names, value LENGTHS and a shape
#: verdict only. No value ever leaves the page. Measured 2026-12-14: the
#: BitOasis refresh token (the whole session object) lives in localStorage
#: under "token" and the scanner reported nothing about it; this is the most
#: valuable secret a modern SPA holds.
STORAGE_JS = r"""
() => {
  const out = [];
  const tok = /(token|jwt|bearer|session|auth|credential|secret|api[_-]?key)/i;
  for (const area of ['localStorage', 'sessionStorage']) {
    let store;
    try { store = window[area]; } catch (e) { continue; }
    let keys = [];
    try { keys = Object.keys(store); } catch (e) { continue; }
    for (const key of keys.slice(0, 100)) {
      let value = '';
      try { value = String(store.getItem(key) || ''); } catch (e) {}
      const shapes = [];
      if (/eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.test(value)) shapes.push('jwt');
      if (/"(access|refresh|id)_?token"\s*:/i.test(value)) shapes.push('token-object');
      if (tok.test(key)) shapes.push('token-key');
      out.push({area: area, key: String(key).slice(0, 80),
                length: value.length, shapes: shapes});
    }
  }
  return out;
}
"""


def parse_storage(items, host: str) -> list[Finding]:
    """One ``client_storage`` finding per key whose value has a token shape."""
    out: list[Finding] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        shapes = [str(shape)[:40] for shape in (item.get("shapes") or [])
                  if str(shape)]
        if not shapes:
            continue
        area = str(item.get("area") or "localStorage")[:20]
        key = str(item.get("key") or "")[:80]
        try:
            length = int(item.get("length") or 0)
        except (TypeError, ValueError):
            length = 0
        out.append(Finding(
            hostname=host, category="INFO", kind="client_storage",
            value=f"{area} key {key!r} carries {'/'.join(shapes)} ({length} chars)"[:300],
            raw_json=json.dumps({"area": area, "key": key, "length": length,
                                 "shapes": shapes})))
    return out


def _persist_inputs(project: Project, scan_id: int | None,
                    observations: list, host: str) -> int:
    if scan_id is None:
        log.warning("browser discovery has no scan context; inputs not persisted")
        return 0
    from app.scan import parent_domain_of

    host_id = db.upsert_host(
        project.db_path, host,
        parent_domain_of(host, project.root_target), scan_id,
        is_root=(host.lower() == project.root_target.lower()),
        status="alive",
    )
    written = 0
    for observation in observations:
        try:
            endpoint_id = db.add_endpoint(
                project.db_path, host_id, observation.endpoint_path, scan_id,
                source="browser_discovery", method=observation.method,
                url=observation.url,
            )
            db.replace_endpoint_inputs(
                project.db_path, endpoint_id,
                {"anon": None, "auth": observation.observation("auth")},
            )
            written += 1
        except (OSError, ValueError, TypeError) as exc:
            log.warning("browser discovery input write failed for %s: %s",
                        observation.path, exc)
    return written


def _write_summary(workdir: Path | None, summary: dict) -> None:
    if workdir is None:
        return
    try:
        target = Path(workdir) / SUMMARY_NAME
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(summary, indent=2, sort_keys=True),
                          encoding="utf-8")
    except (OSError, ValueError) as exc:
        log.warning("browser discovery summary write failed: %s", exc)


def run(project: Project, workdir: Path | None = None) -> list[Finding]:
    start_url = _start_url(project)
    summary: dict = {
        "start_url": start_url,
        "opened": 0,
        "links": 0,
        "requests": 0,
        "endpoints": 0,
        "params": 0,
        "persisted_endpoints": 0,
        "errors": [],
    }
    if not start_url:
        runtime.mark_outcome("blocked", "browser discovery: no project start URL")
        _write_summary(workdir, summary)
        return []
    try:
        scope.check_or_raise(start_url, project.project_dir)
    except (OSError, ValueError, PermissionError) as exc:
        summary["errors"].append(f"scope: {exc}")
        runtime.mark_outcome("blocked", f"browser discovery out of scope: {exc}")
        _write_summary(workdir, summary)
        return []

    session_name = _session_name(project, start_url)
    if not session_name:
        summary["errors"].append("no saved session for the start origin")
        runtime.mark_outcome(
            "blocked", "browser discovery needs a saved session for its origin")
        _write_summary(workdir, summary)
        return []
    summary["session"] = session_name
    try:
        cookies, headers = material_for_url(project, session_name, start_url)
        storage = storage_for_url(project, session_name, start_url)
    except (sessions.SessionError, OSError, ValueError) as exc:
        summary["errors"].append(f"session: {exc}")
        runtime.mark_outcome("blocked", f"browser discovery session unusable: {exc}")
        _write_summary(workdir, summary)
        return []

    parts = urllib.parse.urlsplit(start_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    host = parts.hostname or str(project.root_target)
    max_rps = 8.0
    try:
        from app import target_budget
        rate = float(target_budget.get(project).get("rate") or max_rps)
        if rate > 0:
            max_rps = min(max_rps, rate)
    except (ImportError, ValueError, TypeError, OSError, AttributeError):
        pass
    config = _config(origin, _scope_allowlist(project, host), max_rps)
    guard = NetworkGuard(config)
    recorder = RequestRecorder(origin)
    observations = []
    storage: list = []
    findings: list[Finding] = []
    try:
        with BrowserManager(config, guard, cookies=cookies, headers=headers,
                            storage=storage) as browser:
            with browser.discovery_page(
                    start_url, settle_ms=SETTLE_MS,
                    on_page=recorder.attach) as page:
                navigator = DiscoveryNavigator(
                    page, origin, settle_ms=SETTLE_MS, max_links=MAX_LINKS)
                nav = navigator.run()
                summary["opened"] = nav.opened
                summary["links"] = len(nav.links)
                if nav.failed:
                    summary["errors"].append(
                        f"{len(nav.failed)} DOM route click(s) failed")
                try:
                    storage = page.evaluate(STORAGE_JS) or []
                except Exception as exc:
                    log.debug("browser discovery storage inventory failed: %s", exc)
                    storage = []
            observations = recorder.endpoints()
            summary.update(recorder.summary())
            summary["persisted_endpoints"] = _persist_inputs(
                project, _scan_id(), observations, host)
            findings = (_findings(project, observations, host)
                        + parse_storage(storage, host))
    except Exception as exc:  # Playwright/setup failure must not kill the scan
        summary["errors"].append(f"browser: {type(exc).__name__}: {exc}")
        runtime.mark_outcome("blocked", f"browser discovery failed: {exc}")
        log.warning("browser discovery failed: %s", exc)
        _write_summary(workdir, summary)
        return findings
    finally:
        summary["blocked"] = guard.summary()["blocked"]
        if guard.stop_reason:
            summary["errors"].append(guard.stop_reason)
        if summary["opened"] < MIN_OPENED:
            runtime.mark_outcome(
                "blocked",
                f"browser discovery opened {summary['opened']} route(s), "
                f"below the required {MIN_OPENED}")
        if summary["params"] < MIN_PARAMS:
            runtime.mark_outcome(
                "blocked",
                f"browser discovery recorded {summary['params']} parameter(s), "
                f"below the required {MIN_PARAMS}")
        _write_summary(workdir, summary)

    log.info(
        "browser discovery: opened=%d links=%d requests=%d endpoints=%d "
        "params=%d persisted=%d",
        summary["opened"], summary["links"], summary["requests"],
        summary["endpoints"], summary["params"],
        summary["persisted_endpoints"])
    return findings
