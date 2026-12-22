"""Dashboard core (Phase 3): FastAPI + Jinja2 (+ HTMX via CDN).

Pages: Projects, New scan (exact scope flow from AGENTS.md), Live scan view
(WebSocket), Findings browser, Suggestions queue with real Approve (= the
tool runs the check itself, see app/checks.py) / Reject.

Notes:
- Background scans run in threads (one at a time per project — a start lock
  serializes them so two scans never share a runs/<timestamp>/run.log).
- Approve POST is a sync endpoint (FastAPI threadpool): checks take seconds
  and must not block the event loop.
- Project names in URLs are strictly validated ([a-z0-9-_]) and resolved
  under PROJECTS_DIR — no path traversal.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sqlite3
import threading
import time
import urllib.parse
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from types import SimpleNamespace

import yaml

from app import checks, db, inputs, scope, sessions, tls_policy
from app.config import PROJECTS_DIR, WSTG_CATEGORIES
from app.models import Project
from app.scan import COLLECTORS, DEFAULT_ORDER, ensure_project, run_scan

log = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = ROOT / "templates"
TEMPLATES_DIR.mkdir(exist_ok=True)

_NAME_RE = re.compile(r"[a-z0-9][a-z0-9\-_]*")


def _import_page(request: Request, templates: Jinja2Templates, llm_info: dict,
                 error: str, raw: str, source_note: str, standby: str = ""):
    return templates.TemplateResponse(request, "import.html", {
        "request": request, "project_name": "", "llm": llm_info,
        "result": None, "error": error, "raw": raw,
        "source_note": source_note, "standby": standby,
    })


def _vals_from_playbook(pb) -> dict:
    trig = pb.trigger if not isinstance(pb, dict) else (pb.get("trigger") or {})
    if isinstance(trig, dict):
        ind, ctx = trig.get("indicator", "") or "", trig.get("context", "") or ""
    else:
        ind = getattr(trig, "indicator", "") or ""
        ctx = getattr(trig, "context", "") or ""

    def g(key: str) -> str:
        v = pb.get(key) if isinstance(pb, dict) else getattr(pb, key, None)
        return "" if v is None else str(v)

    auto = pb.get("auto_try") if isinstance(pb, dict) else getattr(pb, "auto_try", False)
    rsc = pb.get("requires_second_confirmation") if isinstance(pb, dict) \
        else getattr(pb, "requires_second_confirmation", False)

    def sub(key: str) -> dict:
        v = pb.get(key) if isinstance(pb, dict) else getattr(pb, key, None)
        if isinstance(v, dict):
            return v
        dump = getattr(v, "model_dump", None)
        if callable(dump):
            try:
                out = dump()
                return out if isinstance(out, dict) else {}
            except (ValueError, TypeError):
                return {}
        return {}

    def lines(key: str) -> str:
        v = pb.get(key) if isinstance(pb, dict) else getattr(pb, key, None)
        if isinstance(v, str):
            v = [v]
        return "\n".join(str(x or "") for x in (v or []) if str(x or "").strip())

    ver = sub("verification")
    app = sub("applies_to")
    return {"id": g("id"), "category": g("category") or "INFO",
            "indicator": ind, "context": ctx,
            "technique": g("technique"), "tool_hint": g("tool_hint"),
            "confidence": g("confidence") or "medium",
            "severity": g("severity") or "medium",
            "auto_try": bool(auto),
            "requires_second_confirmation": bool(rsc),
            "source": g("source"), "notes": g("notes"),
            # 16.1 skill fields (form round-trips them; blank = absent).
            "steps": lines("steps"),
            "verify_tp": ver.get("true_positive", "") or "",
            "verify_fp": ver.get("false_positive", "") or "",
            "applies_tech": ", ".join(str(x or "") for x in (app.get("tech") or [])
                                      if str(x or "").strip()),
            "applies_kind": ", ".join(str(x or "") for x in (app.get("kind") or [])
                                      if str(x or "").strip()),
            "exclude": lines("exclude"),
            "references": lines("references"),
            "tier": (pb.get("tier") if isinstance(pb, dict)
                     else getattr(pb, "tier", "tested")) or "tested"}


def _auto_try_requested(form) -> bool:
    return str(form.get("auto_try", "")) in ("on", "true", "1")


def _playbook_dict_from_form(form, force_id: str | None = None) -> dict:
    def s(key: str) -> str:
        v = form.get(key, "")
        return str(v).strip() if v is not None else ""

    def splitlines(key: str) -> list[str]:
        return [l.strip() for l in s(key).splitlines() if l.strip()]

    def splitcsv(key: str) -> list[str]:
        return [c.strip() for c in s(key).replace("\n", ",").split(",") if c.strip()]

    return {
        "id": force_id or s("id"),
        "category": s("category") or "INFO",
        "trigger": {"indicator": s("indicator"), "context": s("context") or None},
        "technique": s("technique") or None,
        "tool_hint": s("tool_hint") or None,
        "confidence": s("confidence") or None,
        "severity": s("severity") or None,
        # A-36: the form never persists auto_try=true. Execution is an
        # operator gate that YAML alone must not open; the engine log still
        # covers hand-authored files. The save routes show a notice.
        "auto_try": False,
        "requires_second_confirmation": str(
            form.get("requires_second_confirmation", "")) in ("on", "true", "1"),
        "source": s("source") or None,
        "notes": s("notes") or None,
        # 16.1: blank lists/objects collapse to absent (model defaults).
        "steps": splitlines("steps") or None,
        "verification": {"true_positive": s("verify_tp") or None,
                         "false_positive": s("verify_fp") or None}
        if (s("verify_tp") or s("verify_fp")) else None,
        "applies_to": {"tech": splitcsv("applies_tech"),
                        "kind": splitcsv("applies_kind")}
        if (s("applies_tech") or s("applies_kind")) else None,
        "exclude": splitlines("exclude"),
        "references": splitlines("references"),
        "tier": s("tier") if s("tier") in ("draft", "tested", "trusted") else None,
    }

# (project_name, scan_id) -> {"events": [...], "done": bool, "error": str|None}
_SCAN_STATE: dict[tuple[str, int], dict] = {}
_SCAN_LOCK = threading.Lock()
# Global exploit/CVE sync state (one at a time).
_SYNC_STATE: dict = {"running": False, "done": False, "error": None,
                     "current": 0, "total": 0, "label": "", "summary": None}
# Fuzz job live state: job_id -> {"events": [...], "done": bool, ...}
_FUZZ_STATE: dict[tuple[str, int], dict] = {}
# project_name -> threading.Lock (serialize scan starts per project)
_PROJECT_SCAN_LOCKS: dict[str, threading.Lock] = {}


def _project_lock(name: str) -> threading.Lock:
    with _SCAN_LOCK:
        return _PROJECT_SCAN_LOCKS.setdefault(name, threading.Lock())


def _known_project_name(name: str) -> bool:
    # A-35: validate the name before probing the filesystem so the response
    # cannot be used as a project-name existence oracle.
    return bool(_NAME_RE.fullmatch(name)) and (PROJECTS_DIR / name).exists()


def get_project_or_404(name: str) -> Project:
    if not _NAME_RE.fullmatch(name):
        raise HTTPException(404, f"unknown project {name!r}")
    project_dir = (PROJECTS_DIR / name).resolve()
    if project_dir.parent != PROJECTS_DIR.resolve():
        raise HTTPException(404, f"unknown project {name!r}")
    db_path = db.db_path_for(project_dir, name)
    if not db_path.exists():
        raise HTTPException(404, f"unknown project {name!r}")
    # New tables arrive with new phases (fuzz_jobs, scan_checkpoints, ...);
    # CREATE IF NOT EXISTS keeps old project DBs forward-compatible on read.
    db.init_project_db(db_path)
    return Project(
        name=name,
        root_target=db.get_meta(db_path, "root_target") or name,
        project_dir=project_dir, db_path=db_path,
        scope_path=project_dir / ".scope",
    )


PROJECTS_PER_PAGE = 50


def _project_dirs() -> list[Path]:
    if not PROJECTS_DIR.exists():
        return []
    return [child for child in sorted(PROJECTS_DIR.iterdir())
            if child.is_dir() and db.project_db_exists(child)]


def project_page_count(per_page: int = PROJECTS_PER_PAGE) -> int:
    total = len(_project_dirs())
    return max(1, (total + per_page - 1) // per_page)


def project_summaries(page: int | None = None,
                      per_page: int = PROJECTS_PER_PAGE) -> list[dict]:
    """Every project when `page` is None (callers/tests), else just that page.

    Measured 2026-11-01 on 242 local projects: the whole list took 1.64s cold
    because every project DB is opened to build its row. Paging bounds how
    many DBs a single request touches.
    """
    out: list[dict] = []
    dirs = _project_dirs()
    if page is not None:
        start = (max(1, page) - 1) * per_page
        dirs = dirs[start:start + per_page]
    for child in dirs:
        db_path = db.db_path_for(child)
        try:
            row = db.project_index_row(db_path)
            out.append({
                "name": child.name,
                "target": row["target"] or "?",
                "scans": row["scans"],
                "findings": row["findings"],
                "suggested": row["suggested"],
                "last_scan": row["last_scan"],
                "last_status": row["last_status"],
            })
        except (OSError, ValueError, sqlite3.Error) as exc:
            # A project written by an older schema is unreadable here (e.g. a
            # pre-`service_id` matches table). One stale directory must not
            # turn the whole project list into a 500 — measured 2026-10-26 on
            # the Kali box: /projects returned 500 because `list_matches`
            # raised "no such column: f.service_id".
            log.warning("skipping unreadable project %s: %s", child.name, exc)
    return out


# Cap stored live item events per scan: a huge crawl/subdomain run must not
# grow server memory or WebSocket snapshots without bound. Started/finished
# events are never trimmed; oldest items go first. The UI notes the trim.
MAX_ITEM_EVENTS = 5000


def _prune_live_states(states: dict) -> None:
    """Retain at most 100 completed jobs; never evict running jobs. Caller holds lock."""
    completed = [key for key, value in states.items() if value.get("done")]
    for key in completed[:-100]:
        del states[key]


def _record_event(name: str, scan_id: int, collector: str, state: str,
                  info: dict | None = None) -> None:
    with _SCAN_LOCK:
        st = _SCAN_STATE.get((name, scan_id))
        if st is not None:
            if state == "item" and info and info.get("path"):
                from app.normalize import endpoint_path
                key = (info.get("host", "").lower(), endpoint_path(info["path"]))
                seen = st.setdefault("seen_paths", set())
                if key in seen:
                    return
                seen.add(key)
            if state == "item":
                items = [e for e in st["events"] if e.get("state") == "item"]
                if len(items) >= MAX_ITEM_EVENTS:
                    for i, e in enumerate(st["events"]):
                        if e.get("state") == "item":
                            del st["events"][i]
                            break
                    st["trimmed"] = st.get("trimmed", 0) + 1
            st["events"].append(
                {"collector": collector, "state": state, "at": time.time(),
                 **(info or {})})


def _run_scan_bg(name: str, scan_id: int, collectors: list[str],
                 fuzz: dict | None = None, workers: int = 4, options: dict | None = None,
                 target: str | None = None) -> None:
    """Thread body: serialize per project, run, mark state. Never raises out."""
    try:
        project = get_project_or_404(name)
        if target and target != project.root_target:
            from app.scan import target_project
            project = target_project(project, target)
    except HTTPException as exc:
        log.warning("background scan %d aborted: %s", scan_id, exc.detail)
        with _SCAN_LOCK:
            _SCAN_STATE[(name, scan_id)] = {"events": [], "done": True, "error": str(exc.detail)}
        return
    with _SCAN_LOCK:
        _prune_live_states(_SCAN_STATE)
        _SCAN_STATE[(name, scan_id)] = {"events": [], "done": False, "error": None,
                                        "total": len(collectors),
                                        "collectors": list(collectors),
                                        "fuzz": dict(fuzz or {}),
                                        "workers": workers, "stopping": False}
    from app.runtime import project_lock
    lock = project_lock(project.project_dir)
    with lock:
        try:
            options = options or {}
            try:
                from app import target_budget
                target_budget.apply(project, reset=bool(options.get("budget_reset")))
            except (OSError, ValueError, sqlite3.Error) as exc:
                log.warning("target budget apply skipped for %s: %s", project.name, exc)
            if options.get("scope_lines") is not None:
                scope.write_scope(project.project_dir, options["scope_lines"])
            for key in ("nuclei_dast", "nuclei_headless"):
                if key in options:
                    db.set_meta(project.db_path, key, options[key])
            run_scan(project, collectors, scan_id=scan_id, max_workers=workers,
                     include_subdomains=options.get("include_subdomains", True),
                     scope_lines=options.get("scope_lines"),
                     session=options.get("session"),
                     on_progress=lambda c, s, i=None: _record_event(name, scan_id, c, s, i))
            if fuzz:
                from app.runtime import run_context
                from app.scan import _start_heartbeat
                recon_status = db.get_scan(project.db_path, scan_id)["status"]
                conn = db.get_conn(project.db_path)
                try:
                    conn.execute("UPDATE scans SET status='running', finished_at=NULL WHERE id=?", (scan_id,))
                    conn.commit()
                finally:
                    conn.close()
                # The recon heartbeat stops when run_scan returns. Without a
                # beat during the (potentially minutes-long) fuzz phase, the
                # reconcile pass marks a healthy scan failed while ffuf is
                # still producing hits. Keep the ownership row alive for the
                # whole phase, then stop the beat before restoring the status.
                fuzz_heartbeat = _start_heartbeat(project.db_path, scan_id)
                try:
                    with run_context(project, scan_id, options.get("scope_lines"),
                                     session=options.get("session")):
                        _run_scan_fuzz(name, scan_id, project, fuzz)
                finally:
                    fuzz_heartbeat.set()
                if db.get_scan(project.db_path, scan_id)["status"] == "running":
                    db.finish_scan(project.db_path, scan_id, recon_status)
            with _SCAN_LOCK:
                _SCAN_STATE[(name, scan_id)]["done"] = True
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            log.exception("background scan %d failed", scan_id)
            with _SCAN_LOCK:
                _SCAN_STATE[(name, scan_id)]["done"] = True
                _SCAN_STATE[(name, scan_id)]["error"] = str(exc)


def _run_multi_scan_bg(name: str, jobs: list[tuple[str, int]], collectors: list[str],
                      fuzz: dict | None = None, workers: int = 4,
                      options: dict | None = None) -> None:
    """Run one scan per target sequentially; each has its own live state."""
    for target, scan_id in jobs:
        try:
            _run_scan_bg(name, scan_id, collectors, fuzz, workers, options, target)
        except Exception as exc:  # one target must not cancel the rest
            log.exception("target %s (scan %d) failed", target, scan_id)
            with _SCAN_LOCK:
                _SCAN_STATE[(name, scan_id)] = {
                    "events": [], "done": True, "error": str(exc)}


def _run_scan_fuzz(name: str, scan_id: int, project: Project, fuzz: dict) -> None:
    """Automatic fuzz phase after recon (operator chose it on the scan form)."""
    from app.fuzzer import runner

    def _on_event(ev: dict) -> None:
        with _SCAN_LOCK:
            st = _SCAN_STATE.get((name, scan_id))
            if st is not None:
                st["events"].append({"collector": "fuzz", "state": "hit",
                                     "at": time.time(), **ev})
                if len(st["events"]) > MAX_ITEM_EVENTS:
                    st["events"].pop(0)

    _record_event(name, scan_id, "fuzz-phase", "started",
                  {"mode": fuzz.get("mode", "?")})
    try:
        summary = runner.run_auto_fuzz(
            project, fuzz.get("approved_by", "operator"),
            mode=str(fuzz.get("mode", "full")),
            preset_ids=list(fuzz.get("presets") or []),
            rate=int(fuzz.get("rate") or runner.DEFAULT_RATE),
            on_event=_on_event)
        if any(j.get("status") == "failed" for j in summary.get("jobs", [])):
            db.finish_scan(project.db_path, scan_id, "partial")
        _record_event(name, scan_id, "fuzz-phase", "finished", summary)
    except (OSError, ValueError, RuntimeError) as exc:
        db.finish_scan(project.db_path, scan_id, "partial")
        log.exception("auto fuzz failed for scan %d", scan_id)
        _record_event(name, scan_id, "fuzz-phase", "finished", {"error": str(exc)[:200]})


def _scan_liveness(db_path: Path, scan_id: int, scan: dict | None) -> dict:
    """Is the owning process still ticking? The status API used to say nothing.

    `running` described both a working scan and one whose beat died minutes
    ago; the heartbeat's only consumer was the reconcile pass and a failed beat
    was logged at debug. Measured 2026-11-01 on demo.example.test: scan 1 was
    reported `running` while its last beat was already minutes old.
    """
    live = db.scan_liveness(db_path, scan_id) or {}
    age = _seconds_since(live.get("heartbeat_at") or live.get("started_at"))
    running = bool(scan and scan.get("status") == "running")
    try:
        from app import scan as _scan_mod
        beat_error = _scan_mod.heartbeat_error(scan_id)
    except ImportError:
        beat_error = None
    return {
        "owner_pid": live.get("owner_pid"),
        "heartbeat_at": live.get("heartbeat_at"),
        "heartbeat_age_s": None if age is None else round(age, 1),
        "beat_error": beat_error,
        "stalled": bool(running and (age is None or age >= RECONCILE_STALE_SECONDS)),
    }


def _marker_applies(marker: dict, scan: dict) -> bool:
    """True when the failure marker describes THIS run of `scan_id`.

    The marker is a sidecar file, not a row, so it outlives the scan it
    describes — and ids are reused once the highest row is gone. Measured
    2026-11-02 on demo.example.test: a fresh scan 11 was reported failed from
    its first second by the marker its predecessor left behind.
    """
    try:
        closed = datetime.fromisoformat(str(marker.get("closed_at")))
    except ValueError:
        return True                      # unreadable marker: keep old behaviour
    if closed.tzinfo is None:
        closed = closed.replace(tzinfo=timezone.utc)
    try:
        started = datetime.fromisoformat(str(scan.get("started_at")))
    except ValueError:
        return True
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    return closed >= started


def _unknown_scan_detail(project: Project, scan_id: int) -> str:
    """A 404 that says WHICH database answered and what it does contain.

    "unknown scan" was indistinguishable from a split-brain where the create
    and the read land on different files (measured 2026-11-02: a scan whose
    redirect was /scans/14/live reported unknown scan while the project page
    listed 12 and 13).
    """
    try:
        known = [row["id"] for row in db.list_scans(project.db_path, 5)]
    except (OSError, ValueError):
        known = []
    return (f"unknown scan {scan_id} in {project.db_path} "
            f"(known ids: {known})")


def _scan_snapshot(project: Project, scan_id: int) -> dict:
    with _SCAN_LOCK:
        st = dict(_SCAN_STATE.get((project.name, scan_id),
                                  {"events": [], "done": False, "error": None,
                                   "total": 0, "fuzz": {}, "stopping": False}))
    st.setdefault("total", 0)
    scan = db.get_scan(project.db_path, scan_id)
    # The DB is the source of truth except when it cannot be written: a
    # write-blocked/locked DB leaves the row `running` forever. The marker
    # lives next to it, outside the database, so status still says failed.
    if scan and scan["status"] == "running":
        marker = db.read_failure_marker(project.db_path, scan_id)
        if marker and _marker_applies(marker, scan):
            scan = dict(scan)
            scan["status"] = "failed"
            scan["interrupted"] = marker.get("reason")
    if scan and scan["status"] in ("done", "partial", "failed", "cancelled") and (project.name, scan_id) not in _SCAN_STATE:
        st["done"] = True
    counts = {t: db.count_table(project.db_path, t)
              for t in ("hosts", "endpoints", "tech_stack", "findings")}
    sugg = [m for m in db.list_matches(project.db_path, "suggested")
            if m["scan_id"] == scan_id]
    eta = _scan_eta(project, scan_id, st)
    try:
        coverage = db.scan_coverage(project.db_path, scan_id)
    except (OSError, ValueError):
        coverage = []
    return {"scan": scan, "events": st["events"], "done": st["done"],
            "error": st["error"], "counts": counts,
            "suggestions": len(sugg), "total": st["total"], "eta": eta,
            "coverage": coverage,
            "stopping": bool(st.get("stopping")),
            "liveness": _scan_liveness(project.db_path, scan_id, scan)}


def _scan_eta(project: Project, scan_id: int, st: dict) -> dict:
    """Recomputed every tick: total + remaining from checkpoints + history.
    Never raises (a broken ETA must never break the live page)."""
    try:
        from app.scan import estimate_scan, plan_tiers

        wanted = list(st.get("collectors") or [])
        if not wanted:
            # CLI-started scans (or a restarted server) never registered a
            # collector list in memory — rebuild it from this scan's own
            # checkpoint rows, else fall back to the default graph.
            conn = db.get_conn(project.db_path)
            try:
                rows = conn.execute(
                    "SELECT DISTINCT collector_name FROM scan_checkpoints "
                    "WHERE scan_id=?", (scan_id,)).fetchall()
                wanted = [str(r["collector_name"]) for r in rows]
            finally:
                conn.close()
        if not wanted:
            wanted = list(DEFAULT_ORDER)
        est = estimate_scan(project.db_path, wanted)
        done = db.checkpoint_done(project.db_path, scan_id)
        remaining = 0.0
        for tier, tier_eta in zip(est["tiers"], est["tier_etas"]):
            if any(c not in done for c in tier):
                remaining += tier_eta
        return {"total": round(est["total"], 1),
                "remaining": round(remaining, 1),
                "per_collector": {k: round(v, 1)
                                  for k, v in est["per_collector"].items()}}
    except (OSError, ValueError, RuntimeError) as exc:
        log.warning("eta compute failed (ignored): %s", exc)
        return {"total": 0, "remaining": 0, "per_collector": {}}


def _playbook_map() -> dict:
    try:
        from app import playbook_engine
        return {pb.id: pb for pb in playbook_engine.load_playbooks()}
    except (ImportError, OSError, ValueError) as exc:
        log.warning("playbook reload failed: %s", exc)
        return {}


def _query_param_names(row: dict) -> list[str]:
    """Param names on the endpoint's own query string, in order."""
    names: list[str] = []
    for name, _value in urllib.parse.parse_qsl(str(row.get("query") or ""),
                                               keep_blank_values=True):
        if name and name not in names:
            names.append(name)
    return names


def _without_fragment(url: str) -> str:
    """A form action of `#` means "this page"; a fragment is never sent."""
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
    except ValueError:
        return str(url or "")
    return urllib.parse.urlunsplit(parts._replace(fragment=""))


def _endpoint_input(row: dict, param: str) -> dict | None:
    """Resolve `param` to the exact input an operator asked to test.

    Query parameters are exercised on the endpoint itself; a form field is
    exercised on its form's action with the form's method. An unknown name is
    refused rather than guessed, so a queued test always names a real slot.
    """
    param = str(param or "").strip()
    if not param:
        return None
    stored = {entry["name"] for entry in row.get("params") or ()}
    if param in stored or param in _query_param_names(row):
        return {"name": param, "type": "query", "method": "get",
                "action": row["origin"] + row["path"],
                "action_path": row["path"], "form": None,
                "post_fields": []}
    for form in row.get("forms") or ():
        for field in form.get("fields") or ():
            if field.get("name") == param:
                return {"name": param, "type": field.get("type") or "text",
                        "method": form.get("method") or "get",
                        "action": _without_fragment(
                            form.get("action")
                            or (row["origin"] + row["path"])),
                        "action_path": form.get("action_path") or row["path"],
                        "form": form,
                        "post_fields": inputs.post_fields(form)}
    return None


def _endpoint_fuzz_link(name: str, row: dict) -> str:
    """Prefill link to the existing fuzzer form for the first input found.

    It only prefills; starting a job still goes through the fuzzer's own
    approval, scope and rate-limit path.
    """
    first_query = _query_param_names(row)
    target = row["origin"] + row["path"]
    method, data = "GET", ""
    if first_query:
        joiner = "&" if "?" in target else "?"
        target = f"{target}{joiner}{urllib.parse.quote(first_query[0])}=FUZZ"
    elif row.get("forms"):
        form = row["forms"][0]
        fields = form.get("fields") or []
        if fields:
            action = _without_fragment(form.get("action") or target)
            if (form.get("method") or "get").lower() == "post":
                method = "POST"
                target = action
                data = f"{urllib.parse.quote(fields[0]['name'])}=FUZZ"
            else:
                joiner = "&" if "?" in action else "?"
                target = (f"{action}{joiner}"
                          f"{urllib.parse.quote(fields[0]['name'])}=FUZZ")
    return (f"/projects/{urllib.parse.quote(name)}/fuzzer"
            f"?target={urllib.parse.quote(target, safe='')}"
            f"&method={method}&data={urllib.parse.quote(data, safe='')}")


def _findings_csv_response(project, rows, filename: str):
    """Redacted, formula-safe findings CSV shared by every CSV download."""
    import csv
    import io

    from fastapi.responses import PlainTextResponse

    from app import evidence_class as _ec
    from app import report as _report

    buf = io.StringIO()
    writer = csv.writer(buf)
    try:
        states = db.latest_lifecycle_states(project.db_path)
    except (OSError, ValueError, sqlite3.Error):
        states = {}
    writer.writerow(["finding_id", "hostname", "category", "kind",
                     "value", "endpoint", "scan_id", "created_at",
                     "evidence_class"])
    for row in rows:
        values = [row.get("id"), row.get("hostname"), row.get("category"),
                  row.get("kind"), row.get("value"),
                  row.get("endpoint_path"), row.get("scan_id"),
                  row.get("created_at"),
                  _ec.classify(row, states.get(row.get("id"), "open"))]
        safe = []
        for value in values:
            text = _report._redact_cell(value)
            safe.append("'" + text if text[:1] in ("=", "+", "-", "@",
                                                   "\t", "\r") else text)
        writer.writerow(safe)
    return PlainTextResponse(
        buf.getvalue(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition":
                 f'attachment; filename="{filename}"'})


def _redact_render_value(value):
    """A-10: the ONE output boundary — raw URLs stay in the DB as the audit
    surface; every Jinja-rendered string is masked at render time. CSV/JSON
    exports call sessions.redact_text through report._redact_cell and the
    live API helpers below.

    Markup values (rendered macros / safe HTML) carry ``__html__``; turning
    them into plain strings re-enabled autoescaping and escaped the whole
    endpoint tree. They are already template output, so leave them intact.
    """
    if isinstance(value, str) and not hasattr(value, "__html__"):
        return sessions.redact_text(value)
    return value


def _redacted_rows(rows, fields=("value", "raw_json", "url")):
    """Redact listed string columns of dict rows for JSON output surfaces."""
    out = []
    for row in rows or []:
        row = dict(row)
        for key in fields:
            if isinstance(row.get(key), str):
                row[key] = sessions.redact_text(row[key])
        out.append(row)
    return out


_COOKIE_FIELDS = frozenset({"cookie", "cookie_a", "cookie_b", "old_cookie", "new_cookie"})

# (project, match_id) -> (expires_at, {"cookie_a": ..., "cookie_b": ...})
# A-27/A-10: matrix previews carry cookies server-side only, so the hidden
# form fields never contain a value and the render boundary stays uniform.
_MATRIX_PREVIEWS: dict[tuple[str, int], tuple[float, dict]] = {}
_MATRIX_PREVIEW_TTL = 900.0


def _stash_matrix_cookies(project_name: str, match_id: int, inputs: dict) -> None:
    now = time.time()
    with _SCAN_LOCK:
        for key in [k for k, (expires, _) in _MATRIX_PREVIEWS.items()
                    if expires < now]:
            _MATRIX_PREVIEWS.pop(key, None)
        if len(_MATRIX_PREVIEWS) > 128:
            _MATRIX_PREVIEWS.clear()
        _MATRIX_PREVIEWS[(project_name, match_id)] = (
            now + _MATRIX_PREVIEW_TTL,
            {k: inputs.get(k, "") for k in ("cookie_a", "cookie_b")})


def _restore_matrix_cookies(project_name: str, match_id: int, inputs: dict) -> dict:
    with _SCAN_LOCK:
        entry = _MATRIX_PREVIEWS.get((project_name, match_id))
    if entry is None or entry[0] < time.time():
        return inputs
    for key, value in entry[1].items():
        if not inputs.get(key):
            inputs[key] = value
    return inputs


def _session_cookie_options(project, host: str) -> list[dict]:
    """A-27: sessions whose host binding matches, redacted (no cookie values).

    The approve form offers these names as a prefill choice; the POST handler
    resolves the selected name through sessions.jar_for server-side, so a
    cookie value is never rendered into the page.
    """
    try:
        host = sessions.normalize_host(host)
    except sessions.SessionError:
        return []
    out = []
    for item in sessions.list_sessions(project):
        try:
            if sessions.canonical_host(item["host"]) == sessions.canonical_host(host):
                out.append(item)
        except sessions.SessionError:
            continue
    return out


def _finding_scheme(match) -> str:
    import json
    raw = {}
    try:
        raw = json.loads(match.get("raw_json") or "{}")
    except (ValueError, TypeError):
        raw = {}
    scheme = urllib.parse.urlsplit(str(raw.get("url") or "")).scheme.lower()
    # Unknown transport is treated as cleartext so https_only sessions are
    # never downgraded silently.
    return scheme if scheme in ("http", "https") else "http"


RECONCILE_STALE_SECONDS = 120.0   # >= 6 missed heartbeats (scan.HEARTBEAT_INTERVAL)


def _pid_alive(pid) -> bool:
    """Is `pid` a live process on THIS machine right now?

    Windows has no signal 0 (os.kill(pid, 0) would terminate the process), so
    the query goes through OpenProcess; POSIX uses the standard probe, where
    EPERM means "alive under another user".
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _seconds_since(stamp) -> float | None:
    """Age of an ISO timestamp; None when it is missing or unparseable."""
    if not stamp:
        return None
    from datetime import datetime, timezone

    try:
        then = datetime.fromisoformat(str(stamp))
    except ValueError:
        return None
    if then.tzinfo is None:
        then = then.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - then).total_seconds()


def reconcile_interrupted_scans(stale_after: float = RECONCILE_STALE_SECONDS) -> int:
    """Close scan rows whose owning process can no longer be running.

    Two processes share PROJECTS_DIR, so "a `running` row" alone proves
    nothing — a scan live in another process looks identical to a dead one.
    A fresh heartbeat is never touched, and a row that ticked a second ago is
    left for the next pass. A stale heartbeat is closed even when the owner
    pid is alive: the scan thread ticks its own heartbeat, so a live process
    with a dead thread is not a live scan (measured 2026-11-01). Only a
    pre-ownership row with no heartbeat at all still trusts the pid.

    Rows left `running` still block restarts (`restart.active_jobs` reads rows,
    not threads) — measured 2026-10-26: six stale `drafts-diag*` rows refused
    the restart needed to load new code.
    """
    closed = 0
    if not PROJECTS_DIR.is_dir():
        return closed
    for db_path in sorted(PROJECTS_DIR.glob("*/project.db")):
        try:
            for row in db.list_scans(db_path, limit=50):
                if row.get("status") != "running":
                    continue
                live = db.scan_liveness(db_path, row["id"]) or {}
                owner = live.get("owner_pid")
                heartbeat = live.get("heartbeat_at")
                age = _seconds_since(heartbeat or live.get("started_at"))
                if age is not None and age < stale_after:
                    continue                      # too soon to declare it dead
                # A live pid is NOT proof the scan is alive: measured 2026-11-01,
                # a scan thread died inside a running server and the row stayed
                # `running` for 80s+ while that pid answered every request. The
                # heartbeat is ticked by the scan thread itself, so a stale one
                # means the thread is gone even when the process is not. Only a
                # row with no heartbeat at all (pre-ownership) still trusts the pid.
                if heartbeat is None and owner is not None and _pid_alive(owner):
                    continue                      # cannot tell: no heartbeat to read
                db.finish_scan(db_path, row["id"], "failed")
                closed += 1
                # The old wording said "owner pid is gone" even when the pid
                # was alive and only the thread had died, which sent whoever
                # read the log looking for a dead process that was still
                # serving requests (measured 2026-11-01).
                age_text = "unknown" if age is None else f"{int(age)}s"
                if heartbeat is not None and owner is not None and _pid_alive(owner):
                    why = (f"owner pid {owner} is alive but the scan thread "
                           f"stopped heartbeating {age_text} ago")
                elif heartbeat is not None:
                    why = f"owner pid {owner} is gone; last heartbeat {age_text} old"
                else:
                    why = f"no heartbeat was ever recorded (owner pid {owner})"
                log.warning("scan %s#%s: %s — marked failed (interrupted)",
                            db_path.parent.name, row["id"], why)
                try:
                    db.write_failure_marker(db_path, row["id"], why)
                except OSError as exc:
                    log.error("could not write failure marker for %s#%s: %s",
                              db_path.parent.name, row["id"], exc)
        except (OSError, ValueError, sqlite3.Error) as exc:
            log.warning("could not reconcile %s: %s", db_path.parent.name, exc)
    return closed


RECONCILE_INTERVAL = 60.0    # how often a running server closes interrupted scans


def _reconcile_loop(stop: threading.Event, interval: float = RECONCILE_INTERVAL) -> None:
    """Close interrupted scans repeatedly while the server keeps running.

    Startup reconciliation alone was not enough: measured 2026-11-01, a scan
    whose owner process died stayed `running` for 2218s and kept blocking
    restarts (`restart.active_jobs` reads rows) until the server itself was
    restarted — the one thing an operator cannot do when a stuck scan is the
    reason they want a restart.
    """
    while not stop.wait(interval):
        try:
            closed = reconcile_interrupted_scans()
            if closed:
                log.warning("reconcile: closed %d interrupted scan(s)", closed)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            log.warning("reconcile pass failed: %s", exc)


_RECONCILE_STARTED = False
_RECONCILE_LOCK = threading.Lock()


def ensure_reconcile_loop(interval: float = RECONCILE_INTERVAL) -> bool:
    """Start the reconcile daemon once per process. True when started."""
    global _RECONCILE_STARTED
    with _RECONCILE_LOCK:
        if _RECONCILE_STARTED:
            return False
        stop = threading.Event()
        threading.Thread(target=_reconcile_loop, args=(stop, interval),
                         name="udjat-reconcile", daemon=True).start()
        _RECONCILE_STARTED = True
        log.info("reconcile loop started (interval %ss)", interval)
        return True


def create_app() -> FastAPI:
    from app import logs as log_capture
    from app import scheduler

    # Capture application/terminal diagnostics before the rest of the app is
    # built. The dashboard log page is the only consumer; normal terminal
    # output is unchanged.
    log_capture.install()

    import os
    import os

    # Two agents (or any second process) share PROJECTS_DIR, so the
    # "single-process tool" assumption in reconcile_interrupted_scans() is
    # false: a scan genuinely live in ANOTHER process looks identical to a dead
    # row, and reconciling would mark it failed mid-run. Measured 2026-10-27: a
    # test run that merely built the app marked a concurrent scan failed while
    # it was still writing findings. The guard lives HERE, at the automatic
    # call site, not inside the function — an explicit call (the startup test,
    # an operator command) must keep its documented behaviour.
    if os.environ.get("UDJAT_DISABLE_RECONCILE") != "1":
        reconcile_interrupted_scans()
        ensure_reconcile_loop()
    if os.environ.get("UDJAT_DISABLE_SCHEDULER") != "1":
        scheduler.ensure_started()
    app = FastAPI(title="Udjat")
    from app.security import AccessGuard
    from fastapi.middleware.gzip import GZipMiddleware

    app.add_middleware(AccessGuard)
    # The explorer/graph payloads are large JSON/HTML; gzip cuts their
    # transfer size by ~90% for browsers that send Accept-Encoding: gzip.
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    templates.env.finalize = _redact_render_value
    logo_dir = ROOT / "Logo"
    if logo_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(logo_dir)), name="static")
    vendor_dir = ROOT / "app" / "static"
    if vendor_dir.is_dir():
        app.mount("/vendor", StaticFiles(directory=str(vendor_dir)), name="vendor")

    @app.get("/", include_in_schema=False)
    def index():
        return RedirectResponse("/projects", status_code=302)

    # ---- Header profiles (one library, selected per project) ----

    @app.get("/headers", response_class=HTMLResponse)
    def header_profiles_page(request: Request, error: str = ""):
        from app import headers as header_store
        from app.collectors import _shell
        return templates.TemplateResponse(request, "headers.html", {
            "request": request, "profiles": header_store.list_profiles(),
            "presets": header_store.PRESETS, "error": error,
            "header_tools": sorted(_shell.HEADER_FLAGS),
        })

    @app.post("/headers")
    def header_profile_save(name: str = Form(""), header_name: str = Form(""),
                            header_value: str = Form(""),
                            profile_id: str = Form(""),
                            required: str = Form("")):
        from app import headers as header_store
        try:
            header_store.create(name, {header_name: header_value},
                                profile_id=profile_id.strip() or None,
                                required=required.strip().lower() in
                                ("on", "1", "true", "yes"))
        except ValueError as exc:
            return RedirectResponse(
                "/headers?error=" + urllib.parse.quote(str(exc)), status_code=303)
        return RedirectResponse("/headers", status_code=303)

    @app.post("/headers/{profile_id}/delete")
    def header_profile_delete(profile_id: str):
        from app import headers as header_store
        header_store.delete(profile_id)
        return RedirectResponse("/headers", status_code=303)

    # ---- Projects ----

    @app.get("/projects", response_class=HTMLResponse)
    def projects(request: Request, page: int = 1):
        pages = project_page_count()
        page = max(1, min(page, pages))
        return templates.TemplateResponse(
            request, "projects.html",
            {"request": request, "projects": project_summaries(page),
             "page": page, "pages": pages})

    @app.post("/projects")
    def create_project(name: str = Form(""), target: str = Form(""),
                       targets: str = Form(""), header_profile: str = Form("")):
        from app.scan import set_project_targets

        raw = targets.strip() or target.strip()
        values = [part.strip() for line in raw.splitlines()
                  for part in line.split(",") if part.strip()]
        if not values:
            raise HTTPException(400, "target is required")
        try:
            project = ensure_project(values[0], name.strip() or None)
            set_project_targets(project, values)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        from app import headers as header_store
        try:
            header_store.set_project_profile(project, header_profile)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return RedirectResponse(f"/projects/{project.name}", status_code=302)

    @app.post("/projects/{name}/targets")
    def add_project_targets(name: str, targets: str = Form("")):
        from app.scan import project_targets, set_project_targets

        project = get_project_or_404(name)
        values = [part.strip() for line in targets.splitlines()
                  for part in line.split(",") if part.strip()]
        if not values:
            raise HTTPException(400, "add at least one target")
        try:
            set_project_targets(project, project_targets(project) + values)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return RedirectResponse(f"/projects/{name}", status_code=303)

    @app.get("/projects/{name}", response_class=HTMLResponse)
    def project_detail(request: Request, name: str):
        from app import scheduler

        from app.scan import project_targets

        project = get_project_or_404(name)
        # Every scan stays reachable; the overview used to cap at 10, which
        # made older runs look deleted.
        scans = db.list_scans(project.db_path, 1000)
        latest_coverage = []
        if scans:
            try:
                latest_coverage = [row for row in db.scan_coverage(
                    project.db_path, scans[0]["id"]) if row["status"] != "done"]
            except (OSError, ValueError):
                latest_coverage = []
        recent = db.query_findings(project.db_path, limit=20)
        counts = {t: db.count_table(project.db_path, t)
                  for t in ("hosts", "endpoints", "tech_stack", "findings")}
        counts["endpoints"] = db.count_unique_endpoints(project.db_path)
        suggested = len(db.list_matches(project.db_path, "suggested"))
        scope_lines = scope.load_scope_lines(project.project_dir)
        targets = project_targets(project)
        breakdown = db.target_breakdown(project.db_path)
        from app import headers as header_store
        header_id = header_store.project_profile_id(project)
        return templates.TemplateResponse(request, "project_detail.html", {
            "request": request, "project_name": name,
            "target": project.root_target, "scans": scans, "recent": recent,
            "latest_coverage": latest_coverage, "latest_scan_id": scans[0]["id"] if scans else None,
            "counts": counts, "suggested": suggested, "scope_lines": scope_lines,
            "targets": targets, "breakdown": breakdown,
            "schedule": scheduler.get_schedule(project.db_path),
            "header_profile": header_store.get(header_id) if header_id else None,
            "header_problem": header_store.project_problem(project),
        })

    @app.get("/projects/{name}/scope/import", response_class=HTMLResponse)
    def scope_import_form(request: Request, name: str):
        project = get_project_or_404(name)
        return templates.TemplateResponse(request, "scope_import.html", {
            "request":request,"project_name":name,"source":"\n".join(scope.load_scope_lines(project.project_dir)),
            "format":"rules","mapping":"{}","resolutions":"{}","plan":None,"error":""})

    @app.post("/projects/{name}/scope/import", response_class=HTMLResponse)
    async def scope_import_submit(request: Request, name: str):
        import json
        from app import scope_import
        from app.runtime import project_lock
        project = get_project_or_404(name)
        form = await request.form()
        source = str(form.get("source",""))
        format_name = str(form.get("format","rules"))
        mapping_text = str(form.get("mapping","{}"))
        resolution_text = str(form.get("resolutions","{}"))
        plan, error, status = None, "", 200
        try:
            mapping, resolutions = json.loads(mapping_text), json.loads(resolution_text)
            if not isinstance(mapping,dict) or not isinstance(resolutions,dict):
                raise ValueError("mapping and resolutions must be JSON objects")
            plan = scope_import.preview(source,format_name,mapping,resolutions,
                                        scope.load_scope_lines(project.project_dir))
            if form.get("action") == "apply":
                if str(form.get("digest","")) != plan["digest"]:
                    raise ValueError("preview changed or missing; preview again before applying")
                with project_lock(project.project_dir):
                    scope_import.apply(project.project_dir,plan,form.get("confirm")=="on")
                return RedirectResponse(f"/projects/{name}",status_code=303)
        except (ValueError, TypeError, KeyError) as exc:
            error, status = str(exc), 400
        return templates.TemplateResponse(request, "scope_import.html", {
            "request":request,"project_name":name,"source":source,"format":format_name,
            "mapping":mapping_text,"resolutions":resolution_text,"plan":plan,"error":error},
            status_code=status)

    @app.post("/projects/{name}/schedule")
    def set_project_schedule(name: str, schedule: str = Form("")):
        from app import scheduler

        project = get_project_or_404(name)
        try:
            scheduler.set_schedule(project.db_path, schedule)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return RedirectResponse(f"/projects/{name}", status_code=302)

    # ---- Start: one entry point for every scan (Phase 9 polish) ----

    @app.get("/start", response_class=HTMLResponse)
    def start_form(request: Request):
        from app import headers as header_store
        return templates.TemplateResponse(request, "start.html", {
            "request": request, "project_name": "", "error": "",
            "target": "", "name": "",
            "header_profiles": header_store.list_profiles(), "header_profile": "",
        })

    @app.post("/start")
    def start_parse(request: Request, target: str = Form(""), name: str = Form(""),
                    header_profile: str = Form("")):
        from app.scan import parse_target_input, sanitize_name
        from app import headers as header_store

        try:
            parse_target_input(target)
        except ValueError as exc:
            return templates.TemplateResponse(request, "start.html", {
                "request": request, "project_name": "", "error": str(exc),
                "target": target, "name": name,
                "header_profiles": header_store.list_profiles(),
                "header_profile": header_profile,
            })
        project_name = name.strip() or sanitize_name(target)
        if not project_name:
            return templates.TemplateResponse(request, "start.html", {
                "request": request, "project_name": "", "error": "no usable name",
                "target": target, "name": name,
                "header_profiles": header_store.list_profiles(),
                "header_profile": header_profile,
            })
        query = "input=" + urllib.parse.quote(target.strip())
        if header_profile.strip():
            query += "&header_profile=" + urllib.parse.quote(header_profile.strip())
        return RedirectResponse(
            f"/projects/{project_name}/scan?{query}", status_code=302)

    # ---- New scan (exact scope flow from AGENTS.md) ----

    @app.get("/projects/{name}/scan", response_class=HTMLResponse)
    def new_scan_form(request: Request, name: str, target: str = "", input: str = "",
                      header_profile: str = ""):
        from app.scan import parse_target_input
        from app import headers as header_store

        known = name if _known_project_name(name) else ""
        pre_target = target
        scope_lines: list[str] = []
        targets: list[str] = []
        parsed: dict | None = None
        if known:
            from app.scan import project_targets
            project = get_project_or_404(name)
            pre_target = project.root_target
            scope_lines = scope.load_scope_lines(project.project_dir)
            targets = project_targets(project)
            if not header_profile:
                header_profile = header_store.project_profile_id(project)
        if input.strip():
            try:
                parsed = parse_target_input(input)
                pre_target = parsed["host"]
            except ValueError as exc:
                raise HTTPException(400, str(exc))
        elif pre_target.strip():
            try:
                parsed = parse_target_input(pre_target)
            except ValueError:
                parsed = None
        show_subdomains = bool(parsed and parsed["kind"] in ("domain", "url")
                               and parsed["likely_subdomain"] is not False
                               and len(parsed["host"].split(".")) >= 2)
        presets: list = db.list_presets(project.db_path) if known else []
        saved_sessions = sessions.list_sessions(project) if known else []
        nuclei_flags = {"nuclei_dast": False, "nuclei_headless": False}
        if known:
            try:
                nuclei_flags = {
                    "nuclei_dast": (db.get_meta(project.db_path, "nuclei_dast") or "0") == "1",
                    "nuclei_headless": (db.get_meta(project.db_path, "nuclei_headless") or "0") == "1",
                }
            except (OSError, ValueError):
                pass
        from app import auto_checks as _auto_checks_mod
        from app import target_budget
        budget_cfg = target_budget.get(project) if known else dict(target_budget.DEFAULTS)
        auto_ids = _auto_checks_mod.configured(project) if known else []
        return templates.TemplateResponse(request, "new_scan.html", {
            "request": request, "project_name": name, "known": bool(known),
            "pre_target": pre_target, "scope_lines": scope_lines,
            "targets": targets,
            "collectors": sorted(COLLECTORS), "defaults": DEFAULT_ORDER,
            "parsed": parsed, "show_subdomains": show_subdomains,
            "presets": presets, "sessions": saved_sessions,
            "header_profiles": header_store.list_profiles(),
            "header_profile": header_profile,
            "nuclei_dast": nuclei_flags["nuclei_dast"],
            "nuclei_headless": nuclei_flags["nuclei_headless"],
            "budget": budget_cfg,
            "auto_checks": ", ".join(auto_ids),
        })

    @app.post("/projects/{name}/scan")
    async def start_scan_with_fuzz(request: Request, name: str):
        from app.fuzzer import runner as _frunner

        form = await request.form()
        target = str(form.get("target", "") or "")
        scope_mode = str(form.get("scope_mode", "auto") or "auto")
        scope_text = str(form.get("scope_text", "") or "")
        include_subdomains = str(form.get("include_subdomains", "off") or "off")
        collectors = [str(v) for v in form.getlist("collectors")]
        approved_by = str(form.get("approved_by", "") or "").strip() or "operator"
        fuzz_mode = str(form.get("fuzz_mode", "off") or "off").strip().lower()
        fuzz_rate_raw = str(form.get("fuzz_rate", "") or "").strip()
        fuzz_presets = [str(v) for v in form.getlist("fuzz_presets")]
        perf_profile = str(form.get("perf_profile", "balanced") or "balanced").strip()
        session_name = str(form.get("session_name", "") or "").strip()
        budget_rate_raw = str(form.get("budget_rate", "") or "").strip()
        budget_burst_raw = str(form.get("budget_burst", "") or "").strip()
        budget_inflight_raw = str(form.get("budget_inflight", "") or "").strip()
        budget_reset = str(form.get("budget_reset", "") or "").lower() == "on"
        auto_checks_raw = str(form.get("auto_checks", "") or "")
        header_profile = str(form.get("header_profile", "") or "").strip()
        from app.scan import PERF_PROFILES as _PROFILES

        if perf_profile not in _PROFILES:
            raise HTTPException(400, "perf profile must be low, balanced, or max")
        if _known_project_name(name):
            project = get_project_or_404(name)
        else:
            if not target.strip():
                raise HTTPException(400, "target is required for a new project")
            try:
                project = await asyncio.to_thread(ensure_project, target, name)
            except ValueError as exc:
                raise HTTPException(400, str(exc))
        from app.scan import project_targets
        targets = project_targets(project)
        from app import auto_checks as _auto_checks
        from app import headers as header_store
        from app import target_budget
        if "header_profile" in form:
            try:
                await asyncio.to_thread(
                    header_store.set_project_profile, project, header_profile)
            except ValueError as exc:
                raise HTTPException(400, str(exc))
        try:
            current_budget = await asyncio.to_thread(target_budget.get, project)
            await asyncio.to_thread(
                target_budget.save,
                project,
                float(budget_rate_raw or current_budget["rate"]),
                int(budget_burst_raw or current_budget["burst"]),
                int(budget_inflight_raw or current_budget["inflight"]))
            await asyncio.to_thread(_auto_checks.save, project, auto_checks_raw)
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, str(exc))
        subdomains_on = include_subdomains.strip().lower() == "on"
        if session_name:
            # Existence is checked here; host-binding is enforced per request
            # by sessions.jar_for at crawl time (never for a foreign host).
            try:
                await asyncio.to_thread(sessions.get_session, project, session_name)
            except sessions.SessionError as exc:
                raise HTTPException(400, str(exc))
        if scope_mode == "auto":
            # Every target gets its own auto rule; explicit deny rules survive.
            from app.scan import auto_scope_lines_many
            try:
                existing = scope.load_scope_lines(project.project_dir)
            except (OSError, ValueError) as exc:
                raise HTTPException(400, f"existing scope is unreadable: {exc}")
            lines = auto_scope_lines_many(targets, subdomains_on, existing)
        else:
            lines = [l.strip() for l in scope_text.splitlines()
                     if l.strip() and not l.strip().startswith("#")]
            if not lines:
                raise HTTPException(400, "custom scope is empty — pick Auto or list targets")
        try:
            lines = scope.validate_lines(lines)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        from app.scan import parse_target_input
        for scan_target in targets:
            parsed_target = parse_target_input(scan_target)
            probe = parsed_target.get("scope_url") or f"https://{parsed_target['host']}/"
            if not probe.endswith("/"):
                probe += "/"
            if not scope.is_in_scope(probe, lines):
                raise HTTPException(
                    400, f"target {scan_target} is outside the chosen scope")
        wanted = [c for c in collectors if c in COLLECTORS] or list(DEFAULT_ORDER)
        if not subdomains_on:
            wanted = [c for c in wanted if c not in ("subdomain_enum", "dns_enum")]
            if not wanted:
                raise HTTPException(400, "nothing left to run — single-host mode "
                                         "skips subdomain discovery")
        fuzz: dict | None = None
        if fuzz_mode in ("full", "custom"):
            try:
                fuzz_rate = int(fuzz_rate_raw) if fuzz_rate_raw else _frunner.DEFAULT_RATE
            except ValueError:
                raise HTTPException(400, "fuzz rate must be a number")
            if fuzz_mode == "custom" and not fuzz_presets:
                raise HTTPException(400, "custom fuzz needs at least one saved mode")
            fuzz = {"mode": fuzz_mode, "presets": fuzz_presets,
                    "rate": fuzz_rate, "approved_by": approved_by}
            fuzz["rate"] = target_budget.cap_rate(project, fuzz["rate"])
        options = {"scope_lines": lines, "include_subdomains": subdomains_on,
                   "session": session_name or None,
                   "nuclei_dast": "1" if "nuclei_dast" in form else "0",
                   "nuclei_headless": "1" if "nuclei_headless" in form else "0",
                   "budget_reset": budget_reset}
        jobs: list[tuple[str, int]] = []
        for scan_target in targets:
            target_scan_id = await asyncio.to_thread(
                db.create_scan, project.db_path, scan_target)
            jobs.append((scan_target, target_scan_id))
        thread = threading.Thread(
            target=_run_multi_scan_bg,
            args=(project.name, jobs, wanted, fuzz, _PROFILES[perf_profile], options),
            daemon=True)
        thread.start()
        if len(jobs) == 1:
            return RedirectResponse(
                f"/projects/{project.name}/scans/{jobs[0][1]}/live",
                status_code=302)
        return RedirectResponse(f"/projects/{project.name}", status_code=302)

    @app.post("/projects/{name}/preview", response_class=HTMLResponse)
    async def scan_preview(request: Request, name: str):
        """Dry-run panel: scope, tier plan, binaries, ETA. Writes nothing."""
        from app.scan import PERF_PROFILES as _PP2
        from app.scan import dry_run as _dry_run

        form = await request.form()
        target = str(form.get("target", "") or "")
        scope_mode = str(form.get("scope_mode", "auto") or "auto")
        scope_text = str(form.get("scope_text", "") or "")
        collectors = [str(v) for v in form.getlist("collectors")]
        perf_profile = str(form.get("perf_profile", "balanced") or "balanced").strip()
        if perf_profile not in _PP2:
            raise HTTPException(400, "perf profile must be low, balanced, or max")
        wanted = [c for c in collectors if c in COLLECTORS] or list(DEFAULT_ORDER)
        project = None
        if _known_project_name(name):
            project = get_project_or_404(name)
        if not target.strip() and project is None:
            raise HTTPException(400, "target is required to preview a new project")
        try:
            from app.scan import parse_target_input, plan_tiers
            subdomains_on = form.get("include_subdomains") == "on"
            preview = _dry_run(target, project, wanted, profile=perf_profile)
            root = project.root_target if project else parse_target_input(target)["value"]
            if scope_mode == "auto":
                base = ""
                if project is not None:
                    from app.scan import project_base_url
                    base = project_base_url(project)
                lines = [base] if base else (
                    [root] if subdomains_on else ["=" + root])
            else:
                lines = [v.strip() for v in scope_text.splitlines()
                         if v.strip() and not v.lstrip().startswith("#")]
            if not lines:
                raise ValueError("scope is empty")
            preview["scope_preview"] = scope.validate_lines(lines)
            preview["scope_note"] = "exact submitted scan scope"
            preview["tiers"] = plan_tiers(wanted, subdomains_on)
            flat = {c for tier in preview["tiers"] for c in tier}
            preview["binaries"] = [b for b in preview["binaries"] if b["collector"] in flat]
            preview["tier_etas"] = [max(preview["per_collector"][c] for c in tier) for tier in preview["tiers"]]
            preview["eta_total"] = sum(preview["tier_etas"])
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return templates.TemplateResponse(request, "preview.html", {
            "request": request, "project_name": name if project else "",
            "preview_name": name, "preview": preview, "target": target,
        })

    # ---- Live scan view ----

    # ---- Scan history: every run stays reachable and downloadable ----

    def _scan_or_404(project, scan_id: int) -> dict:
        scan = db.get_scan(project.db_path, int(scan_id))
        if scan is None:
            raise HTTPException(404, _unknown_scan_detail(project, int(scan_id)))
        return scan

    @app.get("/projects/{name}/scans/{scan_id}", response_class=HTMLResponse)
    def scan_detail_page(request: Request, name: str, scan_id: int):
        project = get_project_or_404(name)
        scan = _scan_or_404(project, scan_id)
        try:
            coverage = db.scan_coverage(project.db_path, scan_id)
        except (OSError, ValueError):
            coverage = []
        findings = db.query_findings(project.db_path, scan_id=scan_id,
                                     limit=5000)
        by_kind: dict[str, int] = {}
        by_category: dict[str, int] = {}
        for row in findings:
            kind = str(row.get("kind") or "")
            category = str(row.get("category") or "")
            by_kind[kind] = by_kind.get(kind, 0) + 1
            by_category[category] = by_category.get(category, 0) + 1
        endpoints = db.list_endpoints_for_scan(project.db_path, scan_id)
        return templates.TemplateResponse(request, "scan_detail.html", {
            "request": request, "project_name": name, "scan": scan,
            "coverage": coverage, "findings": findings[:150],
            "finding_total": len(findings),
            "by_kind": sorted(by_kind.items(),
                              key=lambda item: (-item[1], item[0])),
            "by_category": sorted(by_category.items(),
                                  key=lambda item: (-item[1], item[0])),
            "endpoints": endpoints[:200],
            "endpoint_total": len(endpoints),
        }, headers={"Cache-Control": "no-store"})

    @app.get("/projects/{name}/scans/{scan_id}/export.json")
    def scan_export_download(name: str, scan_id: int):
        """The same Target Model JSON, pinned to one historical scan."""
        from app import target_export

        project = get_project_or_404(name)
        _scan_or_404(project, scan_id)
        payload = target_export.build(project, scan_id)
        filename = target_export.filename(project)
        stem = filename[:-5] if filename.endswith(".json") else filename
        return JSONResponse(payload, headers={
            "Cache-Control": "no-store",
            "Content-Disposition":
                f'attachment; filename="{stem}-scan-{int(scan_id)}.json"'})

    @app.get("/projects/{name}/scans/{scan_id}/findings.csv")
    def scan_findings_csv(name: str, scan_id: int):
        project = get_project_or_404(name)
        _scan_or_404(project, scan_id)
        rows = db.query_findings(project.db_path, scan_id=scan_id,
                                 limit=50000)
        return _findings_csv_response(
            project, rows, f"{name}-scan-{int(scan_id)}-findings.csv")

    @app.get("/projects/{name}/scans/{scan_id}/live", response_class=HTMLResponse)
    def live_view(request: Request, name: str, scan_id: int):
        project = get_project_or_404(name)
        snap = _scan_snapshot(project, scan_id)
        if snap["scan"] is None:
            raise HTTPException(404, _unknown_scan_detail(project, scan_id))
        return templates.TemplateResponse(request, "live.html", {
            "request": request, "project_name": name, "scan_id": scan_id,
            "snap": snap, "ws_url": f"/ws/projects/{name}/scans/{scan_id}",
        })

    @app.post("/projects/{name}/scans/{scan_id}/stop")
    def stop_scan(name: str, scan_id: int):
        """Stop a live scan owned by this server, without killing a thread.

        A collector already in flight is allowed to finish its current HTTP
        request; the scan loop then skips every remaining collector and marks
        the scan `cancelled`. That is deliberate: killing a worker mid-write
        can leave a half-persisted finding or a poisoned budget store.
        """
        project = get_project_or_404(name)
        scan = db.get_scan(project.db_path, scan_id)
        if scan is None:
            raise HTTPException(404, _unknown_scan_detail(project, scan_id))
        if scan["status"] != "running":
            return RedirectResponse(
                f"/projects/{name}/scans/{scan_id}/live", status_code=302)
        from app import scan as scan_module
        if not scan_module.request_scan_stop(scan_id):
            raise HTTPException(409, (
                "this scan is not owned by this server process; restart the "
                "server or resume the scan before trying to stop it"))
        with _SCAN_LOCK:
            st = _SCAN_STATE.get((name, scan_id))
            if st is not None:
                st["stopping"] = True
                st["events"].append({"collector": "operator", "state": "stopping",
                                     "at": time.time()})
        return RedirectResponse(
            f"/projects/{name}/scans/{scan_id}/live", status_code=302)

    @app.get("/api/projects/{name}/scans/{scan_id}/status")
    def scan_status(name: str, scan_id: int):
        project = get_project_or_404(name)
        snap = _scan_snapshot(project, scan_id)
        if snap["scan"] is None:
            raise HTTPException(404, _unknown_scan_detail(project, scan_id))
        return snap

    @app.post("/api/projects/{name}/captures/refresh")
    async def captures_refresh(request: Request, name: str):
        """Observe matching endpoints now (anon + bound session). GET only."""
        from app import endpoint_capture
        project = get_project_or_404(name)
        form = await request.form()
        match = str(form.get("match", "") or "").strip()
        if not match:
            raise HTTPException(400, "match is required (a path substring)")
        session_name = str(form.get("session_name", "") or "").strip()
        if session_name:
            try:
                await asyncio.to_thread(sessions.get_session, project, session_name)
            except sessions.SessionError as exc:
                raise HTTPException(400, str(exc))
        try:
            limit = max(1, min(50, int(str(form.get("limit", "25")))))
        except ValueError:
            limit = 25
        scans = await asyncio.to_thread(db.list_scans, project.db_path, 1)
        scan_id = scans[0]["id"] if scans else None
        try:
            stats = await asyncio.to_thread(
                endpoint_capture.refresh, project, session_name, match,
                limit, scan_id)
        except Exception as exc:  # surface the cause, never a bare 500
            raise HTTPException(
                500, f"refresh failed: {type(exc).__name__}: {exc}") from exc
        return {"scan_id": scan_id, **stats}

    @app.post("/api/projects/{name}/settings")
    async def project_settings_api(request: Request, name: str):
        """Set the operator-owned lists: POST allow-list and extra seeds."""
        from app import project_settings
        project = get_project_or_404(name)
        form = await request.form()
        updated = {}
        for key in ("post_allow", "seed_paths"):
            if key in form:
                raw = str(form.get(key, "") or "")
                items = [item.strip() for item in re.split(r"[,\n]", raw)
                         if item.strip()]
                await asyncio.to_thread(project_settings.set, project, key, items)
                updated[key] = items
        if "base_url" in form:
            # The operator may declare the origin for a project created
            # before the port was kept, or when discovery found the wrong one.
            from urllib.parse import urlsplit
            raw = str(form.get("base_url", "") or "").strip()
            parts = urlsplit(raw)
            if (not raw or parts.scheme not in ("http", "https")
                    or not parts.hostname or parts.username is not None):
                raise HTTPException(
                    400, "base_url must be a concrete http(s)://host[:port]")
            origin = (f"{parts.scheme}://{parts.hostname}"
                      + (f":{parts.port}" if parts.port else ""))
            await asyncio.to_thread(db.set_meta, project.db_path, "base_url", origin)
            updated["base_url"] = origin
        return {"updated": updated,
                "settings": await asyncio.to_thread(project_settings.load, project)}

    @app.get("/api/projects/{name}/captures")
    def captures_api(name: str, path: str = "", limit: int = 50):
        """Capture status per endpoint: did the session reach this route?"""
        project = get_project_or_404(name)
        return {"rows": db.capture_rows(project.db_path, path, limit)}

    @app.get("/api/projects/{name}/scans/{scan_id}/config")
    def scan_config_api(name: str, scan_id: int):
        """The options a scan actually ran with, and its capture binding.

        Read-only. The operator needs to see WHICH session a scan used and
        whether the capture worker loaded it; a scan that silently lost its
        session otherwise looks identical to an anonymous one.
        """
        project = get_project_or_404(name)
        raw = db.get_meta(project.db_path, f"scan_config:{scan_id}")
        capture = db.get_meta(project.db_path, f"capture_session:{scan_id}")
        try:
            payload = json.loads(raw) if raw else {}
        except ValueError:
            payload = {"error": "stored scan config is not JSON"}
        return {"scan_id": scan_id, "config": payload,
                "capture_session": capture,
                "base_url": db.get_meta(project.db_path, "base_url")}

    @app.get("/api/projects/{name}/scans/{scan_id}/findings")
    def scan_findings(name: str, scan_id: int):
        """This scan's findings + endpoints, for the live-view tabs below."""
        project = get_project_or_404(name)
        if db.get_scan(project.db_path, scan_id) is None:
            raise HTTPException(404, _unknown_scan_detail(project, scan_id))
        return {"findings": _redacted_rows(
                    db.get_scan_findings(project.db_path, scan_id)[:2000]),
                "endpoints": _redacted_rows(
                    db.list_endpoints_for_scan(project.db_path, scan_id),
                    fields=("url", "path", "query"))}

    @app.websocket("/ws/projects/{name}/scans/{scan_id}")
    async def scan_ws(websocket: WebSocket, name: str, scan_id: int):
        # A-15: validate the project BEFORE accepting the socket; an unknown
        # project closes at the handshake instead of accepting then 4404.
        try:
            get_project_or_404(name)
        except HTTPException:
            await websocket.close(code=4404)
            return
        await websocket.accept()
        try:
            for _ in range(1800):  # up to ~30 min
                project = get_project_or_404(name)
                snap = _scan_snapshot(project, scan_id)
                await websocket.send_json(snap)
                if snap["done"]:
                    break
                await asyncio.sleep(1)
        except WebSocketDisconnect:
            pass

    # ---- Screenshots gallery (Phase 11) ----

    @app.get("/projects/{name}/screenshots", response_class=HTMLResponse)
    def screenshots_page(request: Request, name: str):
        project = get_project_or_404(name)
        shots = sorted(
            (r["value"] for r in db.query_findings(
                project.db_path, kind="screenshot", limit=500)),
            key=str.lower)
        return templates.TemplateResponse(request, "screenshots.html", {
            "request": request, "project_name": name, "shots": shots,
        })

    @app.get("/projects/{name}/screenshots/{fname}")
    def screenshot_file(name: str, fname: str):
        from fastapi.responses import FileResponse

        project = get_project_or_404(name)
        # Traversal guard: plain filename only, must resolve under runs/.
        if not re.fullmatch(r"[\w\-.]+\.png", fname, re.IGNORECASE):
            raise HTTPException(400, "bad filename")
        runs = (project.project_dir / "runs").resolve()
        for path in runs.rglob(fname):
            try:
                resolved = path.resolve()
            except OSError:
                continue
            if runs in resolved.parents and resolved.is_file():
                return FileResponse(str(resolved), media_type="image/png")
        raise HTTPException(404, "unknown screenshot")

    # ---- Attack-surface graph (Phase 4) ----

    @app.get("/projects/{name}/graph", response_class=HTMLResponse)
    def graph_view(request: Request, name: str):
        project = get_project_or_404(name)
        return templates.TemplateResponse(request, "target_graph.html", {
            "request": request, "project_name": name,
            "api_url": f"/api/projects/{name}/map",
        })

    @app.get("/projects/{name}/target-map", response_class=HTMLResponse)
    def target_map_view(request: Request, name: str):
        project = get_project_or_404(name)
        return templates.TemplateResponse(request, "target_graph.html", {
            "request": request, "project_name": name,
            "api_url": f"/api/projects/{name}/map",
        })

    @app.get("/projects/{name}/map", response_class=HTMLResponse)
    def map_view(request: Request, name: str):
        project = get_project_or_404(name)
        return templates.TemplateResponse(request, "target_graph.html", {
            "request": request, "project_name": name,
            "api_url": f"/api/projects/{name}/map",
        })

    @app.get("/api/projects/{name}/map")
    @app.get("/api/projects/{name}/target-map")
    @app.get("/api/projects/{name}/graph")
    def target_graph_data(name: str, scan_id: int | None = None):
        """One graph endpoint; the old two URLs stay as aliases."""
        from app import target_graph

        project = get_project_or_404(name)
        return target_graph.build(project, scan_id)

    @app.get("/projects/{name}/target-export.json")
    def target_export_download(name: str, scan_id: int | None = None):
        from app import target_export

        project = get_project_or_404(name)
        payload = target_export.build(project, scan_id)
        return JSONResponse(
            payload,
            headers={"Cache-Control": "no-store",
                     "Content-Disposition":
                         f'attachment; filename="{target_export.filename(project)}"'})

    @app.get("/api/projects/{name}/target-export")
    def target_export_api(name: str, scan_id: int | None = None):
        from app import target_export

        project = get_project_or_404(name)
        return JSONResponse(target_export.build(project, scan_id),
                            headers={"Cache-Control": "no-store"})

    # ---- Active web per-check controls ----

    @app.get("/projects/{name}/active-web", response_class=HTMLResponse)
    def active_web_page(request: Request, name: str, notice: str = ""):
        from app import active_web_config

        project = get_project_or_404(name)
        checks = active_web_config.overview(project)
        runs = db.list_active_web_runs(project.db_path, limit=100)
        return templates.TemplateResponse(request, "active_web.html", {
            "request": request, "project_name": name, "checks": checks,
            "runs": runs, "notice": notice,
            "safe_count": sum(1 for c in checks if c["safe_default"]),
            "gated_count": sum(1 for c in checks if c["gated"]),
            "enabled_count": sum(1 for c in checks if c["enabled"]),
        })

    @app.post("/projects/{name}/active-web/checks/{check_id}")
    async def toggle_active_web_check(request: Request, name: str, check_id: str):
        from app import active_web_config

        project = get_project_or_404(name)
        form = await request.form()
        enabled = str(form.get("enabled", "")).lower() in ("1", "true", "on", "yes")
        try:
            active_web_config.set_enabled(project, check_id, enabled)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from exc
        return RedirectResponse(
            f"/projects/{name}/active-web?notice={check_id}%3A"
            f"{'enabled' if enabled else 'disabled'}", status_code=303)

    @app.post("/projects/{name}/active-web/checks/{check_id}/run")
    async def run_active_web_check(name: str, check_id: str):
        from app import active_web_config
        from app.collectors import active_web as active_web_collector
        from app.runtime import run_context

        project = get_project_or_404(name)
        try:
            if check_id not in active_web_config.active_web.CHECK_BY_ID:
                raise ValueError(f"unknown active_web check {check_id!r}")
            with run_context(project,
                             scope_lines=scope.load_scope_lines(project.project_dir)):
                result = await asyncio.to_thread(
                    active_web_collector.run_one, project, check_id)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from exc
        summary = (result.get("runs") or [{}])[0]
        status = str(summary.get("status") or "error")
        return RedirectResponse(
            f"/projects/{name}/active-web?notice={check_id}%3A{status}"
            f"%3A{int(summary.get('findings') or 0)}", status_code=303)

    @app.get("/api/projects/{name}/active-web/checks")
    def active_web_checks_api(name: str):
        from app import active_web_config

        project = get_project_or_404(name)
        return {"checks": active_web_config.overview(project),
                "safe_count": len(active_web_config.active_web.SAFE_CHECK_IDS),
                "gated_count": len(active_web_config.active_web.GATED_CHECK_IDS)}

    @app.post("/api/projects/{name}/active-web/checks/{check_id}")
    async def active_web_toggle_api(request: Request, name: str, check_id: str):
        from app import active_web_config

        project = get_project_or_404(name)
        enabled = None
        if "application/json" in request.headers.get("content-type", ""):
            try:
                body = await request.json()
            except ValueError as exc:
                raise HTTPException(400, "invalid JSON body") from exc
            if isinstance(body, dict):
                enabled = body.get("enabled")
        if enabled is None:
            form = await request.form()
            enabled = form.get("enabled")
        if isinstance(enabled, str):
            enabled = enabled.lower() in ("1", "true", "on", "yes")
        if not isinstance(enabled, bool):
            raise HTTPException(400, "enabled must be a boolean")
        try:
            active_web_config.set_enabled(project, check_id, enabled)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from exc
        return {"check_id": check_id, "enabled": enabled,
                "disabled": active_web_config.disabled(project)}

    @app.post("/api/projects/{name}/active-web/checks/{check_id}/run")
    async def active_web_run_api(name: str, check_id: str):
        from app import active_web_config
        from app.collectors import active_web as active_web_collector
        from app.runtime import run_context

        project = get_project_or_404(name)
        if check_id not in active_web_config.active_web.CHECK_BY_ID:
            raise HTTPException(404, f"unknown active_web check {check_id!r}")
        with run_context(project,
                         scope_lines=scope.load_scope_lines(project.project_dir)):
            result = await asyncio.to_thread(
                active_web_collector.run_one, project, check_id)
        return {"check_id": check_id, **result}

    @app.get("/api/projects/{name}/active-web/runs")
    def active_web_runs_api(name: str, limit: int = 100, check_id: str = "",
                            scan_id: int | None = None):
        project = get_project_or_404(name)
        return {"runs": db.list_active_web_runs(
            project.db_path, limit=limit, check_id=check_id or None,
            scan_id=scan_id)}

    # ---- Findings browser ----

    @app.get("/projects/{name}/findings", response_class=HTMLResponse)
    def findings(request: Request, name: str, category: str = "",
                 kind: str = "", scan_id: str = "", q: str = "",
                 evidence: str = ""):
        from app import evidence_class, third_party

        project = get_project_or_404(name)
        sid = int(scan_id) if scan_id.strip().isdigit() else None
        rows = db.query_findings(
            project.db_path,
            category=category or None, kind=kind or None,
            scan_id=sid, q=q or None, limit=5000)
        try:
            states = db.latest_lifecycle_states(project.db_path)
        except (OSError, ValueError, sqlite3.Error):
            states = {}
        for row in rows:
            row["evidence_class"] = evidence_class.classify(
                row, states.get(row["id"], "open"))
        if evidence:
            rows = [r for r in rows if r["evidence_class"] == evidence]
        # One row per finding: the same host/kind/value seen in several scans
        # or from several collectors is merged, and every scan/source that
        # produced it is listed in a small line on the left.
        merged: OrderedDict[tuple, dict] = OrderedDict()
        for r in rows:
            key = (r.get("hostname"), r.get("category"), r.get("kind"),
                   r.get("value"), r.get("endpoint_path") or "")
            g = merged.get(key)
            if g is None:
                g = dict(r)
                g["sources"] = []
                g["scan_ids"] = []
                g["count"] = 1
                merged[key] = g
            else:
                g["count"] += 1
                if not g.get("endpoint_path") and r.get("endpoint_path"):
                    g["endpoint_path"] = r["endpoint_path"]
            if r.get("scan_id") is not None and r["scan_id"] not in g["scan_ids"]:
                g["scan_ids"].append(r["scan_id"])
            try:
                payload = json.loads(r.get("raw_json") or "{}")
            except (TypeError, ValueError):
                payload = {}
            if isinstance(payload, dict):
                for field in ("sources", "source"):
                    value = payload.get(field)
                    tokens = value if isinstance(value, list) else [value]
                    for token in tokens:
                        if token and str(token) not in g["sources"]:
                            g["sources"].append(str(token))
        rows = list(merged.values())
        for row in rows:
            row["scan_ids"] = sorted(row["scan_ids"])
        pending_third_party = [
            {"host": host, **(meta if isinstance(meta, dict) else {})}
            for host, meta in sorted(
                third_party.load(project.project_dir).items())[:50]]
        grouped: OrderedDict[str, dict] = OrderedDict()
        for r in rows:
            g = grouped.setdefault(r["hostname"], {"endpoints": None, "rows": []})
            g["rows"].append(r)
        for host, g in grouped.items():
            try:
                g["endpoints"] = db.list_endpoints_for_host(project.db_path, host)
            except (OSError, ValueError):
                g["endpoints"] = []
        return templates.TemplateResponse(request, "findings.html", {
            "request": request, "project_name": name, "grouped": grouped,
            "categories": WSTG_CATEGORIES, "scans": db.list_scans(project.db_path, 50),
            "f": {"category": category, "kind": kind, "scan_id": scan_id,
                  "q": q, "evidence": evidence},
            "total": len(rows),
            "evidence_order": evidence_class.ORDER,
            "evidence_labels": evidence_class.LABELS,
            "third_party": pending_third_party,
        })

    @app.post("/projects/{name}/third-party/{host}/decision")
    async def third_party_decision(request: Request, name: str, host: str):
        """Operator decision for one third-party CNAME host ([7]).

        deny = append `!host` to .scope (third party, never test it).
        own  = append `host` to .scope (the host is the target's own asset).
        Either line is written only after this click; the collector never
        writes .scope on its own.  The host leaves the unverified list, so
        the scope gate stops refusing it.
        """
        from app import third_party

        project = get_project_or_404(name)
        form = await request.form()
        action = str(form.get("action") or "")
        if action not in ("deny", "own"):
            raise HTTPException(400, "action must be deny or own")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", host):
            raise HTTPException(400, "bad host")
        line = ("!" if action == "deny" else "") + host
        path = Path(project.scope_path)
        existing = scope.load_scope_lines(project.project_dir)
        if line not in existing:
            needs_newline = path.is_file() and path.stat().st_size > 0
            with path.open("a", encoding="utf-8") as handle:
                handle.write(("\n" if needs_newline else "") + line + "\n")
        third_party.remove(project.project_dir, host)
        return RedirectResponse(f"/projects/{name}/findings",
                                status_code=303)

    @app.get("/projects/{name}/findings.csv")
    def findings_csv(name: str, category: str = "", kind: str = "",
                     scan_id: str = "", q: str = ""):
        """The current filtered view as CSV (redacted, formula-safe)."""
        project = get_project_or_404(name)
        sid = int(scan_id) if scan_id.strip().isdigit() else None
        rows = db.query_findings(project.db_path, category=category or None,
                                 kind=kind or None, scan_id=sid,
                                 q=q or None, limit=5000)
        return _findings_csv_response(project, rows, f"{name}-findings.csv")

    # ---- Finding detail: retest lifecycle + report assessment (17.10) ----

    def _finding_page_context(project, finding: dict, message: str = "") -> dict:
        import json as _json

        rows = db.list_lifecycle(project.db_path, finding["id"])
        retests = []
        for r in db.list_retests(project.db_path, finding["id"]):
            row = dict(r)
            try:
                row["payload"] = _json.loads(r["result_json"] or "{}")
            except ValueError:
                row["payload"] = {}
            retests.append(row)
        matches = db.matches_for_finding(project.db_path, finding["id"])
        assessment = db.get_assessment(project.db_path, finding["id"]) or {}
        # A-9: draft reproduction from the last EXECUTED check's audit row —
        # a starting text the operator edits and explicitly saves; nothing is
        # auto-exported, and a saved assessment always wins over the draft.
        reproduction_draft = ""
        executed = [m for m in matches
                    if m.get("status") == "executed" and m.get("result")]
        if executed and not assessment.get("reproduction"):
            body = str(executed[-1]["result"])
            body = body.partition(" :: ")[2] or body
            reproduction_draft = (
                "Draft from the last automated check — edit before saving:\n"
                + body.strip())[:4000]
        return {
            "finding": finding, "lifecycle": rows,
            "state": rows[-1]["state"] if rows else "open",
            "retests": retests, "matches": matches,
            "assessment": assessment,
            "reproduction_draft": reproduction_draft,
            "default_playbook": matches[-1]["playbook_id"] if matches else "",
            "message": message,
        }

    @app.get("/projects/{name}/findings/{finding_id}", response_class=HTMLResponse)
    def finding_detail(request: Request, name: str, finding_id: int):
        project = get_project_or_404(name)
        finding = db.finding_detail_row(project.db_path, finding_id)
        if finding is None:
            raise HTTPException(404, "unknown finding")
        ctx = _finding_page_context(project, finding)
        return templates.TemplateResponse(request, "finding_detail.html",
                                          {"request": request, "project_name": name, **ctx})

    @app.post("/projects/{name}/findings/{finding_id}/lifecycle", response_class=HTMLResponse)
    async def finding_lifecycle(request: Request, name: str, finding_id: int):
        # Async shell: run executes the retest via the normal check runner in
        # a worker thread so the event loop stays free.
        import json as _json

        from app import retest

        project = get_project_or_404(name)
        finding = await asyncio.to_thread(
            db.finding_detail_row, project.db_path, finding_id)
        if finding is None:
            raise HTTPException(404, "unknown finding")
        form = await request.form()
        inputs = {k: str(v) for k, v in form.items()}
        action = inputs.get("action", "")
        actor = (inputs.get("actor", "").strip()
                 or inputs.get("operator", "").strip() or "operator")
        try:
            if action == "claim":
                await asyncio.to_thread(
                    retest.claim_fixed, project, finding_id,
                    inputs.get("note", ""), actor)
                message = "fix claimed — plan an independent retest with the same evidence type"
            elif action == "plan":
                payload = {}
                raw = inputs.get("inputs_json", "").strip()
                if raw:
                    payload = _json.loads(raw)
                    if not isinstance(payload, dict):
                        raise ValueError("inputs must be a JSON object")
                sid_text = inputs.get("service_id", "").strip()
                if sid_text and not sid_text.isdigit():
                    raise ValueError("service_id must be numeric (or left empty)")
                rid = await asyncio.to_thread(
                    retest.plan_retest,
                    project, finding_id, inputs.get("playbook_id", ""), payload,
                    actor, service_id=int(sid_text) if sid_text else None)
                message = (f"retest #{rid} planned — same service/operation, "
                           "current scope and consent apply")
            elif action == "run":
                rid = int(inputs.get("retest_id", "0"))
                outcome = await asyncio.to_thread(retest.run_retest, project, rid, actor)
                message = (f"retest #{rid}: {outcome['status']} "
                           f"(verdict={outcome['verdict']})")
            elif action == "close":
                await asyncio.to_thread(
                    retest.close, project, finding_id,
                    int(inputs.get("retest_id", "0")),
                    inputs.get("baseline_ok") == "on",
                    inputs.get("control_note", ""), actor)
                message = "finding verified-closed — baseline and negative control recorded"
            elif action == "reopen":
                await asyncio.to_thread(
                    retest.reopen, project, finding_id, inputs.get("note", ""), actor)
                message = "finding reopened"
            elif action == "assess":
                score = inputs.get("cvss_score", "").strip()
                if score:
                    try:
                        value = float(score)
                    except ValueError:
                        raise ValueError("cvss_score must be a number between 0 and 10")
                    if not 0.0 <= value <= 10.0:
                        raise ValueError("cvss_score must be a number between 0 and 10")
                await asyncio.to_thread(
                    db.save_assessment, project.db_path, finding_id, {
                        k: inputs.get(k, "") for k in (
                            "cvss_version", "cvss_vector", "cvss_score",
                            "cvss_justification", "wstg_id", "wstg_version",
                            "impact", "reproduction", "constraints")},
                    inputs.get("updated_by", "").strip() or "operator")
                message = "assessment saved"
            else:
                raise ValueError(f"unknown lifecycle action {action!r}")
        except (retest.RetestError, ValueError) as exc:
            raise HTTPException(400, str(exc))
        fresh = await asyncio.to_thread(
            db.finding_detail_row, project.db_path, finding_id)
        ctx = _finding_page_context(project, fresh, message)
        return templates.TemplateResponse(request, "finding_detail.html",
                                          {"request": request, "project_name": name, **ctx})

    # ---- Suggestions queue ----

    @app.get("/projects/{name}/suggestions", response_class=HTMLResponse)
    def suggestions(request: Request, name: str, show: str = "suggested"):
        from app import playbook_engine as _pe

        project = get_project_or_404(name)
        # Load every match, not only the pending ones: a decided row is the
        # anchor that proves its slot is not new work (see fold_suggestions).
        everything = db.list_matches(project.db_path, None, limit=None)
        rows = [r for r in everything
                if show == "all" or r.get("status") == "suggested"]
        groups, duplicate_of = _pe.fold_suggestions(everything)
        lib = _playbook_map()
        prompts = {}
        if show != "all":
            for r in rows:
                try:
                    pattern = _pe.exclude_prompt_for(project, r)
                except (OSError, ValueError, KeyError) as exc:
                    log.warning("exclude prompt failed for match %s: %s",
                                r.get("match_id"), exc)
                    pattern = None
                if pattern:
                    prompts[r["match_id"]] = pattern
        return templates.TemplateResponse(request, "suggestions.html", {
            "request": request, "project_name": name, "rows": rows,
            "lib": lib, "show": show, "exclude_prompts": prompts,
            "unique_count": len(groups), "duplicate_of": duplicate_of,
        })

    @app.post("/api/projects/{name}/suggestions/purge")
    def purge_suggestions(name: str, playbooks: str = Form("")):
        """Clear stale pending suggestions for named playbooks (history kept)."""
        project = get_project_or_404(name)
        ids = [p.strip() for p in str(playbooks or "").split(",") if p.strip()]
        if not ids:
            raise HTTPException(400, "playbooks is required")
        try:
            purged = db.purge_suggested_matches(project.db_path, ids)
        except (OSError, ValueError) as exc:
            raise HTTPException(400, str(exc))
        return {"purged": purged, "playbooks": ids}

    @app.post("/api/projects/{name}/suggestions/collapse")
    def collapse_suggestions(name: str):
        """Reject the redundant pending rows, keeping the newest per slot."""
        from app import playbook_engine as _pe

        project = get_project_or_404(name)
        rows = db.list_matches(project.db_path, None, limit=None)
        groups, duplicate_of = _pe.fold_suggestions(rows)
        reasons = {
            match_id: (f"duplicate of #{keep} (same host, route, "
                       "parameter and playbook)")
            for match_id, keep in duplicate_of.items()
        }
        rejected = db.reject_suggested_matches(project.db_path, reasons)
        return {"unique": len(groups), "rejected": rejected}

    @app.post("/projects/{name}/suggestions/{match_id}/exclude")
    def exclude_save(name: str, match_id: int, pattern: str = Form("")):
        """16.2 negative memory: operator-approved exclude pattern → YAML.

        The ONLY runtime playbook-file write path (locked, validated,
        atomic, .bak, restore-on-invalid — see append_exclude_pattern).
        """
        from app import playbook_engine as _pe

        project = get_project_or_404(name)
        match = db.get_match(project.db_path, match_id)
        if match is None:
            raise HTTPException(404, "unknown match")
        if match["status"] != "suggested":
            raise HTTPException(400, f"match is {match['status']}, not suggested")
        proposed = _pe.exclude_prompt_for(project, match)
        if not proposed:
            raise HTTPException(400, "no exclude prompt is due for this match "
                                     "(needs 3 prior rejections on its tech)")
        try:
            _pe.append_exclude_pattern(match["playbook_id"], pattern.strip())
        except (ValueError, OSError) as exc:
            raise HTTPException(400, str(exc))
        return RedirectResponse(f"/projects/{name}/suggestions", status_code=302)

    @app.post("/projects/{name}/suggestions/{match_id}/reject")
    def reject_match(name: str, match_id: int,
                     approved_by: str = Form("operator")):
        from app import playbook_engine as _pe

        project = get_project_or_404(name)
        match = db.get_match(project.db_path, match_id)
        if match is None:
            raise HTTPException(404, "unknown match")
        if match["status"] != "suggested":
            raise HTTPException(400, f"match is {match['status']}, not suggested")
        db.set_match_rejected(project.db_path, match_id, approved_by.strip() or "operator")
        # 16.2 negative memory: rejected++ on overall + tech rows (never breaks).
        try:
            _pe.record_rejected(
                project.db_path, match["playbook_id"], match.get("kind", ""),
                _pe.host_tech_names(project.db_path, match.get("hostname", "")))
        except (OSError, ValueError, KeyError) as exc:
            log.warning("reject stat failed for match %d: %s", match_id, exc)
        return RedirectResponse(f"/projects/{name}/suggestions", status_code=302)

    @app.get("/projects/{name}/suggestions/{match_id}/approve", response_class=HTMLResponse)
    def approve_form(request: Request, name: str, match_id: int):
        project = get_project_or_404(name)
        match = db.get_match(project.db_path, match_id)
        if match is None:
            raise HTTPException(404, "unknown match")
        lib = _playbook_map()
        pb = lib.get(match["playbook_id"])
        fields = checks.needs_input(match["playbook_id"])
        fields = checks.prefill_fields(match, fields)  # A-26: zero-traffic prefill
        from app import adapters
        # A-27: offer host-matched stored sessions as a prefill choice.
        cookie_sessions = (_session_cookie_options(project, match["hostname"])
                           if any(f.name in _COOKIE_FIELDS for f in fields) else [])
        return templates.TemplateResponse(request, "approve.html", {
            "request": request, "project_name": name, "match": match,
            "pb": pb, "fields": fields,
            "cookie_fields": _COOKIE_FIELDS,
            "cookie_sessions": cookie_sessions,
            "second_confirm": checks.needs_second_confirmation(match["playbook_id"]),
            "automated": checks.is_automated(match["playbook_id"]),
            "live_tools": list(adapters.CHECK_ADAPTERS.get(match["playbook_id"], ())),
            "error": "",
        }, headers={"Cache-Control": "no-store"})

    @app.post("/projects/{name}/suggestions/{match_id}/approve", response_class=HTMLResponse)
    async def approve_run(request: Request, name: str, match_id: int):
        # Async shell: parses the form, then runs the blocking check in a
        # worker thread (asyncio.to_thread) so the event loop stays free.
        import asyncio

        project = get_project_or_404(name)
        match = await asyncio.to_thread(db.get_match, project.db_path, match_id)
        if match is None:
            raise HTTPException(404, "unknown match")
        if match["status"] not in ("suggested", "approved"):
            raise HTTPException(400, f"match is {match['status']} — already decided")
        form = await request.form()
        inputs = {k: str(v) for k, v in form.items()}
        approved_by = inputs.pop("approved_by", "").strip() or "operator"
        # A-42: the approve-form checkbox is the per-tool live-acceptance
        # carrier; it never reaches the check inputs (also rides the A-32
        # whitelist cleanly). The evidence note is mandatory by contract.
        # A-27: resolve a selected stored session into the cookie field here
        # (server-side, after submit) — the page only ever shows session names.
        spec_names = {f.name for f in checks.needs_input(match["playbook_id"])}
        scheme = _finding_scheme(match)
        for field in _COOKIE_FIELDS & spec_names:
            chosen = inputs.pop(field + "_session", "").strip()
            if not chosen or inputs.get(field):
                continue
            try:
                value = sessions.jar_for(project, chosen, match["hostname"],
                                         scheme=scheme)
            except sessions.SessionError as exc:
                raise HTTPException(400, f"session prefill: {exc}")
            if not value:
                raise HTTPException(400, (
                    "session prefill: session is bound to another host or is "
                    "https-only for this cleartext finding — paste the cookie "
                    "manually only if that is intended"))
            inputs[field] = value
        for key in [k for k in inputs if k.endswith("_session")]:
            inputs.pop(key)
        live_flag = inputs.pop("live_acceptance", "")
        live_note = inputs.pop("live_acceptance_note", "").strip()
        if live_flag:
            from app import adapters
            live_tools = list(adapters.CHECK_ADAPTERS.get(match["playbook_id"], ()))
            if not live_tools:
                raise HTTPException(400, "this check has no shell adapter to accept")
            if not live_note:
                raise HTTPException(400, "live acceptance needs an evidence note "
                                         "(where/when/what was run)")
            adapters.record_live_acceptance(live_tools, live_note)
        if match["playbook_id"] == "authorization-matrix":
            from app import authz
            inputs = _restore_matrix_cookies(name, match_id, inputs)
            try:
                preview = authz.plan(project, inputs)
            except (ValueError, PermissionError) as exc:
                raise HTTPException(400, str(exc))
            if inputs.get("preview_digest") != preview["digest"] or inputs.get("confirm") != "on":
                _stash_matrix_cookies(name, match_id, inputs)
                return templates.TemplateResponse(request, "matrix_preview.html", {
                    "project_name": name, "match": match, "preview": preview,
                    "inputs": {k: v for k, v in inputs.items()
                               if k not in ("confirm", "preview_digest")
                               and k not in _COOKIE_FIELDS},
                    "cookies_stashed": True,
                    "approved_by": approved_by,
                }, headers={"Cache-Control": "no-store"})
        finding = {
            "id": match["finding_id"], "hostname": match["hostname"],
            "endpoint_path": match["endpoint_path"], "category": match["category"],
            "kind": match["kind"], "value": match["finding_value"],
            "raw_json": match["raw_json"], "service_id": match.get("service_id"),
            "scan_id": match.get("scan_id"),
        }
        result = await asyncio.to_thread(
            checks.run_check, project, match_id, match["playbook_id"],
            finding, inputs, approved_by)
        with _SCAN_LOCK:
            _MATRIX_PREVIEWS.pop((name, match_id), None)
        fresh = await asyncio.to_thread(db.get_match, project.db_path, match_id)
        lib = _playbook_map()
        return templates.TemplateResponse(request, "check_result.html", {
            "request": request, "project_name": name,
            "match": fresh or match, "pb": lib.get(match["playbook_id"]),
            "result": result, "manual": False, "error": "",
        })

    @app.post("/projects/{name}/suggestions/{match_id}/manual", response_class=HTMLResponse)
    async def manual_verdict(request: Request, name: str, match_id: int):
        project = get_project_or_404(name)
        match = await asyncio.to_thread(db.get_match, project.db_path, match_id)
        if match is None:
            raise HTTPException(404, "unknown match")
        if match["status"] not in ("suggested", "approved"):
            raise HTTPException(400, f"match is {match['status']} — already decided")
        form = await request.form()
        verdict = str(form.get("verdict", "")).strip()
        note = str(form.get("note", "")).strip()
        approved_by = str(form.get("approved_by", "")).strip() or "operator"
        try:
            await asyncio.to_thread(
                checks.record_manual_verdict,
                project, match_id, match["playbook_id"], verdict,  # type: ignore[arg-type]
                note, approved_by)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        fresh = await asyncio.to_thread(db.get_match, project.db_path, match_id)
        lib = _playbook_map()
        return templates.TemplateResponse(request, "check_result.html", {
            "request": request, "project_name": name,
            "match": fresh or match, "pb": lib.get(match["playbook_id"]),
            "result": None, "manual": True,
            "manual_verdict": verdict, "manual_note": note, "error": "",
        })

    @app.get("/projects/{name}/oast", response_class=HTMLResponse)
    def oast_page(request: Request, name: str):
        from app import oast
        from contextlib import closing
        project = get_project_or_404(name)
        with closing(oast.connection(project)) as con:
            sessions = [dict(row) for row in con.execute('SELECT * FROM oast_sessions ORDER BY created DESC LIMIT 50')]
            probes = [dict(row) for row in con.execute('SELECT token,session_id,service_id,check_id,payload_id,expires FROM oast_probes ORDER BY created DESC LIMIT 100')]
            service_rows = [dict(row) for row in con.execute('SELECT s.id,s.scheme,s.port,h.hostname FROM services s JOIN hosts h ON h.id=s.host_id ORDER BY h.hostname,s.port')]
            runs = [dict(row) for row in con.execute('SELECT id,started_at,status FROM scans ORDER BY id DESC LIMIT 100')]
        return templates.TemplateResponse(request, "oast.html", {
            "project_name": name, "settings": oast.settings(project),
            "sessions": sessions, "probes": probes, "services": service_rows, "runs": runs, "result": None,
        }, headers={"Cache-Control": "no-store"})

    @app.post("/projects/{name}/oast")
    async def oast_action(request: Request, name: str):
        import asyncio
        from app import oast
        project = get_project_or_404(name)
        form = await request.form()
        action = str(form.get("action", ""))
        try:
            if action == "configure":
                await asyncio.to_thread(oast.configure, project, str(form.get("server", "")),
                    str(form.get("domain", "")), form.get("consent") == "on")
                result = {"status": "enabled", "message": "Outbound consent saved for this project"}
            elif action == "revoke":
                await asyncio.to_thread(oast.revoke, project)
                result = {"status": "revoked"}
            elif action == "register":
                result = {"session_id": await asyncio.to_thread(oast.register, project, str(form.get("token", "")))}
            elif action == "close":
                result = {"status": await asyncio.to_thread(oast.close, project, str(form.get("session_id", "")))}
            elif action == "probe":
                result = await asyncio.to_thread(oast.new_probe, project, str(form.get("session_id", "")),
                    int(form.get("scan_id", "0")), int(form.get("service_id", "0")),
                    str(form.get("check_id", "")), str(form.get("payload_id", "")),
                    str(form.get("target", "")), int(form.get("ttl", "300")))
            elif action == "poll":
                result = await asyncio.to_thread(oast.poll, project, str(form.get("session_id", "")))
            else:
                raise ValueError("unknown OAST action")
        except (OSError, ValueError, PermissionError) as exc:
            raise HTTPException(400, str(exc))
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    # ---- Operator sessions, authenticated crawl, passive HAR import (Phase 17.8) ----

    @app.get("/projects/{name}/sessions", response_class=HTMLResponse)
    def sessions_page(request: Request, name: str):
        from app import authcrawl, role_diff, sessions
        project = get_project_or_404(name)
        return templates.TemplateResponse(request, "sessions.html", {
            "project_name": name, "sessions": sessions.list_sessions(project),
            "candidates": role_diff.list_candidates(project, limit=50),
            "default_limits": {"pages": authcrawl.MAX_AUTH_PAGES,
                               "depth": authcrawl.MAX_AUTH_DEPTH},
            "result": None,
        }, headers={"Cache-Control": "no-store"})

    @app.get("/projects/{name}/crawl-modes", response_class=HTMLResponse)
    def crawl_modes_page(request: Request, name: str, scan_id: int | None = None):
        """Anon-vs-session comparison: the data behind the dual-mode rule."""
        from app import crawl_modes
        project = get_project_or_404(name)
        scans = db.list_scans(project.db_path, 20)
        chosen = scan_id or (scans[0]["id"] if scans else None)
        rows = db.list_crawl_modes(project.db_path, chosen) if chosen else []
        counts = crawl_modes.summary(rows)["by_class"]
        return templates.TemplateResponse(request, "crawl_modes.html", {
            "project_name": name, "scans": scans, "chosen": chosen,
            "rows": rows, "counts": counts,
            "auth_available": any(row.get("auth") for row in rows),
            "caps": {"paths": crawl_modes.MAX_PATHS_PER_HOST},
        }, headers={"Cache-Control": "no-store"})

    @app.get("/projects/{name}/endpoints", response_class=HTMLResponse)
    def endpoints_page(request: Request, name: str, scan_id: int | None = None,
                       view: str = "all"):
        """Deduplicated endpoint tree: domain -> subdomain -> dir -> endpoint."""
        from app import checks as checks_module
        from app import explorer

        project = get_project_or_404(name)
        scans = db.list_scans(project.db_path, 100)
        chosen = scan_id or (scans[0]["id"] if scans else None)
        rows = db.list_endpoint_inventory(project.db_path, chosen)
        counts = {
            "total": len(rows),
            "with_forms": sum(1 for row in rows if row["forms"]),
            "with_params": sum(1 for row in rows if row["params"]),
            "with_suggestions": sum(1 for row in rows if row["has_suggestion"]),
            "candidates": sum(1 for row in rows if row["candidate"]),
        }
        shown = ([row for row in rows if row["candidate"]]
                 if view == "candidates" else rows)
        for row in shown:
            row["fuzz"] = _endpoint_fuzz_link(name, row)
        tree = explorer.build_endpoint_tree(project.root_target, shown)
        parameter_total = explorer.parameter_inventory(rows)["total"]
        lib = _playbook_map()
        playbooks = [{"id": pid, "severity": getattr(lib.get(pid), "severity", "")}
                     for pid in sorted(checks_module.CHECK_FUNCS) if pid in lib]
        return templates.TemplateResponse(request, "endpoints.html", {
            "request": request, "project_name": name, "scans": scans,
            "chosen": chosen, "rows": shown, "counts": counts, "view": view,
            "playbooks": playbooks, "tree": tree,
            "parameter_total": parameter_total,
        }, headers={"Cache-Control": "no-store"})

    @app.get("/projects/{name}/parameters", response_class=HTMLResponse)
    def parameters_page(request: Request, name: str,
                        scan_id: int | None = None):
        """One searchable list of every query parameter and form field."""
        from app import explorer

        project = get_project_or_404(name)
        scans = db.list_scans(project.db_path, 100)
        chosen = scan_id or (scans[0]["id"] if scans else None)
        rows = db.list_endpoint_inventory(project.db_path, chosen)
        inventory = explorer.parameter_inventory(rows)
        return templates.TemplateResponse(request, "parameters.html", {
            "request": request, "project_name": name, "scans": scans,
            "chosen": chosen, "inv": inventory,
        }, headers={"Cache-Control": "no-store"})

    @app.get("/projects/{name}/chains", response_class=HTMLResponse)
    def chains_page(request: Request, name: str):
        """Recorded exploit chains for this project.

        Read-only on GET: the page never correlates on its own, because
        correlation reads every host's newest findings and that is a scan-scale
        operation. The operator (or the CLI, `--chains`) recomputes; the page
        shows what was recorded, with the per-step evidence.
        """
        from app import chains as chains_module

        project = get_project_or_404(name)
        return templates.TemplateResponse(request, "chains.html", {
            "request": request, "project_name": name,
            "rows": chains_module.list_recorded(project.db_path),
        }, headers={"Cache-Control": "no-store"})

    @app.post("/projects/{name}/chains/recompute")
    def chains_recompute(request: Request, name: str):
        """Refresh the correlation table. POST because it writes."""
        from app import chains as chains_module
        from app import playbook_engine as engine

        project = get_project_or_404(name)
        findings = chains_module.current_findings(project.db_path)
        scores = {(s.finding_id, s.playbook_id): s.score
                  for s in engine.match_all(engine.load_playbooks(), findings)}
        matches = chains_module.match_and_record(
            project, findings=findings, scores=scores)
        log.info("chains: recomputed %d match(es) for %s", len(matches), name)
        return RedirectResponse(f"/projects/{name}/chains", status_code=303)

    @app.post("/projects/{name}/endpoints/{endpoint_id}/request-test")
    def request_endpoint_test(name: str, endpoint_id: int,
                              playbook_id: str = Form(...),
                              param: str = Form("")):
        """Queue ONE operator-requested test; never execute it here.

        Hard Rules 1-5 stay with the existing approval/run path: this only
        creates a suggested match and redirects to the normal approve page.
        Scope, second confirmation, rate limits and audit are unchanged.
        """
        from app import checks as checks_module

        project = get_project_or_404(name)
        if playbook_id not in checks_module.CHECK_FUNCS:
            raise HTTPException(400, "that playbook has no automated check to run")
        rows = db.list_endpoint_inventory(project.db_path)
        row = next((item for item in rows if int(item["id"]) == int(endpoint_id)), None)
        if row is None:
            raise HTTPException(404, "unknown endpoint")
        scan_id = db.current_scan_id(project.db_path)
        if scan_id is None:
            raise HTTPException(400, "run a scan before requesting a test")
        finding_id = row.get("finding_id")
        if finding_id is None:
            raw = {"url": row["origin"] + row["full_path"],
                   "sources": ["endpoint_inventory"]}
            finding_id = db.add_finding(
                project.db_path, scan_id, row["host_id"], row["id"], "INFO",
                "endpoint", f"{row['hostname']}{row['full_path']}",
                json.dumps(raw), row.get("service_id"))
        target_finding = int(finding_id)
        param = str(param or "").strip()
        # P5: the identity of an operator-requested suggestion is
        # (endpoint, playbook, parameter), not the fresh finding row. Reuse
        # what exists so repeated clicks cannot accumulate duplicates.
        existing = db.match_for_endpoint_input(
            project.db_path, row["id"], playbook_id, param)
        if existing is not None:
            if existing["status"] in ("suggested", "approved"):
                return RedirectResponse(
                    f"/projects/{name}/suggestions/{existing['id']}/approve",
                    status_code=302)
            raise HTTPException(
                400, f"a prior {existing['status']} match already exists for "
                     "this endpoint input; pick another parameter")
        detail = "endpoint"
        if param:
            candidate = _endpoint_input(row, param)
            if candidate is None:
                raise HTTPException(400, f"parameter {param!r} is not on this endpoint")
            action = candidate["action"] or (row["origin"] + row["path"])
            path = candidate["action_path"] or row["path"]
            raw = {"host": row["hostname"], "path": path, "param": param,
                   "url": action, "source": "endpoint_inventory",
                   "endpoint_id": row["id"],
                   "field_type": candidate["type"],
                   "form_method": candidate["method"]}
            if candidate.get("post_fields"):
                raw["post_fields"] = candidate["post_fields"]
            target_finding = db.add_finding(
                project.db_path, scan_id, row["host_id"], row["id"], "INFO",
                "discovered_param", f"{row['hostname']}{path} ? {param}",
                json.dumps(raw), row.get("service_id"))
            detail = f"{param} ({candidate['type']}, {candidate['method'].upper()})"
        match_id = db.add_match(
            project.db_path, target_finding, playbook_id, status="suggested",
            result=f"[operator-requested] {detail} via endpoint inventory")
        return RedirectResponse(
            f"/projects/{name}/suggestions/{match_id}/approve", status_code=302)

    @app.post("/projects/{name}/sessions", response_class=HTMLResponse)
    async def sessions_action(request: Request, name: str):
        from app import authcrawl, har_import, project_settings, role_diff, runtime, sessions
        from app.runtime import project_lock
        project = get_project_or_404(name)
        form = await request.form()
        action = str(form.get("action", ""))
        try:
            if action == "save":
                await asyncio.to_thread(
                    sessions.save_session, project,
                    str(form.get("session_name", "")).strip(),
                    str(form.get("role", "")).strip(),
                    str(form.get("host", "")).strip(),
                    str(form.get("cookies", "")),
                    str(form.get("notes", "")).strip(),
                    https_only=form.get("https_only") == "on",
                    bearer=str(form.get("bearer", "")).strip(),
                    storage=str(form.get("storage", "")))
                result = {"status": "saved", "message": "Session stored (values are never shown again)"}
            elif action == "delete":
                removed = await asyncio.to_thread(
                    sessions.delete_session, project,
                    str(form.get("session_name", "")))
                result = {"status": "deleted" if removed else "missing"}
            elif action == "login":
                # A1: one POST with credentials the operator registered
                # themselves. The password is used here and nowhere else — it is
                # never written to the project DB, the log, or the response.
                from app import authlogin
                login_url = str(form.get("login_url", "")).strip()
                login_user = str(form.get("login_user", "")).strip()
                login_pass = str(form.get("login_pass", ""))
                session_name = str(form.get("session_name", "")).strip() or "login"
                if not (login_url and login_user and login_pass):
                    raise ValueError("login needs a URL, a username and a password")
                # These two slots are keyword-only: passing them positionally
                # raised TypeError before the login request was ever sent, and
                # the route answered 500 — the "API/SPA login" blocker.
                result = await asyncio.to_thread(
                    authlogin.login, project, login_url, login_user, login_pass,
                    username_field=form.get("user_field") or None,
                    password_field=form.get("pass_field") or None,
                    insecure=tls_policy.insecure_requested(project),
                    mode=str(form.get("login_mode") or "auto"))
                if result["verdict"] == "success":
                    await asyncio.to_thread(
                        authlogin.save, project, session_name, "authenticated",
                        str(form.get("host", "")).strip()
                        or project.root_target, result,
                        https_only=login_url.startswith("https://"))
                    result["message"] = (
                        f"logged in as {login_user}; session {session_name} stored "
                        f"({result.get('mode', 'form')} login — the password was not saved)")
                else:
                    result["message"] = (
                        f"login {result['verdict']}: {result['reason']} — "
                        "nothing was stored")
                # The password must not survive in the rendered result.
                result.pop("cookies", None)
            elif action == "crawl":
                session_a = str(form.get("session_a", ""))
                session_b = str(form.get("session_b", "")).strip()
                def _crawl():
                    scan_id = db.create_scan(project.db_path)
                    with runtime.run_context(project, scan_id), project_lock(project.project_dir):
                        if session_b:
                            run = authcrawl.run_pair(project, session_a, session_b)
                        else:
                            run = {"a": authcrawl.crawl(project, session_a)}
                        return authcrawl.record_run(project, run, scan_id)
                result = await asyncio.to_thread(_crawl)
                result["message"] = (
                    "Crawl recorded; diff candidates await authorization-matrix review"
                    if result.get("candidates") else "Crawl recorded")
            elif action == "har":
                upload = form.get("har")
                if upload is None or not getattr(upload, "filename", ""):
                    raise ValueError("choose a HAR file")
                label = str(form.get("label", "")).strip() or "har"
                # Label validation must precede ANY path construction: it is a
                # file-name component (write-before-validate was a traversal).
                if not har_import.valid_label(label):
                    raise ValueError("label must be 1-40 chars of letters, digits, . _ -")
                blob = await upload.read()
                if len(blob) > har_import.MAX_FILE_BYTES:
                    raise ValueError(f"HAR upload too large (max {har_import.MAX_FILE_BYTES} bytes)")
                upload_dir = (Path(project.project_dir) / "har_imports").resolve()
                upload_dir.mkdir(parents=True, exist_ok=True)
                target = (upload_dir / f"upload-{label}.har").resolve()
                try:
                    contained = os.path.commonpath([str(upload_dir), str(target)])
                except ValueError:
                    contained = ""
                if contained != str(upload_dir) or target.parent != upload_dir:
                    raise ValueError("invalid HAR label (path containment)")
                target.write_bytes(blob)
                try:
                    summary = har_import.import_har(project, target, label)
                    recorded = har_import.record(project, summary)
                finally:
                    target.unlink(missing_ok=True)
                result = {**recorded, "message": summary["note"],
                          "out_of_scope": summary["out_of_scope"],
                          "redactions": summary["redactions"],
                          "truncated": summary["truncated"]}
            else:
                raise ValueError("unknown session action")
        except (OSError, ValueError, RuntimeError, PermissionError) as exc:
            raise HTTPException(400, str(exc))
        return templates.TemplateResponse(request, "sessions.html", {
            "project_name": name, "sessions": sessions.list_sessions(project),
            "candidates": role_diff.list_candidates(project, limit=50),
            "default_limits": {"pages": authcrawl.MAX_AUTH_PAGES,
                               "depth": authcrawl.MAX_AUTH_DEPTH},
            "result": result,
        }, headers={"Cache-Control": "no-store"})

    # ---- API schema import: OpenAPI / GraphQL / .well-known (Phase 17.9) ----

    @app.get("/projects/{name}/api-specs", response_class=HTMLResponse)
    def api_specs_page(request: Request, name: str):
        from app import api_specs
        project = get_project_or_404(name)
        return templates.TemplateResponse(request, "api_specs.html", {
            "project_name": name, "operations": api_specs.list_operations(project, 100),
            "result": None,
        }, headers={"Cache-Control": "no-store"})

    @app.post("/projects/{name}/api-specs", response_class=HTMLResponse)
    async def api_specs_action(request: Request, name: str):
        from app import api_specs, runtime
        project = get_project_or_404(name)
        form = await request.form()
        action = str(form.get("action", ""))

        def _run(fn):
            with runtime.run_context(project):
                return fn()

        try:
            if action == "import":
                document = str(form.get("document", ""))
                if not document.strip():
                    raise ValueError("paste an OpenAPI/Swagger document first")
                result = await asyncio.to_thread(
                    _run, lambda: api_specs.import_openapi(
                        project, document, str(form.get("label", "")).strip() or "openapi"))
                summary = await asyncio.to_thread(api_specs.record, project, result)
                summary["message"] = (f"Imported {result['spec_version']}: "
                                      f"{summary['operations']} operations, "
                                      f"{summary['endpoints']} sendable, "
                                      f"{summary['templates']} templates — no request was sent")
            elif action in ("fetch", "graphql", "well_known"):
                if form.get("consent") != "on":
                    raise ValueError(
                        "active fetch/introspection requires explicit consent for this engagement")
                target = str(form.get("target", "")).strip()
                label = str(form.get("label", "")).strip()
                if action == "fetch":
                    result = await asyncio.to_thread(
                        _run, lambda: api_specs.fetch_openapi(project, target, label or "openapi"))
                elif action == "graphql":
                    result = await asyncio.to_thread(
                        _run, lambda: api_specs.introspect_graphql(project, target, label or "graphql"))
                else:
                    result = await asyncio.to_thread(
                        _run, lambda: api_specs.fetch_well_known(project, target, label or "well-known"))
                summary = await asyncio.to_thread(api_specs.record, project, result)
                summary["message"] = result.get("note") or (
                    f"{summary['operations']} operations, {summary['endpoints']} sendable, "
                    f"{summary['templates']} templates")
            else:
                raise ValueError("unknown api-specs action")
        except (OSError, ValueError, RuntimeError, PermissionError) as exc:
            raise HTTPException(400, str(exc))
        return templates.TemplateResponse(request, "api_specs.html", {
            "project_name": name, "operations": api_specs.list_operations(project, 100),
            "result": summary,
        }, headers={"Cache-Control": "no-store"})

    @app.get("/projects/{name}/advanced", response_class=HTMLResponse)
    def advanced_page(request: Request, name: str):
        from app import advanced
        project=get_project_or_404(name)
        return templates.TemplateResponse(request,"advanced.html",{
            "project_name":name,"history":advanced.history(project),"kinds":list(advanced.ENGINES),
            "preview":None,"result":None},headers={"Cache-Control":"no-store"})

    @app.post("/projects/{name}/advanced", response_class=HTMLResponse)
    async def advanced_action(request: Request, name: str):
        import json,uuid,asyncio
        from app import advanced
        project=get_project_or_404(name)
        form=await request.form()
        raw=str(form.get("inputs",""))
        if len(raw.encode())>65536:
            raise HTTPException(400,"inputs exceed 64 KiB")
        try:
            inputs=json.loads(raw)
            if not isinstance(inputs,dict):
                raise ValueError("inputs must be a JSON object")
            kind=str(form.get("kind",""))
            plan=advanced.preview(project,kind,inputs)
            result=None
            if form.get("confirm")=="on" and form.get("preview_digest")==plan["digest"]:
                inputs.update(confirm="on",preview_digest=plan["digest"])
                result=await asyncio.to_thread(advanced.run,project,kind,inputs,
                    str(form.get("approved_by","operator")),str(form.get("job_id","")))
            return templates.TemplateResponse(request,"advanced.html",{
                "project_name":name,"history":advanced.history(project),"kinds":list(advanced.ENGINES),
                "preview":None if result else plan,"result":result,"inputs":raw,"kind":kind,
                "job_id":uuid.uuid4().hex},headers={"Cache-Control":"no-store"})
        except (ValueError,PermissionError) as exc:
            raise HTTPException(400,str(exc))

    @app.get("/projects/{name}/evidence", response_class=HTMLResponse)
    def evidence_page(request: Request, name: str, q: str = ""):
        from app import evidence_store as evidence
        project=get_project_or_404(name)
        try:
            results=evidence.search(project,q) if q else None
            return templates.TemplateResponse(request,"evidence.html",{
                "project_name":name,"config":evidence.settings(project),"q":q,
                "rows":results["results"] if results else evidence.list_evidence(project),
                "detail":None,"body":"","message":"Search unavailable" if results and not results["available"] else ""},
                headers={"Cache-Control":"no-store"})
        except (evidence.EvidenceError,OSError) as exc:
            raise HTTPException(400,str(exc))

    @app.get("/projects/{name}/evidence/{identifier}", response_class=HTMLResponse)
    def evidence_detail(request: Request, name: str, identifier: int):
        from app import evidence_store as evidence
        project=get_project_or_404(name)
        try:
            metadata,body=evidence.read(project,identifier)
            return templates.TemplateResponse(request,"evidence.html",{
                "project_name":name,"config":evidence.settings(project),"q":"","rows":[],
                "detail":metadata,"body":body,"message":""},headers={"Cache-Control":"no-store"})
        except (evidence.EvidenceError,OSError) as exc:
            raise HTTPException(404,str(exc))

    @app.post("/projects/{name}/evidence", response_class=HTMLResponse)
    async def evidence_action(request: Request, name: str):
        from app import evidence_store as evidence
        project=get_project_or_404(name)
        form=await request.form()
        try:
            if form.get("action")=="configure":
                evidence.configure(project,form.get("enabled")=="on",int(form.get("max_text",1048576)),
                    int(form.get("quota",1073741824)),int(form.get("retention_days",30)))
                message="Evidence capture settings saved."
            elif form.get("action")=="retain" and form.get("confirm")=="on":
                message=str(evidence.retain(project))
            else:
                raise ValueError("unknown action or missing retention confirmation")
            return templates.TemplateResponse(request,"evidence.html",{
                "project_name":name,"config":evidence.settings(project),"q":"",
                "rows":evidence.list_evidence(project),"detail":None,"body":"","message":message},
                headers={"Cache-Control":"no-store"})
        except (ValueError,OSError) as exc:
            raise HTTPException(400,str(exc))

    @app.get("/projects/{name}/priorities", response_class=HTMLResponse)
    def priorities_page(request: Request, name: str):
        from app import prioritization
        project=get_project_or_404(name)
        return templates.TemplateResponse(request,"priorities.html",{
            "project_name":name,"alerts":prioritization.priorities(project),"options":prioritization.OPTIONS,
            "graph":prioritization.graph_hypotheses(project),"message":""},headers={"Cache-Control":"no-store"})

    @app.post("/projects/{name}/priorities", response_class=HTMLResponse)
    async def priorities_action(request: Request, name: str):
        from app import prioritization
        project=get_project_or_404(name)
        form=await request.form()
        try:
            prioritization.save_review(project,int(form.get("alert_id",0)),
                {key:str(form.get(key,"unknown")) for key in prioritization.OPTIONS},str(form.get("actor","operator")))
        except (ValueError,OSError) as exc:
            raise HTTPException(400,str(exc))
        return templates.TemplateResponse(request,"priorities.html",{
            "project_name":name,"alerts":prioritization.priorities(project),"options":prioritization.OPTIONS,
            "graph":prioritization.graph_hypotheses(project),"message":"Local context review saved."},
            headers={"Cache-Control":"no-store"})

    # ---- Cross-project watchlist (Phase 5, global) ----

    @app.get("/watchlist", response_class=HTMLResponse)
    def watchlist_page(request: Request, show: str = "unack"):
        from app import notify as _notify
        from app.watchlist import store as watch_store

        alerts = watch_store.list_alerts(
            acknowledged=None if show == "all" else False)
        grouped: OrderedDict[str, list] = OrderedDict()
        for a in alerts:
            grouped.setdefault(a["project_name"], []).append(a)
        return templates.TemplateResponse(request, "watchlist.html", {
            "request": request, "project_name": "",
            "grouped": grouped, "show": show,
            "counts": watch_store.counts(),
            "tech": watch_store.list_tech(),
            "sync_state": dict(_SYNC_STATE),
            "webhook": _notify.is_configured(),
        })

    @app.post("/watchlist/sync")
    def watchlist_sync():
        with _SCAN_LOCK:
            if _SYNC_STATE.get("running"):
                raise HTTPException(400, "a sync is already running")
            _SYNC_STATE.update({"running": True, "done": False, "error": None,
                                "current": 0, "total": 0, "label": "",
                                "summary": None})

        def _bg():
            from app.watchlist import sync as watch_sync

            def _progress(cur: int, total: int, label: str) -> None:
                with _SCAN_LOCK:
                    _SYNC_STATE.update({"current": cur, "total": total,
                                        "label": label})

            try:
                summary = watch_sync.sync_all(progress=_progress)
                with _SCAN_LOCK:
                    _SYNC_STATE.update({"running": False, "done": True,
                                        "summary": summary})
                try:
                    from app import notify as _notify
                    from app.watchlist import store as _store

                    counts = _store.counts()
                    _notify.alert_summary("all projects", counts["kev_unack"],
                                          counts["unacknowledged"])
                except (OSError, ValueError, RuntimeError) as exc:
                    log.warning("sync notify failed (ignored): %s", exc)
            except (OSError, ValueError, RuntimeError) as exc:
                log.exception("watchlist sync failed")
                with _SCAN_LOCK:
                    _SYNC_STATE.update({"running": False, "done": True,
                                        "error": str(exc)})
            except Exception as exc:  # noqa: BLE001 — never wedge `running`
                # sqlite3.Error and friends escaped the bounded tuple above and
                # left running=True forever, so every later sync was refused
                # with 400 until the server restarted (P5). Logged, recorded,
                # and the flag is always cleared.
                log.exception("watchlist sync failed with an unclassified error")
                with _SCAN_LOCK:
                    _SYNC_STATE.update({"running": False, "done": True,
                                        "error": f"{type(exc).__name__}: {exc}"})

        threading.Thread(target=_bg, daemon=True).start()
        return RedirectResponse("/watchlist", status_code=302)

    @app.get("/api/watchlist/status")
    def watchlist_status():
        with _SCAN_LOCK:
            return dict(_SYNC_STATE)

    @app.post("/watchlist/alerts/{alert_id}/ack")
    def watchlist_ack(alert_id: int):
        from app.watchlist import store as watch_store

        if not watch_store.acknowledge(alert_id):
            raise HTTPException(404, "unknown alert")
        return RedirectResponse("/watchlist", status_code=302)

    @app.post("/watchlist/alerts/ack-bulk")
    async def watchlist_ack_bulk(request: Request):
        """Acknowledge many alerts in one confirmed action."""
        from app.watchlist import store as watch_store

        form = await request.form()
        if str(form.get("confirm", "") or "") != "bulk":
            raise HTTPException(400, "bulk acknowledge requires confirmation")
        ids: list[int] = []
        for value in form.getlist("ids")[:1000]:
            try:
                ids.append(int(str(value)))
            except ValueError:
                continue
        if not ids:
            raise HTTPException(400, "tick at least one alert")
        acked = sum(1 for alert_id in ids if watch_store.acknowledge(alert_id))
        log.info("watchlist: %d of %d alerts acknowledged", acked, len(ids))
        return RedirectResponse("/watchlist", status_code=302)

    # ---- Fuzzer (Phase 6) ----

    @app.get("/projects/{name}/fuzzer", response_class=HTMLResponse)
    def fuzzer_page(request: Request, name: str, target: str = "",
                    method: str = "GET", data: str = "", bundle: int = 0):
        from app.fuzzer import runner, words

        project = get_project_or_404(name)
        picked = db.get_bundle(project.db_path, bundle) if bundle else None
        selected_1: list[str] = []
        if picked:
            try:
                selected_1 = [str(v) for v in json.loads(picked["sources"])]
            except (ValueError, TypeError):
                selected_1 = []
            picked["count"] = len(selected_1)
        bundles = db.list_bundles(project.db_path)
        for row in bundles:
            try:
                row["count"] = len(json.loads(row["sources"]))
            except (ValueError, TypeError):
                row["count"] = 0
        return templates.TemplateResponse(request, "fuzzer.html", {
            "request": request, "project_name": name,
            "inventory": words.list_wordlists(),
            "jobs": db.list_fuzz_jobs(project.db_path),
            "presets": db.list_presets(project.db_path),
            "bundles": bundles,
            "picked_bundle": picked, "selected_1": selected_1,
            "ffuf": runner.ffuf_available(),
            "default_rate": runner.DEFAULT_RATE,
            "prefill_target": target, "prefill_method": method.upper(),
            "prefill_data": data,
        })

    @app.get("/api/projects/{name}/fuzzer/wordlists/preview")
    def wordlist_preview(name: str, names: str = "", sort: bool = False,
                         include: str = "", exclude: str = ""):
        """What a merge of ``names`` would produce — no file, no request."""
        from app.fuzzer import words

        get_project_or_404(name)
        picked = [chunk for chunk in (names or "").split(",") if chunk.strip()]
        try:
            return words.merge_preview(
                picked, sort=sort, include=include or None,
                exclude=exclude or None)
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    @app.post("/projects/{name}/fuzzer/wordlists")
    async def wordlist_create(request: Request, name: str):
        """Add an operator payload list to an existing class (XSS, LFI, ...)."""
        from app.fuzzer import words

        get_project_or_404(name)
        form = await request.form()
        try:
            words.save_custom(
                str(form.get("cls", "custom") or "custom"),
                str(form.get("lname", "") or ""),
                str(form.get("content", "") or ""),
                replace=str(form.get("replace", "")).lower() in ("on", "1", "true"))
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return RedirectResponse(f"/projects/{name}/fuzzer#sources", status_code=302)

    @app.post("/projects/{name}/fuzzer/wordlists/delete")
    async def wordlist_delete(request: Request, name: str):
        from app.fuzzer import words

        get_project_or_404(name)
        form = await request.form()
        try:
            removed = words.delete_custom(str(form.get("cls", "") or ""),
                                          str(form.get("lname", "") or ""))
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        if not removed:
            raise HTTPException(404, "unknown custom wordlist")
        return RedirectResponse(f"/projects/{name}/fuzzer#sources", status_code=302)

    @app.post("/projects/{name}/fuzzer/bundles")
    async def bundle_create(request: Request, name: str):
        """Save a multi-source selection (e.g. all XSS payloads) once."""
        from app.fuzzer import words

        project = get_project_or_404(name)
        form = await request.form()
        sources = [str(v) for v in form.getlist("bsources")]
        include = str(form.get("binclude", "") or "").strip() or None
        exclude = str(form.get("bexclude", "") or "").strip() or None
        try:
            words.compile_filter(include, "include filter")
            words.compile_filter(exclude, "exclude filter")
            bundle_id = db.create_bundle(
                project.db_path, str(form.get("bname", "") or ""),
                str(form.get("bcls", "custom") or "custom"), sources,
                sort=bool(form.get("bsort")), include=include,
                exclude=exclude)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return RedirectResponse(f"/projects/{name}/fuzzer?bundle={bundle_id}#sources",
                                status_code=302)

    @app.post("/projects/{name}/fuzzer/bundles/{bundle_id}/delete")
    def bundle_delete(name: str, bundle_id: int):
        project = get_project_or_404(name)
        if not db.delete_bundle(project.db_path, bundle_id):
            raise HTTPException(404, "unknown bundle")
        return RedirectResponse(f"/projects/{name}/fuzzer#sources", status_code=302)

    @app.post("/projects/{name}/fuzzer/presets")
    async def preset_create(request: Request, name: str):
        from app.fuzzer import runner, words

        project = get_project_or_404(name)
        form = await request.form()
        pname = str(form.get("pname", "") or "")
        ptarget = str(form.get("ptarget", "") or "").strip() or "AUTO"
        pmode = str(form.get("pmode", "single") or "single")
        try:
            prate = int(str(form.get("prate", runner.DEFAULT_RATE) or runner.DEFAULT_RATE))
        except ValueError:
            raise HTTPException(400, "rate must be a number")
        pw1 = [str(v) for v in form.getlist("pw1")]
        pw2 = [str(v) for v in form.getlist("pw2")]
        try:
            prec = int(str(form.get("precursion", runner.DEFAULT_RECURSION_DEPTH)
                           or runner.DEFAULT_RECURSION_DEPTH))
        except ValueError:
            raise HTTPException(400, "recursion depth must be a number")
        pcheck = str(form.get("pcheck", "") or "").strip() or None
        if pcheck not in (None, "lfi"):
            raise HTTPException(400, "bad content check")
        try:
            poptions = runner._form_options(
                str(form.get("pmethod", "GET") or "GET"),
                str(form.get("ppost_data", "") or ""),
                str(form.get("pheaders", "") or ""),
                str(form.get("pproxy", "") or ""),
                str(form.get("pfilter_sizes", "") or ""),
                str(form.get("pfilter_words", "") or ""),
                form.get("pcalibrate"))
            pinclude = str(form.get("pinclude", "") or "").strip() or None
            pexclude = str(form.get("pexclude", "") or "").strip() or None
            words.compile_filter(pinclude, "include filter")
            words.compile_filter(pexclude, "exclude filter")
            poptions.update({"word_sort": bool(form.get("psort")),
                             "word_include": pinclude or "",
                             "word_exclude": pexclude or ""})
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        if ptarget != "AUTO":
            try:
                runner.target_host(ptarget)
            except ValueError as exc:
                raise HTTPException(400, str(exc))
            if "FUZZ" not in ptarget and not (
                    poptions["method"] == "POST" and "FUZZ" in poptions["post_data"]):
                raise HTTPException(400, "template must contain FUZZ (URL or POST "
                                         "body) or be AUTO")
        if pmode == "cluster" and not runner.ffuf_available():
            raise HTTPException(400, "cluster needs ffuf")
        if not pw1:
            raise HTTPException(400, "pick at least one wordlist")
        try:
            await asyncio.to_thread(
                db.create_preset, project.db_path, pname, ptarget, pmode, pw1,
                pw2 or None, prate, recursion_depth=prec,
                content_check=pcheck, options=poptions)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return RedirectResponse(f"/projects/{name}/fuzzer", status_code=302)

    @app.post("/projects/{name}/fuzzer/presets/{preset_id}/delete")
    def preset_delete(name: str, preset_id: int):
        project = get_project_or_404(name)
        if not db.delete_preset(project.db_path, preset_id):
            raise HTTPException(404, "unknown preset")
        return RedirectResponse(f"/projects/{name}/fuzzer", status_code=302)

    @app.post("/projects/{name}/fuzzer")
    async def fuzzer_start(request: Request, name: str):
        from app.fuzzer import runner

        project = get_project_or_404(name)
        form = await request.form()
        target = str(form.get("target", "")).strip()
        mode = str(form.get("mode", "single")).strip()
        try:
            rate = int(str(form.get("rate", runner.DEFAULT_RATE) or runner.DEFAULT_RATE))
        except ValueError:
            raise HTTPException(400, "rate must be a number")
        from app import target_budget
        rate = target_budget.cap_rate(project, rate)
        approved_by = str(form.get("approved_by", "")).strip() or "operator"
        lists_1 = [str(v) for v in form.getlist("w1")]
        lists_2 = [str(v) for v in form.getlist("w2")]
        try:
            recursion_depth = int(str(form.get("recursion", runner.DEFAULT_RECURSION_DEPTH)
                                      or runner.DEFAULT_RECURSION_DEPTH))
        except ValueError:
            raise HTTPException(400, "recursion depth must be a number")
        content_check = str(form.get("content_check", "") or "").strip() or None
        if content_check not in (None, "lfi"):
            raise HTTPException(400, "bad content check")
        try:
            options = runner._form_options(
                str(form.get("method", "GET") or "GET"),
                str(form.get("post_data", "") or ""),
                str(form.get("headers", "") or ""),
                str(form.get("proxy", "") or ""),
                str(form.get("filter_sizes", "") or ""),
                str(form.get("filter_words", "") or ""),
                form.get("calibrate"))
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        bundle = None
        bundle_raw = str(form.get("bundle", "") or "").strip()
        if bundle_raw.isdigit():
            bundle = db.get_bundle(project.db_path, int(bundle_raw))
            if bundle:
                try:
                    extra = [str(v) for v in json.loads(bundle["sources"])]
                except (ValueError, TypeError):
                    extra = []
                lists_1 = list(dict.fromkeys(lists_1 + extra))
        word_sort = bool(form.get("wsort")) or bool(bundle and bundle["sort"])
        word_include = (str(form.get("winclude", "") or "").strip()
                        or (bundle["include"] if bundle else None))
        word_exclude = (str(form.get("wexclude", "") or "").strip()
                        or (bundle["exclude"] if bundle else None))
        try:
            job_id = runner.start_job(project, target, mode, lists_1,
                                      lists_2 or None, rate, approved_by,
                                      recursion_depth=recursion_depth,
                                      content_check=content_check,
                                      method=options["method"],
                                      post_data=options["post_data"],
                                      headers=options["headers"],
                                      proxy=options["proxy"],
                                      calibrate=options["calibrate"],
                                      filter_sizes=options["filter_sizes"],
                                      filter_words=options["filter_words"],
                                      word_sort=word_sort,
                                      word_include=word_include or None,
                                      word_exclude=word_exclude or None)
        except PermissionError as exc:
            raise HTTPException(400, f"scope refusal: {exc}")
        except (ValueError, OSError) as exc:
            raise HTTPException(400, str(exc))

        def _bg() -> None:
            events: list[dict] = []
            with _SCAN_LOCK:
                _prune_live_states(_FUZZ_STATE)
                _FUZZ_STATE[(name, job_id)] = {"events": events, "done": False,
                                       "error": None, "project": name}

            def _on_event(ev: dict) -> None:
                with _SCAN_LOCK:
                    st = _FUZZ_STATE.get((name, job_id))
                    if st is not None:
                        st["events"].append(ev)
                        if len(st["events"]) > MAX_ITEM_EVENTS:
                            st["events"].pop(0)

            try:
                result = runner.run_job(project, job_id, on_event=_on_event)
                with _SCAN_LOCK:
                    st = _FUZZ_STATE.get((name, job_id))
                    if st is not None:
                        st["done"] = True
                        if result and result.get("error"):
                            st["error"] = str(result["error"])[:500]
            except (OSError, ValueError, RuntimeError) as exc:
                log.exception("fuzz job %d crashed", job_id)
                with _SCAN_LOCK:
                    _FUZZ_STATE[(name, job_id)]["done"] = True
                    _FUZZ_STATE[(name, job_id)]["error"] = str(exc)

        threading.Thread(target=_bg, daemon=True).start()
        return RedirectResponse(
            f"/projects/{name}/fuzzer/jobs/{job_id}", status_code=302)

    @app.post("/projects/{name}/fuzzer/lfi-sweep")
    async def fuzzer_lfi_sweep(request: Request, name: str):
        """Built-in "LFI sweep" Saved Mode: one job per parameterized endpoint
        found by param_discovery, content-checked, never status-only."""
        from app.fuzzer import runner

        project = get_project_or_404(name)
        form = await request.form()
        approved_by = str(form.get("approved_by", "") or "").strip() or "operator"
        try:
            rate = int(str(form.get("rate", runner.DEFAULT_RATE) or runner.DEFAULT_RATE))
        except ValueError:
            raise HTTPException(400, "rate must be a number")

        def _bg() -> None:
            try:
                runner.run_lfi_sweep(project, approved_by, rate)
            except (OSError, ValueError, RuntimeError) as exc:
                log.exception("lfi sweep crashed for project %s", name)

        threading.Thread(target=_bg, daemon=True).start()
        return RedirectResponse(f"/projects/{name}/fuzzer", status_code=302)

    @app.get("/projects/{name}/fuzzer/jobs/{job_id}", response_class=HTMLResponse)
    def fuzz_job_page(request: Request, name: str, job_id: int):
        project = get_project_or_404(name)
        job = db.get_fuzz_job(project.db_path, job_id)
        if job is None:
            raise HTTPException(404, "unknown fuzz job")
        return templates.TemplateResponse(request, "fuzz_job.html", {
            "request": request, "project_name": name, "job": job,
            "ws_url": f"/ws/projects/{name}/fuzzer/jobs/{job_id}",
        })

    @app.get("/api/projects/{name}/fuzzer/jobs/{job_id}/status")
    def fuzz_job_status(name: str, job_id: int):
        project = get_project_or_404(name)
        job = db.get_fuzz_job(project.db_path, job_id)
        if job is None:
            raise HTTPException(404, "unknown fuzz job")
        with _SCAN_LOCK:
            st = dict(_FUZZ_STATE.get((name, job_id), {"events": [], "done": False,
                                               "error": None}))
        if job["status"] in ("done", "partial", "failed"):
            st["done"] = True
        st["job"] = job
        return st

    @app.websocket("/ws/projects/{name}/fuzzer/jobs/{job_id}")
    async def fuzz_job_ws(websocket: WebSocket, name: str, job_id: int):
        await websocket.accept()
        try:
            project = get_project_or_404(name)
            if await asyncio.to_thread(db.get_fuzz_job, project.db_path, job_id) is None:
                await websocket.close(code=4404)
                return
        except HTTPException:
            await websocket.close(code=4404)
            return
        try:
            for _ in range(3600):  # up to ~1h for big lists at low rates
                project = get_project_or_404(name)
                job = await asyncio.to_thread(db.get_fuzz_job, project.db_path, job_id)
                with _SCAN_LOCK:
                    st = dict(_FUZZ_STATE.get((name, job_id), {"events": [], "done": False,
                                                       "error": None}))
                if job and job["status"] in ("done", "partial", "failed"):
                    st["done"] = True
                st["job"] = job
                await websocket.send_json(st)
                if st["done"]:
                    break
                await asyncio.sleep(1)
        except WebSocketDisconnect:
            pass

    # ---- Playbook library + write-up ingestion (Phase 7, global) ----

    @app.get("/playbooks", response_class=HTMLResponse)
    def playbook_library(request: Request, q: str = "", category: str = "",
                         tier: str = ""):
        from app import playbook_engine

        valid, invalid = playbook_engine.load_playbooks_with_errors()
        ql = q.strip().lower()
        if ql:
            valid = [pb for pb in valid
                     if ql in pb.id.lower()
                     or ql in (pb.technique or "").lower()
                     or ql in " ".join(pb.steps or []).lower()
                     or ql in (pb.trigger.indicator or "").lower()
                     or ql in (pb.tool_hint or "").lower()]
        if category:
            valid = [pb for pb in valid if pb.category == category]
        if tier:
            valid = [pb for pb in valid if pb.tier == tier]
        machine_drafts = set()
        for pb in valid:
            if pb.tier != "draft":
                continue
            path = playbook_engine.find_playbook_file(pb.id)
            if (path is not None
                    and path.parent == playbook_engine.PLAYBOOKS_DRAFTS_DIR.resolve()):
                machine_drafts.add(pb.id)
        return templates.TemplateResponse(request, "playbooks.html", {
            "request": request, "project_name": "", "playbooks": valid,
            "invalid": invalid, "q": q, "category": category, "tier": tier,
            "tiers": ("draft", "tested", "trusted"),
            "categories": WSTG_CATEGORIES, "machine_drafts": machine_drafts,
        })

    @app.get("/playbooks/new", response_class=HTMLResponse)
    def playbook_new_form(request: Request):
        """Add one scenario by hand: no write-up and no model call needed."""
        blank = SimpleNamespace(
            id="", category="INFO", technique="", tool_hint="",
            confidence="medium", severity="medium", auto_try=False,
            requires_second_confirmation=False, source="manual", notes="",
            steps=[], exclude=[], references=[], tier="draft",
            trigger=SimpleNamespace(indicator="", context=""),
            verification=None, applies_to=None)
        return templates.TemplateResponse(request, "playbook_form.html", {
            "request": request, "project_name": "", "mode": "new",
            "vals": _vals_from_playbook(blank),
            "error": "", "is_new": True, "original_id": "",
            "source_note": "one scenario — saved as a draft with auto_try=false; "
                           "the library suggests it, it never runs by itself",
        })

    @app.get("/playbooks/import", response_class=HTMLResponse)
    def import_form(request: Request):
        from app import llm

        return templates.TemplateResponse(request, "import.html", {
            "request": request, "project_name": "", "llm": llm.describe(),
            "result": None, "error": "", "raw": "", "source_note": "",
        })

    @app.post("/playbooks/import", response_class=HTMLResponse)
    async def import_run(request: Request):
        from app import llm
        from app.ingestion import extractor
        from pydantic import ValidationError as _VE

        llm_info = llm.describe()
        form = await request.form()
        text = str(form.get("text", "") or "")
        url = str(form.get("url", "") or "")
        upload = form.get("file")
        filename = getattr(upload, "filename", "") or ""
        data = b""
        if filename:
            try:
                data = bytes(await upload.read(6_000_000))
            except (OSError, ValueError) as exc:
                return _import_page(request, templates, llm_info,
                                    f"upload read failed: {exc}", "", "")
        source_note = ("pasted text" if text.strip()
                       else (f"file {filename}" if filename else f"URL {url}"))
        try:
            if filename:
                writeup = extractor.read_upload(filename, data)
            elif url.strip():
                writeup = extractor.read_url(url)
            else:
                writeup = extractor.read_text_source(text)
        except (ValueError, RuntimeError) as exc:
            return _import_page(request, templates, llm_info, str(exc), "",
                                source_note)
        try:
            # A13 boundary: one write-up -> one draft -> one review form.
            # Multi-item volume is the batch CLI; never shadow-extract here.
            raw = extractor.extract_raw(writeup)
        except llm.LLMNotConfigured as exc:
            return _import_page(request, templates, llm_info, "STANDBY", "",
                                source_note, standby=str(exc))
        except RuntimeError as exc:
            return _import_page(request, templates, llm_info,
                                f"LLM provider trouble: {exc}", "", source_note)
        try:
            pb = extractor.parse_model_output(raw)
        except (ValueError, _VE) as exc:
            # Never silently discard: raw output + error stay on screen for
            # manual fix (save via the raw box below).
            return _import_page(request, templates, llm_info,
                                f"could not use model output: {exc}", raw,
                                source_note)
        from app.ingestion import provenance, safety
        report = safety.sanitize_playbook(pb)  # WEB-FORM lane: strip + count
        pb.tier = "draft"  # 16.1: machine-extracted drafts display as drafts
        pb.source = f"writeup: {source_note}"
        provenance.stamp_notes(pb, input_kind="writeup",
                               input_ref=source_note, extraction="llm")
        note = f"draft extracted from {source_note} — review, then save"
        if report["dropped"]:
            note += (f" · safety gate removed {report['dropped']} weapon-family "
                     f"line(s)/field(s): {', '.join(report['families'])}")
        return templates.TemplateResponse(request, "playbook_form.html", {
            "request": request, "project_name": "", "mode": "draft",
            "vals": _vals_from_playbook(pb),
            "error": "", "is_new": True, "original_id": pb.id,
            "source_note": note,
        })

    @app.post("/playbooks/import-offline", response_class=HTMLResponse)
    async def import_offline_run(request: Request):
        """16.3 offline parse: same three inputs, zero model calls.

        Always available (even with the LLM unconfigured) — deterministic
        heuristics fill the same draft-review form the LLM path uses.
        """
        from app import llm
        from app.ingestion import extractor, offline
        from pydantic import ValidationError as _VE

        llm_info = llm.describe()
        form = await request.form()
        text = str(form.get("text", "") or "")
        url = str(form.get("url", "") or "")
        upload = form.get("file")
        filename = getattr(upload, "filename", "") or ""
        data = b""
        if filename:
            try:
                data = bytes(await upload.read(6_000_000))
            except (OSError, ValueError) as exc:
                return _import_page(request, templates, llm_info,
                                    f"upload read failed: {exc}", "", "")
        source_note = ("pasted text" if text.strip()
                       else (f"file {filename}" if filename else f"URL {url}"))
        try:
            if filename:
                writeup = extractor.read_upload(filename, data)
            elif url.strip():
                writeup = extractor.read_url(url)
            else:
                writeup = extractor.read_text_source(text)
        except (ValueError, RuntimeError) as exc:
            return _import_page(request, templates, llm_info, str(exc), "",
                                source_note)
        try:
            pb, report = offline.extract_offline(writeup)
        except (ValueError, _VE) as exc:
            return _import_page(request, templates, llm_info,
                                f"offline parse failed: {exc}", "", source_note)
        from app.ingestion import provenance
        pb.tier = "draft"
        pb.source = f"writeup: {source_note}"
        provenance.stamp_notes(pb, input_kind="writeup",
                               input_ref=source_note, extraction="offline")
        return templates.TemplateResponse(request, "playbook_form.html", {
            "request": request, "project_name": "", "mode": "draft",
            "vals": _vals_from_playbook(pb),
            "error": "", "is_new": True, "original_id": pb.id,
            "source_note": f"offline draft from {source_note} "
                           f"({report['dropped_steps']} weapon line(s) dropped, "
                           f"{report['skipped_blocks']} block(s) skipped) — review, then save",
        })

    @app.post("/playbooks/save-raw", response_class=HTMLResponse)
    async def save_raw(request: Request):
        from app import llm
        from app.ingestion import extractor

        llm_info = llm.describe()
        form = await request.form()
        raw = str(form.get("raw", "") or "")
        overwrite = str(form.get("overwrite", "")) in ("on", "true", "1")
        try:
            data = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            return _import_page(request, templates, llm_info,
                                f"bad YAML: {exc}", raw, "manual fix")
        if not isinstance(data, dict):
            return _import_page(request, templates, llm_info,
                                "not a YAML mapping", raw, "manual fix")
        try:
            path = extractor.save_playbook(data, overwrite=overwrite)
        except ValidationError as exc:
            errs = exc.errors()
            detail = "; ".join(f"{e['loc']}: {e['msg']}" for e in errs[:3])
            return _import_page(request, templates, llm_info,
                                f"schema failure: {detail}", raw, "manual fix")
        except (FileExistsError, ValueError, OSError) as exc:
            return _import_page(request, templates, llm_info,
                                str(exc), raw, "manual fix")
        return RedirectResponse(f"/playbooks/{path.stem}", status_code=302)

    @app.post("/playbooks/save-form", response_class=HTMLResponse)
    async def playbook_draft_save(request: Request):
        """Save a reviewed draft as a NEW playbook file."""
        from app.ingestion import extractor

        form = await request.form()
        data = _playbook_dict_from_form(form)
        overwrite = str(form.get("overwrite", "")) in ("on", "true", "1")
        vals = _vals_from_playbook(SimpleNamespace(
            **{**data, "trigger": SimpleNamespace(**data["trigger"])}))

        def _form_error(message: str):
            return templates.TemplateResponse(request, "playbook_form.html", {
                "request": request, "project_name": "", "mode": "draft",
                "vals": vals, "error": message,
                "is_new": True, "original_id": data.get("id", ""),
                "source_note": "reviewed draft — fix and save again",
            })

        try:
            path = extractor.save_playbook(data, overwrite=overwrite)
        except ValidationError as exc:
            errs = exc.errors()
            return _form_error("; ".join(f"{e['loc']}: {e['msg']}" for e in errs[:5]))
        except (FileExistsError, ValueError, OSError) as exc:
            return _form_error(str(exc))
        suffix = "?notice=auto_try_refused" if _auto_try_requested(form) else ""
        return RedirectResponse(f"/playbooks/{path.stem}{suffix}", status_code=302)

    @app.get("/playbooks/{playbook_id}", response_class=HTMLResponse)
    def playbook_view(request: Request, playbook_id: str, notice: str = ""):
        from app import playbook_engine

        lib = {pb.id: pb for pb in playbook_engine.load_playbooks()}
        pb = lib.get(playbook_id)
        if pb is None:
            raise HTTPException(404, "unknown playbook")
        note = ("auto_try was refused: this form always saves auto_try=false — "
                "execution stays approval-gated.") if notice == "auto_try_refused" else ""
        path = playbook_engine.find_playbook_file(pb.id)
        machine_draft = (pb.tier == "draft" and path is not None and
                         path.parent == playbook_engine.PLAYBOOKS_DRAFTS_DIR.resolve())
        return templates.TemplateResponse(request, "playbook_view.html", {
            "request": request, "project_name": "", "pb": pb, "notice": note,
            "machine_draft": machine_draft,
        })

    @app.post("/playbooks/{playbook_id}/reject", response_class=HTMLResponse)
    async def playbook_reject(request: Request, playbook_id: str):
        """The ONE confirmed reject control (A7 + M-3): drafts dir only.

        Server-side preconditions: tier=draft, the resolved file lives
        directly under PLAYBOOKS_DRAFTS_DIR, and the posted confirm value
        equals the id. Deletes that file and appends one inert log line.
        """
        from app import playbook_engine
        from app.ingestion import provenance

        form = await request.form()
        if str(form.get("confirm", "") or "") != playbook_id:
            raise HTTPException(400, "reject requires confirmation")
        lib = {pb.id: pb for pb in playbook_engine.load_playbooks()}
        pb = lib.get(playbook_id)
        path = playbook_engine.find_playbook_file(playbook_id)
        drafts_root = playbook_engine.PLAYBOOKS_DRAFTS_DIR.resolve()
        if (pb is None or pb.tier != "draft" or path is None
                or path.parent != drafts_root):
            raise HTTPException(
                400, "reject is limited to draft files inside playbooks_drafts/")
        path.unlink()
        reason = " ".join(str(form.get("reason", "") or "").split())[:500]
        line = (f"{provenance.now_iso()} | {provenance.source_prefix(pb.source)}"
                f" | {pb.id} | {reason}\n")
        with (drafts_root / "rejected.log").open("a", encoding="utf-8") as handle:
            handle.write(line)
        return RedirectResponse("/playbooks?tier=draft", status_code=302)

    @app.post("/playbooks/bulk-reject")
    async def playbook_bulk_reject(request: Request):
        """Reject several machine drafts at once (drafts directory only).

        The single reject route asks for the id as confirmation; this one asks
        for the literal ``bulk`` and applies the same per-file preconditions,
        so a crafted id can never delete a curated playbook.
        """
        from app import playbook_engine
        from app.ingestion import provenance

        form = await request.form()
        if str(form.get("confirm", "") or "") != "bulk":
            raise HTTPException(400, "bulk reject requires confirmation")
        ids = [str(v) for v in form.getlist("ids")][:500]
        if not ids:
            raise HTTPException(400, "tick at least one draft")
        lib = {pb.id: pb for pb in playbook_engine.load_playbooks()}
        drafts_root = playbook_engine.PLAYBOOKS_DRAFTS_DIR.resolve()
        reason = " ".join(str(form.get("reason", "") or "").split())[:500]
        removed = 0
        for playbook_id in ids:
            pb = lib.get(playbook_id)
            path = playbook_engine.find_playbook_file(playbook_id)
            if (pb is None or pb.tier != "draft" or path is None
                    or path.parent != drafts_root):
                continue
            path.unlink()
            removed += 1
            line = (f"{provenance.now_iso()} | "
                    f"{provenance.source_prefix(pb.source)} | {pb.id} | "
                    f"bulk: {reason}\n")
            with (drafts_root / "rejected.log").open("a", encoding="utf-8") as handle:
                handle.write(line)
        log.info("bulk reject: %d of %d draft(s) removed", removed, len(ids))
        return RedirectResponse("/playbooks?tier=draft", status_code=302)

    @app.get("/playbooks/{playbook_id}/edit", response_class=HTMLResponse)
    def playbook_edit_form(request: Request, playbook_id: str):
        from app import playbook_engine

        lib = {pb.id: pb for pb in playbook_engine.load_playbooks()}
        pb = lib.get(playbook_id)
        if pb is None:
            raise HTTPException(404, "unknown playbook")
        return templates.TemplateResponse(request, "playbook_form.html", {
            "request": request, "project_name": "", "mode": "edit",
            "vals": _vals_from_playbook(pb),
            "error": "", "is_new": False, "original_id": pb.id, "source_note": "",
        })

    @app.post("/playbooks/{playbook_id}/edit", response_class=HTMLResponse)
    async def playbook_edit_save(request: Request, playbook_id: str):
        from app import playbook_engine
        from app.ingestion import extractor

        lib = {pb.id: pb for pb in playbook_engine.load_playbooks()}
        pb = lib.get(playbook_id)
        if pb is None:
            raise HTTPException(404, "unknown playbook")
        form = await request.form()
        data = _playbook_dict_from_form(form, force_id=playbook_id)
        vals = _vals_from_playbook(SimpleNamespace(
            **{**data, "trigger": SimpleNamespace(**data["trigger"])}))

        def _form_error(message: str):
            return templates.TemplateResponse(request, "playbook_form.html", {
                "request": request, "project_name": "", "mode": "edit",
                "vals": vals, "error": message,
                "is_new": False, "original_id": playbook_id, "source_note": "",
            })

        try:
            extractor.save_playbook(data, overwrite=True)
        except ValidationError as exc:
            errs = exc.errors()
            return _form_error("; ".join(f"{e['loc']}: {e['msg']}" for e in errs[:5]))
        except (ValueError, OSError) as exc:
            return _form_error(str(exc))
        suffix = "?notice=auto_try_refused" if _auto_try_requested(form) else ""
        return RedirectResponse(f"/playbooks/{playbook_id}{suffix}", status_code=302)

    # ---- Technique cards: manual entry, no model call (Track C2) ----

    def _technique_form(request: Request, vals: dict, error: str,
                        warnings: list[str] | None = None):
        from app.techniques import manual
        return templates.TemplateResponse(request, "technique_form.html", {
            "request": request, "project_name": "", "vals": vals,
            "error": error, "warnings": list(warnings or ()),
            "choices": manual.vocabulary(),
        })

    @app.get("/techniques", response_class=HTMLResponse)
    def technique_library(request: Request, saved: str = ""):
        from app.techniques import classify, loader, manual

        result = loader.load_packs(manual.PACKS_DIR)
        report = classify.classify_packs(result.packs, result.errors)
        return templates.TemplateResponse(request, "techniques.html", {
            "request": request, "project_name": "", "packs": result.packs,
            "errors": result.errors, "saved": saved,
            "directory": str(manual.PACKS_DIR),
            "verdicts": report.by_id(), "summary": report.counts(),
            "kinds": classify.OUTPUT_KINDS,
        })

    @app.get("/techniques/new", response_class=HTMLResponse)
    def technique_new_form(request: Request):
        from app.techniques import manual

        return _technique_form(request, manual.blank_values(), "")

    @app.post("/techniques/new", response_class=HTMLResponse)
    async def technique_new_save(request: Request):
        """One hand-written card: validate, then write.  No LLM, no htmx."""
        from app.techniques import manual
        from app.techniques.schema import PackError

        form = await request.form()
        intent = str(form.get("intent", ""))
        if intent == "extract":
            from app.techniques import extract

            found = extract.extract(str(form.get("writeup", "") or ""))
            vals = manual.values_from_form(form)
            vals.update({key: value for key, value in found["values"].items()
                         if value not in ("", [], None)})
            vals["writeup"] = str(form.get("writeup", "") or "")
            return _technique_form(
                request, vals,
                "extracted a draft from the write-up — review every field, "
                "especially the oracle, before saving", found["warnings"])
        if intent == "parse":
            try:
                parsed = manual.parse_http_request(
                    str(form.get("raw_request", "") or ""))
            except ValueError as exc:
                return _technique_form(request, manual.values_from_form(form),
                                       f"could not parse the request: {exc}")
            vals = manual.values_from_form(form)
            vals.update(manual.values_from_request(parsed))
            return _technique_form(
                request, vals,
                f"parsed {parsed.method} {parsed.path} — review the proposed "
                "mutate rows, then save")
        data = manual.form_to_pack(form)
        overwrite = str(form.get("overwrite", "")) in ("on", "true", "1")
        try:
            path = manual.save_pack(data, overwrite=overwrite)
        except (PackError, FileExistsError, OSError) as exc:
            return _technique_form(request, manual.values_from_form(form),
                                   str(exc))
        return RedirectResponse(f"/techniques?saved={path.stem}",
                                status_code=302)

    @app.get("/projects/{name}/techniques", response_class=HTMLResponse)
    def project_techniques(request: Request, name: str, ran: str = ""):
        from app.techniques import loader, planner, run

        project = get_project_or_404(name)
        packs = loader.load_packs().packs
        return templates.TemplateResponse(request, "techniques_project.html", {
            "request": request, "project_name": name,
            "plan": planner.plan(project, packs=packs),
            "policy": run.policy(project), "policies": run.POLICIES,
            "recent": run.recent(project), "ran": ran,
        })

    @app.post("/projects/{name}/techniques")
    def project_techniques_action(name: str, action: str = Form(""),
                                  policy: str = Form(""),
                                  pack_id: str = Form(""),
                                  endpoint: str = Form(""),
                                  approved: str = Form("")):
        """Policy change or one explicit run (sync: FastAPI threadpool)."""
        from app.techniques import loader, run, target_model

        project = get_project_or_404(name)
        if action == "policy":
            try:
                run.set_policy(project, policy)
            except ValueError as exc:
                raise HTTPException(400, str(exc))
            return RedirectResponse(f"/projects/{name}/techniques",
                                    status_code=302)
        if action != "run":
            raise HTTPException(400, "unknown action")
        pack = loader.load_packs().by_id().get(pack_id.strip())
        if pack is None:
            raise HTTPException(404, f"unknown card {pack_id!r}")
        endpoint_facts = next(
            (item for item in target_model.endpoints(project)
             if item.url == endpoint.strip()), None)
        if endpoint_facts is None:
            raise HTTPException(
                400, "that endpoint is not in this project's inventory")
        run.execute(project, pack, endpoint_facts,
                    approved=approved in ("on", "true", "1"))
        return RedirectResponse(
            f"/projects/{name}/techniques?ran={pack.id}", status_code=302)

    # ---- Diff / monitoring view (Phase 9) ----

    @app.get("/projects/{name}/diff", response_class=HTMLResponse)
    def diff_view(request: Request, name: str, a: str = "", b: str = ""):
        from app import diff as _diff

        project = get_project_or_404(name)
        scans = db.list_scans(project.db_path, 50)
        scan_a = int(a) if a.strip().isdigit() else None
        scan_b = int(b) if b.strip().isdigit() else None
        if scan_a is None or scan_b is None:
            scan_a, scan_b = _diff.last_two_scans(project.db_path)
        result = {"new": [], "changed": [], "gone": []}
        if scan_a is not None and scan_b is not None:
            try:
                result = _diff.diff_scans(project.db_path, scan_a, scan_b, record=False)
            except (OSError, ValueError) as exc:
                log.warning("diff failed (ignored): %s", exc)
        return templates.TemplateResponse(request, "diff.html", {
            "request": request, "project_name": name, "scans": scans,
            "a": scan_a, "b": scan_b, "result": result,
        })

    # ---- Report (Phase 9) ----

    @app.get("/projects/{name}/report", response_class=HTMLResponse)
    def report_view(request: Request, name: str):
        from app import report as _report

        project = get_project_or_404(name)
        return templates.TemplateResponse(request, "report.html", {
            "request": request, "project_name": name,
            "rep": _report.build_report(project),
        })

    @app.get("/projects/{name}/report.md")
    def report_markdown(name: str):
        from fastapi.responses import PlainTextResponse

        from app import report as _report

        project = get_project_or_404(name)
        return PlainTextResponse(_report.to_markdown(_report.build_report(project)),
                                 media_type="text/markdown")

    @app.get("/projects/{name}/report.csv")
    def report_csv(name: str):
        from fastapi.responses import PlainTextResponse

        from app import report as _report

        project = get_project_or_404(name)
        body = _report.export_csv(_report.build_report(project))
        return PlainTextResponse(
            body, media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{name}-report.csv"'})

    @app.get("/projects/{name}/report.json")
    def report_json(name: str):
        """The same plain-data report the HTML page renders, for scripts."""
        from app import report as _report

        project = get_project_or_404(name)
        return JSONResponse(_report.build_report(project))

    @app.get("/projects/{name}/report.sarif")
    def report_sarif(name: str):
        """SARIF 2.1.0 for CI/code-scanning import (no re-test, local data)."""
        from app import report as _report

        project = get_project_or_404(name)
        body = _report.to_sarif(_report.build_report(project))
        return JSONResponse(
            body, media_type="application/sarif+json",
            headers={"Content-Disposition":
                     f'attachment; filename="{name}.sarif"'})

    @app.get("/projects/{name}/report-jira.csv")
    def report_jira_csv(name: str):
        """Jira-compatible import file, generated locally — no Jira API call."""
        from fastapi.responses import PlainTextResponse

        from app import report as _report

        project = get_project_or_404(name)
        body = _report.export_jira_csv(_report.build_report(project))
        return PlainTextResponse(
            body, media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition":
                     f'attachment; filename="{name}-jira-import.csv"'})

    # ---- AI Chat: read tools + explicit, project-bound control mode ----

    @app.get("/chat", response_class=HTMLResponse)
    def chat_form(request: Request, project: str = "", session_id: str = ""):
        import uuid
        from app import llm, ai_control
        selected = get_project_or_404(project) if project else None
        try:
            session_id = str(uuid.UUID(session_id)) if session_id else str(uuid.uuid4())
        except ValueError:
            raise HTTPException(400,"Invalid chat session")
        return templates.TemplateResponse(request,"chat.html",{
            "request":request,"project_name":"","llm":llm.describe(),"project":project,
            "question":"","answer":"","trace":[],"error":"","allow_control":bool(project),
            "allow_propose":False,
            "session_id":session_id,"request_id":str(uuid.uuid4()),
            "history":ai_control.history(selected,session_id) if selected else [],
            "actions":ai_control.list_actions(selected) if selected else []})

    @app.get("/api/projects/{name}/ai/actions")
    def ai_actions(name: str):
        from app import ai_control
        return {"actions":ai_control.list_actions(get_project_or_404(name))}

    @app.post("/chat", response_class=HTMLResponse)
    async def chat_run(request: Request):
        import asyncio
        import uuid
        from app import chat as _chat, llm, ai_control
        from app.ingestion import extractor
        form = await request.form()
        question = str(form.get("question","") or "")
        project = str(form.get("project","") or "").strip()
        allow_control = form.get("allow_control") == "on"
        allow_propose = allow_control and form.get("allow_propose") == "on"
        selected = get_project_or_404(project) if project else None
        session_id = str(form.get("session_id","") or "")
        request_id = str(form.get("request_id","") or "")
        def render(answer="",trace=None,error="",standby=""):
            return templates.TemplateResponse(request,"chat.html",{
                "request":request,"project_name":"","llm":llm.describe(),"project":project,
                "question":question,"answer":answer,"trace":trace or [],"error":error,"standby":standby,
                "allow_control":allow_control,"allow_propose":allow_propose,
                "session_id":session_id or str(uuid.uuid4()),
                "request_id":str(uuid.uuid4()),"history":ai_control.history(selected,session_id) if selected else [],
                "actions":ai_control.list_actions(selected) if selected else []})
        try:
            session_id = str(uuid.UUID(session_id)) if session_id else str(uuid.uuid4())
            request_id = str(uuid.UUID(request_id)) if request_id else str(uuid.uuid4())
            text = str(form.get("writeup_text","") or "").strip()
            url = str(form.get("writeup_url","") or "").strip()
            upload = form.get("writeup_file")
            has_upload = bool(upload and getattr(upload,"filename",None))
            if sum((bool(text),bool(url),has_upload))>1:
                raise ValueError("Provide one write-up source: text, URL or file")
            source = "operator chat message"
            if has_upload:
                data = await upload.read(extractor.MAX_UPLOAD_BYTES+1)
                text = await asyncio.to_thread(extractor.read_upload,upload.filename,data)
                source = "uploaded " + Path(upload.filename).name
            elif url:
                text = await asyncio.to_thread(extractor.read_url,url)
                source = url
            elif text:
                text = extractor.read_text_source(text)
                source = "pasted write-up"
            if not question.strip() and text:
                question = "Extract the testing techniques from this write-up and add the new playbooks to our library."
            out = await asyncio.to_thread(_chat.run_conversation,question,project,
                                         allow_control=allow_control,allow_propose=allow_propose,
                                         writeup=text,source=source,
                                         session_id=session_id,request_id=request_id)
            session_id = out["session_id"]
            return render(out.get("answer",""),out.get("trace",[]),"Provider error" if out.get("error") else "")
        except llm.LLMNotConfigured as exc:
            return render(error="STANDBY",standby=str(exc))
        except (ValueError,OSError,RuntimeError,sqlite3.Error) as exc:
            return render(error=str(exc))

    # ---- Encoder toolbox: manual use of the same decoders scans rely on ----

    @app.get("/tools/encoder", response_class=HTMLResponse)
    def encoder_form(request: Request):
        from app import encoder as _enc
        return templates.TemplateResponse(request, "encoder.html", {
            "request": request, "project_name": "", "codecs": _enc.list_codecs(),
            "codec": "base64", "direction": "decode", "text": "", "key": "",
            "result": "", "error": ""})

    @app.post("/tools/encoder", response_class=HTMLResponse)
    async def encoder_run(request: Request):
        from app import encoder as _enc
        form = await request.form()
        codec = str(form.get("codec", "base64") or "base64")
        direction = str(form.get("direction", "decode") or "decode")
        text = str(form.get("text", "") or "")
        key = str(form.get("key", "") or "")
        result, error = "", ""
        try:
            result = _enc.convert(codec, text, direction, key or None)
        except (ValueError, UnicodeError) as exc:
            error = str(exc)
        return templates.TemplateResponse(request, "encoder.html", {
            "request": request, "project_name": "", "codecs": _enc.list_codecs(),
            "codec": codec, "direction": direction, "text": text, "key": key,
            "result": result, "error": error})

    @app.post("/api/encode")
    async def encode_api(request: Request):
        from app import encoder as _enc
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(400, "body must be JSON")
        if not isinstance(body, dict):
            raise HTTPException(400, "body must be a JSON object")
        try:
            result = _enc.convert(str(body.get("codec", "base64")),
                                  str(body.get("text", "")),
                                  str(body.get("direction", "decode") or "decode"),
                                  body.get("key"))
        except (ValueError, UnicodeError) as exc:
            raise HTTPException(400, str(exc))
        return {"codec": body.get("codec"), "direction": body.get("direction", "decode"),
                "result": result}

    # ---- System: self-restart reloads edited code without leaving the box ----

    process_started = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())

    @app.get("/api/system/mutation")
    def system_mutation():
        from app import mutation
        return {"policy": mutation.policy(), "scope": mutation.scope(),
                "config": str(mutation._config_path())}

    @app.post("/system/mutation")
    async def configure_mutation(request: Request):
        from app import mutation
        form = await request.form()
        try:
            mutation.set_policy(str(form.get("policy", "")),
                                str(form.get("scope", "")))
        except (OSError, ValueError) as exc:
            raise HTTPException(400, str(exc))
        return RedirectResponse("/system", status_code=303)

    @app.get("/system/budgets")
    def system_budgets():
        from app.budget import Budget
        return {"hosts": Budget().snapshot()}

    @app.post("/system/budgets")
    async def configure_budget(request: Request):
        from app.budget import Budget
        form = await request.form()
        try:
            budget = Budget()
            host = str(form.get("host", ""))
            rate, burst, inflight = (float(form.get("rate", 2)),
                                     int(form.get("burst", 2)),
                                     int(form.get("inflight", 2)))
            if str(form.get("reset", "")) == "on":
                budget.reset_adaptive(host, rate, burst, inflight)
            else:
                budget.configure(host, rate, burst, inflight)
        except (ValueError, TypeError) as exc:
            raise HTTPException(400, str(exc))
        return RedirectResponse("/system", status_code=303)

    @app.get("/projects/{name}/browser", response_class=HTMLResponse)
    def browser_page(request: Request, name: str):
        from app.browser.detectors import DETECTOR_NAMES
        from app.scan import project_base_url
        project = get_project_or_404(name)
        origin = project_base_url(project) or project.root_target or ""
        default_url = origin.rstrip("/") + "/rest/products/search?q="
        return templates.TemplateResponse(request, "browser.html", {
            "request": request, "project_name": project.name,
            "sessions": sessions.list_sessions(project),
            "detector_names": DETECTOR_NAMES, "selected_detector": "",
            "confirmations": 3,
            "url": default_url, "param": "q", "selected_session": "",
            "result": None, "error": "",
        })

    @app.post("/projects/{name}/browser", response_class=HTMLResponse)
    async def browser_run(request: Request, name: str):
        from app.browser.config import ConfigError, load_config
        from app.browser.detectors import (
            DETECTOR_NAMES, Candidate, build_detectors,
        )
        from app.browser.guard import NetworkGuard
        from app.browser.runner import Runner
        from app.browser.session import headers_for_url
        from app.scan import project_base_url

        project = get_project_or_404(name)
        form = await request.form()
        url = str(form.get("url", "") or "").strip()
        param = str(form.get("param", "q") or "q").strip()
        session_name = str(form.get("session", "") or "").strip()
        detector = str(form.get("detector", "") or "").strip()
        try:
            confirmations = int(str(form.get("confirmations", "3") or "3"))
        except ValueError:
            confirmations = 0
        target = urllib.parse.urlsplit(project_base_url(project) or project.root_target)
        parsed = urllib.parse.urlsplit(url)
        error = ""
        result = None
        if (parsed.scheme not in ("http", "https") or not parsed.hostname
                or parsed.netloc != target.netloc or parsed.scheme != target.scheme):
            error = "URL must stay on this project's exact origin (scheme + host + port)."
        elif not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", param):
            error = "Parameter must be 1-40 letters, digits, dot, underscore or dash."
        elif detector and detector not in DETECTOR_NAMES:
            error = "Unknown detector."
        elif confirmations not in (1, 2, 3):
            error = "Confirmations must be 1, 2 or 3."
        else:
            try:
                headers = (headers_for_url(project, session_name, url)
                           if session_name else {})
                config = load_config(
                    allow_hosts=[parsed.hostname],
                    overrides=[f"runs.confirmations={confirmations}",
                               "pacing.delay_ms=0", "pacing.max_pages=60",
                               "timeouts.navigation_ms=8000",
                               "timeouts.settle_ms=2500"],
                )
                detectors = build_detectors(config)
                if detector:
                    detectors = [d for d in detectors if d.name == detector]
                    if not detectors:
                        raise ConfigError(f"detector {detector!r} is disabled")

                def _run():
                    guard = NetworkGuard(config)
                    try:
                        return Runner(config=config, guard=guard, headers=headers,
                                      detectors=detectors).run(
                            [Candidate(url=url, params=(param,), source="browser-ui")]
                        )
                    finally:
                        guard.close()

                result = await asyncio.to_thread(_run)
            except (ConfigError, ValueError) as exc:
                error = str(exc)
            except Exception as exc:  # Chromium missing/crashed is a UI error, not a finding
                error = f"browser run failed: {type(exc).__name__}: {exc}"
        return templates.TemplateResponse(request, "browser.html", {
            "request": request, "project_name": project.name,
            "sessions": sessions.list_sessions(project),
            "detector_names": DETECTOR_NAMES, "selected_detector": detector,
            "confirmations": confirmations,
            "url": url, "param": param, "selected_session": session_name,
            "result": result, "error": error,
        })

    @app.get("/projects/{name}/http-probe", response_class=HTMLResponse)
    def http_probe_page(request: Request, name: str):
        from app.scan import project_base_url
        project = get_project_or_404(name)
        return templates.TemplateResponse(request, "http_probe.html", {
            "request": request, "project_name": project.name,
            "sessions": sessions.list_sessions(project),
            "method": "GET", "url": project_base_url(project) or project.root_target or "",
            "selected_session": "", "body": "", "content_type": "application/json",
            "reason": "manual probe", "result": None, "error": "",
        })

    @app.post("/projects/{name}/http-probe", response_class=HTMLResponse)
    async def http_probe_run(request: Request, name: str):
        from app import mutation, probe_http
        from app.browser.session import headers_for_url
        from app.scan import project_base_url

        project = get_project_or_404(name)
        form = await request.form()
        method = str(form.get("method", "GET") or "GET").upper()
        url = str(form.get("url", "") or "").strip()
        session_name = str(form.get("session", "") or "").strip()
        body = str(form.get("body", "") or "")
        body_base64 = str(form.get("body_base64", "") or "")
        content_type = str(form.get("content_type", "") or "").strip()
        reason = str(form.get("reason", "") or "manual probe").strip()
        headers_raw = str(form.get("headers", "") or "")
        concurrency = probe_http.normalise_count(form.get("concurrency"))
        timeout = probe_http.normalise_timeout(form.get("timeout"))
        target = project_base_url(project) or project.root_target
        error = ""
        result = None

        try:
            if method not in probe_http.METHODS:
                raise probe_http.ProbeInputError(
                    "Method must be one of " + ", ".join(probe_http.METHODS) + ".")
            if len(url) > probe_http.MAX_URL:
                raise probe_http.ProbeInputError(
                    f"URL is too long (max {probe_http.MAX_URL}).")
            if not probe_http.same_origin(url, target):
                raise probe_http.ProbeInputError(
                    "URL must stay on this project's exact origin (scheme + host + port).")
            if any(c in content_type for c in "\r\n"):
                raise probe_http.ProbeInputError("Content-Type contains a newline.")

            custom_headers = probe_http.parse_headers(headers_raw)
            body_bytes = probe_http.decode_body(body, body_base64)
            headers = (headers_for_url(project, session_name, url)
                       if session_name else {})
            headers.update(custom_headers)
            if content_type:
                headers["Content-Type"] = content_type

            scope.check_or_raise(url, project.project_dir)

            def permit() -> None:
                if not mutation.permit(method, url, body_bytes, reason):
                    raise PermissionError(
                        "mutation gate refused this request; set a scoped allow "
                        "policy first (System page)")

            burst = probe_http.request_burst(
                url, method, body_bytes, headers, timeout, concurrency,
                permit=permit)
            for item in burst["results"]:
                item["headers"] = {
                    k: sessions.redact_text(str(v))
                    for k, v in item["headers"].items()}
                item["body"] = sessions.redact_text(item["body"][:120000])

            if concurrency == 1:
                result = burst["results"][0]
            else:
                result = {
                    "method": method, "url": url, "status": "-",
                    "body_len": sum(item["body_len"]
                                    for item in burst["results"]),
                    "headers": {}, "body": "",
                    "burst": burst["results"], "burst_ms": burst["elapsed_ms"],
                    "count": burst["count"],
                }
        except (PermissionError, ValueError, OSError) as exc:
            error = str(exc)

        return templates.TemplateResponse(request, "http_probe.html", {
            "request": request, "project_name": project.name,
            "sessions": sessions.list_sessions(project),
            "method": method, "url": url, "selected_session": session_name,
            "body": body if not body_base64 else "",
            "body_base64": "", "headers": headers_raw,
            "content_type": content_type, "reason": reason,
            "concurrency": concurrency, "timeout": timeout,
            "body_limit": probe_http.MAX_BODY,
            "result": result, "error": error,
        })

    # ---- Interceptor / repeater (manual request editor) ----

    def _interceptor_endpoints(project) -> list[dict]:
        rows = db.list_endpoint_inventory(project.db_path)
        picks = []
        for row in rows:
            if not row.get("full_path"):
                continue
            picks.append({
                "id": row["id"],
                "url": str(row.get("origin") or "") + str(row["full_path"]),
                "method": str(row.get("method") or "GET").upper(),
                "label": f"{row['hostname']}{row['full_path']}",
            })
        picks.sort(key=lambda item: item["label"].lower())
        return picks

    @app.get("/projects/{name}/interceptor", response_class=HTMLResponse)
    def interceptor_page(request: Request, name: str,
                         endpoint_id: int | None = None, url: str = "",
                         method: str = "GET", from_proxy: str = ""):
        from app import interceptor, proxy

        project = get_project_or_404(name)
        picks = _interceptor_endpoints(project)
        headers_text = "{}"
        body = ""
        content_type = "application/json"
        reason = "manual interceptor"
        error = ""
        from_proxy_note = ""
        if from_proxy:
            try:
                capture = proxy.get_capture(project.name, from_proxy)
                prefill = proxy.repeater_prefill(capture)
            except proxy.ProxyError as exc:
                error = str(exc)
            else:
                url = prefill["url"]
                method = prefill["method"]
                headers_text = prefill["headers_json"]
                body = prefill["body"]
                content_type = prefill["content_type"]
                reason = prefill["reason"]
                from_proxy_note = prefill["note"]
        elif endpoint_id is not None:
            match = next((item for item in picks
                          if item["id"] == endpoint_id), None)
            if match:
                url = match["url"]
                method = match["method"]
        return templates.TemplateResponse(request, "interceptor.html", {
            "request": request, "project_name": project.name,
            "sessions": sessions.list_sessions(project), "endpoints": picks,
            "endpoint_id": endpoint_id or "", "method": method or "GET",
            "url": url, "selected_session": "", "headers": headers_text,
            "body": body, "content_type": content_type, "reason": reason,
            "timeout": 15, "result": None, "error": error,
            "from_proxy": from_proxy or "",
            "from_proxy_note": from_proxy_note,
            "history": interceptor.history(project.name),
        })

    @app.post("/projects/{name}/interceptor", response_class=HTMLResponse)
    async def interceptor_run(request: Request, name: str):
        import asyncio

        from app import interceptor, mutation, probe_http
        from app.browser.session import headers_for_url

        project = get_project_or_404(name)
        form = await request.form()
        method = str(form.get("method", "GET") or "GET").upper()
        url = str(form.get("url", "") or "").strip()
        session_name = str(form.get("session", "") or "").strip()
        body = str(form.get("body", "") or "")
        content_type = str(form.get("content_type", "") or "").strip()
        reason = str(form.get("reason", "") or "manual interceptor").strip()
        headers_raw = str(form.get("headers", "") or "")
        endpoint_id = str(form.get("endpoint_id", "") or "")
        timeout = probe_http.normalise_timeout(form.get("timeout"))
        error = ""
        result = None
        try:
            if method not in probe_http.METHODS:
                raise interceptor.InterceptorError(
                    "Method must be one of " + ", ".join(probe_http.METHODS)
                    + ".")
            url = interceptor.validate_target(url, project)
            if any(char in content_type for char in "\r\n"):
                raise interceptor.InterceptorError(
                    "Content-Type contains a newline.")
            custom_headers = probe_http.parse_headers(headers_raw)
            body_bytes = probe_http.decode_body(body)
            headers = (headers_for_url(project, session_name, url)
                       if session_name else {})
            headers.update(custom_headers)
            if content_type:
                headers["Content-Type"] = content_type
            allowed = await asyncio.to_thread(
                mutation.permit, method, url, body_bytes, reason)
            if not allowed:
                raise PermissionError(
                    "mutation gate refused this request; set a scoped allow "
                    "policy first (System page)")
            burst = await asyncio.to_thread(
                probe_http.request_burst, url, method, body_bytes, headers,
                timeout, 1)
            item = burst["results"][0]
            if item.get("error") and item.get("status") is None:
                raise interceptor.InterceptorError(str(item.get("error")))
            result = {
                "method": item["method"], "url": item["url"],
                "status": item["status"], "body_len": item["body_len"],
                "elapsed_ms": item["elapsed_ms"],
                "headers": {key: sessions.redact_text(str(value))
                            for key, value in
                            (item.get("headers") or {}).items()},
                "body": sessions.redact_text(
                    str(item.get("body") or "")[:120000]),
            }
            safe_request_headers = {
                key: sessions.redact_text(str(value))
                for key, value in headers.items()}
            interceptor.record(project.name, interceptor.make_entry(
                method=method, url=url, session=session_name, reason=reason,
                status=result["status"], elapsed_ms=result["elapsed_ms"],
                body_len=result["body_len"],
                request_headers=safe_request_headers,
                response_headers=result["headers"],
                body=result["body"][:4000]))
        except (PermissionError, ValueError, OSError) as exc:
            error = str(exc)
            interceptor.record(project.name, interceptor.make_entry(
                method=method, url=url, session=session_name, reason=reason,
                status=None, elapsed_ms=0, body_len=0, error=error[:300]))

        def page_context() -> dict:
            return {
                "sessions": sessions.list_sessions(project),
                "endpoints": _interceptor_endpoints(project),
                "history": interceptor.history(project.name),
            }

        context = await asyncio.to_thread(page_context)
        return templates.TemplateResponse(request, "interceptor.html", {
            "request": request, "project_name": project.name,
            "endpoint_id": endpoint_id, "method": method, "url": url,
            "selected_session": session_name, "headers": headers_raw,
            "body": body if len(body) < 120000 else "",
            "content_type": content_type, "reason": reason, "timeout": timeout,
            "result": result, "error": error, **context,
        })

    # ---- MITM proxy (local mitmdump child, project CA, intercept queue) ----

    def _proxy_json_error(message: str, status: int = 400):
        return JSONResponse({"ok": False, "error": message},
                            status_code=status,
                            headers={"Cache-Control": "no-store"})

    def _proxy_redirect(name: str, **params) -> RedirectResponse:
        query = urllib.parse.urlencode(
            {key: value for key, value in params.items() if value})
        target = f"/projects/{name}/proxy"
        if query:
            target += "?" + query
        return RedirectResponse(target, status_code=303)

    @app.get("/projects/{name}/proxy", response_class=HTMLResponse)
    def proxy_page(request: Request, name: str, error: str = ""):
        from app import proxy
        project = get_project_or_404(name)
        return templates.TemplateResponse(request, "proxy.html", {
            "request": request, "project_name": project.name,
            "state": proxy.ui_state(project), "error": error or "",
        })

    @app.post("/projects/{name}/proxy/start")
    async def proxy_start(request: Request, name: str):
        from app import proxy
        project = get_project_or_404(name)
        form = await request.form()
        port = str(form.get("port", "") or "")
        try:
            await asyncio.to_thread(proxy.start, project, port or None)
        except (proxy.ProxyError, ValueError, OSError) as exc:
            return _proxy_redirect(project.name, error=str(exc))
        return _proxy_redirect(project.name)

    @app.post("/projects/{name}/proxy/stop")
    async def proxy_stop(request: Request, name: str):
        from app import proxy
        project = get_project_or_404(name)
        try:
            await asyncio.to_thread(proxy.stop, project)
        except (proxy.ProxyError, OSError) as exc:
            return _proxy_redirect(project.name, error=str(exc))
        return _proxy_redirect(project.name)

    @app.post("/projects/{name}/proxy/config")
    async def proxy_config(request: Request, name: str):
        from app import proxy
        project = get_project_or_404(name)
        form = await request.form()
        truthy = ("on", "1", "true", "yes")
        try:
            await asyncio.to_thread(
                proxy.configure, project,
                intercept_requests=str(form.get("intercept_requests", ""))
                in truthy,
                intercept_responses=str(form.get("intercept_responses", ""))
                in truthy,
                skip_static=str(form.get("skip_static", "")) in truthy,
                allow_unsafe_methods=str(
                    form.get("allow_unsafe_methods", "")) in truthy,
                timeout=str(form.get("timeout", "") or "") or None)
        except (proxy.ProxyError, ValueError) as exc:
            return _proxy_redirect(project.name, error=str(exc))
        return _proxy_redirect(project.name)

    @app.get("/projects/{name}/proxy/ca/{filename}")
    def proxy_ca(name: str, filename: str):
        from app import proxy
        project = get_project_or_404(name)
        info = proxy.ca_file(project, filename)
        if not info:
            raise HTTPException(
                404, "CA certificate not available — start the proxy first")
        path, media_type = info
        return FileResponse(str(path), media_type=media_type,
                            filename=filename,
                            headers={"Cache-Control": "no-store"})

    @app.get("/api/projects/{name}/proxy/state")
    def proxy_state(name: str):
        from app import proxy
        project = get_project_or_404(name)
        return JSONResponse(proxy.ui_state(project),
                            headers={"Cache-Control": "no-store"})

    @app.post("/api/projects/{name}/proxy/tx/{tx_id}/forward")
    async def proxy_tx_forward(request: Request, name: str, tx_id: str):
        from app import proxy
        project = get_project_or_404(name)
        try:
            edits = await request.json()
        except Exception:
            return _proxy_json_error("invalid JSON payload", 400)
        if not isinstance(edits, dict):
            return _proxy_json_error("JSON object expected", 400)
        try:
            result = await asyncio.to_thread(
                proxy.decide, project, tx_id, "forward", edits)
        except (proxy.ProxyError, ValueError) as exc:
            return _proxy_json_error(str(exc), 400)
        return JSONResponse({"ok": True, **result},
                            headers={"Cache-Control": "no-store"})

    @app.post("/api/projects/{name}/proxy/tx/{tx_id}/drop")
    async def proxy_tx_drop(request: Request, name: str, tx_id: str):
        from app import proxy
        project = get_project_or_404(name)
        try:
            result = await asyncio.to_thread(
                proxy.decide, project, tx_id, "drop", {})
        except (proxy.ProxyError, ValueError) as exc:
            return _proxy_json_error(str(exc), 400)
        return JSONResponse({"ok": True, **result},
                            headers={"Cache-Control": "no-store"})

    # Callback + decision-poll API used only by the local mitmdump addon.
    # Authentication is the per-run token in X-Udjat-Proxy-Token (the route
    # also stays behind AccessGuard, so remote peers cannot reach it).
    @app.post("/api/proxy/{name}/incoming")
    async def proxy_incoming(request: Request, name: str):
        from app import proxy
        project = get_project_or_404(name)
        token = request.headers.get("x-udjat-proxy-token", "")
        try:
            payload = await request.json()
        except Exception:
            return _proxy_json_error("invalid JSON payload", 400)
        try:
            result = await asyncio.to_thread(
                proxy.handle_incoming, project, token, payload)
        except proxy.ProxyAuthError as exc:
            return _proxy_json_error(str(exc), 403)
        except (proxy.ProxyError, ValueError) as exc:
            return _proxy_json_error(str(exc), 400)
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    @app.get("/api/proxy/{name}/tx/{tx_id}")
    async def proxy_tx_poll(request: Request, name: str, tx_id: str):
        from app import proxy
        project = get_project_or_404(name)
        token = request.headers.get("x-udjat-proxy-token", "")
        try:
            result = await asyncio.to_thread(
                proxy.get_decision, project, token, tx_id)
        except proxy.ProxyAuthError as exc:
            return _proxy_json_error(str(exc), 403)
        except (proxy.ProxyError, ValueError) as exc:
            return _proxy_json_error(str(exc), 404)
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    @app.post("/api/proxy/{name}/tx/{tx_id}/timeout")
    async def proxy_tx_timeout(request: Request, name: str, tx_id: str):
        from app import proxy
        project = get_project_or_404(name)
        token = request.headers.get("x-udjat-proxy-token", "")
        try:
            result = await asyncio.to_thread(
                proxy.timeout_transaction, project, token, tx_id)
        except proxy.ProxyAuthError as exc:
            return _proxy_json_error(str(exc), 403)
        except (proxy.ProxyError, ValueError) as exc:
            return _proxy_json_error(str(exc), 404)
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    @app.post("/projects/{name}/ws-probe")
    async def ws_probe_run(request: Request, name: str):
        import asyncio
        import urllib.parse

        from fastapi.responses import JSONResponse

        from app import mutation, probe_http, ws_probe
        from app.browser.session import headers_for_url
        from app.scan import project_base_url

        def fail(message: str, status: int = 400):
            return JSONResponse({"ok": False, "error": message},
                                status_code=status)

        project = get_project_or_404(name)
        form = await request.form()
        url = str(form.get("url", "") or "").strip()
        session_name = str(form.get("session", "") or "").strip()
        mode = str(form.get("mode", "raw") or "raw").strip().lower()
        headers_raw = str(form.get("headers", "") or "")
        messages = str(form.get("messages", "") or "[]")
        reason = str(form.get("reason", "") or "ws probe").strip()
        timeout = probe_http.normalise_timeout(form.get("timeout"))
        try:
            wait = min(10.0, max(0.0, float(form.get("wait") or 1.5)))
        except (TypeError, ValueError):
            return fail("wait must be a number of seconds")

        if len(url) > probe_http.MAX_URL:
            return fail("URL is too long")
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("ws", "wss") or not parsed.hostname:
            return fail("URL must be an absolute ws:// or wss:// URL")
        http_url = urllib.parse.urlunsplit((
            "https" if parsed.scheme == "wss" else "http",
            parsed.netloc, parsed.path, parsed.query, ""))
        target = project_base_url(project) or project.root_target
        if not probe_http.same_origin(http_url, target):
            return fail("URL must stay on this project's exact origin "
                        "(scheme + host + port)")
        try:
            scope.check_or_raise(http_url, project.project_dir)
            headers = (headers_for_url(project, session_name, http_url)
                       if session_name else {})
            headers.update(probe_http.parse_headers(headers_raw))
            frames = ws_probe.parse_messages(messages)
        except (ValueError, OSError) as exc:
            return fail(str(exc))
        if not mutation.permit("POST", http_url, messages.encode("utf-8"),
                               reason):
            return fail("mutation gate refused this WebSocket session; "
                        "set a scoped allow policy first", 403)
        result = await asyncio.to_thread(
            ws_probe.run, url, frames, mode, headers, wait, timeout)
        return JSONResponse(result)

    @app.get("/metrics/techniques", response_class=HTMLResponse)
    def technique_metrics_page(request: Request):
        from app import tech_metrics

        return templates.TemplateResponse(request, "technique_metrics.html", {
            "request": request, "project_name": "",
            "m": tech_metrics.summary()})

    @app.get("/system", response_class=HTMLResponse)
    def system_page(request: Request):
        from app import restart, tech_metrics
        from app.budget import Budget
        return templates.TemplateResponse(request, "system.html", {
            "request": request, "project_name": "", "active": restart.active_jobs(),
            "restarting": False, "error": "", "budgets": Budget().snapshot(),
            "pid": os.getpid(), "started": process_started,
            "cwd": os.getcwd(), "run_dir": os.environ.get("UDJAT_RUN_DIR", ""),
            "projects_dir": str(PROJECTS_DIR),
            "db_dir": os.environ.get("UDJAT_DB_DIR", ""),
            "technique_metrics": tech_metrics.summary()})

    @app.get("/system/logs", response_class=HTMLResponse)
    def system_logs(request: Request, level: str = "", q: str = "", limit: int = 200,
                    source: str = "app"):
        """Read-only view of the captured app log or the raw terminal tail."""
        from app import logs as log_capture
        data = log_capture.recent(limit=limit, level=level, query=q, source=source)
        return templates.TemplateResponse(request, "logs.html", {
            "request": request, "project_name": "",
            "logs": data["lines"], "log_file": data["log_file"],
            "generated_at": data["generated_at"], "pid": data["pid"],
            "level": data["level"], "query": data["query"],
            "limit": data["limit"], "source": data["source"],
            "available": data["available"], "file_bytes": data["file_bytes"],
            "truncated": data["truncated"],
        })

    @app.get("/api/system/logs")
    def system_logs_api(level: str = "", q: str = "", limit: int = 200,
                        source: str = "app"):
        """Authenticated JSON feed for the captured app log or raw terminal tail."""
        from app import logs as log_capture
        return log_capture.recent(limit=limit, level=level, query=q, source=source)

    @app.post("/system/restart", response_class=HTMLResponse)
    async def system_restart(request: Request):
        from app import restart
        form = await request.form()
        # active_jobs() opens every project DB. Running it on the event loop
        # froze the dashboard (and this very request) for the duration; the
        # restart then never received a response and the old process stayed.
        import asyncio
        active = await asyncio.to_thread(restart.active_jobs)
        force = str(form.get("force", "")) == "on"
        error, status = "", 200
        if str(form.get("confirm", "")) != "on":
            error, status = "tick the confirmation box first", 400
        elif active and not force:
            error, status = ("scans/fuzz jobs are running — tick force to restart "
                             "anyway: " + "; ".join(active[:5])), 409
        else:
            try:
                restart.request_restart(marker="operator request via /system")
            except RuntimeError as exc:
                error, status = str(exc), 409
        from app import tech_metrics
        return templates.TemplateResponse(request, "system.html", {
            "request": request, "project_name": "", "active": active,
            "restarting": not error, "error": error,
            "pid": os.getpid(), "started": process_started,
            "technique_metrics": tech_metrics.summary()},
            status_code=status)

    return app


app = create_app()


if __name__ == "__main__":
    import os as _os

    import uvicorn

    # Loopback-only by default (127.0.0.1). To reach the dashboard from
    # another machine (e.g. the Kali box holding the recon binaries) opt in
    # explicitly with UDJAT_HOST=0.0.0.0 AND UDJAT_ACCESS_TOKEN — remote
    # access requires Basic auth; without the token those requests are
    # refused. Still a single-operator tool: keep it on trusted networks.
    uvicorn.run("app.web:app", host=_os.environ.get("UDJAT_HOST", "127.0.0.1"),
                port=8000)
