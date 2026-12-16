"""Scan-time automatic checks, explicitly allowlisted per project.

The normal scan is suggest-only by design. This module adds the opt-in bridge:
the operator names playbook IDs in the project's ``auto_checks`` setting, and
after the suggestion stage those matches run through the same ``checks``
engine as an Approve click. Nothing else runs automatically, and the allowlist
is stored on the project, so a new project cannot inherit another target's
automation.

Inputs are derived from the finding's own ``raw_json`` through
``checks.prefill_fields`` (the same zero-traffic prefill the approve form
uses). Required checkboxes are accepted only because this path itself is the
operator's explicit opt-in; a page/field that cannot be prefilled is skipped
with a logged reason instead of guessing.
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
from urllib.parse import urlsplit, urlunsplit

from app import checks, db

log = logging.getLogger(__name__)

META_KEY = "auto_checks"
DEFAULT_APPROVER = "auto-scan"
#: One automatic run per playbook per scan. A single broad rule can match
#: hundreds of static assets; posting an upload probe to every ``main.js`` is
#: noise, not coverage. The operator can still approve the rest by hand.
MAX_RUNS_PER_PLAYBOOK = 1
#: Lab mode is explicit (project meta auto_checks_all=1) and bounded.  It is
#: deliberately opt-in: a normal project must not spend a tool run on every
#: suggestion, while a lab operator can ask for full suggestion verification.
MAX_AUTO_RUNS = 200
_STATIC_ASSET_RE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|otf|map)(?:$|\?)",
    re.IGNORECASE)
_ASSET_SENSITIVE = frozenset({"file-upload-probe", "dalfox-xss-probe"})
_UPLOAD_HINTS = ("upload", "attach", "avatar", "image", "file", "product")


def configured(project) -> list[str]:
    """The project's allowlisted playbook IDs, in stable order."""
    try:
        raw = db.get_meta(project.db_path, META_KEY)
    except (OSError, ValueError, sqlite3.Error):
        return []
    if not raw:
        return []
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            values = [str(v).strip() for v in data]
        else:
            values = str(data).split(",")
    except (TypeError, ValueError, json.JSONDecodeError):
        values = str(raw).split(",")
    out: list[str] = []
    for value in values:
        if value and value not in out:
            out.append(value)
    return out


def save(project, value) -> list[str]:
    """Validate against the loaded library and persist the allowlist."""
    if isinstance(value, str):
        values = value.replace("\n", ",").split(",")
    else:
        values = list(value or [])
    from app import playbook_engine

    known = {pb.id for pb in playbook_engine.load_playbooks()}
    out: list[str] = []
    for raw in values:
        pid = str(raw or "").strip()
        if not pid:
            continue
        if pid not in known:
            log.warning("auto_checks: unknown playbook %r ignored", pid)
            continue
        if pid not in out:
            out.append(pid)
    db.set_meta(project.db_path, META_KEY, json.dumps(out))
    return out


def _project_origin(url: str, project) -> str:
    """Use the project's declared origin when a stored URL is on another port.

    Findings are sometimes recorded on the default :80 origin even though the
    project was created with an explicit port.  Only same-host URLs are
    rewritten; a genuinely foreign host is left for the scope gate to refuse.
    """
    try:
        from app import scope
        from app.scan import project_base_url

        base = project_base_url(project)
        if not base:
            return url
        base_parts = urlsplit(base)
        parts = urlsplit(url)
        if (not base_parts.hostname or not parts.hostname
                or base_parts.hostname.lower() != parts.hostname.lower()
                or parts.username is not None or parts.password is not None):
            return url
        if scope.is_in_scope(url, scope.load_scope_lines(project.project_dir)):
            return url
        return urlunsplit((base_parts.scheme, base_parts.netloc,
                           parts.path or "/", parts.query, parts.fragment))
    except (ImportError, OSError, ValueError, TypeError):
        return url


def _static_asset(url: str) -> bool:
    path = str(url or "").split("?", 1)[0]
    return bool(_STATIC_ASSET_RE.search(path))


def _all_mode(project) -> bool:
    """True only when the project explicitly opts into full lab execution."""
    try:
        return str(db.get_meta(project.db_path, "auto_checks_all") or "").strip().lower() in {
            "1", "true", "yes", "all"}
    except (OSError, ValueError, sqlite3.Error):
        return False


def _stored_cookie_for(project, url: str) -> str:
    """The first stored session cookie valid for this exact URL host:port."""
    from app import sessions
    try:
        parts = urlsplit(str(url or ""))
        host = parts.netloc or parts.hostname or ""
        if not host:
            return ""
        for meta in sessions.list_sessions(project):
            name = str(meta.get("name") or "")
            if not name:
                continue
            cookie = sessions.jar_for(project, name, host, parts.scheme)
            if cookie:
                log.info("auto_checks: using stored session %r for %s", name, host)
                return cookie
    except (OSError, ValueError, sessions.SessionError):
        return ""
    return ""


def _priority(playbook_id: str, row: dict) -> int:
    """Rank candidate matches so the single automatic run is the useful one."""
    url = str(row.get("finding_value") or "")
    lower = url.lower()
    score = 0
    if _static_asset(url):
        score -= 4
    if "?" in url:
        score += 3
    if playbook_id in _ASSET_SENSITIVE and _static_asset(url):
        score -= 6
    if (playbook_id == "file-upload-probe"
            and any(hint in lower for hint in _UPLOAD_HINTS)):
        score += 5
    if playbook_id == "dalfox-xss-probe" and "?" in url:
        score += 4
    return score


def inputs_for(playbook_id: str, match: dict, project=None):
    """Build check inputs from a match, or return (None, why-not).

    Only empty defaults are filled by ``prefill_fields``; required checkbox
    fields are accepted as the allowlist's confirmation. Missing required
    text fields (a cookie, a credential, a body the finding never captured)
    stop the automatic run rather than inventing a value.
    """
    fields = checks.prefill_fields(match, checks.needs_input(playbook_id))
    inputs: dict[str, str] = {}
    missing: list[str] = []
    for field in fields:
        name = str(getattr(field, "name", "") or "")
        if not name:
            continue
        kind = str(getattr(field, "kind", "text") or "text")
        if kind == "checkbox":
            if name == "confirm" or bool(getattr(field, "required", False)):
                inputs[name] = "on"
            continue
        value = str(getattr(field, "default", "") or "").strip()
        if value:
            inputs[name] = value
        elif bool(getattr(field, "required", False)):
            missing.append(str(getattr(field, "label", "") or name))
    if missing:
        return None, "missing required input(s): " + ", ".join(missing)
    if project is not None and str(inputs.get("url") or "").strip():
        original = inputs["url"]
        inputs["url"] = _project_origin(original, project)
        if inputs["url"] != original:
            log.info("auto_checks: rewrote stale URL %s -> %s",
                     original, inputs["url"])
    if not str(inputs.get("url") or "").strip():
        return None, "finding has no prefilled URL"
    # Authenticated suggestions need the same session the crawl used.  Only
    # checks that declare a cookie field receive it, and only for a session
    # bound to this URL's exact host:port (never a cross-host jar).
    if project is not None and not str(inputs.get("cookie") or "").strip():
        if any(getattr(f, "name", "") == "cookie"
               for f in checks.needs_input(playbook_id)):
            cookie = _stored_cookie_for(project, inputs["url"])
            if cookie:
                inputs["cookie"] = cookie
    return inputs, ""


def run(project, scan_id: int, approved_by: str = DEFAULT_APPROVER,
        all_matches: bool = False, max_runs: int = MAX_AUTO_RUNS,
        only_match_id: int | None = None,
        inputs_by_match: dict[int, dict] | None = None,
        session: str = "") -> list[dict]:
    """Execute allowlisted suggested matches for one scan; never raises.

    Default behaviour remains one best match per playbook.  Passing
    ``all_matches=True`` (or setting project meta ``auto_checks_all=1``)
    runs every matching suggestion, ranked and bounded by ``max_runs``;
    this is the explicit lab mode requested for PracticeB. ``only_match_id``
    narrows the same path to one suggestion (used to verify a single
    route end to end without spending the whole lab budget).

    ``inputs_by_match`` is the operator-authored mapping-table path: the
    lab's page→check+inputs file supplies the exact registered inputs for a
    staged suggestion. It is still gated by the same allowlist and by
    ``run_check``'s scope/input validation; target data never populates it.
    """
    ids = configured(project)
    if not ids:
        return []
    results: list[dict] = []
    try:
        rows = db.list_matches(project.db_path, "suggested")
    except (OSError, ValueError, sqlite3.Error) as exc:
        log.warning("auto_checks: match read failed for scan %s: %s", scan_id, exc)
        return []
    eligible = [row for row in rows
                if str(row.get("playbook_id") or "") in ids
                and int(row.get("scan_id") or -1) == int(scan_id)]
    if only_match_id is not None:
        selected = [(_priority(str(row.get("playbook_id") or ""), row), row)
                    for row in eligible
                    if int(row.get("match_id") or -1) == int(only_match_id)]
        if not selected:
            log.warning("auto_checks: match %s is not a pending suggestion",
                        only_match_id)
            return []
    elif all_matches or _all_mode(project):
        selected = sorted(
            ((_priority(str(row.get("playbook_id") or ""), row), row)
             for row in eligible),
            key=lambda item: (-item[0], int(item[1].get("match_id") or 0)))
        selected = selected[:max(1, int(max_runs))]
    else:
        candidates: dict[str, tuple[int, dict]] = {}
        for row in eligible:
            playbook_id = str(row.get("playbook_id") or "")
            score = _priority(playbook_id, row)
            if playbook_id not in candidates or score > candidates[playbook_id][0]:
                candidates[playbook_id] = (score, row)
        selected = list(candidates.values())
    for _score, row in selected:
        playbook_id = str(row.get("playbook_id") or "")
        if not checks.is_automated(playbook_id):
            log.info("auto_checks: %s has no automated check; skipped", playbook_id)
            continue
        match_id = int(row["match_id"])
        match = db.get_match(project.db_path, match_id)
        if match is None:
            continue
        override = (inputs_by_match or {}).get(match_id)
        if override is not None:
            declared = {field.name for field in checks.needs_input(playbook_id)}
            if not isinstance(override, dict):
                results.append({"match_id": match_id, "playbook_id": playbook_id,
                                "verdict": "skipped",
                                "summary": "mapping inputs are not a mapping"})
                continue
            if "url" in declared and not str(override.get("url") or "").strip():
                results.append({"match_id": match_id, "playbook_id": playbook_id,
                                "verdict": "skipped",
                                "summary": "mapping inputs have no url"})
                continue
            inputs = {str(k): str(v) for k, v in override.items()}
            why = ""
        else:
            inputs, why = inputs_for(playbook_id, match, project)
        if inputs is None:
            log.warning("auto_checks: %s match %s skipped: %s",
                        playbook_id, row["match_id"], why)
            results.append({"match_id": row["match_id"], "playbook_id": playbook_id,
                            "verdict": "skipped", "summary": why})
            continue
        check_url = str(inputs.get("url") or "")
        if playbook_id in _ASSET_SENSITIVE and _static_asset(check_url):
            log.info("auto_checks: %s match %s is a static asset (%s); skipped",
                     playbook_id, row["match_id"], check_url)
            results.append({"match_id": row["match_id"], "playbook_id": playbook_id,
                            "verdict": "skipped",
                            "summary": f"static asset is not a meaningful target: {check_url}"})
            continue
        finding = {
            "id": match["finding_id"],
            "hostname": match["hostname"],
            "endpoint_path": match.get("endpoint_path"),
            "category": match.get("category"),
            "kind": match.get("kind"),
            "value": match.get("finding_value"),
            "raw_json": match.get("raw_json"),
            "service_id": match.get("service_id"),
            "scan_id": match.get("scan_id"),
        }
        try:
            result = checks.run_check(project, int(row["match_id"]), playbook_id,
                                      finding, inputs, approved_by, session=session)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            log.exception("auto_checks: %s match %s crashed", playbook_id,
                          row["match_id"])
            results.append({"match_id": row["match_id"], "playbook_id": playbook_id,
                            "verdict": "error", "summary": str(exc)[:300]})
            continue
        results.append({"match_id": row["match_id"], "playbook_id": playbook_id,
                        "verdict": result.verdict, "summary": result.summary[:300]})
        log.info("auto_checks: %s match %s -> %s", playbook_id,
                 row["match_id"], result.verdict)
    return results
