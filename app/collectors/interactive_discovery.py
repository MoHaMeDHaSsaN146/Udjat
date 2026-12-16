"""interactive_discovery: opt-in, one-shot form interaction.

The collector opens one page with the saved operator session, selects at most
one visible same-origin form whose editable controls are simple text-like
fields, fills those controls with a literal generic placeholder, clicks the
form's submit control exactly once, and records the document/XHR responses
that follow.

It exists because ``browser_discovery`` only opens fragment routes: a form
action behind a button is invisible until the browser actually submits it.
The safety contract is deliberately as narrow as the second-order canary:

* opt-in collector, never in ``DEFAULT_ORDER``;
* one form and one submission per run (the first eligible form only);
* POST additionally requires ``UDJAT_INTERACTIVE_SUBMIT=allow`` and the normal
  mutation gate; a GET is still opt-in through the collector name;
* password, email, file, checkbox/radio, select, token, auth, progress and
  destructive fields/actions are excluded; a nearby assignment/result/feedback/
  progress container marks the form ``needs manual review`` and excludes it by
  default too;
* only same-origin actions inside the project scope are submitted;
* the network guard permits at most one POST, to the selected action, and
  aborts every other POST; redirects are not followed by the guard;
* no input values, cookies, tokens or response bodies are written to the
  summary or findings — only field names/types, sanitized URLs and statuses.

Nothing here names a target, lesson or route.  The start URL can be the
project start page or an explicit ``UDJAT_INTERACTIVE_START_URL`` supplied by
the operator for a bounded lab experiment.
"""

from __future__ import annotations

import json
import logging
import os
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

from app import db, mutation, runtime, scope, sessions
from app.browser.config import (
    BrowserOptions, Config, Instrumentation, LoggingOptions, Pacing,
    ReportOptions, Runs, Timeouts,
)
from app.browser.guard import BlockedRequest, NetworkGuard
from app.browser.manager import BrowserManager
from app.browser.recorder import EndpointObservation, RequestRecorder, same_origin
from app.browser.session import material_for_url
from app.models import Finding, Project

log = logging.getLogger(__name__)

PLACEHOLDER = "udjat-interactive-1"
START_ENV = "UDJAT_INTERACTIVE_START_URL"
SUBMIT_ENV = "UDJAT_INTERACTIVE_SUBMIT"
SUMMARY_NAME = "interactive-discovery.json"
SETTLE_MS = 2_500
MAX_FORMS = 1

SIMPLE_INPUT_TYPES = frozenset({"", "text", "search", "tel", "url", "number"})
SENSITIVE_TYPES = frozenset({"password", "email", "file", "checkbox", "radio",
                            "select", "submit", "button", "image", "reset"})
AUTH_FIELD_RE = re.compile(
    r"(?i)(?:^|[_-])(?:user(?:name)?|login|signin|pass(?:word|wd)?|email|"
    r"e-mail|otp|mfa|2fa|auth|token|secret(?:text|key|value|code|data)?|"
    r"signature)(?:$|[_-])")
PROGRESS_FIELD_RE = re.compile(
    r"(?i)(?:flag|success(?:message)?|confirm|progress|completed|score|"
    r"points|answer|result|number|network_?num)")
DESTRUCTIVE_RE = re.compile(
    r"(?i)(?:^|[/_.-])(?:delete|remove|drop|reset|logout|signout|deactivate|"
    r"disable|revoke|transfer|pay|purchase|register|signup|upload|import|"
    r"export|execute|command|shell|wipe|destroy|clear)(?:$|[/_.-])")

#: Generic page-context markers that make a form look assignment/result/
#: progress-bearing.  The browser reports only these taxonomy tokens, never
#: the nearby class/id text itself, so no target-specific value is stored.
PROGRESS_CONTEXT_MARKERS = frozenset({
    "assignment", "feedback", "result", "results", "progress", "outcome",
    "success", "score", "status", "objective", "exercise", "quiz",
    "grade", "completion", "completed", "live-region", "unclassified",
})
MANUAL_REVIEW_PREFIX = "needs manual review"

FORMS_JS = r"""
() => {
  const visible = (element) => {
    if (!element || element.disabled) return false;
    const style = getComputedStyle(element);
    if (style.display === 'none' || style.visibility === 'hidden'
        || Number(style.opacity) === 0) return false;
    const rect = element.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };
  const progressWords = ['assignment', 'feedback', 'result', 'results',
    'progress', 'outcome', 'success', 'score', 'status', 'objective',
    'exercise', 'quiz', 'grade', 'completion', 'completed'];
  const progressMarkers = (form) => {
    const found = new Set();
    const inspect = (element) => {
      if (!element || !element.getAttribute) return;
      const attrs = ['class', 'id', 'name', 'role', 'aria-label', 'aria-live',
        'data-testid', 'data-role', 'data-purpose', 'data-context', 'data-type'];
      const text = attrs.map((name) => element.getAttribute(name) || '')
        .join(' ').toLowerCase();
      for (const word of progressWords) {
        if (new RegExp('(?:^|[^a-z0-9])' + word + '(?:$|[^a-z0-9])').test(text)) {
          found.add(word);
        }
      }
      const role = (element.getAttribute('role') || '').toLowerCase();
      const live = (element.getAttribute('aria-live') || '').toLowerCase();
      if (live === 'polite' || live === 'assertive'
          || ['status', 'alert', 'log', 'progressbar'].includes(role)) {
        found.add('live-region');
      }
    };
    // The form itself plus nearby containers/siblings, not the whole page:
    // a distant result widget must not silently veto an unrelated form.
    let node = form;
    for (let depth = 0; node && depth < 3; depth++) {
      inspect(node);
      const parent = node.parentElement;
      if (!parent) break;
      inspect(parent);
      for (const child of parent.children) {
        if (child === node || child.contains(form)) continue;
        inspect(child);
      }
      node = parent;
    }
    for (const attr of ['aria-controls', 'aria-describedby']) {
      for (const id of (form.getAttribute(attr) || '').split(/\s+/)) {
        if (id) inspect(document.getElementById(id));
      }
    }
    return Array.from(found).sort();
  };
  return Array.from(document.querySelectorAll('form')).map((form, formIndex) => {
    const controls = Array.from(form.querySelectorAll(
      'input, select, textarea, button'));
    const rows = controls.map((control, controlIndex) => ({
      index: controlIndex,
      tag: control.tagName.toLowerCase(),
      name: control.getAttribute('name') || '',
      type: (control.getAttribute('type') || '').toLowerCase(),
      visible: visible(control),
      disabled: !!control.disabled,
    }));
    const submits = rows.filter((row) => {
      if (!row.visible) return false;
      if (row.tag === 'button') return row.type === '' || row.type === 'submit';
      if (row.tag === 'input') return row.type === 'submit' || row.type === 'image';
      return false;
    });
    return {
      index: formIndex,
      id: form.getAttribute('id') || '',
      name: form.getAttribute('name') || '',
      action: form.getAttribute('action') || '',
      method: (form.getAttribute('method') || 'get').toLowerCase(),
      visible: visible(form),
      fields: rows.filter((row) => row.visible),
      submit: submits[0] || null,
      submit_count: submits.length,
      progress_markers: progressMarkers(form),
    };
  }).filter((form) => form.visible);
}
"""

STATE_JS = r"""
() => ({
  url: location.href,
  title: document.title || '',
  form_count: document.querySelectorAll('form').length,
  anchor_count: document.querySelectorAll('a[href]').length,
})
"""


def _ctx() -> dict:
    return runtime.current.get() or {}


def _scan_id() -> int | None:
    value = _ctx().get("scan_id")
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _safe_url(url: str) -> str:
    """A URL with query values removed, never with their contents."""
    try:
        parts = urllib.parse.urlsplit(url)
        names = [name for name, _value in urllib.parse.parse_qsl(
            parts.query, keep_blank_values=True)]
        query = urllib.parse.urlencode({name: "" for name in names}) if names else ""
        return urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path, query, ""))
    except ValueError:
        return ""


def _form_text(form: dict) -> str:
    return " ".join([
        str(form.get("id") or ""), str(form.get("name") or ""),
        str(form.get("action") or ""),
        " ".join(str(field.get("name") or "") for field in form.get("fields") or []),
    ])


def _visible_fields(form: dict) -> list[dict]:
    return [row for row in form.get("fields") or [] if row.get("visible")]


def _progress_context(form: dict) -> list[str]:
    """Sanitised nearby markers; any non-empty signal fails closed."""
    raw = form.get("progress_markers")
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple, set)):
        return ["unclassified"]
    found: set[str] = set()
    for item in raw:
        token = str(item or "").strip().lower()
        if not token:
            continue
        found.add(token if token in PROGRESS_CONTEXT_MARKERS else "unclassified")
    return sorted(found)


def _form_decision(form: dict, page_url: str, origin: str) -> tuple[bool, str]:
    """Fail-closed eligibility for one visible form."""
    method = str(form.get("method") or "get").lower()
    if method not in ("get", "post"):
        return False, "unsupported method"
    if not form.get("visible") or int(form.get("submit_count") or 0) != 1:
        return False, "not one visible submit control"
    action = urllib.parse.urljoin(page_url, str(form.get("action") or ""))
    if not same_origin(origin, action):
        return False, "cross-origin action"
    path = urllib.parse.urlsplit(action).path or "/"
    text = _form_text(form)
    markers = _progress_context(form)
    if markers:
        return False, (
            f"{MANUAL_REVIEW_PREFIX}: assignment/progress context "
            f"({', '.join(markers)})")
    if DESTRUCTIVE_RE.search(path) or DESTRUCTIVE_RE.search(text):
        return False, "destructive/lifecycle word"
    if AUTH_FIELD_RE.search(path):
        return False, "auth action"
    fields = _visible_fields(form)
    editable = []
    for field_row in fields:
        tag = str(field_row.get("tag") or "").lower()
        kind = str(field_row.get("type") or "").lower()
        name = str(field_row.get("name") or "")
        if tag == "button" or kind in ("submit", "button", "image", "reset"):
            continue
        if not name and tag != "textarea":
            continue
        if tag == "select" or kind in SENSITIVE_TYPES:
            return False, "sensitive control"
        if tag == "textarea":
            editable.append(field_row)
            continue
        if tag != "input" or kind not in SIMPLE_INPUT_TYPES:
            return False, "unsupported control"
        if AUTH_FIELD_RE.search(name) or PROGRESS_FIELD_RE.search(name):
            return False, "auth/progress field"
        if DESTRUCTIVE_RE.search(name):
            return False, "destructive field"
        editable.append(field_row)
    if not editable:
        return False, "no simple editable field"
    return True, "eligible"


def _eligible(form: dict, page_url: str, origin: str) -> bool:
    return _form_decision(form, page_url, origin)[0]


def _select_one(forms: list[dict], page_url: str, origin: str
                ) -> tuple[dict | None, list[dict]]:
    """Return the first eligible form and a value-free skip ledger."""
    skipped: list[dict] = []
    chosen = None
    for form in forms or []:
        ok, reason = _form_decision(form, page_url, origin)
        if not ok:
            skipped.append({
                "index": form.get("index"),
                "action": _safe_url(urllib.parse.urljoin(
                    page_url, str(form.get("action") or ""))),
                "method": form.get("method"),
                "reason": reason,
                "classification": (
                    "needs_manual_review"
                    if reason.startswith(MANUAL_REVIEW_PREFIX) else "rejected"),
            })
            continue
        if chosen is None:
            chosen = form
        else:
            skipped.append({
                "index": form.get("index"),
                "action": _safe_url(urllib.parse.urljoin(
                    page_url, str(form.get("action") or ""))),
                "method": form.get("method"),
                "reason": "one-form cap reached",
                "classification": "not_selected",
            })
    return chosen, skipped


def _config(origin: str) -> Config:
    return Config(
        path=Path("interactive-discovery"),
        allowlist=(urllib.parse.urlsplit(origin).hostname or "",),
        methods=("GET", "HEAD", "POST"),
        pacing=Pacing(delay_ms=80, max_rps=4.0, max_pages=1),
        timeouts=Timeouts(navigation_ms=20_000, settle_ms=SETTLE_MS),
        runs=Runs(confirmations=1, parallel_pages=1),
        instrumentation=Instrumentation(),
        browser=BrowserOptions(headless=True),
        logging=LoggingOptions(level="WARNING", dir="data/interactive-discovery"),
        report=ReportOptions(dir="data/interactive-discovery", json_name="",
                              markdown_name=""),
    )


@dataclass
class _TraceEntry:
    method: str
    url: str
    resource_type: str
    phase: str
    status: int = 0


class SubmissionTrace:
    """Record document/XHR/fetch requests before and after the one click.

    Only method, sanitized URL, resource type and status are kept.  Request
    bodies and response bodies never enter this object.
    """

    def __init__(self, origin: str):
        self.origin = origin
        self.entries: list[_TraceEntry] = []
        self._after = 0
        self._phase = "before"

    def attach(self, page) -> None:  # noqa: ANN001 - Playwright page
        page.on("request", self.on_request)
        page.on("response", self.on_response)

    def arm(self) -> None:
        self._phase = "after"
        self._after = len(self.entries)

    def on_request(self, request) -> None:  # noqa: ANN001
        try:
            method = str(getattr(request, "method", "GET")).upper()
            kind = str(getattr(request, "resource_type", "") or "").lower()
            if kind not in ("document", "xhr", "fetch"):
                return
            url = str(getattr(request, "url", ""))
            if not same_origin(self.origin, url):
                return
            self.entries.append(_TraceEntry(
                method=method, url=_safe_url(url), resource_type=kind,
                phase=self._phase,
            ))
        except Exception as exc:
            log.debug("interactive trace ignored request: %s", exc)

    def on_response(self, response) -> None:  # noqa: ANN001
        try:
            url = _safe_url(str(getattr(response, "url", "")))
            status = int(getattr(response, "status", 0) or 0)
            if not status:
                return
            for row in reversed(self.entries):
                if row.url == url and not row.status:
                    row.status = status
                    break
        except Exception as exc:
            log.debug("interactive trace ignored response: %s", exc)

    def after_submit(self) -> list[dict]:
        return [
            {"method": row.method, "url": row.url,
             "resource_type": row.resource_type, "status": row.status}
            for row in self.entries[self._after:]
        ]

    def summary(self) -> dict:
        return {
            "requests_before": self._after,
            "requests_after": len(self.entries) - self._after,
            "after_submit": self.after_submit(),
        }


class OneShotSubmitGuard(NetworkGuard):
    """Allow at most one POST, only to the selected form action."""

    def __init__(self, config: Config):
        super().__init__(config)
        self.action = ""
        self.allowed_posts = 0

    def arm(self, action: str) -> None:
        self.action = urllib.parse.urldefrag(action)[0]

    def route(self, route, request) -> None:  # noqa: ANN001
        method = str(request.method).upper()
        if method == "POST":
            target = urllib.parse.urldefrag(str(request.url))[0]
            if (not self.action or target != self.action
                    or self.allowed_posts >= 1):
                self.blocked.append(BlockedRequest(
                    str(request.url), method,
                    "additional or off-target POST blocked",
                    str(getattr(request, "resource_type", "") or "")))
                try:
                    route.abort()
                except Exception:
                    pass
                return
            self.allowed_posts += 1
        super().route(route, request)


def _fillable_fields(form: dict) -> list[dict]:
    """Visible text controls only; a submit button is clicked, never filled."""
    rows = []
    for field_row in _visible_fields(form):
        tag = str(field_row.get("tag") or "").lower()
        kind = str(field_row.get("type") or "").lower()
        if tag == "input" and kind in ("submit", "button", "image", "reset"):
            continue
        if tag not in ("input", "textarea"):
            continue
        if tag == "input" and kind not in SIMPLE_INPUT_TYPES:
            continue
        rows.append(field_row)
    return rows


def _value_for(field_row: dict) -> str:
    """A generic value shaped for the control, never a target-specific one."""
    kind = str(field_row.get("type") or "").lower()
    if kind == "number":
        return "1"
    if kind == "url":
        return "http://example.invalid/udjat"
    if kind == "tel":
        return "1000000000"
    return PLACEHOLDER


def _fill_and_submit(page, form: dict) -> None:  # noqa: ANN001
    form_locator = page.locator("form").nth(int(form["index"]))
    controls = form_locator.locator("input, select, textarea, button")
    for field_row in _fillable_fields(form):
        controls.nth(int(field_row["index"])).fill(_value_for(field_row))
    submit = form.get("submit") or {}
    controls.nth(int(submit["index"])).click()
    # Exactly one click.  No press, fill or second submit follows.


def _persist(project: Project, scan_id: int | None, host: str,
             action: str, form: dict, observations: list[EndpointObservation]
             ) -> tuple[int, list[Finding]]:
    if scan_id is None:
        return 0, []
    from app.scan import parent_domain_of

    host_id = db.upsert_host(
        project.db_path, host, parent_domain_of(host, project.root_target),
        scan_id, is_root=(host.lower() == project.root_target.lower()),
        status="alive",
    )
    method = str(form.get("method") or "get").upper()
    fields = [
        {"name": str(row.get("name") or ""),
         "type": str(row.get("type") or "text")}
        for row in _visible_fields(form) if row.get("name")
        and row.get("tag") != "button"
        and str(row.get("type") or "") not in ("submit", "image", "reset")
    ]
    forms = []
    if fields:
        forms.append({
            "action": action,
            "action_path": urllib.parse.urlsplit(action).path or "/",
            "method": method.lower(),
            "fields": fields,
            "modes": {"auth"},
        })
    endpoint_id = db.add_endpoint(
        project.db_path, host_id, urllib.parse.urlsplit(action).path or "/",
        scan_id, source="interactive_discovery", method=method, url=action,
    )
    db.replace_endpoint_inputs(
        project.db_path, endpoint_id,
        {"anon": None, "auth": {"forms": forms,
                                "params": [row["name"] for row in fields]}},
    )
    written = 1
    findings: list[Finding] = []
    for observation in observations:
        try:
            endpoint_id = db.add_endpoint(
                project.db_path, host_id, observation.endpoint_path, scan_id,
                source="interactive_discovery", method=observation.method,
                url=observation.url,
            )
            db.replace_endpoint_inputs(
                project.db_path, endpoint_id,
                {"anon": None, "auth": observation.observation("auth")},
            )
            written += 1
        except (OSError, ValueError, TypeError) as exc:
            log.warning("interactive discovery endpoint write failed for %s: %s",
                        observation.path, exc)
            continue
        for param in observation.params:
            raw = observation.to_finding_raw(host, param)
            raw["source"] = "interactive_discovery"
            raw["form_action"] = _safe_url(action)
            raw["form_method"] = method.lower()
            raw["form_fields"] = [row["name"] for row in fields]
            findings.append(Finding(
                hostname=host, category="INFO", kind="discovered_param",
                value=f"{host}{observation.path} ? {param}",
                endpoint_path=observation.endpoint_path,
                endpoint_source="interactive_discovery",
                endpoint_method=observation.method,
                service_url=observation.url,
                raw_json=json.dumps(raw, ensure_ascii=False)[:8000],
            ))
    return written, findings


def _write_summary(workdir: Path | None, summary: dict) -> None:
    if workdir is None:
        return
    try:
        target = Path(workdir) / SUMMARY_NAME
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(summary, indent=2, sort_keys=True),
                          encoding="utf-8")
    except (OSError, ValueError) as exc:
        log.warning("interactive discovery summary write failed: %s", exc)


def _start_url(project: Project) -> str:
    explicit = os.environ.get(START_ENV, "").strip()
    if explicit:
        return explicit
    from app.scan import project_base_url, project_start_url

    return project_start_url(project) or project_base_url(project) or (
        str(project.root_target or "").strip()
        if "://" in str(project.root_target or "") else ""
    )


def _session_name(project: Project, start_url: str) -> str:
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


def run(project: Project, workdir: Path | None = None) -> list[Finding]:
    start_url = _start_url(project)
    summary: dict = {
        "start_url": _safe_url(start_url),
        "placeholder_policy": "literal generic placeholder; values not logged",
        "one_form_cap": MAX_FORMS,
        "forms_seen": 0,
        "skipped": [],
        "submitted": False,
        "attempt": {},
        "requests": {},
        "persisted_endpoints": 0,
        "findings": 0,
        "errors": [],
    }
    if not start_url:
        runtime.mark_outcome("blocked", "interactive discovery: no start URL")
        _write_summary(workdir, summary)
        return []
    try:
        scope.check_or_raise(start_url, project.project_dir)
    except (OSError, ValueError, PermissionError) as exc:
        summary["errors"].append(f"scope: {exc}")
        runtime.mark_outcome("blocked", f"interactive discovery out of scope: {exc}")
        _write_summary(workdir, summary)
        return []

    session_name = _session_name(project, start_url)
    if not session_name:
        summary["errors"].append("no saved session for the start origin")
        runtime.mark_outcome(
            "blocked", "interactive discovery needs a saved session")
        _write_summary(workdir, summary)
        return []
    summary["session"] = session_name
    try:
        cookies, headers = material_for_url(project, session_name, start_url)
    except (sessions.SessionError, OSError, ValueError) as exc:
        summary["errors"].append(f"session: {exc}")
        runtime.mark_outcome("blocked", f"interactive discovery session unusable: {exc}")
        _write_summary(workdir, summary)
        return []

    parts = urllib.parse.urlsplit(start_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    host = parts.hostname or str(project.root_target)
    config = _config(origin)
    guard = OneShotSubmitGuard(config)
    trace = SubmissionTrace(origin)
    recorder = RequestRecorder(origin)
    findings: list[Finding] = []

    try:
        with BrowserManager(config, guard, cookies=cookies, headers=headers) as browser:
            with browser.discovery_page(
                    start_url, settle_ms=SETTLE_MS,
                    on_page=lambda page: trace.attach(page)) as page:
                forms = page.evaluate(FORMS_JS) or []
                summary["forms_seen"] = len(forms)
                chosen, skipped = _select_one(forms, page.url, origin)
                summary["skipped"] = skipped
                if chosen is None:
                    summary["errors"].append("no eligible simple form")
                    runtime.mark_outcome(
                        "blocked", "interactive discovery found no eligible form")
                    _write_summary(workdir, summary)
                    return findings

                action = urllib.parse.urljoin(
                    page.url, str(chosen.get("action") or ""))
                action = urllib.parse.urldefrag(action)[0]
                try:
                    scope.check_or_raise(action, project.project_dir)
                except (OSError, ValueError, PermissionError) as exc:
                    summary["errors"].append(f"action scope: {exc}")
                    runtime.mark_outcome(
                        "blocked", f"interactive discovery action out of scope: {exc}")
                    _write_summary(workdir, summary)
                    return findings

                method = str(chosen.get("method") or "get").lower()
                summary["attempt"] = {
                    "form_index": chosen.get("index"),
                    "form_id": chosen.get("id"),
                    "action": _safe_url(action),
                    "method": method,
                    "field_names": [str(row.get("name") or "")
                                    for row in _visible_fields(chosen)],
                    "status": "selected",
                }
                if method == "post":
                    if os.environ.get(SUBMIT_ENV, "").strip().lower() != "allow":
                        summary["attempt"]["status"] = "skipped"
                        summary["attempt"]["reason"] = (
                            f"{SUBMIT_ENV}=allow is required for a POST")
                        summary["skipped"].append({
                            "index": chosen.get("index"),
                            "action": _safe_url(action), "method": method,
                            "reason": "explicit POST approval missing",
                        })
                        runtime.mark_outcome(
                            "blocked", "interactive discovery POST needs explicit approval")
                        _write_summary(workdir, summary)
                        return findings
                    if not mutation.permit(
                            "POST", action, b"",
                            "interactive discovery: one operator-approved form submit"):
                        summary["attempt"]["status"] = "skipped"
                        summary["attempt"]["reason"] = "mutation gate refused"
                        runtime.mark_outcome(
                            "blocked", "interactive discovery mutation gate refused")
                        _write_summary(workdir, summary)
                        return findings

                guard.arm(action)
                recorder.attach(page)
                trace.arm()
                _fill_and_submit(page, chosen)
                summary["submitted"] = True
                page.wait_for_timeout(SETTLE_MS)
                post_state = page.evaluate(STATE_JS)
                summary["attempt"].update({
                    "status": "submitted",
                    "final_url": _safe_url(str(post_state.get("url") or page.url)),
                    "forms_after": post_state.get("form_count"),
                    "allowed_posts": guard.allowed_posts,
                })
                observations = recorder.endpoints()
                summary["requests"] = trace.summary()
                summary["xhr_endpoints"] = len(observations)
                written, findings = _persist(
                    project, _scan_id(), host, action, chosen, observations)
                summary["persisted_endpoints"] = written
                summary["findings"] = len(findings)
    except Exception as exc:
        summary["errors"].append(f"browser: {type(exc).__name__}: {exc}")
        runtime.mark_outcome("blocked", f"interactive discovery failed: {exc}")
        log.warning("interactive discovery failed: %s", exc)
    finally:
        summary["blocked_requests"] = [
            {**row, "url": _safe_url(str(row.get("url") or ""))}
            for row in guard.summary()["blocked"]
        ]
        summary["guard_stop"] = guard.stop_reason
        summary["allowed_posts"] = guard.allowed_posts
        if summary["errors"] and not summary["submitted"]:
            runtime.mark_outcome(
                "blocked", "interactive discovery did not complete a submission")
        _write_summary(workdir, summary)

    log.info(
        "interactive discovery: forms=%d submitted=%s posts=%d endpoints=%d",
        summary["forms_seen"], summary["submitted"], summary["allowed_posts"],
        summary["persisted_endpoints"])
    return findings
