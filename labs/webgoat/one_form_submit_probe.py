"""TEMPORARY EXPERIMENT — Phase B: one generic login-form submit.

This is a narrowly scoped lab probe, not part of browser_discovery and not
imported by the application.  It opens one operator-supplied lesson URL,
selects at most one visible login-shaped form, fills text/password fields with
the literal placeholder ``udjat-probe-1``, clicks that form's submit control
exactly once, and then stops interacting.

Hard boundaries:
* one lesson URL, supplied at runtime; no target/lesson name is embedded here;
* only a login-shaped form (one identity text field, one password field, one
  visible submit control) is eligible;
* forms with email/file/confirm fields or destructive action/field words are
  skipped;
* no real credentials, payloads, file uploads, or second submit;
* POST is restricted to the exact selected form action; every other POST is
  aborted by the guard;
* no cookies/tokens/input values are written to the audit log.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.parse
from pathlib import Path

from app.browser.config import (
    BrowserOptions, Config, LoggingOptions, Pacing, ReportOptions, Runs,
    Timeouts, Instrumentation,
)
from app.browser.guard import BlockedRequest, NetworkGuard
from app.browser.manager import BrowserManager
from app.browser.recorder import RequestRecorder
from app.browser.session import material_for_url
from app.models import Project

PLACEHOLDER = "udjat-probe-1"
DESTRUCTIVE_RE = re.compile(
    r"(?:delete|remove|drop|reset|logout|deactivate|disable|revoke|"
    r"transfer|pay|purchase|register|signup|upload|csrf)", re.I)
SENSITIVE_TYPES = frozenset({"email", "file"})

FORMS_JS = r"""
() => {
  const visible = (el) => {
    if (!el) return false;
    const s = getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden'
        || Number(s.opacity) === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  return Array.from(document.querySelectorAll('form')).map((form, index) => {
    const controls = Array.from(form.querySelectorAll(
      'input, select, textarea, button'));
    const fields = controls.map((control) => ({
      tag: control.tagName.toLowerCase(),
      name: control.getAttribute('name') || '',
      type: (control.getAttribute('type') || '').toLowerCase(),
      visible: visible(control),
    }));
    const submits = controls.filter((control) => {
      const tag = control.tagName.toLowerCase();
      const type = (control.getAttribute('type') || '').toLowerCase();
      if (tag === 'button') return type === '' || type === 'submit';
      if (tag === 'input') return type === 'submit' || type === 'image';
      return false;
    }).filter(visible);
    return {
      index,
      id: form.getAttribute('id') || '',
      name: form.getAttribute('name') || '',
      action: form.getAttribute('action') || '',
      method: (form.getAttribute('method') || 'get').toLowerCase(),
      visible: visible(form),
      fields: fields.filter((f) => f.visible),
      submit_count: submits.length,
    };
  }).filter((form) => form.visible);
}
"""

POST_STATE_JS = r"""
() => ({
  url: location.href,
  title: document.title || '',
  form_count: document.querySelectorAll('form').length,
  anchor_count: document.querySelectorAll('a[href]').length,
})
"""


def _safe_url(url: str) -> str:
    try:
        parts = urllib.parse.urlsplit(url)
        names = [name for name, _ in urllib.parse.parse_qsl(
            parts.query, keep_blank_values=True)]
        query = urllib.parse.urlencode({name: "" for name in names}) if names else ""
        return urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path, query, ""))
    except ValueError:
        return ""


def _is_login_shaped(form: dict) -> tuple[bool, str]:
    text_fields = [
        f for f in form.get("fields") or []
        if f.get("type") in ("", "text", "search", "tel", "url")
        and f.get("tag") == "input"
    ]
    password_fields = [
        f for f in form.get("fields") or []
        if f.get("type") == "password" and f.get("tag") == "input"
    ]
    all_types = {str(f.get("type") or "") for f in form.get("fields") or []}
    if all_types & SENSITIVE_TYPES:
        return False, "email/file field"
    if any("confirm" in str(f.get("name") or "").lower()
           for f in form.get("fields") or []):
        return False, "confirm field"
    text = " ".join([
        str(form.get("id") or ""), str(form.get("name") or ""),
        str(form.get("action") or ""),
        " ".join(str(f.get("name") or "") for f in form.get("fields") or []),
    ])
    if DESTRUCTIVE_RE.search(text):
        return False, "destructive/lifecycle word"
    if str(form.get("method") or "").lower() != "post":
        return False, "not a POST login form"
    if not password_fields:
        return False, "not a password-bearing login form"
    if len(password_fields) != 1 or len(text_fields) != 1:
        return False, "not one identity + one password"
    if int(form.get("submit_count") or 0) < 1:
        return False, "no visible submit control"
    return True, "eligible login-shaped form"


def _config(url: str) -> Config:
    host = urllib.parse.urlsplit(url).hostname or ""
    return Config(
        path=Path("one-form-submit"),
        allowlist=(host,),
        methods=("GET", "HEAD", "POST"),
        pacing=Pacing(delay_ms=0, max_rps=5.0, max_pages=1),
        timeouts=Timeouts(navigation_ms=20_000, settle_ms=2_500),
        runs=Runs(confirmations=1, parallel_pages=1),
        instrumentation=Instrumentation(),
        browser=BrowserOptions(headless=True),
        logging=LoggingOptions(level="WARNING", dir="data/one-form-submit"),
        report=ReportOptions(dir="labs/webgoat/submit", json_name="",
                              markdown_name=""),
    )


class OneShotLoginGuard(NetworkGuard):
    """Allow one POST, only to the selected form action; abort all others."""

    def __init__(self, config: Config, action: str):
        super().__init__(config)
        self.action = action
        self.allowed_posts = 0

    def route(self, route, request) -> None:  # noqa: ANN001 - Playwright types
        method = str(request.method).upper()
        if method == "POST":
            same_action = str(request.url).split("#", 1)[0] == self.action
            if not same_action or self.allowed_posts >= 1:
                self.blocked.append(BlockedRequest(
                    request.url, method,
                    "additional or off-target POST blocked",
                    str(getattr(request, "resource_type", "") or "")))
                try:
                    route.abort()
                except Exception:
                    pass
                return
            self.allowed_posts += 1
        super().route(route, request)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-dir", required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("--url", required=True,
                        help="the one lesson URL to probe")
    parser.add_argument("--allow-login-submit", action="store_true",
                        help="required acknowledgement: one placeholder login submit")
    parser.add_argument("--settle-ms", type=int, default=2_500)
    parser.add_argument("--out", default="")
    args = parser.parse_args(argv)
    if not args.allow_login_submit:
        print("refusing: pass --allow-login-submit for the one-shot probe",
              file=sys.stderr)
        return 2

    pdir = Path(args.project_dir).resolve()
    project = Project(
        name=pdir.name,
        root_target=urllib.parse.urlsplit(args.url).hostname or "",
        project_dir=pdir,
        db_path=pdir / "project.db",
        scope_path=pdir / ".scope",
    )
    try:
        cookies, headers = material_for_url(project, args.session, args.url)
    except Exception as exc:
        print(json.dumps({"error": f"session: {type(exc).__name__}: {exc}"}))
        return 2

    config = _config(args.url)
    guard = OneShotLoginGuard(config, "")
    recorder = RequestRecorder(
        f"{urllib.parse.urlsplit(args.url).scheme}://"
        f"{urllib.parse.urlsplit(args.url).netloc}")
    network: list[dict[str, object]] = []
    console_errors: list[str] = []
    report: dict[str, object] = {
        "diagnostic": "one_form_submit",
        "phase": "B",
        "placeholder_policy": "literal placeholder; no real credentials",
        "url": _safe_url(args.url),
        "attempts": [],
        "network": network,
        "console_errors": console_errors,
    }

    def on_console(message) -> None:  # noqa: ANN001
        try:
            if str(message.type) == "error":
                console_errors.append(str(message.text)[:400])
        except Exception:
            pass

    def on_request(request) -> None:  # noqa: ANN001
        try:
            kind = str(getattr(request, "resource_type", "") or "")
            if kind not in ("document", "xhr", "fetch"):
                return
            row = {"method": str(request.method),
                   "url": _safe_url(str(request.url)),
                   "resource_type": kind}
            network.append(row)
        except Exception:
            pass

    def on_response(response) -> None:  # noqa: ANN001
        try:
            url = _safe_url(str(response.url))
            for row in reversed(network):
                if row["url"] == url:
                    row["status"] = int(response.status)
                    break
        except Exception:
            pass

    attempt: dict[str, object] | None = None
    try:
        with BrowserManager(config, guard, cookies=cookies, headers=headers) as browser:
            with browser.discovery_page(
                    args.url, settle_ms=args.settle_ms,
                    on_page=lambda page: (
                        recorder.attach(page),
                        page.on("console", on_console),
                        page.on("request", on_request),
                        page.on("response", on_response),
                    )) as page:
                forms = page.evaluate(FORMS_JS)
                eligible = []
                for form in forms or []:
                    ok, reason = _is_login_shaped(form)
                    form["eligibility"] = reason if not ok else "eligible"
                    if ok:
                        eligible.append(form)
                if not eligible:
                    report["error"] = "no eligible login-shaped form"
                    report["forms"] = forms
                    return 3
                form = eligible[0]
                action = urllib.parse.urljoin(page.url, form.get("action") or "")
                page_parts = urllib.parse.urlsplit(page.url)
                action_parts = urllib.parse.urlsplit(action)
                if (action_parts.scheme != page_parts.scheme
                        or action_parts.netloc != page_parts.netloc):
                    report["error"] = "selected form action is not same-origin"
                    return 3
                guard.action = action.split("#", 1)[0]
                report["selected_form"] = {
                    "index": form["index"], "id": form["id"],
                    "name": form["name"], "action": action,
                    "method": form["method"],
                    "fields": form["fields"],
                }
                attempt = {
                    "form_index": form["index"],
                    "form_name": form["name"],
                    "action": action,
                    "method": form["method"],
                    "field_names": [f.get("name") for f in form["fields"]],
                    "value_policy": "literal placeholder; values not logged",
                    "status": "selected",
                }
                report["attempts"].append(attempt)
                locator = page.locator("form").nth(int(form["index"]))
                for field in form["fields"]:
                    if field.get("tag") != "input":
                        continue
                    if field.get("type") not in ("text", "search", "tel",
                                                 "url", "password"):
                        continue
                    locator.locator(
                        f"input[name='{field['name']}']").fill(PLACEHOLDER)
                attempt["status"] = "submitting"
                page.locator(
                    "form").nth(int(form["index"])).locator(
                        "input[type=submit], input[type=image], "
                        "button[type=submit], button:not([type])").first.click()
                # One submit only. No further click, fill or press follows.
                attempt["status"] = "submitted"
                page.wait_for_timeout(2_000)
                post_state = page.evaluate(POST_STATE_JS)
                report["post_state"] = post_state
                summary = recorder.summary()
                report["recorder"] = summary
                action_safe = _safe_url(action)
                post_row = next(
                    (row for row in network
                     if row.get("method") == "POST"
                     and row.get("url") == action_safe), {})
                attempt.update({
                    "status": "completed",
                    "response_status": post_row.get("status"),
                    "final_url": _safe_url(post_state.get("url") or page.url),
                    "forms_after": post_state.get("form_count"),
                    "xhr_fetch_after": summary.get("requests", 0),
                })
    except Exception as exc:
        if attempt is not None:
            attempt["status"] = "error"
            attempt["error"] = f"{type(exc).__name__}: {exc}"
        report["error"] = f"{type(exc).__name__}: {exc}"
        print(json.dumps(report, indent=2, sort_keys=True))
        return 3
    finally:
        report["blocked_requests"] = guard.summary()["blocked"]
        report["guard_stop"] = guard.stop_reason
        report["allowed_posts"] = guard.allowed_posts

    text = json.dumps(report, indent=2, sort_keys=True)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
