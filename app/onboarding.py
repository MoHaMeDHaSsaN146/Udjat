"""One-shot, gated onboarding POST for a bound session.

An authorization comparison needs at least one real object per identity. This
module performs the single POST an ordinary first-time user would perform to
create that object: only after a read-only check says the account has none,
only once per action and session (the claim row is written *before* the
request, so a crash cannot turn one attempt into two), and never with a retry
or a second payload. Endpoint paths and payload shape come from a spec file;
concrete values come from the caller. No value is logged or returned.
"""
from __future__ import annotations

import argparse
import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

from app import db, runtime, scope, sessions
from app.models import Project

log = logging.getLogger(__name__)

MAX_BODY = 100_000
TIMEOUT = 15


def _default_opener(req, timeout=TIMEOUT):
    return scope.urlopen(req, timeout=timeout, follow_redirects=False)


def _json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeError):
        return None


def _request(opener: Callable, url: str, *, headers: dict | None = None,
             method: str = "GET", payload=None,
             timeout: int = TIMEOUT) -> dict:
    """One bounded request; every failure shape is data, never an exception."""
    merged = {"User-Agent": "Mozilla/5.0 (Udjat onboarding)",
              "Accept": "application/json, */*"}
    merged.update(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        merged["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=merged)
    try:
        with opener(req, timeout=timeout) as resp:
            try:
                body = resp.read(MAX_BODY)
            except Exception as exc:  # partial reads are still evidence
                body = getattr(exc, "partial", b"")[:MAX_BODY]
            return {"status": int(getattr(resp, "status", 0)
                                  or resp.getcode()), "body": body}
    except urllib.error.HTTPError as exc:
        try:
            try:
                body = exc.read(MAX_BODY) if exc.fp else b""
            except Exception as read_exc:
                body = getattr(read_exc, "partial", b"")[:MAX_BODY]
            return {"status": int(exc.code), "body": body}
        finally:
            exc.close()
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"status": 0, "body": b"", "error": type(exc).__name__}


def _endpoint(spec: dict, key: str) -> str:
    node = spec.get(key) or {}
    target = str(node.get("url") or node.get("path") or "").strip()
    if not target:
        return ""
    if "://" in target:
        return target
    base = str(spec.get("base_url") or "").strip().rstrip("/")
    if not base:
        return ""
    return base + "/" + target.lstrip("/")


def _objects(payload, key) -> list | None:
    node = payload
    if key:
        for part in str(key).split("."):
            node = node.get(part) if isinstance(node, dict) else None
    return node if isinstance(node, list) else None


def _fill(node, values: dict):
    if isinstance(node, dict):
        return {key: _fill(value, values) for key, value in node.items()}
    if isinstance(node, list):
        return [_fill(value, values) for value in node]
    if isinstance(node, str) and "{" in node:
        return node.format(**values)
    return node


def _headers(project, session: str, url: str) -> dict:
    parts = urllib.parse.urlsplit(url)
    try:
        return sessions.headers_for(project, session, parts.netloc,
                                    scheme=parts.scheme)
    except (sessions.SessionError, ValueError, OSError):
        return {}


def run(project, spec: dict, *, session: str, values: dict | None = None,
        opener: Callable | None = None, scan_id: int | None = None,
        timeout: int = TIMEOUT, dry_run: bool = False) -> dict:
    """Check, claim, POST once, verify; never retry.

    ``spec`` supplies ``name``, ``base_url`` (optional), ``check`` (GET list
    endpoint + ``list_key``), ``post`` (endpoint + body template) and
    ``verify`` (GET list endpoint). ``values`` fills ``{name}`` placeholders.
    """
    opener = opener or _default_opener
    name = str(spec.get("name") or "onboarding")[:80]
    values = dict(values or {})
    summary = {"name": name, "session": session, "status": "",
               "posted": False, "post_status": None, "verify_status": None,
               "objects_before": 0, "objects_after": 0, "requests": 0,
               "reason": ""}
    if not session:
        summary["status"] = "no-session"
        summary["reason"] = "session name is required"
        return summary
    if scan_id is None:
        try:
            scan_id = int((runtime.current.get() or {}).get("scan_id"))
        except (TypeError, ValueError):
            scan_id = None
    prior = db.get_onboarding_action(project.db_path, name=name,
                                     session=session)
    if prior:
        summary["status"] = "already-claimed"
        summary["reason"] = f"previous attempt status={prior.get('status')}"
        return summary
    check_url = _endpoint(spec, "check")
    post_url = _endpoint(spec, "post")
    if not check_url or not post_url:
        summary["status"] = "bad-spec"
        summary["reason"] = "check/post endpoint missing"
        return summary
    check_node = spec.get("check") or {}
    check = _request(opener, check_url,
                      headers=_headers(project, session, check_url),
                      timeout=timeout)
    summary["requests"] += 1
    if check.get("error") or not 200 <= int(check.get("status") or 0) < 300:
        summary["status"] = "check-failed"
        summary["reason"] = f"GET check -> {check.get('status') or check.get('error')}"
        return summary
    collection = _objects(_json(check.get("body") or b""),
                          check_node.get("list_key"))
    if collection is None:
        summary["status"] = "bad-check"
        summary["reason"] = "check response is not a JSON list"
        return summary
    summary["objects_before"] = len(collection)
    if collection:
        if not dry_run:
            db.claim_onboarding_action(project.db_path, name=name,
                                       session=session)
            db.finish_onboarding_action(
                project.db_path, name=name, session=session,
                status="existing", verify_status=int(check["status"]),
                detail=f"objects={len(collection)}")
        summary["status"] = "existing"
        return summary
    if dry_run:
        summary["status"] = "would-post"
        return summary
    try:
        payload = _fill(spec.get("post", {}).get("body") or {}, values)
    except KeyError as exc:
        summary["status"] = "missing-value"
        summary["reason"] = f"missing value {exc}"
        return summary
    if not db.claim_onboarding_action(project.db_path, name=name,
                                      session=session):
        summary["status"] = "already-claimed"
        summary["reason"] = "claim lost"
        return summary
    post = _request(opener, post_url,
                    headers=_headers(project, session, post_url),
                    method="POST", payload=payload, timeout=timeout)
    summary["requests"] += 1
    summary["posted"] = True
    summary["post_status"] = int(post.get("status") or 0)
    if post.get("error") or not 200 <= summary["post_status"] < 300:
        db.finish_onboarding_action(
            project.db_path, name=name, session=session, status="failed",
            post_status=summary["post_status"],
            detail="POST did not return 2xx")
        summary["status"] = "failed"
        summary["reason"] = "POST did not return 2xx"
        return summary
    verify_node = spec.get("verify") or check_node
    verify_url = _endpoint(spec, "verify") or check_url
    verify = _request(opener, verify_url,
                      headers=_headers(project, session, verify_url),
                      timeout=timeout)
    summary["requests"] += 1
    summary["verify_status"] = int(verify.get("status") or 0)
    after = _objects(_json(verify.get("body") or b""),
                     verify_node.get("list_key"))
    summary["objects_after"] = len(after) if after is not None else 0
    status = ("verified" if after is not None
              and len(after) > summary["objects_before"] else "posted")
    db.finish_onboarding_action(
        project.db_path, name=name, session=session, status=status,
        post_status=summary["post_status"],
        verify_status=summary["verify_status"],
        detail=f"objects_after={summary['objects_after']}")
    summary["status"] = status
    return summary


def _load_project(name: str) -> Project:
    directory = Path("projects") / name
    db_path = directory / "project.db"
    if not db_path.exists():
        raise SystemExit(f"project not found: {db_path}")
    root = db.get_meta(db_path, "root_target") or name
    return Project(name=name, root_target=root, project_dir=directory,
                   db_path=db_path, scope_path=directory / ".scope")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="One gated onboarding POST per session, then verify.")
    parser.add_argument("--project", required=True)
    parser.add_argument("--config", required=True,
                        help="JSON spec with check/post/verify endpoints")
    parser.add_argument("--values", default="",
                        help="JSON map of session -> placeholder values")
    parser.add_argument("--session", action="append", default=[],
                        help="session name (repeatable)")
    parser.add_argument("--apply", action="store_true",
                        help="send the single POST; without it, dry-run")
    args = parser.parse_args(argv)
    spec = json.loads(Path(args.config).read_text(encoding="utf-8"))
    values_all = (json.loads(Path(args.values).read_text(encoding="utf-8"))
                  if args.values else {})
    project = _load_project(args.project)
    out = []
    with runtime.run_context(project, scan_id=None, session=None):
        for session in args.session:
            out.append(run(project, spec, session=session,
                           values=values_all.get(session) or {},
                           dry_run=not args.apply))
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["run", "main", "MAX_BODY", "TIMEOUT"]
