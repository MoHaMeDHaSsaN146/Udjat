"""One-shot, gated onboarding POSTs for a bound session.

An authorization comparison needs at least one real object per identity. This
module performs the single POST an ordinary first-time user would perform to
create that object: only after a read-only check says the account has none,
only once per action and session (the claim row is written *before* the
request, so a crash cannot turn one attempt into two), and never with a retry
or a second payload. Endpoint paths and payload shape come from a spec file;
concrete values come from the caller. No value is logged or returned.

A spec may describe one action or an ``actions`` list. Every action is
independent: its own check, claim, single POST and verification, and a failed
action stops the sequence instead of being retried. Three generic request
shapes cover the onboarding flows seen so far:

* JSON POST (default);
* multipart POST (``format: multipart`` plus a ``files`` map) for endpoints
  that accept one uploaded file;
* verification by a list growth (default) or by fetching the identifier the
  POST returned (``id_from: post.id``), which covers APIs that expose no
  GET collection.
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

from app import db, runtime, scope, sessions
from app.models import Project

log = logging.getLogger(__name__)

MAX_BODY = 100_000
MAX_FILE = 5_000_000
TIMEOUT = 15
_FORMAT_BODY = ("json", "multipart")


def _default_opener(req, timeout=TIMEOUT):
    return scope.urlopen(req, timeout=timeout, follow_redirects=False)


def _json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeError):
        return None


def _dig(payload, key):
    node = payload
    for part in str(key or "").split("."):
        if not part:
            continue
        node = node.get(part) if isinstance(node, dict) else None
    return node


def _request(opener: Callable, url: str, *, headers: dict | None = None,
             method: str = "GET", payload=None, body: bytes | None = None,
             content_type: str | None = None, timeout: int = TIMEOUT,
             max_body: int = MAX_BODY) -> dict:
    """One bounded request; every failure shape is data, never an exception."""
    merged = {"User-Agent": "Mozilla/5.0 (Udjat onboarding)",
              "Accept": "application/json, */*"}
    merged.update(headers or {})
    data = None
    if body is not None:
        data = body
        merged["Content-Type"] = content_type or "application/octet-stream"
    elif payload is not None:
        data = json.dumps(payload).encode("utf-8")
        merged["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=merged)
    try:
        with opener(req, timeout=timeout) as resp:
            try:
                raw = resp.read(max_body)
            except Exception as exc:  # partial reads are still evidence
                raw = getattr(exc, "partial", b"")[:max_body]
            return {"status": int(getattr(resp, "status", 0)
                                  or resp.getcode()), "body": raw}
    except urllib.error.HTTPError as exc:
        try:
            try:
                raw = exc.read(max_body) if exc.fp else b""
            except Exception as read_exc:
                raw = getattr(read_exc, "partial", b"")[:max_body]
            return {"status": int(exc.code), "body": raw}
        finally:
            exc.close()
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"status": 0, "body": b"", "error": type(exc).__name__}


_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _fill_url(text: str, values: dict) -> str:
    """Substitute known placeholders in a URL, leaving unknown ones intact.

    Check and POST endpoints may carry a value (a VIN, a slug); verify
    endpoints may also carry the id the POST returned. Unknown placeholders
    are the caller's job, so they stay for the later stage instead of raising.
    """
    return _PLACEHOLDER.sub(
        lambda match: (str(values[match.group(1)])
                       if match.group(1) in values else match.group(0)),
        str(text or ""))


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


def _multipart(fields: dict | None, files: dict, values: dict) -> tuple[bytes, str]:
    """Build one multipart body from template-filled fields and local files."""
    boundary = "----udjat" + secrets.token_hex(12)
    chunks: list[bytes] = []
    for name, value in (fields or {}).items():
        text = str(_fill(value, values))
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: form-data; "
            f"name=\"{name}\"\r\n\r\n{text}\r\n".encode("utf-8"))
    for name, placeholder in files.items():
        try:
            path = Path(str(_fill(str(placeholder), values)))
        except KeyError as exc:
            raise ValueError(f"missing value {exc}") from exc
        if not path.is_file():
            raise ValueError(f"file not found for {name}")
        if path.stat().st_size > MAX_FILE:
            raise ValueError(f"file too large for {name}")
        data = path.read_bytes()
        filename = path.name.replace('"', "_")
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: form-data; "
            f"name=\"{name}\"; filename=\"{filename}\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n".encode("utf-8"))
        chunks.append(data)
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def _has_id(text: str, value: str) -> bool:
    if not text or not value:
        return False
    if value.isdigit():
        return bool(re.search(r"(?<![0-9A-Za-z])" + re.escape(value)
                              + r"(?![0-9A-Za-z])", text))
    return value in text


def run(project, spec: dict, *, session: str, values: dict | None = None,
        opener: Callable | None = None, scan_id: int | None = None,
        timeout: int = TIMEOUT, dry_run: bool = False) -> dict:
    """Check, claim, POST once, verify; never retry.

    ``spec`` supplies ``name``, ``base_url`` (optional), ``check``,
    ``post`` and ``verify``. A check either lists objects (``list_key``,
    default) or reads one scalar field (``field``); a missing/zero scalar means
    the account has none. A POST is JSON by default, or ``format:
    multipart`` with a ``files`` map of placeholder paths. Verification
    either expects the checked collection to grow, or fetches the identifier
    named by ``id_from`` (for example ``post.id``) through ``verify.path``.
    """
    opener = opener or _default_opener
    name = str(spec.get("name") or "onboarding")[:80]
    values = dict(values or {})
    summary = {"name": name, "session": session, "status": "",
               "posted": False, "post_status": None, "verify_status": None,
               "objects_before": 0, "objects_after": 0, "object_id": None,
               "requests": 0, "reason": ""}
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
    try:
        check_url = _fill_url(check_url, values)
        post_url = _fill_url(post_url, values)
    except (KeyError, ValueError) as exc:
        summary["status"] = "missing-value"
        summary["reason"] = str(exc)[:200]
        return summary
    if _PLACEHOLDER.search(check_url) or _PLACEHOLDER.search(post_url):
        summary["status"] = "missing-value"
        summary["reason"] = "unfilled endpoint placeholder"
        return summary
    check_node = spec.get("check") or {}
    check = _request(opener, check_url,
                     headers=_headers(project, session, check_url),
                     timeout=timeout,
                     max_body=int(check_node.get("max_body") or MAX_BODY))
    summary["requests"] += 1
    if check.get("error") or not 200 <= int(check.get("status") or 0) < 300:
        summary["status"] = "check-failed"
        summary["reason"] = f"GET check -> {check.get('status') or check.get('error')}"
        return summary
    check_payload = _json(check.get("body") or b"")
    scalar_mode = bool(check_node.get("field"))
    if scalar_mode:
        current = _dig(check_payload, check_node.get("field"))
        present = current not in (None, 0, "", False, [], {})
        summary["objects_before"] = 1 if present else 0
    else:
        collection = _objects(check_payload, check_node.get("list_key"))
        if collection is None:
            summary["status"] = "bad-check"
            summary["reason"] = "check response is not a JSON list"
            return summary
        summary["objects_before"] = len(collection)
        present = bool(collection)
    if present:
        if not dry_run:
            db.claim_onboarding_action(project.db_path, name=name,
                                       session=session)
            db.finish_onboarding_action(
                project.db_path, name=name, session=session,
                status="existing", verify_status=int(check["status"]),
                detail=f"objects={summary['objects_before']}")
        summary["status"] = "existing"
        return summary
    if dry_run:
        summary["status"] = "would-post"
        return summary
    post_node = spec.get("post") or {}
    fmt = str(post_node.get("format") or "json").lower()
    if fmt not in _FORMAT_BODY:
        summary["status"] = "bad-spec"
        summary["reason"] = f"unsupported post format {fmt!r}"
        return summary
    try:
        if fmt == "multipart":
            body, content_type = _multipart(
                post_node.get("fields"), post_node.get("files") or {}, values)
            payload = None
        else:
            payload = _fill(post_node.get("body") or {}, values)
            body, content_type = None, None
    except (KeyError, ValueError) as exc:
        summary["status"] = "missing-value"
        summary["reason"] = str(exc)[:200]
        return summary
    if not db.claim_onboarding_action(project.db_path, name=name,
                                      session=session):
        summary["status"] = "already-claimed"
        summary["reason"] = "claim lost"
        return summary
    post = _request(opener, post_url,
                    headers=_headers(project, session, post_url),
                    method="POST", payload=payload, body=body,
                    content_type=content_type, timeout=timeout)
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
    verify_url = _fill_url(_endpoint(spec, "verify") or check_url, values)
    id_from = str(verify_node.get("id_from") or "")
    if id_from:
        post_payload = _json(post.get("body") or b"")
        field = id_from.split(".", 1)[1] if id_from.startswith("post.") \
            else id_from
        value = _dig(post_payload, field)
        if value in (None, "", 0):
            db.finish_onboarding_action(
                project.db_path, name=name, session=session, status="posted",
                post_status=summary["post_status"],
                detail="POST returned no object id")
            summary["status"] = "posted"
            summary["reason"] = "POST returned no object id"
            return summary
        summary["object_id"] = str(value)[:120]
        verify_url = verify_url.replace("{id}", str(value))
    verify = _request(opener, verify_url,
                      headers=_headers(project, session, verify_url),
                      timeout=timeout,
                      max_body=int(verify_node.get("max_body") or MAX_BODY))
    summary["requests"] += 1
    summary["verify_status"] = int(verify.get("status") or 0)
    verified = 200 <= summary["verify_status"] < 300
    if id_from:
        verified = verified and _has_id(
            (verify.get("body") or b"").decode("utf-8", "replace"),
            summary["object_id"])
        summary["objects_after"] = 1 if verified else 0
    else:
        after = _objects(_json(verify.get("body") or b""),
                         verify_node.get("list_key"))
        summary["objects_after"] = len(after) if after is not None else 0
        verified = (after is not None
                    and len(after) > summary["objects_before"])
    status = "verified" if verified else "posted"
    db.finish_onboarding_action(
        project.db_path, name=name, session=session, status=status,
        post_status=summary["post_status"],
        verify_status=summary["verify_status"],
        detail=f"objects_after={summary['objects_after']}")
    summary["status"] = status
    return summary


_OK_ACTION_STATES = frozenset(
    {"verified", "posted", "existing", "already-claimed", "would-post"})


def run_spec(project, spec: dict, *, session: str,
             values: dict | None = None, **kwargs) -> list[dict]:
    """Run a single action spec, or every action until one fails."""
    actions = spec.get("actions")
    if not actions:
        return [run(project, spec, session=session, values=values, **kwargs)]
    common = {key: spec[key] for key in ("base_url",) if key in spec}
    results: list[dict] = []
    for action in actions:
        if not isinstance(action, dict):
            results.append({"name": "", "session": session,
                            "status": "bad-spec",
                            "reason": "action is not an object"})
            break
        merged = {**common, **action}
        result = run(project, merged, session=session, values=values,
                     **kwargs)
        results.append(result)
        if result.get("status") not in _OK_ACTION_STATES:
            break
    return results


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
        description="One gated onboarding POST per action/session, verified.")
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
            out.append({"session": session,
                        "results": run_spec(
                            project, spec, session=session,
                            values=values_all.get(session) or {},
                            dry_run=not args.apply)})
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["run", "run_spec", "main", "MAX_BODY", "MAX_FILE", "TIMEOUT"]
