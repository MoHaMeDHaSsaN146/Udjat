"""Named HTTP header profiles, shared by every project on this machine.

An engagement can require a header on *every* request (Intigriti's
``X-Intigriti-Username`` is the motivating case).  The library is global so a
profile is created once and selected when a project is created; the project
stores only the profile id, never a copy of the values.

Design rules:

* values are operator data, not code: the store is written atomically with
  ``0600`` permissions and never logged;
* a header name must be an RFC 9110 token and a value may not contain CR/LF or
  other control characters, so a profile cannot smuggle a second request;
* a missing profile or a tool that cannot carry the header is *reported*
  (a warning, and partial coverage when the profile is required) — never
  silently dropped and never a hard refusal: the operator decides whether
  the header is mandatory.

The Intigriti preset is a *form* preset, not a stored profile: a built-in
profile with an empty value would send an empty header, and a built-in profile
with a username would put one operator's handle in every install.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from app import db, project_settings

log = logging.getLogger(__name__)

STORE_ENV = "UDJAT_HEADER_PROFILES"
FILE_NAME = "header_profiles.json"

MAX_PROFILES = 50
MAX_HEADERS = 10
NAME_MAX = 80
HEADER_NAME_MAX = 128
VALUE_MAX = 2048

# RFC 9110 field-name token.
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

#: Form presets.  Empty values on purpose: the operator fills their own.
PRESETS: tuple[dict, ...] = (
    {
        "id": "intigriti",
        "name": "Intigriti",
        "headers": {"X-Intigriti-Username": ""},
        "note": "Intigriti programs that require the researcher header.",
    },
)


class ProfileError(ValueError):
    """A profile that must never be stored or selected."""


def store_path() -> Path:
    override = os.environ.get(STORE_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    return db.local_state_root() / FILE_NAME


def _read() -> list[dict]:
    path = store_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        # A corrupt library must not take the dashboard down.  It also must
        # not look empty while a project points at it: project_problem()
        # reports the missing id, and callers refuse.
        log.warning("header profiles: cannot read %s: %s", path, exc)
        return []
    profiles = raw.get("profiles") if isinstance(raw, dict) else None
    if not isinstance(profiles, list):
        return []
    out: list[dict] = []
    for entry in profiles:
        if not isinstance(entry, dict):
            continue
        pid = str(entry.get("id") or "").strip()
        name = str(entry.get("name") or "").strip()
        headers = entry.get("headers")
        if not pid or not name or not isinstance(headers, dict):
            continue
        try:
            clean = _validate_headers(headers)
        except ProfileError:
            log.warning("header profiles: skipping invalid profile %r", pid)
            continue
        out.append({"id": pid, "name": name, "headers": clean,
                    "required": bool(entry.get("required", True))})
    return out


def _write(profiles: list[dict]) -> None:
    path = store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".header-profiles-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"version": 1, "profiles": profiles}, handle,
                      ensure_ascii=True, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _clean_name(name: str) -> str:
    value = " ".join(str(name or "").split())
    if not value:
        raise ProfileError("header profile needs a name")
    if len(value) > NAME_MAX:
        raise ProfileError(f"header profile name is longer than {NAME_MAX} characters")
    if _CONTROL.search(value):
        raise ProfileError("header profile name contains a control character")
    return value


def _validate_headers(headers: dict) -> dict[str, str]:
    if not isinstance(headers, dict):
        raise ProfileError("headers must be a mapping")
    items = [(str(k).strip(), "" if v is None else str(v))
             for k, v in headers.items()]
    if not items:
        raise ProfileError("a header profile needs at least one header")
    if len(items) > MAX_HEADERS:
        raise ProfileError(f"a header profile may hold at most {MAX_HEADERS} headers")
    clean: dict[str, str] = {}
    for name, value in items:
        if not name or len(name) > HEADER_NAME_MAX or not _TOKEN.match(name):
            raise ProfileError(
                f"{name!r} is not a valid HTTP header name (letters, digits and "
                "!#$%&'*+-.^_`|~ only)")
        if any(other.lower() == name.lower() for other in clean):
            raise ProfileError(f"duplicate header name {name!r}")
        value = value.strip()
        if not value:
            raise ProfileError(f"header {name!r} needs a value")
        if len(value) > VALUE_MAX:
            raise ProfileError(f"header {name!r} value is longer than {VALUE_MAX} characters")
        if _CONTROL.search(value):
            raise ProfileError(f"header {name!r} value contains CR/LF or a control character")
        clean[name] = value
    return clean


def _slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:64]
    return slug or "header"


def list_profiles() -> list[dict]:
    return _read()


def get(profile_id: str) -> dict | None:
    wanted = str(profile_id or "").strip()
    if not wanted:
        return None
    for profile in _read():
        if profile["id"] == wanted:
            return profile
    return None


def create(name: str, headers: dict, profile_id: str | None = None,
           required: bool = True) -> dict:
    """Create a profile, or replace one when ``profile_id`` is supplied."""
    clean_name = _clean_name(name)
    clean_headers = _validate_headers(headers)
    profiles = _read()
    wanted = str(profile_id or "").strip()

    duplicate = next((p for p in profiles
                      if p["name"].lower() == clean_name.lower()
                      and p["id"] != wanted), None)
    if duplicate is not None:
        raise ProfileError(f"a header profile named {clean_name!r} already exists")

    if wanted:
        for profile in profiles:
            if profile["id"] == wanted:
                profile["name"] = clean_name
                profile["headers"] = clean_headers
                profile["required"] = bool(required)
                _write(profiles)
                return dict(profile)
        raise ProfileError(f"unknown header profile {wanted!r}")

    if len(profiles) >= MAX_PROFILES:
        raise ProfileError(f"at most {MAX_PROFILES} header profiles are supported")
    candidate = _slug(clean_name)
    base = candidate
    number = 2
    while any(p["id"] == candidate for p in profiles):
        candidate = f"{base}-{number}"
        number += 1
    profile = {"id": candidate, "name": clean_name, "headers": clean_headers,
               "required": bool(required)}
    profiles.append(profile)
    _write(profiles)
    return dict(profile)


def delete(profile_id: str) -> bool:
    wanted = str(profile_id or "").strip()
    profiles = _read()
    kept = [p for p in profiles if p["id"] != wanted]
    if len(kept) == len(profiles):
        return False
    _write(kept)
    return True


def project_profile_id(project) -> str:
    return str(project_settings.get(project, "header_profile") or "").strip()


def project_headers(project) -> dict[str, str]:
    """Resolved headers for this project. Empty when no profile is selected."""
    profile_id = project_profile_id(project)
    if not profile_id:
        return {}
    profile = get(profile_id)
    return dict(profile["headers"]) if profile else {}


def project_problem(project) -> str:
    """A non-empty message when the selected profile cannot be resolved.

    Callers report this as partial coverage but still let the request run:
    the operator may have decided the header is not mandatory.
    """
    profile_id = project_profile_id(project)
    if not profile_id:
        return ""
    if get(profile_id) is None:
        return (f"header profile {profile_id!r} selected for this project no longer "
                "exists; choose another profile or clear it before any target request")
    return ""


def project_required(project) -> bool:
    """True when the selected profile is marked mandatory.

    The selection stores the flag too, so deleting an optional profile does
    not turn every later request into a refusal.
    """
    profile = get(project_profile_id(project))
    if profile is not None:
        return bool(profile.get("required", True))
    stored = project_settings.get(project, "header_required")
    if isinstance(stored, bool):
        return stored
    return True


def verify_transport(project) -> dict:
    """Prove the selected profile reaches this process's HTTP transport.

    The target never confirms receipt, so this does not claim delivery.  One
    loopback echo request shows whether the header is actually applied (and
    with the right value) before any engagement traffic.  Only header NAMES
    are returned and stored; values are never logged or persisted.
    """
    pairs = project_headers(project)
    if not pairs:
        return {"ok": False, "reason": "no header profile selected"}
    received: dict[str, str] = {}

    class _Echo(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler contract
            received.update({str(k): str(v) for k, v in self.headers.items()})
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), _Echo)
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}/header-check"
    try:
        request = urllib.request.Request(url, headers=pairs)
        with urllib.request.urlopen(request, timeout=5) as response:
            response.read(1)
    except (OSError, ValueError) as exc:
        return {"ok": False, "reason": f"local echo request failed: {exc}"}
    finally:
        thread.join(timeout=6)
        server.server_close()
    got = {str(name).lower(): value for name, value in received.items()}
    missing = sorted(name for name, value in pairs.items()
                     if got.get(name.lower()) != value)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result = {
        "ok": not missing,
        "verified_at": now if not missing else "",
        "headers": sorted(pairs),
        "missing": missing,
        "scope": "local transport only; the target did not confirm receipt",
    }
    try:
        project_settings.set(project, "header_verified_at",
                             result["verified_at"])
    except (OSError, ValueError):
        pass
    return result


def set_project_profile(project, profile_id: str | None) -> None:
    """Select a profile for one project; an empty id clears the selection."""
    wanted = str(profile_id or "").strip()
    if wanted:
        profile = get(wanted)
        if profile is None:
            raise ProfileError(f"unknown header profile {wanted!r}")
        project_settings.set(project, "header_profile", wanted)
        project_settings.set(project, "header_required",
                             bool(profile.get("required", True)))
        return
    data = project_settings.load(project)
    changed = False
    for key in ("header_profile", "header_required"):
        if key in data:
            data.pop(key)
            changed = True
    if changed:
        project_settings.save(project, data)
