"""Per-project credential store — one mechanism for every target.

WHY: `--login-pass-file` works for a single run, but every later scan of the
same target needed the operator to re-supply the file. The project directory
is the natural home (it is never committed), and a single module keeps the
format, permissions and redaction rules identical for every target instead of
per-project glue.

WHAT IS STORED: the username and password the operator supplied, in
``<project>/credentials.json`` with mode 0600. Nothing else, and no copy in
the database, logs or reports. ``redact()`` exists so a caller can scrub a
value before it reaches a message.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

FILE_NAME = "credentials.json"


def path(project) -> Path:
    return Path(project.project_dir) / FILE_NAME


def save(project, username: str, password: str, login_url: str | None = None) -> Path:
    if not username or not password:
        raise ValueError("username and password are both required")
    target = path(project)
    payload = {"username": username, "password": password}
    if login_url:
        payload["login_url"] = login_url
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return target


def load(project) -> dict | None:
    target = path(project)
    if not target.is_file():
        return None
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not data.get("username") or not data.get("password"):
        return None
    return data


def delete(project) -> bool:
    target = path(project)
    if target.is_file():
        target.unlink()
        return True
    return False


def redact(text: str, *secrets: str) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    return text
