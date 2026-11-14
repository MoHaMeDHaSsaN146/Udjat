"""Per-project settings — one file, one format, no per-target glue.

`post_allow` lives here so an operator authorizes POST targets once for a
project instead of exporting an environment variable in every shell.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

FILE_NAME = "settings.json"


def path(project) -> Path:
    return Path(project.project_dir) / FILE_NAME


def load(project) -> dict:
    target = path(project)
    if not target.is_file():
        return {}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save(project, data: dict) -> Path:
    target = path(project)
    target.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    return target


def get(project, key: str, default=None):
    return load(project).get(key, default)


def set(project, key: str, value) -> Path:  # noqa: A001 — module-scoped setter
    data = load(project)
    data[key] = value
    return save(project, data)


def allow_list(project, key: str = "post_allow") -> list[str]:
    value = get(project, key)
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    return []
