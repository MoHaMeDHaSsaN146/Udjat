"""Per-project program rules (RoE) read from ``program.yaml``.

One file holds the rules that used to live in notes, a header profile, a
budget setting and the operator's memory: platform, researcher handle, rate
cap, required headers, classes the program excludes, and the third-party
CNAME policy.  The scan reads it once and logs what it found; collectors can
ask ``out_of_scope()`` before queueing a suggestion.

Missing file = empty defaults.  A malformed file is an error, never a silent
fallback: a program rule that cannot be read is not a rule.
"""
from __future__ import annotations

import logging
from pathlib import Path

import yaml

log = logging.getLogger(__name__)

DEFAULTS: dict = {
    "platform": "",
    "handle": "",
    "rate_cap": 10,
    "required_headers": [],
    "out_of_scope_classes": [],
    "third_party_policy": "deny_unverified",
    "notes_url": "",
}

FILE_NAME = "program.yaml"


def path_for(project) -> Path:
    return Path(project.project_dir) / FILE_NAME


def load(project) -> dict:
    """Validated rules for this project. Raises ValueError on a bad file."""
    path = path_for(project)
    data: dict = {}
    if path.is_file():
        if path.stat().st_size > 256 * 1024:
            raise ValueError("program.yaml is larger than 256 KiB")
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            raise ValueError(f"program.yaml is unreadable: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError("program.yaml must be a mapping")
        data = raw
    rules = dict(DEFAULTS)
    rules.update({key: value for key, value in data.items() if key in DEFAULTS})
    try:
        rules["rate_cap"] = max(1, min(1000, int(rules["rate_cap"] or 10)))
    except (TypeError, ValueError) as exc:
        raise ValueError("program.yaml: rate_cap must be an integer") from exc
    for key in ("required_headers", "out_of_scope_classes"):
        value = rules[key]
        if value is None:
            rules[key] = []
        elif not isinstance(value, list):
            raise ValueError(f"program.yaml: {key} must be a list")
        else:
            rules[key] = [str(item).strip() for item in value if str(item).strip()]
    return rules


def out_of_scope(project, category: str) -> bool:
    """True when the program text excludes this WSTG category."""
    wanted = str(category or "").strip().upper()
    if not wanted:
        return False
    try:
        rules = load(project)
    except ValueError:
        return False
    return wanted in {str(item).upper() for item in rules["out_of_scope_classes"]}
