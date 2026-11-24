"""Technique pack schema v1 (Track C, 2026-11-22).

A technique pack is expertise as data: preconditions, a probe, an oracle with
a control, references and a maturity tier.  It is not executable code; the
loader validates it and the future runner consumes it.  Nothing here sends a
request.

PROMOTION RULE
--------------
``draft`` may exist without a fixture.  ``tested`` and ``trusted`` require a
``lab_fixture`` that exists on disk *and* at least one control.  ``trusted``
also requires false-positive notes.  The "no false positive in the last 100
runs" part of the blueprint's ladder is an operational record, not something a
YAML file can prove; the loader does not pretend otherwise.

SAFETY
------
A pack is **critical** — and therefore dossier-only — when its safety class is
``state_change`` or its severity is ``critical``.  AUTHN and ``auth_attempt``
are not dossier-only, but they require a separate confirmation
(``requires_second_confirmation``): a read-only JWT or OAuth check is useful,
while a state change never runs.  A ``read_only`` pack must use GET or HEAD;
declaring ``read_only`` and then sending DELETE is a schema error, not a
label.  A critical pack can be ``tested`` (it has a fixture) but it is never
``runnable``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from app.config import WSTG_CATEGORIES

TIERS = ("draft", "tested", "trusted")
SAFETY_CLASSES = ("read_only", "auth_attempt", "state_change")
SEVERITIES = ("info", "low", "medium", "high", "critical")
PROBE_TYPES = ("http", "matrix")
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
                "TRACE")
ORACLE_TYPES = (
    "status_delta", "header_delta", "length_delta", "content_similarity",
    "time_delay", "error_signature", "reflection", "oob", "state_delta",
)

_TOP_LEVEL = frozenset({
    "id", "title", "category", "severity", "safety_class", "preconditions",
    "endpoint_archetype", "probe", "oracle", "controls", "references",
    "false_positive_notes", "lab_fixture", "tier",
})
_PROBE_KEYS = frozenset({"type", "method", "mutate", "identities", "objects"})
_ORACLE_KEYS = frozenset({"type", "expect", "control"})
_MUTATE_KEY_RE = re.compile(
    r"^(header|query|body|path)\.[A-Za-z0-9_.-]{1,64}$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|access_token|refresh_token|api_key|secret)"
    r"\s*=\s*([^\s&]{6,})")


class PackError(ValueError):
    """A technique pack is malformed, unsafe, or not promotable."""


@dataclass(frozen=True)
class TechniquePack:
    """A validated technique pack.  Construct through ``parse_pack``."""

    id: str
    title: str
    category: str
    severity: str
    safety_class: str
    preconditions: tuple[str, ...]
    endpoint_archetype: str
    probe: dict[str, Any]
    oracle: dict[str, Any]
    controls: tuple[str, ...]
    references: tuple[str, ...]
    false_positive_notes: str
    lab_fixture: str | None
    tier: str

    @property
    def critical(self) -> bool:
        """Fail-closed: a state change or critical severity is a dossier."""
        return (self.safety_class == "state_change"
                or self.severity == "critical")

    @property
    def requires_second_confirmation(self) -> bool:
        """AUTHN and auth attempts need the separate operator confirmation."""
        return (self.category == "AUTHN"
                or self.safety_class == "auth_attempt")

    @property
    def dossier_only(self) -> bool:
        return self.critical

    @property
    def runnable(self) -> bool:
        """Only a promoted, non-critical pack may run on a target."""
        return self.tier in ("tested", "trusted") and not self.critical

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "safety_class": self.safety_class,
            "preconditions": list(self.preconditions),
            "endpoint_archetype": self.endpoint_archetype,
            "probe": _plain(self.probe),
            "oracle": _plain(self.oracle),
            "controls": list(self.controls),
            "references": list(self.references),
            "false_positive_notes": self.false_positive_notes,
            "lab_fixture": self.lab_fixture,
            "tier": self.tier,
            "critical": self.critical,
            "dossier_only": self.dossier_only,
            "requires_second_confirmation": self.requires_second_confirmation,
            "runnable": self.runnable,
        }


def _plain(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def _looks_secret(value: str) -> bool:
    if _JWT_RE.search(value):
        return True
    if "BEGIN " in value and "PRIVATE KEY" in value:
        return True
    match = _SECRET_ASSIGN_RE.search(value)
    if match and not match.group(2).startswith("{"):
        return True
    return False


def _text(value: Any, field: str, *, limit: int = 500,
          required: bool = True) -> str:
    if value is None:
        if required:
            raise PackError(f"{field} is required")
        return ""
    if not isinstance(value, str):
        raise PackError(f"{field} must be a string")
    value = value.strip()
    if required and not value:
        raise PackError(f"{field} is required")
    if len(value) > limit:
        raise PackError(f"{field} is longer than {limit} characters")
    if _looks_secret(value):
        raise PackError(
            f"{field} looks like secret material; packs carry references, "
            "not credentials")
    return value


def _token(value: Any, field: str) -> str:
    text = _text(value, field, limit=64)
    if not _TOKEN_RE.match(text):
        raise PackError(
            f"{field} must match {_TOKEN_RE.pattern}")
    return text


def _text_list(value: Any, field: str, *, low: int, high: int,
               limit: int = 500) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise PackError(f"{field} must be a list")
    if not low <= len(value) <= high:
        raise PackError(f"{field} must have {low}..{high} entries")
    return tuple(_text(item, f"{field}[{index}]", limit=limit)
                 for index, item in enumerate(value))


def _fixture(raw: str, root: Path | None) -> str:
    path = Path(raw)
    if path.is_absolute():
        raise PackError("lab_fixture must be relative to the repository root")
    if ".." in path.parts:
        raise PackError("lab_fixture must not contain '..'")
    if root is None:
        return raw
    base = Path(root).resolve()
    candidate = (base / path).resolve()
    if candidate != base and base not in candidate.parents:
        raise PackError("lab_fixture escapes the repository root")
    if not candidate.exists():
        raise PackError(f"lab_fixture does not exist: {raw}")
    return raw


def _parse_probe(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise PackError("probe must be a mapping")
    unknown = set(raw) - _PROBE_KEYS
    if unknown:
        raise PackError(f"unknown probe keys: {sorted(unknown)}")
    probe_type = _text(raw.get("type"), "probe.type", limit=20)
    if probe_type not in PROBE_TYPES:
        raise PackError(f"probe.type must be one of {PROBE_TYPES}")
    if probe_type == "http":
        method = _text(raw.get("method"), "probe.method", limit=10).upper()
        if method not in HTTP_METHODS:
            raise PackError(f"probe.method must be one of {HTTP_METHODS}")
        mutate = raw.get("mutate", {})
        if not isinstance(mutate, Mapping):
            raise PackError("probe.mutate must be a mapping")
        if len(mutate) > 20:
            raise PackError("probe.mutate has more than 20 entries")
        clean: dict[str, str] = {}
        for key, value in mutate.items():
            if not isinstance(key, str) or not _MUTATE_KEY_RE.match(key):
                raise PackError(f"invalid probe.mutate key: {key!r}")
            if not isinstance(value, str):
                raise PackError(f"probe.mutate[{key}] must be a string")
            clean[key] = _text(
                value, f"probe.mutate[{key}]", limit=500, required=False)
        return {"type": probe_type, "method": method, "mutate": clean}
    identities = _text_list(
        raw.get("identities"), "probe.identities", low=2, high=10, limit=64)
    objects = _text_list(
        raw.get("objects"), "probe.objects", low=1, high=20, limit=200)
    return {
        "type": probe_type,
        "identities": list(identities),
        "objects": list(objects),
    }


def _parse_oracle(raw: Any) -> dict[str, str]:
    if not isinstance(raw, Mapping):
        raise PackError("oracle must be a mapping")
    unknown = set(raw) - _ORACLE_KEYS
    if unknown:
        raise PackError(f"unknown oracle keys: {sorted(unknown)}")
    oracle_type = _text(raw.get("type"), "oracle.type", limit=30)
    if oracle_type not in ORACLE_TYPES:
        raise PackError(f"oracle.type must be one of {ORACLE_TYPES}")
    return {
        "type": oracle_type,
        "expect": _text(raw.get("expect"), "oracle.expect"),
        "control": _text(raw.get("control"), "oracle.control"),
    }


def parse_pack(data: Any, *, root: Path | str | None = None) -> TechniquePack:
    """Validate one pack mapping and return the frozen representation."""
    if not isinstance(data, Mapping):
        raise PackError("a technique pack must be a YAML mapping")
    unknown = set(data) - _TOP_LEVEL
    if unknown:
        raise PackError(f"unknown pack keys: {sorted(unknown)}")

    pack_id = _text(data.get("id"), "id", limit=64)
    if not _ID_RE.match(pack_id):
        raise PackError(f"id must match {_ID_RE.pattern}")
    title = _text(data.get("title"), "title", limit=160)
    category = _text(data.get("category"), "category", limit=20)
    if category not in WSTG_CATEGORIES:
        raise PackError(f"category must be one of {WSTG_CATEGORIES}")
    severity = _text(data.get("severity"), "severity", limit=20)
    if severity not in SEVERITIES:
        raise PackError(f"severity must be one of {SEVERITIES}")
    safety_class = _text(data.get("safety_class"), "safety_class", limit=20)
    if safety_class not in SAFETY_CLASSES:
        raise PackError(f"safety_class must be one of {SAFETY_CLASSES}")

    preconditions = _text_list(
        data.get("preconditions"), "preconditions", low=1, high=20, limit=64)
    for index, value in enumerate(preconditions):
        if not _TOKEN_RE.match(value):
            raise PackError(
                f"preconditions[{index}] must match {_TOKEN_RE.pattern}")
    endpoint_archetype = _token(
        data.get("endpoint_archetype"), "endpoint_archetype")

    probe = _parse_probe(data.get("probe"))
    method = probe.get("method")
    # RFC 9110 §9.2.1 defines GET, HEAD, OPTIONS and TRACE as safe: they are
    # read-only by definition, not by our choice.  OPTIONS describes a
    # resource and TRACE returns the request it received; neither changes
    # state.  Every other method still needs state_change and a dossier.
    if safety_class == "read_only" and method not in (
            None, "GET", "HEAD", "OPTIONS", "TRACE"):
        raise PackError(
            "a read_only pack must use a safe method (GET, HEAD, OPTIONS or "
            "TRACE); declare state_change and a dossier for anything else")
    if safety_class == "auth_attempt" and method not in (
            None, "GET", "HEAD", "POST"):
        raise PackError(
            "an auth_attempt pack must use GET, HEAD or POST; declare "
            "state_change for a write")
    oracle = _parse_oracle(data.get("oracle"))
    controls = _text_list(
        data.get("controls"), "controls", low=1, high=10)

    references = _text_list(
        data.get("references"), "references", low=1, high=10, limit=300)
    for index, value in enumerate(references):
        if not value.startswith("https://") or " " in value:
            raise PackError(
                f"references[{index}] must be one https URL without spaces")

    notes = _text(data.get("false_positive_notes"), "false_positive_notes",
                  limit=1500, required=False)

    tier = _text(data.get("tier"), "tier", limit=10)
    if tier not in TIERS:
        raise PackError(f"tier must be one of {TIERS}")

    fixture_raw = data.get("lab_fixture")
    fixture: str | None = None
    if fixture_raw is not None:
        fixture = _fixture(_text(fixture_raw, "lab_fixture", limit=200),
                           Path(root) if root is not None else None)
    if tier in ("tested", "trusted"):
        if fixture is None:
            raise PackError(f"tier {tier!r} requires a lab_fixture")
        if root is None:
            raise PackError(
                "root is required to verify a tested/trusted lab_fixture")
    if tier == "trusted" and not notes:
        raise PackError("tier 'trusted' requires false_positive_notes")

    return TechniquePack(
        id=pack_id,
        title=title,
        category=category,
        severity=severity,
        safety_class=safety_class,
        preconditions=preconditions,
        endpoint_archetype=endpoint_archetype,
        probe=probe,
        oracle=oracle,
        controls=controls,
        references=references,
        false_positive_notes=notes,
        lab_fixture=fixture,
        tier=tier,
    )


def lint_pack(data: Any, *, root: Path | str | None = None
              ) -> tuple[str, ...]:
    """Return validation errors without raising; empty tuple means valid."""
    try:
        parse_pack(data, root=root)
    except PackError as exc:
        return (str(exc),)
    return ()
