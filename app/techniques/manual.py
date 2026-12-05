"""Manual technique-card entry: no write-up, no model call (Track C2).

The schema *is* the form.  Every field the validator needs has a plain-language
input, and a validation error returns the filled form instead of dropping the
operator's work.

Two doors, one validator:

* the form fields;
* paste a raw HTTP request -- a deterministic parser (no LLM, no network)
  fills the method and proposes ``header.*`` / ``query.*`` / ``body.*`` mutate
  rows.  Those are the only prefixes ``app.technique_runner`` applies;
  ``path.*`` validates in the schema but is ignored by the runner, so this
  module never suggests it and refuses it from the form.

Nothing here promotes a card.  A new file is written with the tier the
operator chose, and the schema refuses ``tested``/``trusted`` without an
on-disk ``lab_fixture`` (plus controls), so manual entry cannot skip the
evidence ladder.  Saving needs no htmx, no JavaScript and no LLM: the form is
a plain POST.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

import yaml

from app.config import ROOT
from app.techniques.loader import PACKS_DIR, load_packs
from app.techniques.schema import (
    HTTP_METHODS,
    ORACLE_TYPES,
    PROBE_TYPES,
    SAFETY_CLASSES,
    SEVERITIES,
    TIERS,
    PackError,
    TechniquePack,
    parse_pack,
)

# Headers an operator actually tampers with.  A raw request carries dozens of
# transport headers (Accept-Encoding, Connection, ...); proposing those would
# bury the useful rows.
MUTABLE_HEADERS = (
    "authorization", "cookie", "origin", "referer", "host",
    "x-forwarded-for", "x-forwarded-host", "x-requested-with",
    "content-type", "accept", "user-agent",
)

# The runner applies only these three prefixes (technique_runner.py).
MUTATE_PREFIXES = ("header.", "query.", "body.")

_REQUEST_LINE_RE = re.compile(
    r"^(?P<method>[A-Za-z]{3,10})\s+(?P<target>\S+)\s+HTTP/\d(?:\.\d)?\s*$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
_COMPUTED_KEYS = frozenset({
    "critical", "dossier_only", "runnable", "requires_second_confirmation",
})


@dataclass(frozen=True)
class ParsedRequest:
    """The deterministic reading of one pasted HTTP request."""

    method: str
    path: str
    query: dict[str, str]
    headers: dict[str, str]
    body: str
    body_fields: dict[str, str]

    def mutate_candidates(self) -> dict[str, str]:
        """Field names worth mutating as ``header./query./body.`` keys.

        Values stay empty on purpose: the operator supplies the probe value.
        Header *values* never leave this module (a pasted Cookie or Bearer
        token must not be written into a card).
        """
        out: dict[str, str] = {}
        for name in self.headers:
            if name.lower() in MUTABLE_HEADERS:
                out[f"header.{name}"] = ""
        for name in self.query:
            out[f"query.{name}"] = ""
        for name in self.body_fields:
            out[f"body.{name}"] = ""
        return out


_ABSOLUTE_TARGET_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9+.-]*://[^/]+(?P<rest>/.*)?$")
_PERCENT_ESCAPE_RE = re.compile(r"%([0-9A-Fa-f]{2})")


def _unquote(value: str) -> str:
    """Percent-decode a field *name*; values are discarded on purpose."""
    return _PERCENT_ESCAPE_RE.sub(
        lambda match: chr(int(match.group(1), 16)), value.replace("+", " "))


def _names(pairs: str) -> dict[str, str]:
    """``a=1&b=2`` -> ``{"a": "", "b": ""}`` (first occurrence wins)."""
    names: dict[str, str] = {}
    for chunk in pairs.split("&"):
        name = _unquote(chunk.partition("=")[0].strip())
        if name:
            names.setdefault(name, "")
    return names


def _split_target(target: str) -> tuple[str, dict[str, str]]:
    """Origin-form (``/p?q``) or absolute-form target -> path, query names."""
    match = _ABSOLUTE_TARGET_RE.match(target)
    if match:
        target = match.group("rest") or "/"
    path, _, query = target.partition("?")
    return path or "/", _names(query)


def parse_http_request(text: str) -> ParsedRequest:
    """Parse a raw request from Burp/ZAP/curl notes.  Raises ValueError."""
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines:
        raise ValueError("paste an HTTP request first (request line, headers, "
                         "blank line, body)")
    match = _REQUEST_LINE_RE.match(lines[0].strip())
    if not match:
        raise ValueError(
            "the first line must be an HTTP request line, e.g. "
            "'GET /api/orders/42 HTTP/1.1'")
    method = match.group("method").upper()
    target = match.group("target")
    path, query = _split_target(target)

    headers: dict[str, str] = {}
    index = 1
    while index < len(lines) and lines[index].strip():
        line = lines[index]
        index += 1
        if line[:1] in (" ", "\t") and headers:
            # Obsolete line folding: append to the previous header value.
            name = next(reversed(headers))
            headers[name] = f"{headers[name]} {line.strip()}".strip()
            continue
        if ":" not in line:
            raise ValueError(f"header line {index!r} has no ':' — {line.strip()[:60]}")
        name, value = line.split(":", 1)
        name = name.strip()
        if not _HEADER_NAME_RE.match(name):
            raise ValueError(f"invalid header name: {name[:60]!r}")
        headers[name] = value.strip()

    body = "\n".join(lines[index + 1:]).strip() if index < len(lines) else ""
    body_fields: dict[str, str] = {}
    content_type = next(
        (value for name, value in headers.items()
         if name.lower() == "content-type"), "").lower()
    if body:
        if "json" in content_type:
            try:
                loaded = json.loads(body)
            except ValueError:
                loaded = None
            if isinstance(loaded, dict):
                body_fields = {str(key): "" for key in loaded}
        elif "x-www-form-urlencoded" in content_type:
            body_fields = _names(body)
    return ParsedRequest(method, path, query, headers, body, body_fields)


def precondition_choices(directory: Path | str | None = None) -> tuple[str, ...]:
    """The token vocabulary the shipped cards already use (deterministic)."""
    result = load_packs(Path(directory or PACKS_DIR))
    return tuple(sorted({token for pack in result.packs
                         for token in pack.preconditions}))


def archetype_choices(directory: Path | str | None = None) -> tuple[str, ...]:
    """The ``endpoint_archetype`` vocabulary the shipped cards already use."""
    result = load_packs(Path(directory or PACKS_DIR))
    return tuple(sorted({pack.endpoint_archetype for pack in result.packs}))


def blank_values() -> dict[str, Any]:
    """A blank form with safe defaults (read-only draft)."""
    return {
        "id": "",
        "title": "",
        "category": "CONFIG",
        "severity": "medium",
        "safety_class": "read_only",
        "preconditions": "",
        "endpoint_archetype": "",
        "probe_type": "http",
        "probe_method": "GET",
        "mutates": [{"key": "", "value": ""} for _ in range(3)],
        "identities": "",
        "objects": "",
        "oracle_type": "status_delta",
        "oracle_expect": "",
        "oracle_control": "",
        "oracle_header": "",
        "oracle_header_expected": "present",
        "oracle_expect_status": "",
        "oracle_control_status": "",
        "oracle_pattern": "",
        "oracle_json_path": "",
        "oracle_json_contains": "",
        "controls": "",
        "references": "",
        "false_positive_notes": "",
        "lab_fixture": "",
        "tier": "draft",
        "raw_request": "",
        "writeup": "",
    }


def _text(form: Mapping[str, Any], key: str, default: str = "") -> str:
    value = form.get(key, default)
    if value is None:
        return ""
    return str(value).strip()


def _items(form: Mapping[str, Any], key: str) -> list[str]:
    """Multi-value form field as a list (Starlette FormData or a dict)."""
    getter = getattr(form, "getlist", None)
    if callable(getter):
        return [str(item) for item in getter(key)]
    value = form.get(key)
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return [str(value)]


def _lines(value: str | Iterable[str] | None) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        raw = value.splitlines()
    else:
        raw = list(value)
    return [line.strip() for line in raw if line and line.strip()]


def _mutates(form: Mapping[str, Any]) -> dict[str, str]:
    keys = _items(form, "mutate_key")
    values = _items(form, "mutate_value")
    mutate: dict[str, str] = {}
    for index, key in enumerate(keys):
        key = key.strip()
        if not key:
            continue
        if not key.startswith(MUTATE_PREFIXES):
            raise PackError(
                f"mutate key {key!r} must start with header., query. or body. "
                "(the runner applies only those three; path.* is ignored)")
        value = values[index].strip() if index < len(values) else ""
        mutate[key] = value
    return mutate


def values_from_form(form: Mapping[str, Any]) -> dict[str, Any]:
    """The posted form back in the shape the template renders."""
    keys = _items(form, "mutate_key")
    values = _items(form, "mutate_value")
    mutates = [{"key": key, "value": values[index] if index < len(values) else ""}
               for index, key in enumerate(keys)]
    while len(mutates) < 3:
        mutates.append({"key": "", "value": ""})
    return {
        "id": _text(form, "id"),
        "title": _text(form, "title"),
        "category": _text(form, "category", "CONFIG") or "CONFIG",
        "severity": _text(form, "severity", "medium") or "medium",
        "safety_class": _text(form, "safety_class", "read_only") or "read_only",
        "preconditions": "\n".join(_lines(_text(form, "preconditions"))),
        "endpoint_archetype": _text(form, "endpoint_archetype"),
        "probe_type": _text(form, "probe_type", "http") or "http",
        "probe_method": _text(form, "probe_method", "GET") or "GET",
        "mutates": mutates,
        "identities": "\n".join(_lines(_text(form, "identities"))),
        "objects": "\n".join(_lines(_text(form, "objects"))),
        "oracle_type": _text(form, "oracle_type", "status_delta") or "status_delta",
        "oracle_expect": _text(form, "oracle_expect"),
        "oracle_control": _text(form, "oracle_control"),
        "oracle_header": _text(form, "oracle_header"),
        "oracle_header_expected": (_text(form, "oracle_header_expected",
                                         "present") or "present"),
        "oracle_expect_status": _text(form, "oracle_expect_status"),
        "oracle_control_status": _text(form, "oracle_control_status"),
        "oracle_pattern": _text(form, "oracle_pattern"),
        "oracle_json_path": _text(form, "oracle_json_path"),
        "oracle_json_contains": _text(form, "oracle_json_contains"),
        "controls": "\n".join(_lines(_text(form, "controls"))),
        "references": "\n".join(_lines(_text(form, "references"))),
        "false_positive_notes": _text(form, "false_positive_notes"),
        "lab_fixture": _text(form, "lab_fixture"),
        "tier": _text(form, "tier", "draft") or "draft",
        "raw_request": _text(form, "raw_request"),
    }


def values_from_request(parsed: ParsedRequest) -> dict[str, Any]:
    """Prefill values from a parsed request (no secret values leave here)."""
    candidates = parsed.mutate_candidates()
    return {
        "probe_type": "http",
        "probe_method": parsed.method,
        "mutates": [{"key": key, "value": ""} for key in candidates],
    }


def form_to_pack(form: Mapping[str, Any]) -> dict[str, Any]:
    """Normalise the posted form into the pack mapping ``parse_pack`` expects."""
    probe_type = _text(form, "probe_type", "http") or "http"
    probe: dict[str, Any] = {"type": probe_type}
    if probe_type == "http":
        probe["method"] = (_text(form, "probe_method", "GET") or "GET").upper()
        probe["mutate"] = _mutates(form)
    else:
        probe["identities"] = _lines(_text(form, "identities"))
        probe["objects"] = _lines(_text(form, "objects"))
    oracle: dict[str, Any] = {
        "type": _text(form, "oracle_type"),
        "expect": _text(form, "oracle_expect"),
        "control": _text(form, "oracle_control"),
    }
    header = _text(form, "oracle_header")
    if header:
        oracle["header"] = header
        oracle["header_expected"] = (
            _text(form, "oracle_header_expected", "present") or "present")
    if oracle["type"] == "content_match":
        pattern = _text(form, "oracle_pattern")
        if pattern:
            oracle["pattern"] = pattern
        json_path = _text(form, "oracle_json_path")
        if json_path:
            oracle["json_path"] = json_path
        contains = _text(form, "oracle_json_contains")
        if contains:
            oracle["json_contains"] = [
                item.strip() for item in contains.replace(";", ",").split(",")
                if item.strip()]
    for key in ("expect_status", "control_status"):
        raw_statuses = _text(form, f"oracle_{key}")
        statuses = []
        for chunk in raw_statuses.replace(";", ",").split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            if not chunk.isdigit():
                raise PackError(
                    f"oracle.{key} must be comma-separated HTTP statuses")
            statuses.append(int(chunk))
        if statuses:
            oracle[key] = statuses
    fixture = _text(form, "lab_fixture")
    return {
        "id": _text(form, "id"),
        "title": _text(form, "title"),
        "category": _text(form, "category"),
        "severity": _text(form, "severity"),
        "safety_class": _text(form, "safety_class"),
        "preconditions": _lines(_text(form, "preconditions")),
        "endpoint_archetype": _text(form, "endpoint_archetype"),
        "probe": probe,
        "oracle": oracle,
        "controls": _lines(_text(form, "controls")),
        "references": _lines(_text(form, "references")),
        "false_positive_notes": _text(form, "false_positive_notes"),
        "lab_fixture": fixture or None,
        "tier": _text(form, "tier", "draft") or "draft",
    }


def pack_to_dict(pack: TechniquePack) -> dict[str, Any]:
    """The exact YAML payload for a validated pack (no computed keys)."""
    return {key: value for key, value in pack.to_dict().items()
            if key not in _COMPUTED_KEYS}


def card_yaml(data: Mapping[str, Any]) -> str:
    """Validate a raw mapping and return the YAML that will be written."""
    pack = parse_pack(data, root=ROOT)
    return yaml.safe_dump(pack_to_dict(pack), sort_keys=False,
                          allow_unicode=True)


def save_pack(data: Mapping[str, Any], *, overwrite: bool = False,
              directory: Path | str | None = None,
              root: Path | str | None = None) -> Path:
    """Validate and write one card file.  Never promotes anything by itself.

    ``tier`` comes from the form; the schema refuses ``tested``/``trusted``
    without an existing ``lab_fixture`` (and controls), so a hand-written card
    follows the same ladder as every other card.
    """
    base = Path(directory or PACKS_DIR)
    pack = parse_pack(data, root=Path(root) if root is not None else ROOT)
    base.mkdir(parents=True, exist_ok=True)
    path = (base / f"{pack.id}.yaml").resolve()
    if path.parent != base.resolve():
        raise PackError(f"refusing to write outside {base}: {path}")
    if path.exists() and not overwrite:
        raise FileExistsError(
            f"{path.name} already exists — tick overwrite to replace it")
    payload = yaml.safe_dump(pack_to_dict(pack), sort_keys=False,
                             allow_unicode=True)
    with path.open("w" if overwrite else "x", encoding="utf-8") as handle:
        handle.write(payload)
    return path


def vocabulary(directory: Path | str | None = None) -> dict[str, tuple[str, ...]]:
    """Everything the form offers as a choice, read from the shipped cards."""
    return {
        "preconditions": precondition_choices(directory),
        "archetypes": archetype_choices(directory),
        "methods": HTTP_METHODS,
        "probe_types": PROBE_TYPES,
        "oracle_types": ORACLE_TYPES,
        "safety_classes": SAFETY_CLASSES,
        "severities": SEVERITIES,
        "tiers": TIERS,
    }
