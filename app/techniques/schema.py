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
PROBE_TYPES = ("http", "matrix", "browser")
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
                "TRACE")
ORACLE_TYPES = (
    "status_delta", "header_delta", "length_delta", "content_similarity",
    "content_match", "content_diff", "time_delay", "error_signature",
    "reflection", "oob", "state_delta", "object_existence", "path_bypass",
    "policy", "reflection_context", "sse",
)

_TOP_LEVEL = frozenset({
    "id", "title", "category", "severity", "safety_class", "preconditions",
    "endpoint_archetype", "probe", "oracle", "controls", "references",
    "false_positive_notes", "lab_fixture", "tier", "manual",
    "manual_reason", "capability", "context",
})
_CONTEXT_KEYS = frozenset({"dbms", "skip_if_waf"})
_CONTEXT_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
_PROBE_KEYS = frozenset({"type", "method", "mutate", "identities", "objects",
                         "body", "resolve", "variants", "script"})
_ORACLE_KEYS = frozenset({"type", "expect", "control", "header",
                         "header_expected", "expect_status", "control_status",
                         "headers", "match", "gap", "pattern", "not_pattern",
                         "json_path", "json_contains", "token", "change",
                         "check", "param", "url_marker", "source",
                         "value_path", "context"})
_HEADER_CHECK_KEYS = frozenset({"name", "expected", "contains", "matches",
                                "not_contains", "not_matches"})
_HEADER_RE = re.compile(r"^[A-Za-z0-9-]{2,64}$")
POLICY_CHECKS = ("url_param_absent", "foreign_origin", "json_host_suffix")
POLICY_SOURCES = ("html", "importScripts")
REFLECTION_CONTEXTS = ("executable", "link")
_HEADER_EXPECTATIONS = ("present", "absent", "changed")
_HEADER_MATCH_MODES = ("all", "any")
MAX_HEADER_CHECKS = 8
MAX_HEADER_PATTERN = 200
_MUTATE_KEY_RE = re.compile(
    r"^(header|query|body|path)\.[A-Za-z0-9_.{}-]{1,64}$")
_PARAM_PLACEHOLDER = "{param}"
_STATE_CHANGES = ("changed", "unchanged")
_DIFF_CHANGES = ("different", "same", "status_differs", "status_same",
                 "token_same", "token_differs", "body_same", "body_differs",
                 "body_matches")
_JSON_PATH_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$")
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
    manual: bool = False
    manual_reason: str = ""
    capability: str | None = None
    #: Optional target-context gates.  ``dbms`` means the card is specific to
    #: that database engine; a host whose fingerprint names a different engine
    #: skips it instead of sending an irrelevant payload.  Unknown context is
    #: not a mismatch.  ``skip_if_waf`` is the operator's explicit choice for
    #: cards whose only useful answer a WAF would suppress.
    context: dict[str, Any] | None = None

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
        return (self.tier in ("tested", "trusted") and not self.critical
                and not self.manual)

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
            "manual": self.manual,
            "manual_reason": self.manual_reason,
            "capability": self.capability,
            "context": _plain(self.context) if self.context else {},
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
    if probe_type == "browser":
        # A browser probe navigates once and evaluates one expression.  It is
        # lab-only in the runner and carries no HTTP mutation of its own.
        script = _text(raw.get("script"), "probe.script", limit=4000)
        if (raw.get("mutate") or raw.get("body") is not None
                or raw.get("resolve") is not None or raw.get("variants")):
            raise PackError(
                "a browser probe carries only probe.script; put any input "
                "inside the script")
        return {"type": probe_type, "method": "GET", "mutate": {},
                "variants": [], "script": script}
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
            if "{" in key or "}" in key:
                if key not in (f"query.{_PARAM_PLACEHOLDER}",
                               f"body.{_PARAM_PLACEHOLDER}"):
                    raise PackError(
                        f"probe.mutate key uses an unknown placeholder: "
                        f"{key!r}")
            if not isinstance(value, str):
                raise PackError(f"probe.mutate[{key}] must be a string")
            clean[key] = _text(
                value, f"probe.mutate[{key}]", limit=500, required=False)
        if raw.get("body") is not None or raw.get("resolve") is not None:
            raise PackError(
                "probe.body/probe.resolve are only meaningful for a matrix "
                "probe")
        variants_raw = raw.get("variants")
        variants: tuple[str, ...] = ()
        if variants_raw is not None:
            variants = _text_list(
                variants_raw, "probe.variants", low=1, high=16, limit=300)
            for index, variant in enumerate(variants):
                if not variant.startswith(("/", "http://", "https://",
                                           "{path}")):
                    raise PackError(
                        f"probe.variants[{index}] must start with /, "
                        "{path} or an http(s) URL")
        return {"type": probe_type, "method": method, "mutate": clean,
                "variants": list(variants)}
    identities = _text_list(
        raw.get("identities"), "probe.identities", low=2, high=10, limit=64)
    objects = _text_list(
        raw.get("objects"), "probe.objects", low=1, high=20, limit=200)
    method = _text(raw.get("method", "GET"), "probe.method", limit=10).upper()
    if method not in ("GET", "POST"):
        raise PackError("a matrix probe method must be GET or POST")
    body = raw.get("body")
    if body is not None:
        body = _text(body, "probe.body", limit=3000, required=False)
        if not body:
            raise PackError("probe.body must not be empty when declared")
    resolve = raw.get("resolve")
    parsed_resolve: dict[str, str] | None = None
    if resolve is not None:
        if not isinstance(resolve, Mapping):
            raise PackError("probe.resolve must be a mapping")
        unknown_resolve = set(resolve) - {"body", "json_path", "into"}
        if unknown_resolve:
            raise PackError(
                f"unknown probe.resolve keys: {sorted(unknown_resolve)}")
        resolve_body = _text(resolve.get("body"), "probe.resolve.body",
                             limit=3000)
        json_path = _text(resolve.get("json_path"),
                          "probe.resolve.json_path", limit=200)
        if not _JSON_PATH_RE.match(json_path):
            raise PackError(
                "probe.resolve.json_path must be dotted keys, for example "
                "'data.viewer.id'")
        into = _token(resolve.get("into"), "probe.resolve.into")
        if into in ("object", "param", "callback", "marker"):
            raise PackError(f"probe.resolve.into {into!r} is reserved")
        parsed_resolve = {"body": resolve_body, "json_path": json_path,
                          "into": into}
    if method != "POST" and (body is not None or parsed_resolve):
        raise PackError(
            "probe.body/probe.resolve require a matrix POST, not a GET")
    return {
        "type": probe_type,
        "method": method,
        "identities": list(identities),
        "objects": list(objects),
        "body": body,
        "resolve": parsed_resolve,
    }


def _regex(value: Any, field: str) -> str:
    """One declared regular expression, compiled before it reaches a run."""
    text = _text(value, field, limit=500)
    try:
        re.compile(text)
    except re.error as exc:
        raise PackError(f"{field} is not a valid regex: {exc}") from exc
    return text


def _status_list(value: Any, field: str) -> list[int]:
    if value is None:
        return []
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise PackError(f"{field} must be a list of 1..10 HTTP statuses")
    out: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int):
            raise PackError(f"{field} entries must be integers")
        if not 100 <= item <= 599:
            raise PackError(f"{field} entries must be HTTP statuses")
        out.append(item)
    return out


def _header_check(raw: Any, index: int) -> dict[str, str]:
    """One declared header policy: a presence, a substring or a pattern.

    Exactly one operator per check.  ``matches``/``not_matches`` are Python
    regular expressions searched against each declared value; ``^`` anchors
    one value, which is what a per-``Set-Cookie`` check needs.
    """
    field = f"oracle.headers[{index}]"
    if not isinstance(raw, Mapping):
        raise PackError(f"{field} must be a mapping")
    unknown = set(raw) - _HEADER_CHECK_KEYS
    if unknown:
        raise PackError(f"unknown {field} keys: {sorted(unknown)}")
    name = _text(raw.get("name"), f"{field}.name", limit=64)
    if not _HEADER_RE.match(name):
        raise PackError(f"{field}.name must be an HTTP header name")
    operators = [key for key in ("expected", "contains", "matches",
                                 "not_contains", "not_matches")
                 if key in raw]
    if len(operators) != 1:
        raise PackError(
            f"{field} must declare exactly one of expected/contains/matches/"
            "not_contains/not_matches")
    operator = operators[0]
    check = {"name": name}
    if operator == "expected":
        if raw["expected"] not in _HEADER_EXPECTATIONS:
            raise PackError(
                f"{field}.expected must be one of {_HEADER_EXPECTATIONS}")
        check["expected"] = raw["expected"]
        return check
    text = _text(raw[operator], f"{field}.{operator}",
                 limit=MAX_HEADER_PATTERN)
    if operator in ("matches", "not_matches"):
        try:
            re.compile(text)
        except re.error as exc:
            raise PackError(
                f"{field}.{operator} is not a valid regex: {exc}") from exc
    check[operator] = text
    return check


def _parse_context(raw: Any) -> dict[str, Any]:
    """Optional target gates: a DB engine name and/or a WAF skip flag.

    Values are deliberately small and data-only.  A card that does not know
    the target's engine stays valid and runs; only a *known* different engine
    suppresses it, so an incomplete fingerprint never hides a test.
    """
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise PackError("context must be a mapping")
    unknown = set(raw) - _CONTEXT_KEYS
    if unknown:
        raise PackError(f"unknown context keys: {sorted(unknown)}")
    if not raw:
        raise PackError("context must not be empty when declared")
    parsed: dict[str, Any] = {}
    dbms = raw.get("dbms")
    if dbms is not None:
        if not isinstance(dbms, list) or not 1 <= len(dbms) <= 8:
            raise PackError("context.dbms must be a list of 1..8 engine names")
        engines: list[str] = []
        for index, item in enumerate(dbms):
            text = _text(item, f"context.dbms[{index}]", limit=32).lower()
            if not _CONTEXT_TOKEN_RE.match(text):
                raise PackError(
                    f"context.dbms[{index}] must be a lowercase engine name")
            if text not in engines:
                engines.append(text)
        parsed["dbms"] = engines
    skip = raw.get("skip_if_waf")
    if skip is not None:
        if not isinstance(skip, bool):
            raise PackError("context.skip_if_waf must be a boolean")
        parsed["skip_if_waf"] = skip
    if not parsed:
        raise PackError("context must declare dbms or skip_if_waf")
    return parsed


def _parse_oracle(raw: Any) -> dict[str, Any]:
    """Oracle prose for humans, machine expectations for the runner.

    v2 adds ``header`` + ``header_expected`` (a policy check is decidable from
    one observation) and ``expect_status`` / ``control_status`` (explicit
    status sets instead of numbers parsed out of prose).  They are optional so
    every v1 pack still validates unchanged.
    """
    if not isinstance(raw, Mapping):
        raise PackError("oracle must be a mapping")
    unknown = set(raw) - _ORACLE_KEYS
    if unknown:
        raise PackError(f"unknown oracle keys: {sorted(unknown)}")
    oracle_type = _text(raw.get("type"), "oracle.type", limit=30)
    if oracle_type not in ORACLE_TYPES:
        raise PackError(f"oracle.type must be one of {ORACLE_TYPES}")
    parsed: dict[str, Any] = {
        "type": oracle_type,
        "expect": _text(raw.get("expect"), "oracle.expect"),
        "control": _text(raw.get("control"), "oracle.control"),
    }
    header = raw.get("header")
    expected = raw.get("header_expected")
    if (header is None) != (expected is None):
        raise PackError(
            "oracle.header and oracle.header_expected must be declared together")
    if header is not None:
        name = _text(header, "oracle.header", limit=64)
        if not _HEADER_RE.match(name):
            raise PackError("oracle.header must be an HTTP header name")
        if expected not in _HEADER_EXPECTATIONS:
            raise PackError(
                f"oracle.header_expected must be one of {_HEADER_EXPECTATIONS}")
        parsed["header"] = name
        parsed["header_expected"] = expected
        if oracle_type != "header_delta":
            raise PackError(
                "oracle.header is only meaningful for header_delta")
    headers = raw.get("headers")
    if headers is not None:
        if header is not None:
            raise PackError(
                "oracle.header and oracle.headers are mutually exclusive")
        if oracle_type != "header_delta":
            raise PackError(
                "oracle.headers is only meaningful for header_delta")
        if (not isinstance(headers, list)
                or not 1 <= len(headers) <= MAX_HEADER_CHECKS):
            raise PackError(
                f"oracle.headers must be a list of 1..{MAX_HEADER_CHECKS} "
                "checks")
        parsed["headers"] = [_header_check(item, index)
                             for index, item in enumerate(headers)]
        mode = raw.get("match", "all")
        if mode not in _HEADER_MATCH_MODES:
            raise PackError(
                f"oracle.match must be one of {_HEADER_MATCH_MODES}")
        parsed["match"] = mode
    elif raw.get("match") is not None:
        raise PackError("oracle.match requires oracle.headers")

    gap = raw.get("gap")
    if gap is not None:
        if "header" in parsed or "headers" in parsed:
            raise PackError(
                "oracle.gap contradicts a declared machine header check")
        parsed["gap"] = _text(gap, "oracle.gap", limit=200)

    # v6 structure: a published URL, an origin comparison or a JSON value.
    # A regex cannot decide any of them, so the card declares the check.
    structural = [key for key in
                  ("check", "param", "url_marker", "source", "value_path",
                   "context")
                  if raw.get(key) is not None]
    if structural and oracle_type not in ("policy", "reflection_context"):
        raise PackError(
            f"oracle keys {sorted(structural)} are only meaningful for "
            "policy/reflection_context")
    if oracle_type == "policy":
        check = raw.get("check")
        if check not in POLICY_CHECKS:
            raise PackError(f"oracle.check must be one of {POLICY_CHECKS}")
        parsed["check"] = check
        source = raw.get("source", "html")
        if source not in POLICY_SOURCES:
            raise PackError(f"oracle.source must be one of {POLICY_SOURCES}")
        parsed["source"] = source
        if check == "url_param_absent":
            parsed["param"] = _text(raw.get("param"), "oracle.param", limit=64)
            if raw.get("url_marker") is not None:
                parsed["url_marker"] = _text(
                    raw["url_marker"], "oracle.url_marker", limit=200)
        elif raw.get("param") is not None:
            raise PackError(
                "oracle.param requires oracle.check 'url_param_absent'")
        if raw.get("url_marker") is not None and check != "url_param_absent":
            raise PackError(
                "oracle.url_marker requires oracle.check 'url_param_absent'")
        if check == "json_host_suffix":
            path = _text(raw.get("value_path"), "oracle.value_path", limit=200)
            if not _JSON_PATH_RE.match(path):
                raise PackError(
                    "oracle.value_path must be dotted keys, for example "
                    "'rp.id'")
            parsed["value_path"] = path
        elif raw.get("value_path") is not None:
            raise PackError(
                "oracle.value_path requires oracle.check 'json_host_suffix'")
    elif oracle_type == "reflection_context":
        context = raw.get("context")
        if context not in REFLECTION_CONTEXTS:
            raise PackError(
                f"oracle.context must be one of {REFLECTION_CONTEXTS}")
        parsed["context"] = context

    # v4 content policy: a regex over the body and/or a JSON path.  It is a
    # policy check, not a differential: a card without a probe mutation can
    # still observe "this body carries the declared marker" and the runner
    # caps that at a medium candidate.
    content_keys = [key for key in
                    ("pattern", "not_pattern", "json_path", "json_contains")
                    if raw.get(key) is not None]
    if content_keys and oracle_type not in ("content_match", "content_diff"):
        raise PackError(
            f"oracle keys {sorted(content_keys)} are only meaningful for "
            "content_match/content_diff")
    if oracle_type == "content_diff" and "pattern" in content_keys:
        if raw.get("change") != "body_matches":
            raise PackError(
                "oracle.pattern is only meaningful for content_diff when "
                "change is body_matches")
    if oracle_type == "content_match":
        if (raw.get("pattern") is None
                and raw.get("json_path") is None):
            raise PackError(
                "content_match requires oracle.pattern or oracle.json_path")
        if raw.get("pattern") is not None:
            parsed["pattern"] = _regex(raw["pattern"], "oracle.pattern")
        if raw.get("not_pattern") is not None:
            parsed["not_pattern"] = _regex(
                raw["not_pattern"], "oracle.not_pattern")
        if raw.get("json_path") is not None:
            path = _text(raw["json_path"], "oracle.json_path", limit=200)
            if not _JSON_PATH_RE.match(path):
                raise PackError(
                    "oracle.json_path must be dotted keys, for example "
                    "'paths' or 'components.securitySchemes'")
            parsed["json_path"] = path
        if raw.get("json_contains") is not None:
            if raw.get("json_path") is None:
                raise PackError(
                    "oracle.json_contains requires oracle.json_path")
            raw_contains = raw["json_contains"]
            values = ([raw_contains] if isinstance(raw_contains, str)
                      else raw_contains)
            if (not isinstance(values, list)
                    or not 1 <= len(values) <= 10):
                raise PackError(
                    "oracle.json_contains must be a string or a list of "
                    "1..10 strings")
            parsed["json_contains"] = [
                _text(value, f"oracle.json_contains[{index}]", limit=100)
                for index, value in enumerate(values)]

    # v4 state oracle: one server-side value extracted from the control and
    # the probe.  The token is optional so a prose-only state card still
    # validates; the runner refuses to run it until the token is declared.
    state_keys = [key for key in ("token", "change")
                  if raw.get(key) is not None]
    if state_keys and oracle_type not in ("state_delta", "content_diff"):
        raise PackError(
            f"oracle keys {sorted(state_keys)} are only meaningful for "
            "state_delta/content_diff")
    if oracle_type == "state_delta" and raw.get("token") is not None:
        parsed["token"] = _regex(raw["token"], "oracle.token")
        change = raw.get("change", "changed")
        if change not in _STATE_CHANGES:
            raise PackError(
                f"oracle.change must be one of {_STATE_CHANGES}")
        parsed["change"] = change
    elif oracle_type == "content_diff":
        change = raw.get("change")
        if change not in _DIFF_CHANGES:
            raise PackError(
                f"oracle.change must be one of {_DIFF_CHANGES}")
        parsed["change"] = change
        if raw.get("token") is not None:
            parsed["token"] = _regex(raw["token"], "oracle.token")
        if change in ("token_same", "token_differs") and not parsed.get(
                "token"):
            raise PackError(
                f"oracle.change {change!r} requires oracle.token")
        if change == "body_matches" and raw.get("pattern") is None:
            raise PackError(
                "oracle.change 'body_matches' requires oracle.pattern")
        if change == "body_matches":
            parsed["pattern"] = _regex(raw["pattern"], "oracle.pattern")
    elif raw.get("change") is not None:
        raise PackError("oracle.change requires oracle.token")

    # v1 header packs state the policy in prose only.  They stay valid; the
    # classifier reports them as a control gap and the runner refuses to send
    # until a machine expectation (header, header_expected or headers) is
    # declared.
    for key in ("expect_status", "control_status"):
        values = _status_list(raw.get(key), f"oracle.{key}")
        if values:
            parsed[key] = values
    if parsed.get("control_status") and not parsed.get("expect_status"):
        raise PackError("oracle.control_status requires oracle.expect_status")
    return parsed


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
        # GraphQL reads are POSTs.  A matrix card is a read-only comparison by
        # construction (no mutation, no object write), so the transport method
        # alone must not turn it into a state-change dossier.
        if not (probe.get("type") == "matrix" and method == "POST"):
            raise PackError(
                "a read_only pack must use a safe method (GET, HEAD, OPTIONS "
                "or TRACE), except a read-only matrix POST; declare "
                "state_change and a dossier for anything else")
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

    manual_raw = data.get("manual", False)
    if not isinstance(manual_raw, bool):
        raise PackError("manual must be a boolean")
    manual = manual_raw
    manual_reason = _text(data.get("manual_reason"), "manual_reason",
                          limit=500, required=False)
    if manual and not manual_reason:
        raise PackError("manual: true requires manual_reason")
    if manual_reason and not manual:
        raise PackError("manual_reason requires manual: true")
    if manual and tier != "draft":
        raise PackError("a manual/dossier card must stay at tier draft")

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
    if oracle.get("gap") and tier in ("tested", "trusted"):
        raise PackError(
            "a card that declares oracle.gap is a control gap; it cannot be "
            "tested or trusted until the gap is replaced by a machine check")
    if manual and fixture is not None:
        raise PackError("a manual/dossier card cannot claim a lab_fixture")

    capability_raw = data.get("capability")
    capability: str | None = None
    if capability_raw is not None:
        capability = _text(capability_raw, "capability", limit=64)
        if not _TOKEN_RE.fullmatch(capability):
            raise PackError(
                "capability must be a module name like cookie_prefix_probe")
    context = _parse_context(data.get("context"))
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
        manual=manual,
        manual_reason=manual_reason,
        capability=capability,
        context=context or None,
    )


def lint_pack(data: Any, *, root: Path | str | None = None
              ) -> tuple[str, ...]:
    """Return validation errors without raising; empty tuple means valid."""
    try:
        parse_pack(data, root=root)
    except PackError as exc:
        return (str(exc),)
    return ()
