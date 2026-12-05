"""Execute one technique pack against a target context (Track D1).

WHAT THIS MODULE IS
-------------------
`app.techniques` validates a pack; this module is the first consumer that
turns a pack into an observation.  It is still not a transport: the caller
supplies ``fetch(request)`` and the runner never imports ``scope``, sessions
or an HTTP client.  Track D2 owns the bridge to the real transport.

The runner answers four questions in order:

1. **May this pack run here?**  A draft pack is lab-only; every declared
   precondition must be true in the supplied context; an unsupported oracle
   or a missing executable control stops the run before a request.
2. **Is the safety class executable?**  ``read_only`` may run.  ``AUTHN`` /
   ``auth_attempt`` / ``state_change`` / a critical pack returns
   ``requires_approval`` with a dossier and sends nothing.
3. **Do the negative controls pass?**  Controls run first.  A failed control
   invalidates the experiment; probes are not sent.
4. **What does the oracle say?**  The verdict comes from
   :func:`app.oracles.decide`, never from a local shortcut.  A positive
   without a passing control cannot become ``confirmed``.

WHAT IT DOES NOT PROVE
----------------------
The result is a bounded observation, not a live finding: a matrix response
that matches the owner's shape is ``candidate`` (content similarity is a
medium oracle), and a status-only delta is capped by ``decide`` as well.  The
runner does not choose sessions, follow redirects, retry, or persist
evidence.  ``to_coverage_cell`` records the observation as evidence, not as
proof.

MARKERS
-------
A ``reflection`` or ``error_signature`` card writes ``{marker}`` inside
``probe.mutate``.  The runner replaces it with one deterministic nonce per
(run, pack), so the value a probe sends is unique without a random source and
the same evidence reproduces on every host.  The control request uses a
different nonce, so a baseline can never already contain the probe's marker.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Callable, Literal, Mapping, Protocol, Sequence

from app.coverage import CoverageCell
from app.differential import compare, fingerprint
from app.oracles import (
    OracleResult,
    decide,
    error_signature as error_signature_oracle,
    negative_control,
    oob as oob_oracle,
    reflection as reflection_oracle,
    time_delay as time_delay_oracle,
)
from app.techniques import TechniquePack
from app.techniques.policies import (
    foreign_origins,
    host_of,
    host_suffix_mismatch,
    json_value,
    missing_parameter,
)

Verdict = Literal[
    "confirmed", "candidate", "negative", "inconclusive",
    "requires_approval", "skipped",
]

SUPPORTED_ORACLES = frozenset({
    "status_delta", "content_similarity", "content_match", "header_delta",
    "negative_control", "reflection", "error_signature", "state_delta",
    "time_delay", "oob", "object_existence", "path_bypass",
    "content_diff", "policy", "reflection_context", "sse",
})
MARKER_PLACEHOLDER = "{marker}"
PARAM_PLACEHOLDER = "{param}"
CALLBACK_PLACEHOLDER = "{callback}"
TIMING_SAMPLES = 3
_PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{2,64}$")
DOSSIER_NOTICE = "MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN"
MAX_REQUESTS = 200
MAX_MATRIX_CELLS = 100

_COVERAGE_STATUS = {
    "confirmed": "automated_finding",
    "candidate": "bounded_probe",
    "negative": "bounded_probe",
    "inconclusive": "bounded_probe",
    "requires_approval": "manual",
    "skipped": "blocked_gate",
}

_SOFT_404_WORDS = (
    "not found", "does not exist", "no longer available", "404",
    "غير موجود", "no encontrado",
)

_SENSITIVE_HEADERS = frozenset({
    "authorization", "cookie", "proxy-authorization", "set-cookie",
})
_REDACT_BODY_RE = re.compile(
    r'(?i)("?(?:password|passwd|access_token|refresh_token|id_token|'
    r'api_key|client_secret|secret|authorization|cookie)"?\s*[:=]\s*)'
    r'("[^"]*"|[^,\s}]+)')


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def _statuses(raw: str) -> set[int]:
    return {int(match) for match in re.findall(r"\b([1-5]\d{2})\b", raw or "")}


def _encode_component(value: str) -> str:
    """Percent-encode one query value without importing a transport module."""
    out: list[str] = []
    for byte in value.encode("utf-8"):
        char = chr(byte)
        if char.isalnum() or char in "-._~":
            out.append(char)
        else:
            out.append(f"%{byte:02X}")
    return "".join(out)


def _encode_query(values: Mapping[str, str]) -> str:
    return "&".join(f"{_encode_component(key)}={_encode_component(value)}"
                     for key, value in sorted(values.items()))


def _merge_query(endpoint: str, values: Mapping[str, str]) -> str:
    """Replace a query name in place and append the ones not present.

    The probe's parameter name is discovered from the endpoint, so the URL
    already carries it.  Appending a second copy (``?term=&term=payload``)
    would let the server read the empty first value; this keeps one copy.
    """
    base, sep, query = endpoint.partition("?")
    pairs: list[str] = []
    replaced: set[str] = set()
    if sep and query:
        for part in query.split("&"):
            if not part:
                continue
            name = part.split("=", 1)[0]
            if name in values:
                pairs.append(
                    f"{_encode_component(name)}="
                    f"{_encode_component(values[name])}")
                replaced.add(name)
            else:
                pairs.append(part)
    for name in sorted(values):
        if name not in replaced:
            pairs.append(
                f"{_encode_component(name)}={_encode_component(values[name])}")
    return base + ("?" + "&".join(pairs) if pairs else "")


def _reflection_context(body: str, index: int) -> str:
    """Classify where one marker sits: ``executable``, ``link`` or ``text``.

    The scan is local on purpose: the nearest ``<``/``>`` decide whether the
    marker is inside a tag, and the nearest ``<script>``/``</script>`` decides
    whether it is inside code.  A marker in a data attribute, a comment or a
    text node is not executable.
    """
    before = body[:index]
    tag_open = before.rfind("<")
    tag_close = before.rfind(">")
    if tag_open > tag_close:
        fragment = before[tag_open:]
        name = re.match(r"<\s*([A-Za-z0-9:-]+)", fragment)
        tag = name.group(1).lower() if name else ""
        attribute = ""
        for match in re.finditer(
                r"""([A-Za-z0-9_:-]+)\s*=\s*(?:"[^"]*|'[^']*|[^\s>]*)""",
                fragment):
            attribute = match.group(1).lower()
        if tag == "script":
            return "executable"
        if attribute.startswith("on"):
            return "executable"
        if attribute in ("href", "src", "action", "formaction"):
            return "link"
        return "text"
    lowered = before.lower()
    if lowered.rfind("<script") > lowered.rfind("</script"):
        return "executable"
    return "text"


def _redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Keep header names useful while removing credential values."""
    return {
        name: ("<redacted>" if name.lower() in _SENSITIVE_HEADERS else value)
        for name, value in headers.items()
    }


def _redact_body(body: str | None) -> str | None:
    """Redact common credential-shaped key/value pairs in a dossier body."""
    if not body:
        return body
    return _REDACT_BODY_RE.sub(r'\1"<redacted>"', body)


class ResponseLike(Protocol):
    """The subset of a response this module needs (duck-typed)."""

    status: int
    headers: object
    body: bytes | str
    url: str
    elapsed_ms: float | None


@dataclass(frozen=True)
class TechniqueRequest:
    """One request the caller's fetcher must turn into transport.

    ``object_id`` and ``object_type`` are the matrix coordinates.  For an
    HTTP probe they are ``None``; ``headers``/``body`` already contain the
    pack's declared mutation.  ``phase`` is ``control``, ``baseline`` or
    ``probe`` so the caller can log the decision, not just the bytes.
    """

    pack_id: str
    identity: str
    method: str
    endpoint: str
    object_id: str | None = None
    object_type: str | None = None
    headers: Mapping[str, str] = field(default_factory=dict)
    body: str | None = None
    phase: str = "probe"
    #: Read an event stream instead of waiting for a complete body (SSE).
    stream: bool = False
    #: The expression a browser probe evaluates on the page (lab-only).
    script: str | None = None


Fetch = Callable[[TechniqueRequest], ResponseLike | None]


@dataclass(frozen=True)
class ControlSpec:
    """An executable negative/positive control supplied by the caller.

    The pack's ``controls`` field is prose for the operator; this is the
    machine-checkable counterpart.  ``object_id`` is a placeholder key from
    ``TargetContext.object_ids`` or a literal id.
    """

    identity: str
    object_id: str
    expected: Literal["allow", "deny", "observe"]
    label: str = ""
    mutate: Mapping[str, str] = field(default_factory=dict)
    method: str | None = None

    def __post_init__(self) -> None:
        if not self.identity:
            raise ValueError("control identity is required")
        if not self.object_id:
            raise ValueError("control object_id is required")
        if self.expected not in ("allow", "deny", "observe"):
            raise ValueError(
                "control expected must be allow, deny or observe")
        if not isinstance(self.mutate, Mapping):
            raise ValueError("control mutate must be a mapping")
        if self.method is not None and str(self.method).upper() not in (
                "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"):
            raise ValueError("control method is not an HTTP method")
        for key, value in self.mutate.items():
            if not isinstance(key, str) or not key.startswith(
                    ("header.", "query.", "body.")):
                raise ValueError(
                    "control mutate keys must start with header./query./body.")
            if not isinstance(value, str):
                raise ValueError("control mutate values must be strings")


@dataclass(frozen=True)
class TargetContext:
    """What the caller knows about the target and its identities.

    ``facts`` maps every precondition name to a boolean.  A missing/false fact
    is a skip, never an implicit true.  ``object_ids`` maps pack placeholders
    (``{id}``, ``{node_id}``, ...) to concrete target ids.  ``controls`` must
    contain at least one executable control for a probe to run.
    """

    target: str
    endpoint: str
    facts: Mapping[str, bool] = field(default_factory=dict)
    object_ids: Mapping[str, str] = field(default_factory=dict)
    controls: tuple[ControlSpec, ...] = ()
    owner_identity: str | None = None
    identity_headers: Mapping[str, Mapping[str, str]] = field(
        default_factory=dict)
    parameter: str | None = None
    callback_url: str | None = None
    oob_count: Callable[[], int] | None = None
    lab: bool = False
    run_id: str = "run"
    service_id: str | None = None
    now: Callable[[], datetime] = _utcnow

    def __post_init__(self) -> None:
        for name in ("target", "endpoint", "run_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} is required")
        if not callable(self.now):
            raise ValueError("now must be callable")
        if not isinstance(self.controls, tuple):
            raise ValueError("controls must be a tuple")
        if self.parameter is not None and not _PARAM_RE.match(self.parameter):
            raise ValueError("parameter must be a query parameter name")
        if self.callback_url is not None:
            if (not isinstance(self.callback_url, str)
                    or not self.callback_url.startswith(
                        ("http://", "https://"))
                    or "\r" in self.callback_url
                    or "\n" in self.callback_url
                    or len(self.callback_url) > 300):
                raise ValueError("callback_url must be one http(s) URL")
        if self.oob_count is not None and not callable(self.oob_count):
            raise ValueError("oob_count must be callable")
        # A session header is the one field that could inject a request: keep
        # it to a header name and a single line, and copy it so the caller's
        # mapping cannot change under a run.
        clean: dict[str, dict[str, str]] = {}
        for identity, headers in dict(self.identity_headers or {}).items():
            if not isinstance(identity, str) or not identity:
                raise ValueError("identity_headers keys must be identity names")
            if not isinstance(headers, Mapping):
                raise ValueError(
                    f"identity_headers[{identity}] must be a mapping")
            row: dict[str, str] = {}
            for name, value in headers.items():
                if (not isinstance(name, str)
                        or not _HEADER_NAME_RE.match(name)):
                    raise ValueError(
                        f"identity_headers[{identity}] has an invalid header "
                        f"name: {name!r}")
                if (not isinstance(value, str) or "\r" in value
                        or "\n" in value):
                    raise ValueError(
                        "identity header values must be single-line strings")
                row[name] = value
            clean[identity] = row
        object.__setattr__(self, "identity_headers", clean)

    def headers_for(self, identity: str) -> dict[str, str]:
        """The stored session headers for one matrix identity (may be empty)."""
        return dict(self.identity_headers.get(identity, {}) or {})

    def resolve_object(self, reference: str) -> str | None:
        """Resolve a pack placeholder; ``None`` means it was not supplied."""
        if reference in self.object_ids:
            return self.object_ids[reference]
        if reference.startswith("{") and reference.endswith("}"):
            return self.object_ids.get(reference[1:-1])
        return reference


@dataclass(frozen=True)
class TechniqueResult:
    """One pack's observation, ready for a report or a coverage ledger."""

    pack_id: str
    target: str
    service_id: str
    verdict: Verdict
    reason: str
    oracle_type: str
    safety_class: str
    tier: str
    evidence_id: str
    last_run: str
    evidence_level: int = 0
    requests: tuple[dict, ...] = ()
    controls: tuple[dict, ...] = ()
    decision: dict | None = None
    dossier: dict | None = None

    def to_dict(self) -> dict:
        return {
            "pack_id": self.pack_id,
            "target": self.target,
            "service_id": self.service_id,
            "verdict": self.verdict,
            "reason": self.reason,
            "oracle_type": self.oracle_type,
            "safety_class": self.safety_class,
            "tier": self.tier,
            "evidence_id": self.evidence_id,
            "last_run": self.last_run,
            "evidence_level": self.evidence_level,
            "requests": list(self.requests),
            "controls": list(self.controls),
            "decision": self.decision,
            "dossier": self.dossier,
        }

    def to_coverage_cell(self) -> CoverageCell:
        """Record the observation without turning a candidate into a finding."""
        status = _COVERAGE_STATUS[self.verdict]
        if self.verdict == "inconclusive" and not self.requests:
            # No request reached the target.  Do not claim a bounded probe.
            status = "blocked_gate"
        return CoverageCell(
            service_id=self.service_id,
            technique_id=self.pack_id,
            status=status,
            reason=self.reason,
            evidence_id=self.evidence_id,
            last_run=self.last_run,
            tool_version="technique_runner/1",
        )


class _BudgetExceeded(Exception):
    """The caller's request cap was reached; no further request is sent."""


class TechniqueRunner:
    """Run one pack through the injected fetcher, once, in order."""

    def __init__(self, pack: TechniquePack, context: TargetContext,
                 fetch: Fetch, *, max_requests: int = MAX_REQUESTS,
                 browser: Fetch | None = None) -> None:
        if bad := (not isinstance(max_requests, int) or max_requests < 0):
            raise ValueError("max_requests must be a non-negative integer")
        self.pack = pack
        self.context = context
        self.fetch = fetch
        self.browser = browser
        self.max_requests = max_requests
        self._sent = 0
        self._requests: list[dict] = []
        self.evidence_id = f"{context.run_id}:{pack.id}"
        self.last_run = _iso(context.now())
        # One deterministic nonce per (run, pack); a control gets its own so a
        # baseline body can never already contain the probe's marker.
        self.marker = "udjat" + hashlib.sha256(
            f"{context.run_id}:{pack.id}".encode("utf-8")).hexdigest()[:8]
        self.control_marker = "ctl" + hashlib.sha256(
            f"{context.run_id}:{pack.id}:control".encode(
                "utf-8")).hexdigest()[:8]

    # ------------------------------------------------------------------
    # gates

    def _gate(self) -> TechniqueResult | None:
        pack, context = self.pack, self.context
        if not context.endpoint.strip():
            return self._result("skipped", "no endpoint in the target context")
        if pack.tier == "draft" and not context.lab:
            return self._result(
                "skipped", "draft packs run only in a lab; promote or set lab")
        missing = [name for name in pack.preconditions
                   if not context.facts.get(name, False)]
        if missing:
            return self._result(
                "skipped", "preconditions not met: " + ", ".join(missing))

        if (pack.safety_class in ("state_change", "auth_attempt")
                or pack.critical or pack.requires_second_confirmation):
            return self._result(
                "requires_approval",
                f"safety class {pack.safety_class!r} requires operator "
                "approval; nothing was sent",
                dossier=self._dossier())
        if pack.safety_class != "read_only":
            return self._result(
                "requires_approval",
                f"unknown safety class {pack.safety_class!r}; nothing was sent",
                dossier=self._dossier())

        probe_type = pack.probe.get("type")
        if probe_type == "http":
            method = str(pack.probe.get("method", "")).upper()
            # OPTIONS/TRACE describe a resource; RFC 9110 §9.2.1 lists both as
            # safe and idempotent, and the live transport sends them.
            if method not in ("GET", "HEAD", "OPTIONS", "TRACE"):
                return self._result(
                    "skipped",
                    f"read_only probe method {method!r} is not GET/HEAD/"
                    "OPTIONS/TRACE")
        elif probe_type == "browser":
            if not context.lab:
                return self._result(
                    "skipped",
                    "a browser probe is lab-only: it needs a real page and a "
                    "browser transport")
            if not self.pack.probe.get("script"):
                return self._result(
                    "skipped", "a browser probe declares no script")
            if self.browser is None:
                return self._result(
                    "skipped", "no browser transport supplied")
        elif probe_type != "matrix":
            return self._result(
                "skipped", f"unsupported probe type {probe_type!r}")

        oracle_type = pack.oracle.get("type")
        if oracle_type == "header_delta" and not (
                pack.oracle.get("header") or pack.oracle.get("headers")):
            return self._result(
                "skipped",
                "header_delta declares no oracle.header(s); the policy in "
                "prose cannot be decided by a runner")
        if oracle_type not in SUPPORTED_ORACLES:
            return self._result(
                "skipped",
                f"oracle {oracle_type!r} is not implemented by this runner")
        if (oracle_type in ("reflection", "reflection_context")
                and not self._marker_values()):
            return self._result(
                "skipped",
                "reflection declares no {marker} placeholder in probe.mutate; "
                "there is no unique value to look for")
        if oracle_type == "error_signature" and not (
                pack.probe.get("mutate") or {}):
            return self._result(
                "skipped",
                "error_signature needs a probe mutation; two identical "
                "requests cannot produce a new error")
        if (oracle_type == "content_similarity" and probe_type == "http"
                and not (pack.probe.get("mutate") or {})):
            return self._result(
                "skipped",
                "content_similarity needs a probe mutation; comparing one "
                "page with itself can never differ")
        if (oracle_type == "content_diff"
                and not (pack.probe.get("variants") or ())
                and not (pack.probe.get("mutate") or {})):
            change = pack.oracle.get("change")
            probe_method = str(
                pack.probe.get("method", "GET")).upper()
            method_changed = any(
                str(control.method or probe_method).upper() != probe_method
                for control in context.controls)
            if (change in ("same", "body_same", "status_same")
                    or (change in ("different", "body_differs",
                                   "status_differs")
                        and not method_changed)):
                return self._result(
                    "skipped",
                    "content_diff has no mutation, variant or method change; "
                    "comparing identical requests cannot decide it")
        if oracle_type == "content_match" and not (
                pack.oracle.get("pattern") or pack.oracle.get("json_path")):
            return self._result(
                "skipped",
                "content_match declares no oracle.pattern or "
                "oracle.json_path")
        if probe_type == "matrix" and oracle_type not in (
                "status_delta", "content_similarity"):
            return self._result(
                "skipped",
                f"a matrix probe supports status_delta/content_similarity, "
                f"not {oracle_type!r}")

        mutate = pack.probe.get("mutate") or {}
        if (any(PARAM_PLACEHOLDER in str(key) for key in mutate)
                and not context.parameter):
            return self._result(
                "skipped",
                "probe.mutate uses {param} but no parameter name was "
                "supplied")
        if (any(CALLBACK_PLACEHOLDER in str(value)
                for value in mutate.values())
                and not context.callback_url):
            return self._result(
                "skipped",
                "probe.mutate uses {callback} but no callback URL was "
                "supplied")
        if oracle_type == "object_existence":
            if probe_type != "http":
                return self._result(
                    "skipped", "object_existence is an HTTP probe")
            if "{object}" not in context.endpoint:
                return self._result(
                    "skipped",
                    "object_existence needs an endpoint with {object}")
            if len(context.controls) < 3:
                return self._result(
                    "skipped",
                    "object_existence needs three object observations")
        if oracle_type == "path_bypass":
            if probe_type != "http":
                return self._result("skipped", "path_bypass is an HTTP probe")
            if not pack.probe.get("variants"):
                return self._result(
                    "skipped", "path_bypass declares no probe.variants")
            if not any(c.expected == "deny" for c in context.controls):
                return self._result(
                    "skipped",
                    "path_bypass needs a deny control for the untouched path")
        if oracle_type == "state_delta":
            if not context.lab:
                return self._result(
                    "skipped",
                    "state_delta is a lab-only oracle: a real target needs "
                    "a state-changing probe and an operator dossier")
            if not pack.oracle.get("token"):
                return self._result(
                    "skipped",
                    "state_delta declares no oracle.token; the state value "
                    "is not machine-readable")
        if oracle_type == "time_delay" and not context.lab:
            return self._result(
                "skipped",
                "time_delay is a lab-only oracle: a real target needs a "
                "controlled timing baseline")
        if oracle_type == "oob":
            if not context.callback_url:
                return self._result(
                    "skipped",
                    "oob oracle needs a callback listener URL")
            if context.oob_count is None:
                return self._result(
                    "skipped",
                    "oob oracle needs an oob_count callback")
            if not any(CALLBACK_PLACEHOLDER in str(value)
                       for value in mutate.values()):
                return self._result(
                    "skipped",
                    "oob probe.mutate has no {callback} placeholder")

        if not context.controls:
            return self._result(
                "inconclusive",
                "no executable negative control supplied; refusing to run "
                "without a control")

        resolve_into = (pack.probe.get("resolve") or {}).get("into")
        unresolved_controls = [
            control.object_id for control in context.controls
            if context.resolve_object(control.object_id) is None
            and not (resolve_into and control.object_id in (
                resolve_into, "{" + resolve_into + "}"))
        ]
        if unresolved_controls:
            return self._result(
                "skipped",
                "control object placeholders unresolved: "
                + ", ".join(unresolved_controls))

        if probe_type == "matrix":
            identities = pack.probe.get("identities") or []
            objects = pack.probe.get("objects") or []
            if not identities or not objects:
                return self._result(
                    "skipped", "matrix probe has no identities/objects")
            if len(identities) * len(objects) > MAX_MATRIX_CELLS:
                return self._result(
                    "inconclusive",
                    f"matrix has more than {MAX_MATRIX_CELLS} cells")
            unresolved = [obj for obj in objects
                          if context.resolve_object(obj) is None
                          and obj not in (resolve_into,
                                          "{" + str(resolve_into) + "}")]
            if unresolved:
                return self._result(
                    "skipped",
                    "object placeholders unresolved: " + ", ".join(unresolved))
        return None

    # ------------------------------------------------------------------
    # dispatch

    def run(self) -> TechniqueResult:
        gate = self._gate()
        if gate is not None:
            return gate
        if (self.pack.probe["type"] == "matrix"
                and self.pack.probe.get("resolve")):
            failed = self._resolve_matrix_objects()
            if failed is not None:
                return failed
        self._oob_before = self._oob_total()
        try:
            if self.pack.probe["type"] == "matrix":
                return self._run_matrix()
            return self._run_http()
        except _BudgetExceeded:
            return self._result(
                "inconclusive", "request budget exceeded before a verdict")

    def _fetch(self, request: TechniqueRequest) -> ResponseLike | None:
        if self._sent >= self.max_requests:
            raise _BudgetExceeded
        self._sent += 1
        try:
            caller = (self.browser
                      if self.pack.probe.get("type") == "browser"
                      else self.fetch)
            response = caller(request)
        except Exception:
            # A fetcher must never crash the run; the cell is an observation.
            response = None
        # Every real request, including controls and baselines, belongs in
        # the evidence and in requests_per_finding.
        self._requests.append(self._observe(request, response))
        return response

    # ------------------------------------------------------------------
    # controls

    def _control_request(self, control: ControlSpec,
                         resolved_object: str) -> TechniqueRequest:
        if self.pack.probe.get("type") == "matrix":
            return self._matrix_request(
                control.identity, resolved_object, phase="control")
        return self._http_request(
            identity=control.identity, phase="control",
            mutate=control.mutate, object_id=resolved_object,
            method=control.method)

    def _run_controls(self) -> tuple[list[dict], list[OracleResult],
                                     bool, list[ResponseLike | None]]:
        observations: list[dict] = []
        rows: list[OracleResult] = []
        responses: list[ResponseLike | None] = []
        for control in self.context.controls:
            resolved = self.context.resolve_object(control.object_id)
            if resolved is None:
                observations.append({
                    "label": control.label or control.identity,
                    "identity": control.identity,
                    "object_id": control.object_id,
                    "expected": control.expected,
                    "status": None,
                    "length": 0,
                    "login_page": False,
                    "passed": False,
                    "reason": "unresolved object",
                })
                rows.append(negative_control(
                    True, name=f"control:{control.label or control.identity}"))
                responses.append(None)
                continue
            request = self._control_request(control, resolved)
            response = self._fetch(request)
            passed = self._control_passed(
                response, control.expected, request.method)
            fp = fingerprint(response) if response is not None else None
            observations.append({
                "label": control.label or control.identity,
                "identity": control.identity,
                "object_id": resolved,
                "expected": control.expected,
                "status": fp.status if fp is not None else None,
                "length": fp.length if fp is not None else 0,
                "login_page": bool(fp and fp.login_page),
                "passed": passed,
            })
            rows.append(negative_control(
                not passed, name=f"control:{control.label or control.identity}"))
            responses.append(response)
        failed = any(not row["passed"] for row in observations)
        return observations, rows, failed, responses

    def _control_passed(self, response: ResponseLike | None,
                        expected: str, method: str = "GET") -> bool:
        if response is None:
            return False
        fp = fingerprint(response)
        if fp.status == 0:
            return False
        if expected == "observe":
            # A matrix/object observation is not a pass/fail control: the
            # oracle compares the three statuses itself, so a differing
            # status must not abort the run before it can decide.
            return True
        if expected == "allow":
            # HEAD and OPTIONS carry no guaranteed body: a 2xx answer is the
            # whole control, and a length requirement would fail every one.
            empty_ok = method.upper() in ("HEAD", "OPTIONS")
            return (200 <= fp.status < 300 and not fp.login_page
                    and (empty_ok or fp.length > 0)
                    and not self._soft_404(response))
        return fp.status in (401, 403, 404) or self._soft_404(response)

    # ------------------------------------------------------------------
    # matrix probe

    @staticmethod
    def _json_escape(value: str) -> str:
        """Escape one identifier for a JSON string template, not a URL."""
        return json.dumps(str(value))[1:-1]

    def _matrix_request(self, identity: str, object_id: str, *,
                        phase: str) -> TechniqueRequest:
        endpoint = self.context.endpoint
        if "{object}" in endpoint:
            # An explicit template, never a guess about which path segment is
            # the object: the caller writes the template or the probe repeats
            # one URL for every cell.
            endpoint = endpoint.replace("{object}", object_id)
        headers = self.context.headers_for(identity)
        body = self.pack.probe.get("body")
        if body is not None:
            body = str(body).replace("{object}", self._json_escape(object_id))
            headers.setdefault("Content-Type", "application/json")
        return TechniqueRequest(
            pack_id=self.pack.id,
            identity=identity,
            method=str(self.pack.probe.get("method", "GET")).upper(),
            endpoint=endpoint,
            object_id=object_id,
            object_type=self.pack.endpoint_archetype,
            headers=headers,
            body=body,
            phase=phase,
        )

    def _owner(self) -> str:
        if self.context.owner_identity:
            return self.context.owner_identity
        identities = self.pack.probe.get("identities") or []
        return identities[0] if identities else "default"

    def _owner_baseline(self, response: ResponseLike,
                        fp) -> str | None:  # noqa: ANN001
        """Return why the owner response cannot be a comparison baseline."""
        invalid = self._invalid(fp, response)
        if invalid:
            return invalid
        if not 200 <= fp.status < 300:
            return f"owner baseline returned {fp.status}"
        if fp.length <= 0:
            return "owner baseline has no content"
        return None

    def _resolve_matrix_objects(self) -> TechniqueResult | None:
        """Resolve one GraphQL node id before the matrix gate needs it.

        The resolver is one declared POST (body + dotted json_path) sent with
        the owner session.  It never guesses a node id and never runs when the
        caller already supplied one; a failed resolution is a skip, not a
        matrix with a literal ``{node_id}``.
        """
        spec = self.pack.probe.get("resolve") or {}
        into = str(spec.get("into") or "")
        if not into:
            return None
        current = self.context.object_ids
        if current.get(into) is not None:
            if current.get("{" + into + "}") is None:
                self.context = replace(
                    self.context,
                    object_ids={**current, "{" + into + "}":
                               str(current[into])})
            return None
        if current.get("{" + into + "}") is not None:
            self.context = replace(
                self.context,
                object_ids={**current, into: str(current["{" + into + "}"])})
            return None
        owner = self._owner()
        headers = self.context.headers_for(owner)
        headers.setdefault("Content-Type", "application/json")
        request = TechniqueRequest(
            pack_id=self.pack.id, identity=owner, method="POST",
            endpoint=self.context.endpoint,
            object_type=self.pack.endpoint_archetype,
            headers=headers, body=str(spec.get("body") or ""),
            phase="resolve")
        response = self._fetch(request)
        if response is None:
            return self._result(
                "skipped", "the GraphQL node-id resolver returned no response")
        fp = fingerprint(response)
        if not 200 <= fp.status < 300:
            return self._result(
                "skipped",
                f"the GraphQL node-id resolver returned {fp.status}; no "
                "node id was guessed")
        found, value, why = self._json_path_value(
            self._body_text(response), str(spec.get("json_path") or ""))
        if not found or not isinstance(value, (str, int)) or not str(value):
            return self._result(
                "skipped",
                "the GraphQL node-id resolver did not produce a scalar id: "
                + (why or "json_path is empty"))
        text = str(value)
        self.context = replace(
            self.context,
            object_ids={**current, into: text, "{" + into + "}": text})
        return None

    def _run_matrix(self) -> TechniqueResult:
        controls, control_rows, failed, _ = self._run_controls()
        if failed:
            return self._decision_result(
                decide(control_rows), controls=controls)

        identities = list(self.pack.probe["identities"])
        objects = list(self.pack.probe["objects"])
        owner = self._owner()
        responses: dict[tuple[str, str], ResponseLike | None] = {}
        rows: list[OracleResult] = list(control_rows)
        baseline_bad: dict[str, str] = {}
        oracle_name = ("status_delta"
                       if self.pack.oracle["type"] == "status_delta"
                       else "content_similarity")

        # The owner baseline must exist and be real content before any
        # non-owner cell is compared.  A 401/403/5xx owner response is an
        # invalid experiment, not evidence that a non-owner is authorized.
        if owner not in identities:
            for obj in objects:
                resolved = self.context.resolve_object(obj)
                request = self._matrix_request(
                    owner, resolved or obj, phase="baseline")
                response = self._fetch(request)
                responses[(owner, obj)] = response
                fp = fingerprint(response) if response is not None else None
                if response is None or fp is None:
                    baseline_bad[obj] = "no owner response"
                else:
                    reason = self._owner_baseline(response, fp)
                    if reason:
                        baseline_bad[obj] = reason
                if obj in baseline_bad:
                    rows.append(OracleResult(
                        oracle_name, "inconclusive", "high",
                        f"owner baseline {obj}: {baseline_bad[obj]}"))

        # Order the owner first even when the pack lists another identity
        # first.  A non-owner cell for an object with a bad baseline is
        # inconclusive and is not sent: comparing against a dead session
        # cannot distinguish a leak from a broken baseline.
        if owner in identities:
            ordered = [owner] + [identity for identity in identities
                                 if identity != owner]
        else:
            ordered = list(identities)
        for identity in ordered:
            for obj in objects:
                if identity != owner and obj in baseline_bad:
                    rows.append(OracleResult(
                        oracle_name, "inconclusive", "high",
                        f"{identity}/{obj}: owner baseline invalid "
                        f"({baseline_bad[obj]})"))
                    continue
                resolved = self.context.resolve_object(obj)
                request = self._matrix_request(
                    identity, resolved or obj, phase="probe")
                response = self._fetch(request)
                responses[(identity, obj)] = response

                fp = fingerprint(response) if response is not None else None
                if response is None or fp is None:
                    if identity == owner:
                        baseline_bad[obj] = "no owner response"
                    rows.append(OracleResult(
                        "content_similarity", "inconclusive", "high",
                        f"{identity}/{obj}: no response"))
                    continue
                if identity == owner:
                    reason = self._owner_baseline(response, fp)
                    if reason:
                        baseline_bad[obj] = reason
                        rows.append(OracleResult(
                            oracle_name, "inconclusive", "high",
                            f"owner baseline {obj}: {reason}"))
                    continue
                invalid = self._invalid(fp, response)
                if invalid:
                    rows.append(OracleResult(
                        "content_similarity", "inconclusive", "high",
                        f"{identity}/{obj}: {invalid}"))
                    continue
                if self._denied(fp, response):
                    rows.append(OracleResult(
                        "status_delta", "negative", "high",
                        f"{identity}/{obj}: denied {fp.status}"))
                    continue

                base = responses.get((owner, obj))
                if base is None:
                    rows.append(OracleResult(
                        "content_similarity", "inconclusive", "high",
                        f"{identity}/{obj}: owner baseline is missing"))
                    continue

                if self.pack.oracle["type"] == "status_delta":
                    base_status = fingerprint(base).status
                    rows.append(OracleResult(
                        "status_delta", "positive", "high",
                        f"{identity}/{obj}: {fp.status} while owner is "
                        f"{base_status}", control="passed"))
                else:
                    comparison = compare(fingerprint(base), fp)
                    if comparison.same_shape or comparison.similarity >= 0.8:
                        rows.append(OracleResult(
                            "content_similarity", "positive", "medium",
                            f"{identity}/{obj}: {comparison.label} "
                            f"({comparison.similarity:.2f})",
                            control="passed"))
                    else:
                        rows.append(OracleResult(
                            "content_similarity", "negative", "high",
                            f"{identity}/{obj}: {comparison.label} "
                            f"({comparison.similarity:.2f})"))

        return self._decision_result(decide(rows), controls=controls)

    # ------------------------------------------------------------------
    # HTTP probe

    def _http_request(self, *, identity: str = "default",
                      phase: str = "probe",
                      mutate: Mapping[str, str] | None = None,
                      object_id: str | None = None,
                      endpoint: str | None = None,
                      method: str | None = None,
                      stream: bool = False
                      ) -> TechniqueRequest:
        probe = self.pack.probe
        headers: dict[str, str] = self.context.headers_for(identity)
        query: dict[str, str] = {}
        body_fields: dict[str, str] = {}
        nonce = self.marker if phase == "probe" else self.control_marker
        raw_mutate = ((probe.get("mutate") or {})
                      if mutate is None else mutate)
        for key, value in raw_mutate.items():
            if self.context.parameter:
                key = key.replace(PARAM_PLACEHOLDER, self.context.parameter)
            value = str(value).replace(MARKER_PLACEHOLDER, nonce)
            if self.context.callback_url:
                value = value.replace(CALLBACK_PLACEHOLDER,
                                      self.context.callback_url)
            if key.startswith("header."):
                headers[key[7:]] = value
            elif key.startswith("query."):
                query[key[6:]] = value
            elif key.startswith("body."):
                body_fields[key[5:]] = value
        url = endpoint or self.context.endpoint
        if object_id is not None and "{object}" in url:
            url = url.replace("{object}", object_id)
        if query:
            url = _merge_query(url, query)
        body = None
        if body_fields:
            body = json.dumps(body_fields, sort_keys=True)
            headers.setdefault("Content-Type", "application/json")
        script = (str(probe.get("script") or "")
                  if probe.get("type") == "browser" else None)
        return TechniqueRequest(
            pack_id=self.pack.id,
            identity=identity,
            method=str(method or probe.get("method", "GET")).upper(),
            endpoint=url,
            object_type=self.pack.endpoint_archetype,
            headers=headers,
            body=body,
            phase=phase,
            stream=stream,
            script=script or None,
        )

    @staticmethod
    def _header_value(response, name: str) -> str | None:
        """Read one response header case-insensitively; None when absent."""
        headers = getattr(response, "headers", None)
        if headers is None:
            return None
        getter = getattr(headers, "get", None)
        if callable(getter):
            value = getter(name)
            if value is None and hasattr(headers, "items"):
                for key, item in headers.items():
                    if str(key).lower() == name.lower():
                        value = item
                        break
            return None if value is None else str(value)
        try:
            for key, item in headers.items():
                if str(key).lower() == name.lower():
                    return str(item)
        except (AttributeError, TypeError):
            return None
        return None

    def _header_oracle(self, response, baseline) -> OracleResult:
        """A declared header policy, or its differential when a probe mutates.

        With no probe mutation the control is a second identical request, so
        no delta can exist: a matching policy is a medium ``candidate``, never
        ``confirmed``.  With a mutation the control supplies the baseline and
        a real delta is required.
        """
        name = str(self.pack.oracle["header"])
        want = str(self.pack.oracle["header_expected"])
        value = self._header_value(response, name)
        present = value is not None
        if want == "changed":
            if not (self.pack.probe.get("mutate") or {}):
                return OracleResult(
                    "header_delta", "inconclusive", "high",
                    f"{name} can change only when the probe mutates something")
            if baseline is None:
                return OracleResult(
                    "header_delta", "inconclusive", "high",
                    f"{name} has no baseline response to compare")
            base = self._header_value(baseline, name)
            if value == base:
                return OracleResult(
                    "header_delta", "negative", "high",
                    f"{name} is unchanged from the baseline")
            return OracleResult(
                "header_delta", "positive", "medium",
                f"{name} changed from {base!r} to {value!r}",
                control="passed")
        matches = present if want == "present" else not present
        if not matches:
            return OracleResult(
                "header_delta", "negative", "high",
                f"{name} is {'present' if present else 'absent'}; "
                f"the pack expects {want}")
        if not (self.pack.probe.get("mutate") or {}):
            return OracleResult(
                "header_delta", "positive", "medium",
                f"{name} is {want} as declared (single observation, no "
                "differential)")
        base = self._header_value(baseline, name) if baseline is not None else None
        if (base is not None) != present:
            return OracleResult(
                "header_delta", "positive", "medium",
                f"{name} changed between the control and the probe",
                control="passed")
        return OracleResult(
            "header_delta", "inconclusive", "high",
            f"{name} did not change between the control and the probe")

    @staticmethod
    def _header_values(response, name: str) -> list[str]:
        """Every observed value for one header, case-insensitively.

        ``Set-Cookie`` legitimately repeats; ``get_all`` keeps both values so a
        per-value pattern can judge each cookie instead of the last one.
        """
        headers = getattr(response, "headers", None)
        if headers is None:
            return []
        get_all = getattr(headers, "get_all", None)
        if callable(get_all):
            try:
                values = get_all(name)
            except (KeyError, AttributeError, TypeError):
                values = None
            if values:
                return [str(value) for value in values]
        getter = getattr(headers, "get", None)
        if callable(getter):
            value = getter(name)
            if value is not None:
                return [str(value)]
        try:
            return [str(item) for key, item in headers.items()
                    if str(key).lower() == name.lower()]
        except (AttributeError, TypeError):
            return []

    @staticmethod
    def _check_header(values: Sequence[str],
                      check: Mapping[str, str]) -> tuple[bool, str]:
        """Evaluate one declared header check against observed values.

        ``matches``/``not_matches`` are satisfied per value, so a negative
        lookahead can express a per-cookie rule even when several values share
        one header name.
        """
        name = str(check["name"])
        if "expected" in check:
            present = bool(values)
            state = "present" if present else "absent"
            ok = present if check["expected"] == "present" else not present
            return ok, f"{name} is {state}"
        if "contains" in check or "not_contains" in check:
            key = "contains" if "contains" in check else "not_contains"
            needle = str(check[key]).lower()
            hit = any(needle in value.lower() for value in values)
            ok = hit if key == "contains" else not hit
            verb = ("contains" if hit else "lacks") if key == "contains" \
                else ("contains" if hit else "does not contain")
            return ok, f"{name} {verb} {check[key]!r}"
        key = "matches" if "matches" in check else "not_matches"
        pattern = str(check[key])
        try:
            regex = re.compile(pattern)
        except re.error:
            return False, f"{name} declares an invalid pattern"
        hit = any(regex.search(value) for value in values)
        ok = hit if key == "matches" else not hit
        return ok, f"{name} {'matches' if hit else 'does not match'} " \
                   "the declared pattern"

    def _policy_checks(self, response) -> list[tuple[bool, str]]:
        return [self._check_header(
                    self._header_values(response, str(check["name"])), check)
                for check in (self.pack.oracle.get("headers") or ())]

    def _header_list_oracle(self, response, baseline) -> OracleResult:
        """A declared multi-header policy, conjunctive or disjunctive.

        Without a probe mutation one observation is a ``candidate``: a page
        that merely omits a header has no differential to prove.  With a
        mutation the control must *not* meet the same policy, otherwise the
        probe induced nothing and the answer is inconclusive, not positive.
        """
        mode = str(self.pack.oracle.get("match", "all"))
        probe = self._policy_checks(response)
        met = [ok for ok, _ in probe]
        hit = all(met) if mode == "all" else any(met)
        if not hit:
            failed = "; ".join(text for ok, text in probe if not ok)
            return OracleResult(
                "header_delta", "negative", "high",
                f"policy not met ({mode}): {failed}")
        summary = "; ".join(text for ok, text in probe if ok)
        if not (self.pack.probe.get("mutate") or {}):
            return OracleResult(
                "header_delta", "positive", "medium",
                f"{summary} ({mode}; single observation, no differential)")
        if baseline is None:
            return OracleResult(
                "header_delta", "inconclusive", "high",
                "the control response is missing; there is no baseline")
        base = [ok for ok, _ in self._policy_checks(baseline)]
        induced = (not all(base)) if mode == "all" else (not any(base))
        if not induced:
            return OracleResult(
                "header_delta", "inconclusive", "high",
                "the control already met the same policy; the probe induced "
                "no change")
        return OracleResult(
            "header_delta", "positive", "medium",
            f"only the probe met the declared policy ({mode}): {summary}",
            control="passed")

    def _marker_values(self) -> list[str]:
        """Every probe value carrying ``{marker}``, with the nonce resolved."""
        values: list[str] = []
        for value in (self.pack.probe.get("mutate") or {}).values():
            text = str(value)
            if MARKER_PLACEHOLDER not in text:
                continue
            resolved = text.replace(MARKER_PLACEHOLDER, self.marker)
            if resolved not in values:
                values.append(resolved)
        return values

    @staticmethod
    def _body_text(response) -> str:
        body = getattr(response, "body", b"") or b""
        if isinstance(body, bytes):
            return body.decode("utf-8", "replace")
        return str(body)

    def _allow_baseline(self, control_responses
                        ) -> ResponseLike | None:
        """The response the passing allow/observe control produced, if any."""
        return next(
            (resp for control, resp in zip(
                self.context.controls, control_responses)
             if control.expected in ("allow", "observe") and resp is not None),
            None)

    def _reflection_oracle(self, response, baseline) -> OracleResult:
        """A probe value that comes back unchanged is reflection, not XSS.

        The control carries its own nonce, so a baseline that echoes a benign
        value cannot mask the probe's marker.  A medium positive is a
        ``candidate``: a browser still has to confirm execution.
        """
        markers = self._marker_values()
        if not markers:
            return OracleResult(
                "reflection", "inconclusive", "high",
                "no {marker} value in probe.mutate")
        base_body = self._body_text(baseline) if baseline is not None else ""
        probe_body = self._body_text(response)
        rows = [reflection_oracle(base_body, probe_body, marker)
                for marker in markers]
        for row in rows:
            if row.verdict == "positive":
                return OracleResult(
                    "reflection", "positive", "medium", row.detail,
                    control="passed")
        inconclusive = [row.detail for row in rows
                        if row.verdict == "inconclusive"]
        if inconclusive:
            return OracleResult(
                "reflection", "inconclusive", "high",
                "; ".join(inconclusive))
        return OracleResult(
            "reflection", "negative", "high",
            "; ".join(row.detail for row in rows))

    def _reflection_context_oracle(self, response) -> OracleResult:
        """Where the marker landed: script/event handler, link, or text.

        The control uses a different nonce, so a body that already carried
        this exact marker cannot exist; a match is therefore a reflection of
        the probe.  The claim is capped at ``candidate``: this says the
        context is executable, not that a payload executed.
        """
        wanted = str(self.pack.oracle.get("context", "executable"))
        body = self._body_text(response)
        seen: list[str] = []
        for marker in self._marker_values():
            index = body.find(marker)
            if index < 0:
                continue
            context = _reflection_context(body, index)
            if context == wanted:
                return OracleResult(
                    "reflection_context", "positive", "medium",
                    f"the marker is reflected inside a {wanted} context",
                    control="passed")
            seen.append(context)
        if not seen:
            return OracleResult(
                "reflection_context", "negative", "high",
                "the marker is not reflected in the body")
        return OracleResult(
            "reflection_context", "negative", "high",
            "the marker is reflected as " + ", ".join(sorted(set(seen))))

    def _sse_oracle(self, response) -> OracleResult:
        """A stream that delivers a data event to an anonymous request.

        The probe carries no credentials by construction, so an event here is
        the claim: a per-user stream is readable without a session.  Whether
        a field is personal is still the operator's call, which is why the
        verdict is capped at ``candidate``.
        """
        status = int(getattr(response, "status", 0) or 0)
        if status != 200:
            return OracleResult(
                "sse", "inconclusive", "high",
                f"status {status} is not an event stream")
        events = [line for line in self._body_text(response).splitlines()
                  if line.startswith("data:")]
        if not events:
            return OracleResult(
                "sse", "negative", "high",
                "the response is 200 with no data line; nothing streamed")
        return OracleResult(
            "sse", "positive", "medium",
            f"the anonymous request received {len(events)} data event(s)",
            control="passed")

    def _policy_oracle(self, response) -> OracleResult:
        """A structural question a regex cannot answer.

        Every branch is a single observation of a published structure, so a
        positive is a medium ``candidate``; the runner never calls it proof.
        """
        check = str(self.pack.oracle.get("check"))
        body = self._body_text(response)
        source = str(self.pack.oracle.get("source", "html"))
        if check == "url_param_absent":
            param = str(self.pack.oracle.get("param"))
            hits = missing_parameter(
                body, param,
                marker=str(self.pack.oracle.get("url_marker", "")),
                source=source)
            if hits:
                return OracleResult(
                    "policy", "positive", "medium",
                    f"{len(hits)} published URL(s) omit {param!r} "
                    "(single observation)")
            return OracleResult(
                "policy", "negative", "high",
                "every matching published URL carries the parameter")
        if check == "foreign_origin":
            hits = foreign_origins(body, self.context.endpoint, source=source)
            if hits:
                return OracleResult(
                    "policy", "positive", "medium",
                    f"{len(hits)} resource(s) resolve to another origin: "
                    + ", ".join(hits))
            return OracleResult(
                "policy", "negative", "high",
                "every resolved resource stays on the serving origin")
        if check == "json_host_suffix":
            found, value = json_value(
                body, str(self.pack.oracle.get("value_path")))
            if not found:
                return OracleResult(
                    "policy", "inconclusive", "high",
                    "the declared JSON value is missing from the body")
            host = host_of(self.context.endpoint)
            if host_suffix_mismatch(value, host):
                return OracleResult(
                    "policy", "positive", "medium",
                    "the declared value is not a suffix of the serving host")
            return OracleResult(
                "policy", "negative", "high",
                "the declared value is the serving host or a parent domain")
        return OracleResult(
            "policy", "inconclusive", "high", f"unknown check {check!r}")

    @staticmethod
    def _json_path_value(body: str, path: str
                         ) -> tuple[bool, object, str]:
        """Resolve one dotted path in a JSON body, without a JSONPath lib."""
        try:
            value = json.loads(body)
        except (ValueError, TypeError):
            return False, None, "body is not JSON"
        for part in path.split("."):
            if not isinstance(value, Mapping) or part not in value:
                return False, None, f"JSON path {path!r} is missing"
            value = value[part]
        return True, value, ""

    def _content_predicate(self, body: str) -> tuple[bool, str]:
        """Evaluate the card's declared content policy against one body.

        The detail never quotes the matched text: a configuration-disclosure
        card can match a value that must not reach the evidence store.
        """
        notes: list[str] = []
        path = self.pack.oracle.get("json_path")
        if path:
            found, value, why = self._json_path_value(body, str(path))
            if not found:
                return False, why
            contains = self.pack.oracle.get("json_contains") or ()
            if contains:
                if not isinstance(value, list):
                    return False, f"JSON path {path!r} is not a list"
                wanted = {str(item).lower() for item in contains}
                hit = sorted({str(item).lower() for item in value} & wanted)
                if not hit:
                    return False, (
                        f"JSON path {path!r} contains none of "
                        f"{sorted(wanted)}")
                notes.append(f"{path} contains {hit}")
            elif not value:
                return False, f"JSON path {path!r} is empty"
            else:
                notes.append(f"{path} is non-empty")
        pattern = self.pack.oracle.get("pattern")
        if pattern:
            try:
                match = re.search(str(pattern), body)
            except re.error:
                return False, "oracle.pattern is not a valid regex"
            if match is None:
                return False, "the declared pattern is absent"
            notes.append("the declared pattern is present")
        not_pattern = self.pack.oracle.get("not_pattern")
        if not_pattern:
            try:
                forbidden = re.search(str(not_pattern), body)
            except re.error:
                return False, "oracle.not_pattern is not a valid regex"
            if forbidden is not None:
                return False, "the forbidden pattern is present"
        return True, "; ".join(notes)

    def _content_oracle(self, response, baseline) -> OracleResult:
        """A content policy is a candidate on one observation.

        Without a probe mutation there is no differential, so a hit is capped
        at a medium positive.  With a mutation the control must *not* already
        meet the same policy; otherwise the probe induced nothing.
        """
        ok, detail = self._content_predicate(self._body_text(response))
        if not ok:
            return OracleResult("content_match", "negative", "high", detail)
        if not (self.pack.probe.get("mutate") or {}):
            return OracleResult(
                "content_match", "positive", "medium",
                f"{detail} (single observation, no differential)")
        if baseline is None:
            return OracleResult(
                "content_match", "inconclusive", "high",
                "the control response is missing; there is no baseline")
        base_ok, _ = self._content_predicate(self._body_text(baseline))
        if base_ok:
            return OracleResult(
                "content_match", "inconclusive", "high",
                "the control already met the same policy; the probe induced "
                "no change")
        return OracleResult(
            "content_match", "positive", "medium",
            f"only the probe met the declared policy: {detail}",
            control="passed")

    def _state_value(self, response) -> str | None:
        """The declared state token's first capture (or the whole match)."""
        token = self.pack.oracle.get("token")
        if not token:
            return None
        match = re.search(str(token), self._body_text(response))
        if match is None:
            return None
        return match.group(1) if match.groups() else match.group(0)

    def _state_oracle(self, response, baseline) -> OracleResult:
        """Compare one server-side value before and after a read-only probe.

        The card declares which change is the finding (``changed`` or
        ``unchanged``).  A multi-use nonce can change between two requests by
        design, which is exactly why this oracle is lab-only and capped at a
        medium positive.
        """
        if baseline is None:
            return OracleResult(
                "state_delta", "inconclusive", "high",
                "no allow baseline for a state comparison")
        before = self._state_value(baseline)
        after = self._state_value(response)
        if before is None or after is None:
            return OracleResult(
                "state_delta", "inconclusive", "high",
                "the declared state token is missing from a response")
        expected = str(self.pack.oracle.get("change", "changed"))
        changed = before != after
        if changed == (expected == "changed"):
            return OracleResult(
                "state_delta", "positive", "medium",
                "the state token changed as declared"
                if changed else "the state token stayed stable as declared",
                control="passed")
        return OracleResult(
            "state_delta", "negative", "high",
            "the state token did not change as declared")

    @staticmethod
    def _elapsed(response) -> float | None:
        try:
            value = float(getattr(response, "elapsed_ms", None))
        except (TypeError, ValueError):
            return None
        return value if value > 0 else None

    def _time_delay_oracle(self, response, control_responses
                           ) -> OracleResult:
        """A median/MAD delay test with three samples per side."""
        index = next((position for position, control in
                      enumerate(self.context.controls)
                      if control.expected == "allow"), None)
        if index is None or index >= len(control_responses):
            return OracleResult(
                "time_delay", "inconclusive", "high",
                "no allow control for a timing baseline")
        control = self.context.controls[index]
        resolved = self.context.resolve_object(control.object_id)
        if resolved is None:
            return OracleResult(
                "time_delay", "inconclusive", "high",
                "the timing control object is unresolved")
        base = [self._elapsed(control_responses[index])]
        probe = [self._elapsed(response)]
        control_request = self._control_request(control, resolved)
        for _ in range(TIMING_SAMPLES - 1):
            base.append(self._elapsed(self._fetch(control_request)))
        probe_request = self._http_request(phase="probe")
        for _ in range(TIMING_SAMPLES - 1):
            probe.append(self._elapsed(self._fetch(probe_request)))
        if any(value is None for value in base + probe):
            return OracleResult(
                "time_delay", "inconclusive", "high",
                "a timing response has no elapsed time")
        row = time_delay_oracle(base, probe)
        if row.verdict == "positive":
            return OracleResult(
                "time_delay", row.verdict, row.confidence, row.detail,
                control="passed")
        return row

    def _oob_total(self) -> int | None:
        if self.context.oob_count is None:
            return None
        try:
            return int(self.context.oob_count())
        except Exception:
            return None

    def _oob_oracle(self) -> OracleResult:
        """The callback counter's *delta* is the signal, never the response."""
        if self.context.oob_count is None:
            return OracleResult(
                "oob", "inconclusive", "high",
                "no callback counter supplied")
        before = getattr(self, "_oob_before", None)
        after = self._oob_total()
        if before is None or after is None:
            return OracleResult(
                "oob", "inconclusive", "high",
                "the callback counter failed")
        callbacks = max(0, after - before)
        row = oob_oracle(callbacks, listener_configured=True)
        if row.verdict == "positive":
            return OracleResult(
                "oob", row.verdict, row.confidence, row.detail,
                control="passed")
        return row

    def _content_diff_result(self, controls: Sequence[dict],
                             control_rows: Sequence[OracleResult],
                             responses: Sequence[ResponseLike | None]
                             ) -> TechniqueResult:
        """Compare one probe (or declared path variants) with the baseline.

        The card says which difference is the finding: a body, a status or a
        token; a missing baseline is inconclusive, never a negative.
        """
        rows = list(control_rows)
        baseline = self._allow_baseline(responses)
        if baseline is None:
            rows.append(OracleResult(
                "content_diff", "inconclusive", "high",
                "no baseline response for the comparison"))
            return self._decision_result(decide(rows), controls=controls)
        change = str(self.pack.oracle.get("change"))
        variants = list(self.pack.probe.get("variants") or ())
        origin = self._origin(self.context.endpoint)
        scheme, separator, rest = self.context.endpoint.partition("://")
        if separator:
            path_only = "/" + rest.partition("/")[2] if "/" in rest else "/"
        else:
            path_only = self.context.endpoint.partition("?")[0] or "/"
        targets: list[tuple[str, ResponseLike | None]] = []
        if variants:
            for variant in variants:
                rendered = str(variant).replace("{path}", path_only)
                url = (rendered if rendered.startswith(
                    ("http://", "https://")) else origin + rendered)
                targets.append((str(variant), self._fetch(
                    self._http_request(phase="probe", endpoint=url))))
        else:
            targets.append(("probe", self._fetch(
                self._http_request(phase="probe"))))
        verdicts: list[tuple[str, bool | None, str]] = []
        for label, response in targets:
            if response is None:
                verdicts.append((label, None, "no response"))
                continue
            verdicts.append((label, *self._diff_one(
                baseline, response, change)))
        hit = next((row for row in verdicts if row[1] is True), None)
        if hit is not None:
            label, _ok, detail = hit
            rows.append(OracleResult(
                "content_diff", "positive", "medium",
                f"{label}: {detail}", control="passed"))
        elif all(ok is None for _label, ok, _detail in verdicts):
            rows.append(OracleResult(
                "content_diff", "inconclusive", "high",
                "; ".join(f"{label}: {detail}"
                          for label, _ok, detail in verdicts)))
        else:
            rows.append(OracleResult(
                "content_diff", "negative", "high",
                "; ".join(f"{label}: {detail}"
                          for label, _ok, detail in verdicts)))
        return self._decision_result(decide(rows), controls=controls)

    def _diff_one(self, baseline: ResponseLike, response: ResponseLike,
                  change: str) -> tuple[bool | None, str]:
        """Evaluate one declared difference; None means not decidable."""
        base_fp = fingerprint(baseline)
        fp = fingerprint(response)
        if change == "status_differs":
            return fp.status != base_fp.status, (
                f"status {base_fp.status}->{fp.status}")
        if change == "status_same":
            return fp.status == base_fp.status, (
                f"status {base_fp.status}->{fp.status}")
        comparison = compare(base_fp, fp)
        same = comparison.same_shape or comparison.similarity >= 0.8
        if change in ("same", "body_same"):
            return same, f"body {comparison.label} ({comparison.similarity:.2f})"
        if change in ("different", "body_differs"):
            return (not same), (
                f"body {comparison.label} ({comparison.similarity:.2f})")
        if change == "body_matches":
            pattern = str(self.pack.oracle.get("pattern") or "")
            try:
                found = re.search(pattern, self._body_text(response))
            except re.error:
                return None, "the declared pattern is invalid"
            return bool(found), "the declared body pattern is present" \
                if found else "the declared body pattern is absent"
        if change in ("token_same", "token_differs"):
            token = self.pack.oracle.get("token")
            if not token:
                return None, "no token regex declared"
            base = re.search(str(token), self._body_text(baseline))
            probe = re.search(str(token), self._body_text(response))
            if base is None or probe is None:
                return None, "the token is missing from one response"
            before = base.group(1) if base.groups() else base.group(0)
            after = probe.group(1) if probe.groups() else probe.group(0)
            same_token = before == after
            return (same_token if change == "token_same" else not same_token), (
                "token is the same" if same_token else "token differs")
        return None, f"unknown change {change!r}"

    # ------------------------------------------------------------------
    # multi-arm probes

    def _object_existence_result(self, controls: Sequence[dict],
                                 control_rows: Sequence[OracleResult],
                                 responses: Sequence[ResponseLike | None]
                                 ) -> TechniqueResult:
        """Known id vs two absent ids: an enumeration oracle, not a read."""
        rows = list(control_rows)
        if len(responses) < 3 or any(resp is None for resp in responses[:3]):
            rows.append(OracleResult(
                "object_existence", "inconclusive", "high",
                "the known/absent comparison needs three real responses"))
            return self._decision_result(decide(rows), controls=controls)
        known = fingerprint(responses[0]).status
        first = fingerprint(responses[1]).status
        second = fingerprint(responses[2]).status
        if first != second:
            rows.append(OracleResult(
                "object_existence", "inconclusive", "high",
                f"the two absent ids disagree ({first} vs {second}); the "
                "route is unstable"))
        elif known == first:
            rows.append(OracleResult(
                "object_existence", "negative", "high",
                f"the known and absent ids answer the same status ({known})"))
        else:
            rows.append(OracleResult(
                "object_existence", "positive", "medium",
                f"the known id answers {known} while absent ids answer {first}; "
                "the route discloses existence", control="passed"))
        return self._decision_result(decide(rows), controls=controls)

    @staticmethod
    def _origin(endpoint: str) -> str:
        scheme, separator, rest = str(endpoint).partition("://")
        if not separator:
            return ""
        return f"{scheme}://{rest.split('/', 1)[0]}"

    def _path_bypass_result(self, controls: Sequence[dict],
                            control_rows: Sequence[OracleResult],
                            responses: Sequence[ResponseLike | None]
                            ) -> TechniqueResult:
        """One denied baseline, then a fixed set of path normalisations."""
        index = next((position for position, control in
                      enumerate(self.context.controls)
                      if control.expected == "deny"), None)
        rows = list(control_rows)
        if (index is None or index >= len(responses)
                or responses[index] is None):
            rows.append(OracleResult(
                "path_bypass", "inconclusive", "high",
                "the denied baseline response is missing"))
            return self._decision_result(decide(rows), controls=controls)
        baseline = responses[index]
        base_fp = fingerprint(baseline)
        origin = self._origin(self.context.endpoint)
        scheme, separator, rest = self.context.endpoint.partition("://")
        if separator:
            path_only = "/" + rest.partition("/")[2] if "/" in rest else "/"
        else:
            path_only = self.context.endpoint.partition("?")[0] or "/"
        hits: list[tuple[str, int, str]] = []
        reachable: list[tuple[str, int]] = []
        for variant in self.pack.probe.get("variants") or ():
            rendered = str(variant).replace("{path}", path_only)
            url = (rendered if rendered.startswith(("http://", "https://"))
                   else origin + rendered)
            request = self._http_request(phase="probe", endpoint=url)
            response = self._fetch(request)
            if response is None:
                continue
            fp = fingerprint(response)
            if not (200 <= fp.status < 300) or fp.login_page \
                    or self._soft_404(response):
                continue
            reachable.append((str(variant), fp.status))
            comparison = compare(base_fp, fp)
            if comparison.same_shape or comparison.similarity >= 0.8:
                continue
            hits.append((str(variant), fp.status, comparison.label))
        if hits:
            variant, status, label = hits[0]
            rows.append(OracleResult(
                "path_bypass", "positive", "medium",
                f"the denied path became {status} through {variant} "
                f"({label}) and the body differs from the denial",
                control="passed"))
        elif reachable:
            rows.append(OracleResult(
                "path_bypass", "inconclusive", "high",
                f"{len(reachable)} variant(s) answered 2xx with the denial "
                "page's shape; a catch-all cannot prove a bypass"))
        else:
            rows.append(OracleResult(
                "path_bypass", "negative", "high",
                "no normalised variant reached a 2xx page"))
        return self._decision_result(decide(rows), controls=controls)

    def _run_http(self) -> TechniqueResult:
        controls, control_rows, failed, control_responses = self._run_controls()
        if failed:
            return self._decision_result(
                decide(control_rows), controls=controls)

        oracle_type = self.pack.oracle["type"]
        if oracle_type == "content_diff":
            return self._content_diff_result(
                controls, control_rows, control_responses)
        if oracle_type == "object_existence":
            return self._object_existence_result(
                controls, control_rows, control_responses)
        if oracle_type == "path_bypass":
            return self._path_bypass_result(
                controls, control_rows, control_responses)

        request = self._http_request(
            phase="probe", stream=oracle_type == "sse")
        response = self._fetch(request)
        rows: list[OracleResult] = list(control_rows)
        fp = fingerprint(response) if response is not None else None
        if response is None or fp is None:
            if oracle_type == "oob":
                # A timeout can still deliver the callback; the counter is
                # the signal, not the response body.
                rows.append(self._oob_oracle())
            else:
                rows.append(OracleResult(
                    "status_delta", "inconclusive", "high", "no response"))
        else:
            allow = self._allow_baseline(control_responses)
            invalid = self._invalid(fp, response)
            if oracle_type == "error_signature":
                # A parser/database error often arrives as 500: the error
                # family is the signal, so the generic server-error guard
                # would throw the observation away.  A 5xx without a new
                # family is inconclusive, never "safe".
                if allow is None:
                    rows.append(OracleResult(
                        "error_signature", "inconclusive", "high",
                        "no allow baseline for an error comparison"))
                else:
                    row = error_signature_oracle(fingerprint(allow), fp)
                    if (row.verdict == "negative" and fp.status >= 500
                            and not fp.error_signature):
                        # A 5xx with no engine phrase says nothing about the
                        # card.  A 5xx that repeats the baseline's family is a
                        # clean negative and stays one.
                        row = OracleResult(
                            "error_signature", "inconclusive", "high",
                            f"server error {fp.status} with no new error "
                            "family")
                    rows.append(row)
            elif oracle_type == "content_match":
                if (fp.status == 0 or fp.status >= 500
                        or 300 <= fp.status < 400):
                    rows.append(OracleResult(
                        "content_match", "inconclusive", "high",
                        f"status {fp.status} cannot carry a content policy"))
                elif (fp.status in (401, 403, 404)
                      or self._soft_404(response)):
                    rows.append(OracleResult(
                        "content_match", "negative", "high",
                        f"status {fp.status} is a refusal or a soft-404, not "
                        "the declared content"))
                else:
                    rows.append(self._content_oracle(response, allow))
            elif oracle_type == "policy":
                if fp.status == 0 or fp.status >= 500 or 300 <= fp.status < 400:
                    rows.append(OracleResult(
                        "policy", "inconclusive", "high",
                        f"status {fp.status} cannot carry the declared "
                        "structure"))
                elif self._denied(fp, response):
                    rows.append(OracleResult(
                        "policy", "negative", "high",
                        f"status {fp.status} is a refusal, not a published "
                        "flow"))
                else:
                    rows.append(self._policy_oracle(response))
            elif oracle_type == "sse":
                rows.append(self._sse_oracle(response))
            elif oracle_type == "reflection_context":
                if invalid:
                    rows.append(OracleResult(
                        "reflection_context", "inconclusive", "high",
                        invalid))
                else:
                    rows.append(self._reflection_context_oracle(response))
            elif oracle_type == "oob":
                rows.append(self._oob_oracle())
            elif oracle_type == "time_delay":
                if invalid:
                    rows.append(OracleResult(
                        "time_delay", "inconclusive", "high", invalid))
                else:
                    rows.append(self._time_delay_oracle(
                        response, control_responses))
            elif oracle_type == "header_delta":
                # A 3xx/4xx is evidence for a header policy: the Location or
                # the security header is exactly what the card compares.  Only
                # a transport failure or a 5xx leaves nothing to compare.
                if fp.status == 0 or fp.status >= 500:
                    rows.append(OracleResult(
                        "header_delta", "inconclusive", "high",
                        f"status {fp.status} cannot carry a header policy"))
                elif self.pack.oracle.get("headers"):
                    rows.append(self._header_list_oracle(response, allow))
                else:
                    rows.append(self._header_oracle(response, allow))
            elif invalid:
                rows.append(OracleResult(
                    "reflection" if oracle_type == "reflection"
                    else "state_delta" if oracle_type == "state_delta"
                    else "status_delta",
                    "inconclusive", "high", invalid))
            elif oracle_type == "reflection":
                rows.append(self._reflection_oracle(response, allow))
            elif oracle_type == "state_delta":
                rows.append(self._state_oracle(response, allow))
            elif oracle_type == "status_delta":
                rows.append(self._status_oracle(fp))
            elif self._denied(fp, response):
                rows.append(OracleResult(
                    "status_delta", "negative", "high",
                    f"probe denied {fp.status}"))
            else:
                # content_similarity: the gate already refused a card without
                # a mutation, so the allow control is a real baseline.
                if allow is None:
                    rows.append(OracleResult(
                        "content_similarity", "inconclusive", "high",
                        "no allow baseline for a shape comparison"))
                else:
                    comparison = compare(fingerprint(allow), fp)
                    if (comparison.same_shape
                            or comparison.similarity >= 0.8):
                        rows.append(OracleResult(
                            "content_similarity", "positive", "medium",
                            f"probe matches the allow baseline "
                            f"({comparison.similarity:.2f})",
                            control="passed"))
                    else:
                        rows.append(OracleResult(
                            "content_similarity", "negative", "high",
                            f"probe differs from the allow baseline "
                            f"({comparison.label})"))

        return self._decision_result(decide(rows), controls=controls)

    # ------------------------------------------------------------------
    # evidence helpers

    def _observe(self, request: TechniqueRequest,
                 response: ResponseLike | None) -> dict:
        if response is None:
            return {
                "phase": request.phase,
                "identity": request.identity,
                "object_id": request.object_id,
                "status": None,
                "length": 0,
                "title": "",
                "login_page": False,
                "redirect": None,
                "error": None,
                "soft_404": False,
            }
        fp = fingerprint(response)
        return {
            "phase": request.phase,
            "identity": request.identity,
            "object_id": request.object_id,
            "status": fp.status,
            "length": fp.length,
            "title": fp.title[:80],
            "login_page": fp.login_page,
            "redirect": fp.redirect[:120] if fp.redirect else None,
            "error": fp.error_signature,
            "soft_404": self._soft_404(response),
        }

    def _status_oracle(self, fp) -> OracleResult:  # noqa: ANN001
        """Apply the pack's declared status expectation, not just 2xx."""
        expected = set(self.pack.oracle.get("expect_status") or ()) \
            or _statuses(self.pack.oracle.get("expect", ""))
        blocked = set(self.pack.oracle.get("control_status") or ()) \
            or _statuses(self.pack.oracle.get("control", ""))
        policy = not (self.pack.probe.get("mutate") or {})
        if expected:
            if fp.status in expected:
                # A pack that mutates nothing cannot show a delta: one
                # observation is a candidate, never a controlled positive.
                return OracleResult(
                    "status_delta", "positive", "medium",
                    f"probe reached the expected status {fp.status}",
                    control=None if policy else "passed")
            if fp.status in blocked:
                return OracleResult(
                    "status_delta", "negative", "high",
                    f"probe reached the control status {fp.status}")
            return OracleResult(
                "status_delta", "negative", "high",
                f"probe status {fp.status} is outside {sorted(expected)}")
        if 200 <= fp.status < 300:
            return OracleResult(
                "status_delta", "positive", "medium",
                f"probe returned {fp.status} after a passing control",
                control="passed")
        return OracleResult(
            "status_delta", "negative", "high",
            f"probe returned {fp.status}")

    def _invalid(self, fp, response: ResponseLike) -> str | None:  # noqa: ANN001
        if fp.status == 0:
            return "no status (transport error)"
        if fp.status >= 500:
            return f"server error {fp.status}"
        if fp.login_page:
            return "login page; the session may be expired"
        if 300 <= fp.status < 400:
            return f"redirect {fp.redirect or '(no location)'}"
        if self._soft_404(response):
            return "a 200 soft-404 page is not content"
        return None

    def _denied(self, fp, response: ResponseLike) -> bool:  # noqa: ANN001
        return fp.status in (401, 403, 404) or self._soft_404(response)

    def _soft_404(self, response: ResponseLike) -> bool:
        if int(getattr(response, "status", 0) or 0) != 200:
            return False
        body = getattr(response, "body", b"") or b""
        if isinstance(body, bytes):
            text = body.decode("utf-8", "replace")
        else:
            text = str(body)
        if len(text) >= 4000:
            return False
        low = text[:4000].lower()
        return any(word in low for word in _SOFT_404_WORDS)

    def _dossier(self) -> dict:
        if self.pack.probe.get("type") == "matrix":
            return {
                "notice": DOSSIER_NOTICE,
                "pack_id": self.pack.id,
                "reason": f"safety class {self.pack.safety_class!r}",
                "method": "GET",
                "endpoint": self.context.endpoint,
                "identities": list(self.pack.probe.get("identities") or []),
                "objects": list(self.pack.probe.get("objects") or []),
                "controls": [
                    control.label or control.identity
                    for control in self.context.controls
                ],
            }
        identity = self.context.owner_identity or "default"
        request = self._http_request(identity=identity, phase="dossier")
        session_headers = {name.lower()
                           for name in self.context.headers_for(identity)}
        headers = {
            name: ("<redacted>" if name.lower() in session_headers else value)
            for name, value in _redact_headers(request.headers).items()
        }
        return {
            "notice": DOSSIER_NOTICE,
            "pack_id": self.pack.id,
            "reason": f"safety class {self.pack.safety_class!r}",
            "method": request.method,
            "endpoint": request.endpoint,
            "headers": headers,
            "body": _redact_body(request.body),
        }

    # ------------------------------------------------------------------
    # result helpers

    def _result(self, verdict: Verdict, reason: str, *,
                controls: Sequence[dict] = (),
                decision: dict | None = None,
                level: int = 0,
                dossier: dict | None = None) -> TechniqueResult:
        return TechniqueResult(
            pack_id=self.pack.id,
            target=self.context.target,
            service_id=self.context.service_id or self.context.target,
            verdict=verdict,
            reason=reason,
            oracle_type=self.pack.oracle["type"],
            safety_class=self.pack.safety_class,
            tier=self.pack.tier,
            evidence_id=self.evidence_id,
            last_run=self.last_run,
            evidence_level=level,
            requests=tuple(self._requests),
            controls=tuple(controls),
            decision=decision,
            dossier=dossier,
        )

    def _decision_result(self, decision, *,  # noqa: ANN001
                         controls: Sequence[dict]) -> TechniqueResult:
        return self._result(
            decision.verdict,
            decision.reason,
            controls=controls,
            decision=decision.to_dict(),
            level=decision.level,
        )


__all__ = [
    "CALLBACK_PLACEHOLDER",
    "ControlSpec",
    "DOSSIER_NOTICE",
    "Fetch",
    "MARKER_PLACEHOLDER",
    "PARAM_PLACEHOLDER",
    "SUPPORTED_ORACLES",
    "TIMING_SAMPLES",
    "TargetContext",
    "TechniqueRequest",
    "TechniqueResult",
    "TechniqueRunner",
]
