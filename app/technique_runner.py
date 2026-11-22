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
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Literal, Mapping, Protocol, Sequence

from app.coverage import CoverageCell
from app.differential import compare, fingerprint
from app.oracles import OracleResult, decide, negative_control
from app.techniques import TechniquePack

Verdict = Literal[
    "confirmed", "candidate", "negative", "inconclusive",
    "requires_approval", "skipped",
]

SUPPORTED_ORACLES = frozenset({
    "status_delta", "content_similarity", "negative_control",
})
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
    expected: Literal["allow", "deny"]
    label: str = ""
    mutate: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.identity:
            raise ValueError("control identity is required")
        if not self.object_id:
            raise ValueError("control object_id is required")
        if self.expected not in ("allow", "deny"):
            raise ValueError("control expected must be allow or deny")
        if not isinstance(self.mutate, Mapping):
            raise ValueError("control mutate must be a mapping")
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
                 fetch: Fetch, *, max_requests: int = MAX_REQUESTS) -> None:
        if bad := (not isinstance(max_requests, int) or max_requests < 0):
            raise ValueError("max_requests must be a non-negative integer")
        self.pack = pack
        self.context = context
        self.fetch = fetch
        self.max_requests = max_requests
        self._sent = 0
        self._requests: list[dict] = []
        self.evidence_id = f"{context.run_id}:{pack.id}"
        self.last_run = _iso(context.now())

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
            if method not in ("GET", "HEAD"):
                return self._result(
                    "skipped",
                    f"read_only probe method {method!r} is not GET/HEAD")
        elif probe_type != "matrix":
            return self._result(
                "skipped", f"unsupported probe type {probe_type!r}")

        oracle_type = pack.oracle.get("type")
        if oracle_type not in SUPPORTED_ORACLES:
            return self._result(
                "skipped",
                f"oracle {oracle_type!r} is not implemented by this runner")

        if not context.controls:
            return self._result(
                "inconclusive",
                "no executable negative control supplied; refusing to run "
                "without a control")

        unresolved_controls = [
            control.object_id for control in context.controls
            if context.resolve_object(control.object_id) is None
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
                          if context.resolve_object(obj) is None]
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
            response = self.fetch(request)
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
            mutate=control.mutate)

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
        if expected == "allow":
            return (200 <= fp.status < 300 and not fp.login_page
                    and (method.upper() == "HEAD" or fp.length > 0)
                    and not self._soft_404(response))
        return fp.status in (401, 403, 404) or self._soft_404(response)

    # ------------------------------------------------------------------
    # matrix probe

    def _matrix_request(self, identity: str, object_id: str, *,
                        phase: str) -> TechniqueRequest:
        return TechniqueRequest(
            pack_id=self.pack.id,
            identity=identity,
            method="GET",
            endpoint=self.context.endpoint,
            object_id=object_id,
            object_type=self.pack.endpoint_archetype,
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
                      mutate: Mapping[str, str] | None = None
                      ) -> TechniqueRequest:
        probe = self.pack.probe
        headers: dict[str, str] = {}
        query: dict[str, str] = {}
        body_fields: dict[str, str] = {}
        raw_mutate = ((probe.get("mutate") or {})
                      if mutate is None else mutate)
        for key, value in raw_mutate.items():
            if key.startswith("header."):
                headers[key[7:]] = str(value)
            elif key.startswith("query."):
                query[key[6:]] = str(value)
            elif key.startswith("body."):
                body_fields[key[5:]] = str(value)
        endpoint = self.context.endpoint
        if query:
            endpoint += ("&" if "?" in endpoint else "?") + _encode_query(query)
        body = None
        if body_fields:
            body = json.dumps(body_fields, sort_keys=True)
            headers.setdefault("Content-Type", "application/json")
        return TechniqueRequest(
            pack_id=self.pack.id,
            identity=identity,
            method=str(probe.get("method", "GET")).upper(),
            endpoint=endpoint,
            object_type=self.pack.endpoint_archetype,
            headers=headers,
            body=body,
            phase=phase,
        )

    def _run_http(self) -> TechniqueResult:
        controls, control_rows, failed, control_responses = self._run_controls()
        if failed:
            return self._decision_result(
                decide(control_rows), controls=controls)

        request = self._http_request(phase="probe")
        response = self._fetch(request)
        rows: list[OracleResult] = list(control_rows)
        fp = fingerprint(response) if response is not None else None
        if response is None or fp is None:
            rows.append(OracleResult(
                "status_delta", "inconclusive", "high", "no response"))
        else:
            invalid = self._invalid(fp, response)
            if invalid:
                rows.append(OracleResult(
                    "status_delta", "inconclusive", "high", invalid))
            elif self.pack.oracle["type"] == "status_delta":
                rows.append(self._status_oracle(fp))
            elif self._denied(fp, response):
                rows.append(OracleResult(
                    "status_delta", "negative", "high",
                    f"probe denied {fp.status}"))
            elif self.pack.oracle["type"] == "content_similarity":
                allow = next(
                    (resp for control, resp in zip(
                        self.context.controls, control_responses)
                     if control.expected == "allow" and resp is not None),
                    None)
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
            else:
                rows.append(OracleResult(
                    "status_delta", "positive", "medium",
                    f"probe returned {fp.status} after a passing control",
                    control="passed"))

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
        expected = _statuses(self.pack.oracle.get("expect", ""))
        blocked = _statuses(self.pack.oracle.get("control", ""))
        if expected:
            if fp.status in expected:
                return OracleResult(
                    "status_delta", "positive", "medium",
                    f"probe reached the expected status {fp.status}",
                    control="passed")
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
        request = self._http_request(
            identity=self.context.owner_identity or "default",
            phase="dossier")
        return {
            "notice": DOSSIER_NOTICE,
            "pack_id": self.pack.id,
            "reason": f"safety class {self.pack.safety_class!r}",
            "method": request.method,
            "endpoint": request.endpoint,
            "headers": _redact_headers(request.headers),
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
    "ControlSpec",
    "DOSSIER_NOTICE",
    "Fetch",
    "SUPPORTED_ORACLES",
    "TargetContext",
    "TechniqueRequest",
    "TechniqueResult",
    "TechniqueRunner",
]
