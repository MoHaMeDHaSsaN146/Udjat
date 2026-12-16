"""Small, deterministic oracles and the rule that turns them into a verdict.

An oracle is one falsifiable observation.  It never sends a request, never
reads a project database, and never guesses: it receives the evidence a probe
already collected and returns ``positive``, ``negative`` or ``inconclusive``
with a confidence and, when one exists, the state of its negative control.

The decision rule is the important part:

* a control that fired invalidates the whole experiment — ``inconclusive``,
  never ``confirmed``;
* ``confirmed`` needs a high-confidence positive with a passing control, or
  two independent medium positives;
* one positive without a control is a ``candidate``;
* one inconclusive result blocks a clean ``negative``.

That ordering is what stops "the page changed" from becoming "the target is
vulnerable".  The module is read-only by construction; it has no transport.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import statistics
from typing import Iterable, Mapping, Sequence

from app.differential import Fingerprint, compare

VERDICTS = ("positive", "negative", "inconclusive")
CONFIDENCES = ("low", "medium", "high")
DECISIONS = ("confirmed", "candidate", "negative", "inconclusive")
CONTROL_STATES = ("passed", "failed")
MAX_SAMPLES = 1000


class EvidenceLevel(IntEnum):
    """How much a verdict is allowed to claim.

    E0 status/length only; E1 one signal; E2 repeatable differential with a
    control; E3 canary execution / OOB / state delta; E4 E3 plus a stored
    reproduction.
    """

    E0 = 0
    E1 = 1
    E2 = 2
    E3 = 3
    E4 = 4


@dataclass(frozen=True)
class OracleResult:
    name: str
    verdict: str
    confidence: str
    detail: str = ""
    control: str | None = None

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"invalid oracle verdict: {self.verdict!r}")
        if self.confidence not in CONFIDENCES:
            raise ValueError(f"invalid confidence: {self.confidence!r}")
        if self.control is not None and self.control not in CONTROL_STATES:
            raise ValueError(f"invalid control state: {self.control!r}")

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "verdict": self.verdict,
            "confidence": self.confidence,
            "detail": self.detail,
            "control": self.control,
        }


@dataclass(frozen=True)
class Decision:
    verdict: str
    level: int
    reason: str
    oracles: tuple[OracleResult, ...] = ()

    def __post_init__(self) -> None:
        if self.verdict not in DECISIONS:
            raise ValueError(f"invalid decision: {self.verdict!r}")
        if not 0 <= int(self.level) <= 4:
            raise ValueError("evidence level must be 0..4")

    @property
    def evidence_level(self) -> EvidenceLevel:
        return EvidenceLevel(self.level)

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "level": self.level,
            "reason": self.reason,
            "oracles": [row.to_dict() for row in self.oracles],
        }


def decide(results: Iterable[OracleResult]) -> Decision:
    """Apply the control-first decision rule to one experiment's oracles."""
    rows = tuple(results)
    if not rows:
        return Decision("inconclusive", 0, "no oracle ran", rows)
    if len(rows) > MAX_SAMPLES:
        return Decision(
            "inconclusive", 0,
            f"too many oracle results ({len(rows)}); cap is {MAX_SAMPLES}",
            rows)
    if any(row.control == "failed" for row in rows):
        return Decision(
            "inconclusive", 0,
            "a negative control fired; the experiment is invalid", rows)

    positives = [row for row in rows if row.verdict == "positive"]
    if not positives:
        if any(row.verdict == "inconclusive" for row in rows):
            return Decision(
                "inconclusive", 0,
                "no positive oracle and at least one inconclusive result", rows)
        return Decision("negative", 0, "every oracle was negative", rows)

    confirmed = [
        row for row in positives
        if row.confidence == "high" and row.control == "passed"
    ]
    if confirmed:
        return Decision(
            "confirmed", 3,
            f"high-confidence oracle with a passing control: {confirmed[0].name}",
            rows)

    medium = [row for row in positives if row.confidence == "medium"]
    if len({row.name for row in medium}) >= 2:
        return Decision(
            "confirmed", 2,
            "two independent medium oracles agree", rows)

    return Decision(
        "candidate", 1,
        "one positive oracle; confirmation needs a control or a second oracle",
        rows)


def _inconclusive(name: str, detail: str,
                  confidence: str = "high") -> OracleResult:
    return OracleResult(name, "inconclusive", confidence, detail)


def reflection(baseline_body: str, probe_body: str, marker: str, *,
               confidence: str = "medium",
               name: str = "reflection") -> OracleResult:
    """A unique marker that appears only in the probe response."""
    if not marker or len(marker) > 200:
        return _inconclusive(name, "marker is empty or too long")
    if marker in (baseline_body or ""):
        return _inconclusive(
            name, "marker is already present in the baseline; it cannot "
                  "distinguish the probe")
    if marker in (probe_body or ""):
        return OracleResult(
            name, "positive", confidence,
            "marker appears only in the probe response")
    return OracleResult(
        name, "negative", "high", "marker is absent from both responses")


def error_signature(baseline: Fingerprint, probe: Fingerprint, *,
                    name: str = "error_signature") -> OracleResult:
    """A parser/database/stack error family that the baseline did not have."""
    if probe.error_signature and probe.error_signature != baseline.error_signature:
        return OracleResult(
            name, "positive", "medium",
            f"new error family: {probe.error_signature}")
    if probe.error_signature:
        return OracleResult(
            name, "negative", "high",
            "the same error family is present in the baseline")
    return OracleResult(name, "negative", "high", "no error signature")


def status_delta(baseline_status: int, probe_status: int,
                 expected: Sequence[int] | int, *,
                 name: str = "status_delta") -> OracleResult:
    """A status transition into an expected set, with a baseline guard."""
    wanted = {int(expected)} if isinstance(expected, int) else {
        int(item) for item in expected}
    if not wanted:
        raise ValueError("expected status set is empty")
    base = int(baseline_status)
    probe = int(probe_status)
    if base in wanted:
        return _inconclusive(
            name, f"baseline already has an expected status ({base})")
    if probe in wanted:
        return OracleResult(
            name, "positive", "high", f"status moved {base}->{probe}")
    return OracleResult(
        name, "negative", "high", f"status {base}->{probe} is outside the "
                                  f"expected set {sorted(wanted)}")


def _header_map(headers: Mapping[str, str] | None) -> dict[str, str]:
    if not headers:
        return {}
    return {str(key).lower(): str(value) for key, value in headers.items()}


def header_delta(baseline_headers: Mapping[str, str],
                 probe_headers: Mapping[str, str], name: str, *,
                 expected: str | None = None,
                 oracle_name: str = "header_delta") -> OracleResult:
    """A header that appears, disappears, changes, or reaches a value."""
    base = _header_map(baseline_headers).get(name.lower(), "")
    probe = _header_map(probe_headers).get(name.lower(), "")
    if expected is not None:
        if base == expected:
            return _inconclusive(
                oracle_name, f"baseline already has {name}={expected!r}")
        if probe == expected:
            return OracleResult(
                oracle_name, "positive", "medium",
                f"{name} became {expected!r} only on the probe")
        return OracleResult(
            oracle_name, "negative", "high",
            f"{name} did not reach the expected value")
    if probe and not base:
        return OracleResult(
            oracle_name, "positive", "medium", f"{name} appears only on the probe")
    if base and probe and base != probe:
        return OracleResult(
            oracle_name, "positive", "medium", f"{name} changed between requests")
    return OracleResult(
        oracle_name, "negative", "high", f"no meaningful change in {name}")


def length_delta(pairs: Sequence[tuple[int, int]], *,
                 min_ratio: float = 0.15,
                 name: str = "length_delta") -> OracleResult:
    """A stable relative length change across several baseline/probe pairs."""
    rows = [(int(base), int(probe)) for base, probe in pairs
            if int(base) >= 0 and int(probe) >= 0]
    if len(rows) > MAX_SAMPLES:
        return _inconclusive(
            name, f"too many pairs; cap is {MAX_SAMPLES}")
    if len(rows) < 2:
        return _inconclusive(
            name, "at least two baseline/probe pairs are required")
    ratios = [(probe - base) / max(base, 1) for base, probe in rows]
    median = statistics.median(ratios)
    same_direction = all(value > 0 for value in ratios) or all(
        value < 0 for value in ratios)
    if same_direction and abs(median) >= min_ratio:
        return OracleResult(
            name, "positive", "medium",
            f"stable length change {median:+.0%} across {len(rows)} pairs")
    if not same_direction:
        return OracleResult(
            name, "negative", "high",
            "length change direction is not stable between pairs")
    return OracleResult(
        name, "negative", "high",
        f"length change {median:+.0%} is below the {min_ratio:.0%} threshold")


def content_similarity(baseline: Fingerprint, probe: Fingerprint, *,
                       threshold: float = 0.8,
                       name: str = "content_similarity") -> OracleResult:
    """The probe carries the baseline's shape (not merely a 200 status)."""
    comparison = compare(baseline, probe)
    if comparison.same_shape and comparison.similarity >= threshold:
        return OracleResult(
            name, "positive", "medium",
            f"probe matches the baseline shape ({comparison.similarity:.2f})")
    if comparison.label in ("different_shape", "unrelated", "denied",
                            "auth_redirect"):
        return OracleResult(
            name, "negative", "high",
            f"probe does not match the baseline shape ({comparison.label})")
    return _inconclusive(
        name, f"shape result is ambiguous ({comparison.label})")


def time_delay(baseline_ms: Sequence[float], probe_ms: Sequence[float], *,
               min_delta_ms: float = 300.0, k: float = 3.0,
               name: str = "time_delay") -> OracleResult:
    """Robust median/MAD delay test; one sample is never enough."""
    base = [float(value) for value in baseline_ms]
    probe = [float(value) for value in probe_ms]
    if len(base) > MAX_SAMPLES or len(probe) > MAX_SAMPLES:
        return _inconclusive(
            name, f"too many samples; cap is {MAX_SAMPLES} per side")
    if len(base) < 3 or len(probe) < 3:
        return _inconclusive(name, "at least three samples per side are required")
    base_median = statistics.median(base)
    probe_median = statistics.median(probe)
    mad = statistics.median(abs(value - base_median) for value in base)
    delta = probe_median - base_median
    threshold = max(float(min_delta_ms), float(k) * max(mad, 1.0))
    if delta >= threshold:
        return OracleResult(
            name, "positive", "medium",
            f"median +{delta:.0f} ms over baseline (MAD {mad:.0f} ms)")
    return OracleResult(
        name, "negative", "high",
        f"median delta {delta:+.0f} ms is below the {threshold:.0f} ms threshold")


def oob(callbacks: int, *, listener_configured: bool = False,
        name: str = "oob_interaction") -> OracleResult:
    """An out-of-band callback, or an honest inconclusive without a listener.

    Zero callbacks is evidence of absence only when a listener was configured
    and reachable; the caller must assert that.  The default is fail-closed,
    because a blind SSRF with a dead listener looks exactly like a clean
    target.
    """
    count = int(callbacks)
    if count > 0:
        return OracleResult(
            name, "positive", "high", f"{count} callback(s) observed")
    if not listener_configured:
        return _inconclusive(name, "no callback listener configured")
    return OracleResult(name, "negative", "high", "no callback observed")


def negative_control(fired: bool, *,
                     name: str = "negative_control") -> OracleResult:
    """Record whether the control request also triggered the signal.

    ``fire=True`` is not a finding: it invalidates the experiment.  ``decide``
    turns any ``failed`` control into ``inconclusive`` before it looks at a
    positive oracle.
    """
    if fired:
        return OracleResult(
            name, "inconclusive", "high",
            "the control request also triggered the signal", control="failed")
    return OracleResult(
        name, "negative", "high",
        "the control request did not trigger the signal", control="passed")


def level_for(decision: Decision) -> EvidenceLevel:
    """The evidence level a decision is allowed to claim."""
    return EvidenceLevel(decision.level)
