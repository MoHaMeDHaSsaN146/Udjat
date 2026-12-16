"""Execute a MatrixPlan through an injected, read-only fetcher.

WHY THIS MODULE EXISTS
----------------------
`app.identity` answers *who should be allowed to read what*.  It sends
nothing.  This module answers the next question: **what actually happened?**

It is deliberately not a transport.  The caller supplies ``fetch(cell)`` —
usually a thin adapter over ``scope.urlopen`` with the right session — and the
runner guarantees four things:

1. **GET/HEAD only.**  A POST/PUT/PATCH/DELETE cell is ``blocked`` with a
   reason; it never reaches the fetcher.  State-changing authorization tests
   belong to the existing checks path, not here.
2. **One fetch per cell, no retry.**  A matrix is a measurement, not a fuzz
   loop; a flaky response is ``blocked``, not silently retried.
3. **A hard request cap.**  The runner never exceeds ``max_requests``
   (default: one per cell).  An optional baseline fetch is counted too.
4. **A page-shape gate.**  A 200 login page is ``invalid``, never ``pass``.
   The Track A ``login_page`` label is what makes that honest; a soft-404 is
   a denial, not content.

The optional ``baseline_fetch`` lets the caller fetch the owner's response
once per row and use ``differential.compare`` for a stronger decision: a
deny cell whose body matches the owner's shape is a high-confidence finding,
not just "a 200".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Literal, Protocol

from app.differential import compare, fingerprint
from app.identity import MatrixCell, MatrixPlan

Verdict = Literal["pass", "fail", "invalid", "blocked"]


class ResponseLike(Protocol):
    """The subset of a response this module needs (duck-typed)."""

    status: int
    headers: object
    body: bytes | str
    url: str
    elapsed_ms: float | None


Fetch = Callable[[MatrixCell], ResponseLike | None]

_READ_METHODS = ("GET", "HEAD")


@dataclass(frozen=True)
class CellResult:
    """One observed cell.  ``evidence`` is a small, JSON-safe shape."""

    cell_id: str
    identity: str
    endpoint: str
    method: str
    object_type: str | None
    object_id: str | None
    expected: str
    observed_status: int | None
    verdict: Verdict
    confidence: float
    reason: str
    evidence: dict

    def to_dict(self) -> dict:
        return {
            "cell_id": self.cell_id,
            "identity": self.identity,
            "endpoint": self.endpoint,
            "method": self.method,
            "object_type": self.object_type,
            "object_id": self.object_id,
            "expected": self.expected,
            "observed_status": self.observed_status,
            "verdict": self.verdict,
            "confidence": round(self.confidence, 3),
            "reason": self.reason,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class MatrixReport:
    results: tuple[CellResult, ...]

    def _with(self, verdict: Verdict) -> tuple[CellResult, ...]:
        return tuple(row for row in self.results if row.verdict == verdict)

    @property
    def findings(self) -> tuple[CellResult, ...]:
        return self._with("fail")

    @property
    def invalid(self) -> tuple[CellResult, ...]:
        return self._with("invalid")

    @property
    def blocked(self) -> tuple[CellResult, ...]:
        return self._with("blocked")

    @property
    def passed(self) -> tuple[CellResult, ...]:
        return self._with("pass")

    def summary(self) -> dict:
        return {
            "total": len(self.results),
            "pass": len(self.passed),
            "fail": len(self.findings),
            "invalid": len(self.invalid),
            "blocked": len(self.blocked),
        }

    def to_dict(self) -> dict:
        return {
            "summary": self.summary(),
            "results": [row.to_dict() for row in self.results],
        }


_SOFT_404_WORDS = (
    "not found", "does not exist", "no longer available", "404",
    "غير موجود", "no encontrado",
)


def _text(response: ResponseLike) -> str:
    body = getattr(response, "body", b"") or b""
    if isinstance(body, bytes):
        return body.decode("utf-8", "replace")
    return str(body)


def _soft_404(response: ResponseLike) -> bool:
    """A 200 page that says "not found" is a denial, not content.

    Track A's fingerprint does not carry a soft-404 flag (it is a shape
    comparator, not a page classifier), so the runner makes the call on the
    body it already has.  It is deliberately narrow: status 200, a short body,
    and an explicit not-found phrase.
    """

    if int(getattr(response, "status", 0) or 0) != 200:
        return False
    text = _text(response)
    if len(text) >= 4000:
        return False
    low = text[:4000].lower()
    return any(word in low for word in _SOFT_404_WORDS)


def _evidence(fp, soft_404: bool = False) -> dict:  # noqa: ANN001
    return {
        "status": fp.status,
        "length": fp.length,
        "title": fp.title[:80],
        "login_page": fp.login_page,
        "soft_404": soft_404,
        "redirect": fp.redirect[:120] if fp.redirect else None,
        "error": fp.error_signature,
    }


def _result(cell: MatrixCell, *, observed: int | None, verdict: Verdict,
            confidence: float, reason: str, evidence: dict) -> CellResult:
    return CellResult(
        cell_id=cell.cell_id, identity=cell.identity, endpoint=cell.endpoint,
        method=cell.method, object_type=cell.object_type,
        object_id=cell.object_id, expected=cell.expected,
        observed_status=observed, verdict=verdict,
        confidence=confidence, reason=reason, evidence=evidence)


def _blocked(cell: MatrixCell, reason: str) -> CellResult:
    return _result(cell, observed=None, verdict="blocked", confidence=0.0,
                   reason=reason, evidence={})


def _invalid(cell: MatrixCell, fp, reason: str, *,
             soft_404: bool = False) -> CellResult:  # noqa: ANN001
    return _result(cell, observed=fp.status, verdict="invalid",
                   confidence=0.0, reason=reason,
                   evidence=_evidence(fp, soft_404))


def _baseline_verdict(cell: MatrixCell, fp, baseline) -> CellResult | None:
    """Use the owner's response shape to strengthen or reject a 2xx cell."""

    if baseline is None:
        return None
    base_fp = fingerprint(baseline)
    if not (200 <= base_fp.status < 300):
        return None
    comparison = compare(base_fp, fp)
    same = comparison.same_shape
    if cell.expected == "deny" and same:
        return _result(
            cell, observed=fp.status, verdict="fail",
            confidence=min(0.95, 0.85 + comparison.similarity * 0.1),
            reason="expected deny, but the body matches the owner baseline",
            evidence=_evidence(fp))
    if cell.expected == "allow" and not same:
        return _invalid(
            cell, fp,
            f"allowed, but the body does not match the owner baseline "
            f"({comparison.label})")
    return None


def evaluate_cell(cell: MatrixCell, response: ResponseLike | None, *,
                  baseline: ResponseLike | None = None) -> CellResult:
    """Turn one expected/observed pair into a verdict.

    The order matters: a login page or a server error invalidates the
    experiment before an allow/deny decision is attempted.  That is the same
    control-first discipline as ``app.oracles.decide``.
    """

    if response is None:
        return _blocked(cell, "no response")
    fp = fingerprint(response)
    status = fp.status
    soft = _soft_404(response)

    if status == 0:
        return _blocked(cell, "no status (transport error)")
    if cell.expected == "unknown":
        return _invalid(cell, fp, "no expectation declared", soft_404=soft)
    if status >= 500:
        return _invalid(cell, fp, f"server error {status}", soft_404=soft)
    if fp.login_page:
        return _invalid(cell, fp, "login page; the session may be expired",
                        soft_404=soft)
    if 300 <= status < 400:
        return _invalid(cell, fp,
                        f"redirect {fp.redirect or '(no location)'}",
                        soft_404=soft)

    stronger = _baseline_verdict(cell, fp, baseline)
    if stronger is not None:
        return stronger

    if cell.expected == "deny":
        if status in (401, 403):
            return _result(cell, observed=status, verdict="pass",
                           confidence=0.9, reason="denied",
                           evidence=_evidence(fp, soft))
        if status == 404:
            return _result(cell, observed=status, verdict="pass",
                           confidence=0.85, reason="not found",
                           evidence=_evidence(fp, soft))
        if soft:
            return _result(cell, observed=status, verdict="pass",
                           confidence=0.8, reason="soft 404 (denied)",
                           evidence=_evidence(fp, soft))
        if 200 <= status < 300:
            if status == 204:
                return _invalid(cell, fp, "empty 204; no content to judge",
                                soft_404=soft)
            return _result(cell, observed=status, verdict="fail",
                           confidence=0.9,
                           reason="expected deny, got content",
                           evidence=_evidence(fp, soft))
        return _invalid(cell, fp,
                        f"unexpected status {status} for a deny cell",
                        soft_404=soft)

    if cell.expected == "allow":
        if status in (401, 403):
            return _result(cell, observed=status, verdict="fail",
                           confidence=0.9,
                           reason="expected allow, denied",
                           evidence=_evidence(fp, soft))
        if status == 404:
            return _result(cell, observed=status, verdict="fail",
                           confidence=0.85,
                           reason="expected allow, not found",
                           evidence=_evidence(fp, soft))
        if soft:
            return _result(cell, observed=status, verdict="fail",
                           confidence=0.8,
                           reason="expected allow, soft 404",
                           evidence=_evidence(fp, soft))
        if 200 <= status < 300:
            if status == 204:
                return _result(cell, observed=status, verdict="pass",
                               confidence=0.6, reason="allowed (empty)",
                               evidence=_evidence(fp, soft))
            return _result(cell, observed=status, verdict="pass",
                           confidence=0.85, reason="allowed",
                           evidence=_evidence(fp, soft))
        return _invalid(cell, fp,
                        f"unexpected status {status} for an allow cell",
                        soft_404=soft)

    return _invalid(cell, fp, f"unknown expectation {cell.expected!r}",
                    soft_404=soft)


class MatrixRunner:
    """Run a plan through ``fetch``; never exceed ``max_requests``."""

    def __init__(self, plan: MatrixPlan, fetch: Fetch, *,
                 baseline_fetch: Fetch | None = None,
                 max_requests: int | None = None) -> None:
        self.plan = plan
        self.fetch = fetch
        self.baseline_fetch = baseline_fetch
        self.max_requests = (len(plan.cells) if max_requests is None
                             else int(max_requests))
        if self.max_requests < 0:
            raise ValueError("max_requests must be >= 0")
        self._baseline_cache: dict[tuple, ResponseLike | None] = {}

    def _baseline(self, cell: MatrixCell, sent: int) -> tuple[object, int]:
        key = (cell.method, cell.endpoint, cell.object_type, cell.object_id)
        if key not in self._baseline_cache:
            if sent >= self.max_requests:
                return None, sent
            try:
                self._baseline_cache[key] = self.baseline_fetch(cell)  # type: ignore[misc]
            except Exception:
                self._baseline_cache[key] = None
            sent += 1
        return self._baseline_cache[key], sent

    def run(self) -> MatrixReport:
        results: list[CellResult] = []
        sent = 0
        for cell in self.plan.cells:
            if cell.method not in _READ_METHODS:
                results.append(_blocked(
                    cell, "state-changing method; the matrix runner is "
                          "GET/HEAD only"))
                continue
            if sent >= self.max_requests:
                results.append(_blocked(cell, "request budget exhausted"))
                continue
            # Count the attempt before the call: a fetch that raises may
            # still have sent a request, and the cap must cover it.
            sent += 1
            try:
                response = self.fetch(cell)
            except Exception as exc:  # a fetcher must never crash the run
                results.append(_blocked(
                    cell, f"fetch failed: {type(exc).__name__}"))
                continue

            baseline = None
            if self.baseline_fetch is not None and response is not None:
                baseline, sent = self._baseline(cell, sent)
            results.append(evaluate_cell(cell, response, baseline=baseline))
        return MatrixReport(tuple(results))


__all__ = [
    "CellResult",
    "Fetch",
    "MatrixReport",
    "MatrixRunner",
    "Verdict",
    "evaluate_cell",
]
