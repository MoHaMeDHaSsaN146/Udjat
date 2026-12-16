"""Per-service x technique coverage ledger (Track C, 2026-11-22).

WHY THIS EXISTS
---------------
A scan that reports only what it found cannot answer the operator's real
question: *what did we not test, and why?*  This module makes the gap matrix
explicit.  Every declared service is paired with every declared technique and
given a status; a pair is never silently absent.  The default is
``not_implemented`` with a reason, not an optimistic assumption.

THE STATUS LADDER
-----------------
The statuses come from the project's coverage language:

  * ``automated_finding`` — a deterministic check produced a finding;
  * ``bounded_probe``     — a bounded detection probe ran (no finding claim);
  * ``session_assisted``  — the operator's session was used for a read-only
                            observation;
  * ``suggestion_only``   — a playbook was suggested, not executed;
  * ``manual``            — a human test is required;
  * ``blocked_scope`` / ``blocked_gate`` / ``blocked_missing_tool`` /
    ``blocked_unreachable`` — a specific, named blocker;
  * ``not_implemented``   — no technique exists yet.

A suggestion is **not** automated coverage.  A manual note is **not** a
result.  Only the three evidence-backed statuses make a cell count as covered.

WHAT THIS MODULE DOES NOT PROVE
-------------------------------
It is a bookkeeping model, not an oracle.  It does not run network requests,
does not decide whether a finding is real, and does not replace the
differential/oracle layer.  It records the operator's or the scan's claim,
the evidence reference behind it, and the reason for every gap.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Iterable, Literal

CoverageStatus = Literal[
    "automated_finding",
    "bounded_probe",
    "session_assisted",
    "suggestion_only",
    "manual",
    "blocked_scope",
    "blocked_gate",
    "blocked_missing_tool",
    "blocked_unreachable",
    "not_implemented",
]

STATUSES: tuple[CoverageStatus, ...] = (
    "automated_finding",
    "bounded_probe",
    "session_assisted",
    "suggestion_only",
    "manual",
    "blocked_scope",
    "blocked_gate",
    "blocked_missing_tool",
    "blocked_unreachable",
    "not_implemented",
)

EVIDENCE_STATUSES = frozenset({
    "automated_finding", "bounded_probe", "session_assisted",
})
BLOCKED_STATUSES = frozenset({
    "blocked_scope", "blocked_gate", "blocked_missing_tool",
    "blocked_unreachable",
})

# A cell may only move up this ladder unless the caller explicitly replaces
# it.  A retracted finding is a real event, so ``replace=True`` exists; a
# silent downgrade is not.
_RANK = {
    "not_implemented": 0,
    "blocked_scope": 1,
    "blocked_gate": 1,
    "blocked_missing_tool": 1,
    "blocked_unreachable": 1,
    "suggestion_only": 1,
    "manual": 1,
    "bounded_probe": 2,
    "session_assisted": 2,
    "automated_finding": 3,
}

MAX_CELLS = 100_000

_GAP_ORDER = {
    "not_implemented": 0,
    "blocked_scope": 1,
    "blocked_gate": 1,
    "blocked_missing_tool": 1,
    "blocked_unreachable": 1,
    "suggestion_only": 2,
    "manual": 3,
}

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:/-]{0,127}$")
_DATE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})?)?$")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.")
_B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


class CoverageError(ValueError):
    """A coverage cell or matrix is missing required evidence or context."""


def _looks_secret(value: str) -> bool:
    if _JWT_RE.search(value):
        return True
    if _B64_RE.search(value):
        return True
    return "BEGIN " in value and "PRIVATE KEY" in value


def _check_text(value: str | None, field: str, limit: int) -> None:
    if value is None:
        return
    if not isinstance(value, str):
        raise CoverageError(f"{field} must be a string")
    if len(value) > limit:
        raise CoverageError(f"{field} is longer than {limit} characters")
    if _looks_secret(value):
        raise CoverageError(
            f"{field} looks like secret material; store a reference, not a "
            "value")


def _check_id(value: str, field: str) -> None:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise CoverageError(
            f"{field} must be lowercase and match {_ID_RE.pattern}")


@dataclass(frozen=True)
class CoverageCell:
    """One service x technique observation, with its evidence or its gap."""

    service_id: str
    technique_id: str
    status: CoverageStatus
    reason: str = ""
    evidence_id: str | None = None
    last_run: str | None = None
    tool_version: str | None = None

    def __post_init__(self) -> None:
        _check_id(self.service_id, "service_id")
        _check_id(self.technique_id, "technique_id")
        if self.status not in STATUSES:
            raise CoverageError(
                f"unknown coverage status: {self.status!r}")
        _check_text(self.reason, "reason", 500)
        _check_text(self.evidence_id, "evidence_id", 200)
        _check_text(self.tool_version, "tool_version", 100)
        if self.last_run is not None:
            if (not isinstance(self.last_run, str)
                    or not _DATE_RE.match(self.last_run)):
                raise CoverageError(
                    "last_run must be YYYY-MM-DD or an ISO-8601 datetime")
        if self.status in EVIDENCE_STATUSES:
            if not self.evidence_id:
                raise CoverageError(
                    f"{self.status} requires an evidence_id")
            if not self.last_run:
                raise CoverageError(
                    f"{self.status} requires last_run")
        elif not self.reason.strip():
            raise CoverageError(
                f"{self.status} requires a reason; a gap must be named")

    @property
    def evidence_backed(self) -> bool:
        """True only for the three statuses that count as covered."""
        return self.status in EVIDENCE_STATUSES

    def to_dict(self) -> dict[str, object]:
        return {
            "service_id": self.service_id,
            "technique_id": self.technique_id,
            "status": self.status,
            "reason": self.reason,
            "evidence_id": self.evidence_id,
            "last_run": self.last_run,
            "tool_version": self.tool_version,
            "evidence_backed": self.evidence_backed,
        }


@dataclass(frozen=True)
class CoverageMatrix:
    """A complete service x technique ledger.

    Construct it with the declared services and techniques; every pair is
    created immediately as ``not_implemented``.  Recording a cell for an
    undeclared pair raises ``CoverageError``, so a typo cannot invent a
    service or silently drop a row.
    """

    services: tuple[str, ...]
    techniques: tuple[str, ...]
    _cells: dict[tuple[str, str], CoverageCell]

    def __init__(self, services: Iterable[str],
                 techniques: Iterable[str]) -> None:
        service_ids = _unique_ids(services, "service_id")
        technique_ids = _unique_ids(techniques, "technique_id")
        if not service_ids:
            raise CoverageError("a coverage matrix needs at least one service")
        if not technique_ids:
            raise CoverageError(
                "a coverage matrix needs at least one technique")
        if len(service_ids) * len(technique_ids) > MAX_CELLS:
            raise CoverageError(
                f"coverage matrix exceeds the cell cap ({MAX_CELLS}); "
                "split by service")
        cells: dict[tuple[str, str], CoverageCell] = {}
        for service_id in service_ids:
            for technique_id in technique_ids:
                cells[(service_id, technique_id)] = CoverageCell(
                    service_id, technique_id, "not_implemented",
                    reason="no result recorded for this pair")
        object.__setattr__(self, "services", service_ids)
        object.__setattr__(self, "techniques", technique_ids)
        object.__setattr__(self, "_cells", cells)

    def _key(self, service_id: str, technique_id: str
             ) -> tuple[str, str]:
        _check_id(service_id, "service_id")
        _check_id(technique_id, "technique_id")
        key = (service_id, technique_id)
        if key not in self._cells:
            raise CoverageError(
                f"undeclared coverage pair: {service_id} x {technique_id}")
        return key

    def cell(self, service_id: str, technique_id: str) -> CoverageCell:
        return self._cells[self._key(service_id, technique_id)]

    def record(self, cell: CoverageCell, *, replace: bool = False) -> None:
        key = self._key(cell.service_id, cell.technique_id)
        old = self._cells[key]
        if not replace and _RANK[cell.status] < _RANK[old.status]:
            raise CoverageError(
                f"refusing to downgrade {cell.service_id} x "
                f"{cell.technique_id} from {old.status} to {cell.status}; "
                "pass replace=True if the earlier result was retracted")
        self._cells[key] = cell

    def record_many(self, cells: Iterable[CoverageCell], *,
                    replace: bool = False) -> None:
        for cell in cells:
            self.record(cell, replace=replace)

    @property
    def cells(self) -> tuple[CoverageCell, ...]:
        return tuple(self._cells[key] for key in sorted(self._cells))

    def summary(self) -> dict[str, object]:
        by_status = {status: 0 for status in STATUSES}
        for cell in self._cells.values():
            by_status[cell.status] += 1
        total = len(self._cells)
        backed = sum(1 for cell in self._cells.values()
                     if cell.evidence_backed)
        return {
            "total": total,
            "by_status": by_status,
            "evidence_backed": backed,
            "gaps": total - backed,
            "completion": round(backed / total, 3),
        }

    def gaps(self) -> tuple[CoverageCell, ...]:
        rows = (cell for cell in self._cells.values()
                if not cell.evidence_backed)
        return tuple(sorted(
            rows,
            key=lambda cell: (
                _GAP_ORDER[cell.status], cell.service_id,
                cell.technique_id)))

    def to_dict(self) -> dict[str, object]:
        return {
            "services": list(self.services),
            "techniques": list(self.techniques),
            "cells": [cell.to_dict() for cell in self.cells],
            "summary": self.summary(),
        }

    def to_json(self, **kwargs: object) -> str:
        kwargs.setdefault("sort_keys", True)
        kwargs.setdefault("indent", 2)
        return json.dumps(self.to_dict(), **kwargs)

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "CoverageMatrix":
        if not isinstance(data, dict):
            raise CoverageError("coverage data must be an object")
        services = data.get("services")
        techniques = data.get("techniques")
        cells = data.get("cells")
        if not isinstance(services, list) or not isinstance(techniques, list):
            raise CoverageError("services and techniques must be lists")
        if not isinstance(cells, list):
            raise CoverageError("cells must be a list")
        matrix = cls(services, techniques)
        fields = ("service_id", "technique_id", "status", "reason",
                  "evidence_id", "last_run", "tool_version")
        matrix.record_many(
            [CoverageCell(**{key: cell[key] for key in fields})
             for cell in cells], replace=True)
        return matrix


def _unique_ids(values: Iterable[str], field: str) -> tuple[str, ...]:
    out: list[str] = []
    for value in values:
        _check_id(value, field)
        out.append(value)
    return tuple(sorted(set(out)))


def build_matrix(services: Iterable[str], techniques: Iterable[str],
                 cells: Iterable[CoverageCell] = ()) -> CoverageMatrix:
    """Build a full matrix and apply the supplied observations."""
    matrix = CoverageMatrix(services, techniques)
    matrix.record_many(cells, replace=True)
    return matrix
