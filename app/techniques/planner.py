"""Planner v1: which cards apply to which discovered route, and why.

The planner is the join between Target Model facts and validated cards.  It
matches on the endpoint's shape (archetype) and decides each precondition
honestly: false or unknown means the card is *not* applicable.  It never sends
a request and never promotes a card; a hypothesis says what would run, what is
missing, and which of the four outputs the classifier assigned.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.techniques import classify, loader, target_model


@dataclass(frozen=True)
class Hypothesis:
    pack_id: str
    title: str
    category: str
    severity: str
    endpoint: str
    path: str
    archetype: str
    output_kind: str
    reason: str
    missing: tuple[str, ...] = ()
    unmet: tuple[str, ...] = ()

    @property
    def runnable_now(self) -> bool:
        return self.output_kind == classify.EXECUTABLE and not self.unmet

    def to_dict(self) -> dict:
        return {"pack_id": self.pack_id, "title": self.title,
                "category": self.category, "severity": self.severity,
                "endpoint": self.endpoint, "path": self.path,
                "archetype": self.archetype,
                "output_kind": self.output_kind, "reason": self.reason,
                "missing": list(self.missing), "unmet": list(self.unmet),
                "runnable_now": self.runnable_now}


@dataclass(frozen=True)
class Plan:
    project: str
    endpoints: int
    hypotheses: tuple[Hypothesis, ...]

    def counts(self) -> dict[str, int]:
        counts = {kind: 0 for kind in classify.OUTPUT_KINDS}
        for row in self.hypotheses:
            counts[row.output_kind] = counts.get(row.output_kind, 0) + 1
        return counts


def plan(project, *, packs=None, scan_id: int | None = None,
         limit: int = 300) -> Plan:
    result = loader.load_packs() if packs is None else None
    pack_list = list(packs) if packs is not None else list(result.packs)
    verdicts = {v.pack_id: v for v in classify.classify_packs(pack_list).verdicts}
    seen: set[tuple[str, str]] = set()
    rows: list[Hypothesis] = []
    for endpoint in target_model.for_project(project, scan_id):
        want = target_model.canonical(endpoint.archetype)
        for pack in pack_list:
            verdict = verdicts[pack.id]
            if verdict.output_kind == classify.REFERENCE:
                continue
            if target_model.canonical(pack.endpoint_archetype) != want:
                continue
            key = (pack.id, endpoint.url)
            if key in seen:
                continue
            facts = target_model.facts(endpoint, pack.preconditions)
            unmet = tuple(name for name, ok in facts.items() if not ok)
            if len(unmet) == len(pack.preconditions):
                # Nothing the card requires is observable on this route.
                continue
            seen.add(key)
            rows.append(Hypothesis(
                pack_id=pack.id, title=pack.title, category=pack.category,
                severity=pack.severity, endpoint=endpoint.url,
                path=endpoint.path, archetype=endpoint.archetype,
                output_kind=verdict.output_kind, reason=verdict.reason,
                missing=verdict.missing, unmet=unmet))
            if len(rows) >= limit:
                return Plan(project=project.name,
                            endpoints=len({r.endpoint for r in rows}),
                            hypotheses=tuple(rows))
    return Plan(project=project.name,
                endpoints=len({r.endpoint for r in rows}),
                hypotheses=tuple(rows))


__all__ = ["Hypothesis", "Plan", "plan"]
