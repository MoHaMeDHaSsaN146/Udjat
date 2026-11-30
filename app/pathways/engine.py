"""Automatic chain discovery over produces/consumes ports (PD-11).

The engine is deliberately small and deterministic:

1. index every segment's ``produces``;
2. walk links where a producer token is in a consumer's ``consumes`` (required)
   or ``optional_consumes`` (the consumer runs without it);
3. bound the walk by depth and request cost, never by heuristics;
4. mark a chain executable only when every segment is read-only, needs no
   approval, and is a real tree (an external node has no tree runner yet);
5. execute read-only chains through an injected runner, stopping on the first
   negative and passing only typed facts (emit/ports), never payloads.

State-changing and auth-attempt segments are still *discovered* and reported,
but they are never executed: the dossier is the deliverable, per PD-10.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

from .model import (CONSUMES, MAX_CHAIN_DEPTH, MAX_CHAIN_REQUESTS, PRODUCES,
                    PathTree, TreeError)

SEVERITY = {"read_only": 0, "auth_attempt": 1, "state_change": 2}


@dataclass(frozen=True)
class ExternalNode:
    """An orchestration detector (PD-10 type 2) exposed as a chain segment."""

    name: str
    produces: tuple[str, ...] = ()
    consumes: tuple[str, ...] = ()
    optional_consumes: tuple[str, ...] = ()
    safety_class: str = "read_only"
    requires_approval: bool = False
    reason: str = ""

    def __post_init__(self) -> None:
        if self.safety_class not in SEVERITY:
            raise TreeError(f"bad safety class {self.safety_class!r}")
        for token in self.produces:
            if token not in PRODUCES:
                raise TreeError(f"unknown produces token {token!r}")
        for token in self.consumes + self.optional_consumes:
            if token not in CONSUMES:
                raise TreeError(f"unknown consumes token {token!r}")


@dataclass(frozen=True)
class Chain:
    segments: tuple[object, ...]
    links: tuple[str, ...]           # token used at each hop
    required: tuple[bool, ...]       # was each hop a required consume?
    requests: int
    safety_class: str
    requires_approval: bool
    blockers: tuple[str, ...] = ()

    @property
    def executable(self) -> bool:
        return (self.safety_class == "read_only"
                and not self.requires_approval
                and not self.blockers)

    @property
    def ids(self) -> tuple[str, ...]:
        return tuple(getattr(s, "id", getattr(s, "name", "?"))
                     for s in self.segments)


@dataclass
class ChainRun:
    verdict: str                      # confirmed | candidate | negative | blocked
    trail: list[tuple] = field(default_factory=list)
    facts: dict = field(default_factory=dict)
    stopped_at: str = ""
    reason: str = ""


def _seg_name(seg) -> str:
    return getattr(seg, "id", getattr(seg, "name", "?"))


def _seg_safety(seg) -> str:
    if isinstance(seg, PathTree):
        return seg.safety_class
    return getattr(seg, "safety_class", "read_only")


def _seg_approval(seg) -> bool:
    return bool(getattr(seg, "requires_approval", False))


def _seg_cost(seg) -> int:
    if isinstance(seg, PathTree):
        return seg.cost_requests
    return 1


def _seg_produces(seg) -> tuple[str, ...]:
    return tuple(getattr(seg, "produces", ()))


def _seg_consumes(seg) -> tuple[str, ...]:
    return tuple(getattr(seg, "consumes", ())) + \
        tuple(getattr(seg, "optional_consumes", ()))


def _build(segments: Sequence[object], links: Sequence[str],
           required: Sequence[bool]) -> Chain:
    safety = "read_only"
    for seg in segments:
        if SEVERITY[_seg_safety(seg)] > SEVERITY[safety]:
            safety = _seg_safety(seg)
    requests = sum(_seg_cost(seg) for seg in segments)
    blockers: list[str] = []
    for seg in segments:
        if not isinstance(seg, PathTree):
            blockers.append(f"external-node:{_seg_name(seg)}")
        elif not seg.executable:
            blockers.append(f"not-read-only:{seg.id}")
    if requests > MAX_CHAIN_REQUESTS:
        blockers.append(f"request-budget:{requests}>{MAX_CHAIN_REQUESTS}")
    if len(segments) > MAX_CHAIN_DEPTH:
        blockers.append(f"depth:{len(segments)}>{MAX_CHAIN_DEPTH}")
    return Chain(
        segments=tuple(segments),
        links=tuple(links),
        required=tuple(required),
        requests=requests,
        safety_class=safety,
        requires_approval=any(_seg_approval(seg) for seg in segments),
        blockers=tuple(blockers),
    )


def discover(trees: Iterable[PathTree],
             externals: Iterable[ExternalNode] = (),
             max_depth: int = MAX_CHAIN_DEPTH,
             max_requests: int = MAX_CHAIN_REQUESTS) -> list[Chain]:
    """Return every chain of 2..max_depth segments, shortest first.

    Only producing segments start a chain; a consumer that produces nothing
    cannot be a link.  A segment is used at most once per chain, so a chain is
    a path in the capability graph, not a cycle.
    """
    segments = list(trees) + list(externals)
    found: list[Chain] = []

    def extend(chain: list[object], links: list[str], required: list[bool],
               used: set[int]) -> None:
        last = chain[-1]
        produced = _seg_produces(last)
        if not produced:
            return
        for index, candidate in enumerate(segments):
            if index in used:
                continue
            for token in produced:
                needed = token in tuple(getattr(candidate, "consumes", ()))
                optional = token in tuple(
                    getattr(candidate, "optional_consumes", ()))
                if not (needed or optional):
                    continue
                if sum(_seg_cost(seg) for seg in chain + [candidate]) > max_requests:
                    continue
                new_chain = chain + [candidate]
                new_links = links + [token]
                new_required = required + [needed]
                built = _build(new_chain, new_links, new_required)
                found.append(built)
                if len(new_chain) < max_depth and _seg_produces(candidate):
                    extend(new_chain, new_links, new_required,
                           used | {index})
                break

    for index, segment in enumerate(segments):
        if _seg_produces(segment):
            extend([segment], [], [], {index})
    # stable order: shortest, then fewer optional hops, then ids
    found.sort(key=lambda c: (len(c.segments),
                              sum(1 for r in c.required if not r),
                              c.ids))
    return found


def plan(chain: Chain) -> list[tuple[str, int]]:
    return [(_seg_name(seg), _seg_cost(seg)) for seg in chain.segments]


Runner = Callable[[PathTree, dict], object]


def execute(chain: Chain, runner: Runner) -> ChainRun:
    """Run a read-only chain, stopping at the first negative segment.

    ``runner(tree, facts)`` must return an object with ``verdict`` and
    ``emitted`` (a dict).  The engine refuses anything it did not mark
    executable; a state-changing or external segment is a dossier, never a
    live run.
    """
    if not chain.executable:
        return ChainRun("blocked", reason=", ".join(chain.blockers) or
                        "chain is not executable")
    facts: dict = {}
    trail: list[tuple] = []
    weakest = "confirmed"
    for index, seg in enumerate(chain.segments):
        token = chain.links[index - 1] if index else "entry"
        result = runner(seg, facts)
        verdict = str(getattr(result, "verdict", "") or "")
        trail.append((_seg_name(seg), token, verdict))
        if verdict in ("negative", "blocked", "error"):
            return ChainRun(verdict, trail, facts, _seg_name(seg),
                            reason="segment did not pass")
        if verdict == "candidate" and weakest == "confirmed":
            weakest = "candidate"
        emitted = getattr(result, "emitted", None)
        if emitted is None:
            emitted = getattr(result, "facts", None) or {}
        if isinstance(emitted, dict):
            facts.update(emitted)
    return ChainRun(weakest, trail, facts)
