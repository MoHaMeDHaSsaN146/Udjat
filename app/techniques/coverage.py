"""Which technique card already has a capability module? (measured, not claimed)

``techniques/*.yaml`` and ``app/capabilities/*.py`` are two layers of the same
knowledge:

* the card is the *record* — preconditions, probe, oracle, references, tier;
* the capability module is the *execution* — a bounded probe that the
  capability collector can run against a project when the operator opts in
  (``UDJAT_CAPABILITIES``).

A card is not "missing" just because its tier is ``draft``: the class may
already be implemented as a capability module under a matching name.  This
module answers that question with a fixed rule over names, so the answer is
the same on every host and a new module registers itself.

THE RULE
--------
Both names are split into tokens on ``-``/``_`` after dropping the words that
carry no technique meaning (``probe``, ``oracle``, ``detection``, ``surface``,
``check``, ``test``).  A module implements a card when **every** module token
appears in the card's tokens and the module has at least one token.  So
``cookie_prefix_probe`` covers ``cookie-prefix-rules`` and the reverse never
holds, and a module about a different technique cannot match by sharing one
word (``command_injection_probe`` does not cover ``cassandra-cql-injection``,
because ``command`` is not one of its tokens).

A name match is a claim about *identity*, not about reach: the collector is
off unless the operator enables it and supplies a profile, so the result says
which module exists — never that the class has been verified on a target.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Iterable

from app.capabilities import available as capability_names

_NOISE = frozenset({"probe", "oracle", "detection", "surface", "check", "test"})


def tokens(name: str) -> frozenset[str]:
    """Technique-bearing tokens of a card id or a module name."""
    parts = str(name or "").replace("-", "_").split("_")
    return frozenset(part for part in parts if part and part not in _NOISE)


@lru_cache(maxsize=1)
def modules() -> tuple[str, ...]:
    return tuple(capability_names())


def capability_for(pack_id: str,
                   names: Iterable[str] | None = None,
                   declared: str | None = None) -> str | None:
    """The capability module covering ``pack_id``.

    A card may name its module explicitly (``capability:`` in the YAML).  That
    wins over name-token guessing and, when the named module is missing, the
    card is reported uncovered instead of silently matching some other module
    that happens to share a word.
    """
    candidates = tuple(names) if names is not None else modules()
    if declared:
        return declared if declared in candidates else None
    card = tokens(pack_id)
    if not card:
        return None
    for name in sorted(candidates):
        module = tokens(name)
        if module and module <= card:
            return name
    return None


def coverage(packs: Iterable, names: Iterable[str] | None = None
             ) -> dict[str, str]:
    """``pack_id -> module`` for every card a capability module covers."""
    out: dict[str, str] = {}
    for pack in packs:
        module = capability_for(pack.id, names,
                                getattr(pack, "capability", None))
        if module:
            out[pack.id] = module
    return out


def summary(packs: Iterable, names: Iterable[str] | None = None) -> dict:
    """Covered/uncovered card ids, deterministic and without side effects."""
    packs = tuple(packs)
    covered = coverage(packs, names)
    uncovered = [pack.id for pack in packs if pack.id not in covered]
    return {
        "cards": len(packs),
        "covered": len(covered),
        "uncovered": len(uncovered),
        "by_card": dict(sorted(covered.items())),
        "without_capability": uncovered,
    }


__all__ = ["capability_for", "coverage", "modules", "summary", "tokens"]
