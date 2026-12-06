"""Technique-card classifier: one deterministic output kind per card (Track C3).

The four outputs are the plan's contract:

* ``executable``   -- a promoted, non-critical card with a payload and a
  negative control; the runner may send it.
* ``suggestion``   -- a usable probe + oracle that is missing named facts
  (tier promotion, an on-disk fixture).  The missing facts are returned, not
  hidden.
* ``control_gap``  -- the expected policy cannot be decided by this path:
  an ``oob``/``time_delay`` oracle needs a listener or a timing baseline, or a
  ``header_delta`` card names no header.  It is a gap to review.
* ``reference``    -- dossier-only (``state_change`` or ``severity: critical``)
  or otherwise unactionable.  It is knowledge, not a request.

The decision is a fixed rule over the validated card -- no model call, no
operator preference, same answer on every host.  Nothing here executes or
promotes anything; it only labels what a card *is* today.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Iterable

from app.config import ROOT
from app.techniques.loader import PACKS_DIR, load_packs
from app.techniques.schema import TechniquePack

EXECUTABLE = "executable"
SUGGESTION = "suggestion"
CONTROL_GAP = "control_gap"
REFERENCE = "reference"

OUTPUT_KINDS = (EXECUTABLE, SUGGESTION, CONTROL_GAP, REFERENCE)


@dataclass(frozen=True)
class Verdict:
    """What one card is, today, and why."""

    pack_id: str
    output_kind: str
    reason: str
    missing: tuple[str, ...] = ()
    #: The capability module that already implements this class, when one
    #: exists.  A name match is an identity claim, not proof on a target: the
    #: capability collector is opt-in (``UDJAT_CAPABILITIES``).
    capability: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.pack_id,
            "output_kind": self.output_kind,
            "reason": self.reason,
            "missing": list(self.missing),
            "capability": self.capability,
        }


@dataclass(frozen=True)
class Report:
    """Every card's verdict plus the loader's per-file errors."""

    verdicts: tuple[Verdict, ...]
    errors: tuple[tuple[str, str], ...] = ()

    def counts(self) -> dict[str, int]:
        counts = {kind: 0 for kind in OUTPUT_KINDS}
        for verdict in self.verdicts:
            counts[verdict.output_kind] = counts.get(verdict.output_kind, 0) + 1
        return counts

    def by_id(self) -> dict[str, Verdict]:
        return {verdict.pack_id: verdict for verdict in self.verdicts}

    def to_dict(self) -> dict[str, object]:
        return {
            "counts": self.counts(),
            "verdicts": [verdict.to_dict() for verdict in self.verdicts],
            "errors": [{"file": path, "error": message}
                       for path, message in self.errors],
        }


# A timing baseline is a different capability, not a promotion.  OOB is
# runner-supported once the caller supplies a listener URL and counter; a
# promoted OOB card is executable, and the runner still skips without one.
_MEASUREMENT_ORACLES = frozenset({"time_delay"})


def _missing(pack: TechniquePack) -> tuple[str, ...]:
    missing: list[str] = []
    if pack.tier not in ("tested", "trusted"):
        missing.append("tier draft: promote to tested/trusted")
    if not pack.lab_fixture:
        missing.append("lab_fixture: no fixture on disk proves the oracle")
    if pack.requires_second_confirmation:
        missing.append("separate second confirmation before auth traffic")
    return tuple(missing)


def _runner_oracles() -> frozenset[str]:
    """The oracle types the runner actually implements (lazy import).

    Imported inside the function because ``app.technique_runner`` imports
    ``app.techniques``: a module-level import here would close the cycle.
    """
    from app.technique_runner import SUPPORTED_ORACLES

    return SUPPORTED_ORACLES


def _capability(pack: TechniquePack) -> str:
    """The capability module covering this card (declared name wins).

    Imported lazily: ``app.capabilities`` is a separate layer and this module
    must stay importable on its own.
    """
    from app.techniques.coverage import capability_for

    return capability_for(pack.id, declared=pack.capability) or ""


def classify(pack: TechniquePack) -> Verdict:
    """Classify one card and name the capability module that covers it.

    The decision is :func:`_decide`; this wrapper only adds the measured
    capability name, so a card that already exists as a bounded probe is never
    presented as if nothing implements the technique.
    """
    verdict = _decide(pack)
    module = _capability(pack)
    return replace(verdict, capability=module) if module else verdict


def _decide(pack: TechniquePack) -> Verdict:
    """Classify one validated card.  Rule order is the contract.

    1. ``state_change`` / ``severity: critical`` -> reference (dossier).
    2. ``oob`` / ``time_delay`` oracle -> control gap: a callback listener or
       a timing baseline is a different capability, not a promotion.
    3. promoted (tested/trusted with an on-disk fixture) -> executable.
    4. everything else -> suggestion, naming the missing facts.

    ``parse_pack`` already guarantees a complete probe and a non-empty oracle
    control, so this function never has to guess about a half-valid card.
    """
    if pack.critical:
        return Verdict(
            pack.id, REFERENCE,
            "dossier: state_change or severity critical never runs")
    if pack.manual:
        return Verdict(
            pack.id, REFERENCE,
            pack.manual_reason or "manual/dossier card: no reusable request shape")
    if pack.safety_class == "auth_attempt":
        # The runner returns requires_approval for this class on every host,
        # lab included.  Calling it a suggestion would promise a run that
        # cannot happen; it is a dossier with a prepared request.
        return Verdict(
            pack.id, REFERENCE,
            "safety class auth_attempt: the runner always asks the operator "
            "for approval, so this is a dossier, not an executable check")
    oracle_type = str(pack.oracle.get("type", ""))
    if oracle_type not in _runner_oracles():
        return Verdict(
            pack.id, CONTROL_GAP,
            f"oracle {oracle_type!r} has no runner implementation",
            _missing(pack))
    gap = pack.oracle.get("gap")
    if gap:
        # The card names the capability it needs; that is a review item, not a
        # hidden failure, and it is never silently promoted.
        return Verdict(pack.id, CONTROL_GAP, str(gap), _missing(pack))
    if oracle_type == "header_delta" and not (
            pack.oracle.get("header") or pack.oracle.get("headers")):
        return Verdict(
            pack.id, CONTROL_GAP,
            "the header policy is prose only: declare oracle.header, "
            "oracle.header_expected or oracle.headers before it can run",
            _missing(pack))
    if oracle_type in _MEASUREMENT_ORACLES:
        return Verdict(
            pack.id, CONTROL_GAP,
            f"oracle {oracle_type!r} needs an out-of-band or timing measurement; "
            "the bounded read path compares policy only", _missing(pack))
    if pack.runnable:
        return Verdict(
            pack.id, EXECUTABLE,
            "promoted card with a fixture and a negative control")
    return Verdict(
        pack.id, SUGGESTION,
        "usable probe and oracle; named facts are missing before it can run",
        _missing(pack))


def classify_packs(packs: Iterable[TechniquePack],
                   errors: Iterable[tuple[Path, str]] = ()) -> Report:
    verdicts = tuple(classify(pack) for pack in packs)
    return Report(verdicts, tuple((str(path), message) for path, message in errors))


def classify_directory(directory: Path | str | None = None,
                       *, root: Path | str | None = ROOT) -> Report:
    """Load every pack in a directory and classify it (invalid files kept)."""
    result = load_packs(Path(directory or PACKS_DIR), root=root)
    return classify_packs(result.packs, result.errors)


def render_text(report: Report) -> str:
    counts = report.counts()
    lines = ["technique cards: " + ", ".join(
        f"{kind}={counts.get(kind, 0)}" for kind in OUTPUT_KINDS)]
    for verdict in report.verdicts:
        suffix = f" | missing: {'; '.join(verdict.missing)}" if verdict.missing else ""
        covered = (f" | capability: {verdict.capability}"
                   if verdict.capability else "")
        lines.append(f"{verdict.output_kind:<12} {verdict.pack_id:<40} "
                     f"{verdict.reason}{suffix}{covered}")
    for path, message in report.errors:
        lines.append(f"{'invalid':<12} {path:<40} {message}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Classify technique cards into executable / suggestion / "
                    "control_gap / reference (deterministic, no model call).")
    parser.add_argument("--directory", default=str(PACKS_DIR))
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    parser.add_argument("--coverage", action="store_true",
                        help="summarise cards already covered by a capability "
                             "module and list the rest")
    args = parser.parse_args(argv)
    if args.coverage:
        from app.techniques.coverage import summary

        packs = load_packs(Path(args.directory), root=ROOT).packs
        data = summary(packs)
        if args.json:
            print(json.dumps(data, indent=2, ensure_ascii=False))
        else:
            print(f"cards={data['cards']} covered={data['covered']} "
                  f"without_capability={data['uncovered']}")
            for card_id in data["without_capability"]:
                print(f"  {card_id}")
        return 0
    report = classify_directory(args.directory)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(render_text(report))
    return 0 if not report.errors else 1


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    raise SystemExit(main())
