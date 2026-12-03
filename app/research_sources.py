"""Research-source catalog: what was read, what became code, what stayed a dossier.

The operator's source list is data, not a scraper.  This module loads
``app/data/research_sources.yaml`` and exposes a deterministic coverage summary
so a later agent can see the gap without rereading 24 sites.  It performs no
network request and never turns a source into an execution permission.

Status vocabulary (enforced by ``tests/test_research_sources.py``):
``implemented``, ``dossier``, ``reference_only``.
Access vocabulary: ``readable``, ``partial``, ``moved``, ``binary``,
``unavailable``.

Coverage (``coverage:``)
------------------------
Every source carries counters so "nothing is left" is arithmetic, not a
feeling: ``basis`` (``reading`` or, for the two CVE indexes, ``data_coverage``),
``items_total``, ``items_read`` (full text at the strict round-one definition;
for ``data_coverage``, rows covered by the searchable index), ``items_partial``
and ``items_index_only`` (subsets of the not-yet-read items),
``items_remaining``, plus ``ledger``, ``closed`` and ``last_item_read_at``.  ``items_read + items_remaining == items_total`` and
``items_partial + items_index_only <= items_remaining`` are enforced at load.
A source may only be ``closed`` when every item is read *and* its per-item
ledger exists, names the source and records the same ``items_read`` count.
``items_total: 0`` means the source could not be enumerated (an outage or a
JavaScript shell), never "zero items"; such a source can never be closed.

Provenance (``references:``)
----------------------------
Every pattern may carry ``references:`` — a list of
``{source, url, note, date_added, confidence}``.  A dossier, an operator-facing
suggestion or any later addition must carry at least one, so the operator can
re-open the original item themselves instead of trusting this file.  The
reference is validated against the catalog: ``source`` must name a source in
this file and ``url`` must live on that source's own host (or an alias), which
stops a copy-paste from attaching the wrong provenance.  ``confidence`` records
how much of the item was actually read: ``read`` (the item in full),
``excerpt`` (a section), ``index`` (the house index only).  A reference is
never proof that a probe is safe to send.
"""
from __future__ import annotations

import argparse
import json
import re
import urllib.parse
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PATH = ROOT / "app" / "data" / "research_sources.yaml"

STATUSES = frozenset({"implemented", "dossier", "reference_only"})
ACCESS = frozenset({"readable", "partial", "moved", "binary", "unavailable"})
REFERENCE_CONFIDENCE = frozenset({"read", "excerpt", "index"})

COVERAGE_BASES = frozenset({"reading", "data_coverage"})
COVERAGE_FIELDS = (
    "basis",
    "items_total", "items_read", "items_partial", "items_index_only",
    "items_remaining", "ledger", "closed", "last_item_read_at",
)
_COUNT_FIELDS = COVERAGE_FIELDS[1:6]

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _host(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError(f"reference url must be https with a host: {url!r}")
    return parts.hostname.lower()


def _site_a(url: str) -> str:
    return _host(url).removeprefix("www.")


def _same_site(left: str, right: str) -> bool:
    """A reference URL belongs to its source's own site, not a mirror."""
    left, right = left.removeprefix("www."), right.removeprefix("www.")
    return (left == right or left.endswith("." + right)
            or right.endswith("." + left))


def _source_hosts(source: dict) -> set[str]:
    hosts = {_site_a(source["url"])}
    for alias in source.get("aliases") or []:
        hosts.add(_site_a(str(alias)))
    return hosts


def _validated_references(source: dict, pattern: dict,
                          by_id: dict[str, dict]) -> None:
    raw = pattern.get("references")
    if raw is None:
        return
    if not isinstance(raw, list):
        raise ValueError(
            f"research_sources: {source['id']}/{pattern['name']} references "
            "must be a list")
    for ref in raw:
        if not isinstance(ref, dict):
            raise ValueError(
                f"research_sources: {source['id']}/{pattern['name']} has a "
                "non-mapping reference")
        missing = [key for key in ("source", "url") if not ref.get(key)]
        if missing:
            raise ValueError(
                f"research_sources: {source['id']}/{pattern['name']} reference "
                f"missing {missing}")
        target = str(ref["source"])
        if target not in by_id:
            raise ValueError(
                f"research_sources: {source['id']}/{pattern['name']} references "
                f"unknown source {target!r}")
        url = str(ref["url"])
        # The URL is checked against the source the reference *names*, not the
        # source that owns the row.  That is what lets one pattern carry the
        # same technique from a second publisher: the operator's rule is
        # "attach the new URL to the existing entry", and it would be
        # impossible if the host had to match the row's owner.
        hosts = _source_hosts(by_id[target])
        if not any(_same_site(_host(url), host) for host in hosts):
            raise ValueError(
                f"research_sources: {source['id']}/{pattern['name']} url {url} "
                f"is not on {target}'s own site {sorted(hosts)}")
        if ref.get("note") is not None and not isinstance(ref["note"], str):
            raise ValueError("research_sources: reference note must be a string")
        added = ref.get("date_added")
        if added is not None and not (isinstance(added, str)
                                     and _DATE_RE.fullmatch(added)):
            raise ValueError(
                f"research_sources: {source['id']}/{pattern['name']} "
                f"date_added must be YYYY-MM-DD, not {added!r}")
        confidence = ref.get("confidence")
        if confidence is not None and confidence not in REFERENCE_CONFIDENCE:
            raise ValueError(
                f"research_sources: {source['id']}/{pattern['name']} "
                f"confidence {confidence!r} not in {sorted(REFERENCE_CONFIDENCE)}")


def _validated_coverage(source: dict) -> None:
    """The counters must add up before any close claim can be believed."""
    counts = source.get("coverage")
    if not isinstance(counts, dict):
        raise ValueError(
            f"research_sources: {source['id']} missing coverage block")
    missing = [field for field in COVERAGE_FIELDS if field not in counts]
    if missing:
        raise ValueError(
            f"research_sources: {source['id']} coverage missing {missing}")
    extra = sorted(set(counts) - set(COVERAGE_FIELDS))
    if extra:
        raise ValueError(
            f"research_sources: {source['id']} coverage has unknown {extra}")
    if counts["basis"] not in COVERAGE_BASES:
        raise ValueError(
            f"research_sources: {source['id']} coverage.basis "
            f"{counts['basis']!r} not in {sorted(COVERAGE_BASES)}")
    for field in _COUNT_FIELDS:
        value = counts[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(
                f"research_sources: {source['id']} coverage.{field} must be "
                f"a non-negative integer, not {value!r}")
    if counts["items_total"] == 0 and any(
            counts[field] for field in _COUNT_FIELDS if field != "items_total"):
        raise ValueError(
            f"research_sources: {source['id']} has no item count, so it "
            "cannot report read/partial/index/remaining items")
    if counts["items_read"] + counts["items_remaining"] != counts["items_total"]:
        raise ValueError(
            f"research_sources: {source['id']} coverage.items_read + "
            "items_remaining must equal items_total")
    if (counts["items_partial"] + counts["items_index_only"]
            > counts["items_remaining"]):
        raise ValueError(
            f"research_sources: {source['id']} coverage.items_partial + "
            "items_index_only cannot exceed items_remaining")
    if not isinstance(counts["ledger"], str):
        raise ValueError(
            f"research_sources: {source['id']} coverage.ledger must be a string")
    if not isinstance(counts["closed"], bool):
        raise ValueError(
            f"research_sources: {source['id']} coverage.closed must be true "
            "or false")
    read_at = counts["last_item_read_at"]
    if read_at != "" and not (isinstance(read_at, str)
                              and _DATE_RE.fullmatch(read_at)):
        raise ValueError(
            f"research_sources: {source['id']} coverage.last_item_read_at "
            f"must be YYYY-MM-DD or empty, not {read_at!r}")
    if counts["items_read"] and not read_at:
        raise ValueError(
            f"research_sources: {source['id']} has items_read > 0, so "
            "last_item_read_at is required")
    if counts["closed"]:
        if counts["items_total"] == 0:
            raise ValueError(
                f"research_sources: {source['id']} cannot be closed while "
                "its item count is unknown")
        if (counts["items_remaining"] or counts["items_partial"]
                or counts["items_index_only"]):
            raise ValueError(
                f"research_sources: {source['id']} cannot be closed with "
                "items_remaining/partial/index_only above zero")
        if counts["items_read"] != counts["items_total"]:
            raise ValueError(
                f"research_sources: {source['id']} cannot be closed before "
                "items_read equals items_total")
        if not counts["ledger"].strip():
            raise ValueError(
                f"research_sources: {source['id']} cannot be closed without "
                "a per-item ledger")


def load(path: Path | str | None = None) -> dict:
    target = Path(path) if path else DEFAULT_PATH
    raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError("research_sources: top level must be a mapping")
    sources = raw.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("research_sources: sources must be a non-empty list")
    by_id = {}
    for index, source in enumerate(sources):
        if not isinstance(source, dict):
            raise ValueError(f"research_sources: source {index} must be a mapping")
        for key in ("id", "name", "url", "kind", "language", "access",
                    "patterns"):
            if key not in source:
                raise ValueError(f"research_sources: source {index} missing {key}")
        if source["access"] not in ACCESS:
            raise ValueError(
                f"research_sources: {source['id']} has access {source['access']!r}")
        _validated_coverage(source)
        if source["id"] in by_id:
            raise ValueError(f"research_sources: duplicate id {source['id']!r}")
        by_id[source["id"]] = source
    for source in sources:
        patterns = source["patterns"]
        if not isinstance(patterns, list) or not patterns:
            raise ValueError(
                f"research_sources: {source['id']} has no patterns")
        for pattern in patterns:
            if not isinstance(pattern, dict) or "name" not in pattern \
                    or "status" not in pattern:
                raise ValueError(
                    f"research_sources: {source['id']} has a bad pattern")
            if pattern["status"] not in STATUSES:
                raise ValueError(
                    f"research_sources: {source['id']} pattern "
                    f"{pattern['name']} has status {pattern['status']!r}")
            _validated_references(source, pattern, by_id)
    raw.setdefault("version", 1)
    return raw


def references(data: dict | None = None, source_id: str = "") -> list[dict]:
    """Every recorded reference, optionally for one source."""
    data = data or load()
    out: list[dict] = []
    for source in data["sources"]:
        if source_id and source["id"] != source_id:
            continue
        for pattern in source["patterns"]:
            for ref in pattern.get("references") or []:
                out.append({**ref, "pattern": pattern["name"],
                            "owner": source["id"]})
    return out


def closing_ledger_problem(source: dict,
                           root: Path | str | None = None) -> str:
    """Why a ``closed: true`` claim is not backed by its ledger (``""`` if it is).

    The catalog alone cannot prove a source was finished: the per-item ledger
    must exist, name the source and record the same ``items_read`` count.  A
    caller may pass ``root`` so a temporary catalog can be checked in a test.
    """
    counts = source["coverage"]
    if not counts["closed"]:
        return ""
    ledger = counts["ledger"].strip()
    if not ledger:
        return "no ledger recorded"
    path = (Path(root) if root is not None else ROOT) / ledger
    if not path.is_file():
        return f"ledger {ledger} does not exist"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:  # pragma: no cover - unreadable file is environmental
        return f"ledger {ledger} cannot be read: {exc}"
    if f"source: {source['id']}" not in text:
        return f"ledger {ledger} does not name source {source['id']}"
    match = re.search(r"items_read:\s*(\d+)", text)
    if match is None:
        return f"ledger {ledger} has no 'items_read: <n>' line"
    if int(match.group(1)) != counts["items_read"]:
        return (f"ledger {ledger} records items_read: {match.group(1)} but "
                f"the catalog says {counts['items_read']}")
    return ""


def coverage(data: dict | None = None,
             root: Path | str | None = None) -> dict:
    data = data or load()
    sources = data["sources"]
    patterns = [pattern for source in sources for pattern in source["patterns"]]
    statuses = Counter(pattern["status"] for pattern in patterns)
    access = Counter(source["access"] for source in sources)
    refs = references(data)
    without = [(source["id"], pattern["name"]) for source in sources
               for pattern in source["patterns"]
               if pattern["status"] == "dossier"
               and not pattern.get("references")]
    totals = {field: sum(source["coverage"][field] for source in sources)
              for field in _COUNT_FIELDS}
    totals["items_untouched"] = (totals["items_remaining"]
                                 - totals["items_partial"]
                                 - totals["items_index_only"])
    by_basis = {
        basis: {
            "sources": sum(1 for source in sources
                           if source["coverage"]["basis"] == basis),
            "items_total": sum(source["coverage"]["items_total"]
                               for source in sources
                               if source["coverage"]["basis"] == basis),
            "items_read": sum(source["coverage"]["items_read"]
                              for source in sources
                              if source["coverage"]["basis"] == basis),
        }
        for basis in sorted(COVERAGE_BASES)
    }
    return {
        "version": data.get("version", 1),
        "reviewed": data.get("reviewed", ""),
        "sources": len(sources),
        "patterns": len(patterns),
        "implemented": statuses["implemented"],
        "dossier": statuses["dossier"],
        "reference_only": statuses["reference_only"],
        "references": len(refs),
        "reference_confidence": dict(sorted(
            Counter(str(ref.get("confidence") or "unset")
                    for ref in refs).items())),
        "dossiers_without_reference": without,
        "access": dict(sorted(access.items())),
        "ids": [source["id"] for source in sources],
        "items_total": totals["items_total"],
        "items_read": totals["items_read"],
        "items_partial": totals["items_partial"],
        "items_index_only": totals["items_index_only"],
        "items_remaining": totals["items_remaining"],
        "items_untouched": totals["items_untouched"],
        "by_basis": by_basis,
        "items_read_percent": round(
            100.0 * totals["items_read"] / totals["items_total"], 3)
            if totals["items_total"] else 0.0,
        "sources_closed": sum(1 for source in sources
                              if source["coverage"]["closed"]),
        "closed_sources_without_matching_ledger": [
            source["id"] for source in sources
            if closing_ledger_problem(source, root)],
        "unmeasured_sources": [source["id"] for source in sources
                               if not source["coverage"]["items_total"]],
        "source_coverage": {source["id"]: dict(source["coverage"])
                            for source in sources},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true",
                        help="print the full catalog instead of the summary")
    args = parser.parse_args(argv)
    data = load()
    print(json.dumps(data if args.json else coverage(data), indent=2,
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
