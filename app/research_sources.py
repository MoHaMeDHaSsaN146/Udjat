"""Research-source catalog: what was read, what became code, what stayed a dossier.

The operator's source list is data, not a scraper.  This module loads
``app/data/research_sources.yaml`` and exposes a deterministic coverage summary
so a later agent can see the gap without rereading 24 sites.  It performs no
network request and never turns a source into an execution permission.

Status vocabulary (enforced by ``tests/test_research_sources.py``):
``implemented``, ``dossier``, ``reference_only``.
Access vocabulary: ``readable``, ``partial``, ``moved``, ``binary``,
``unavailable``.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PATH = ROOT / "app" / "data" / "research_sources.yaml"

STATUSES = frozenset({"implemented", "dossier", "reference_only"})
ACCESS = frozenset({"readable", "partial", "moved", "binary", "unavailable"})


def load(path: Path | str | None = None) -> dict:
    target = Path(path) if path else DEFAULT_PATH
    raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError("research_sources: top level must be a mapping")
    sources = raw.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("research_sources: sources must be a non-empty list")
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
    raw.setdefault("version", 1)
    return raw


def coverage(data: dict | None = None) -> dict:
    data = data or load()
    sources = data["sources"]
    patterns = [pattern for source in sources for pattern in source["patterns"]]
    statuses = Counter(pattern["status"] for pattern in patterns)
    access = Counter(source["access"] for source in sources)
    return {
        "version": data.get("version", 1),
        "reviewed": data.get("reviewed", ""),
        "sources": len(sources),
        "patterns": len(patterns),
        "implemented": statuses["implemented"],
        "dossier": statuses["dossier"],
        "reference_only": statuses["reference_only"],
        "access": dict(sorted(access.items())),
        "ids": [source["id"] for source in sources],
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
