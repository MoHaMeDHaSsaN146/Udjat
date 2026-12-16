"""Technique-run metrics: read ``metrics/technique_runs.jsonl``, never write.

The runner appends one JSON object per card run (verdict, requests, controls,
retest, replay).  Until now nothing read the file, so the only signal that a
card was flaky or never fired lived in a text file.  This module turns it into
a small, deterministic summary for the dashboard; it tolerates a truncated or
hand-edited line by skipping it with a count, never by raising.
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from pathlib import Path

from app.config import ROOT

log = logging.getLogger(__name__)

METRICS_PATH = ROOT / "metrics" / "technique_runs.jsonl"


def load_runs(path: Path | None = None, limit: int = 5000) -> tuple[list[dict], int]:
    """(valid runs newest-last, skipped line count)."""
    source = Path(path) if path is not None else METRICS_PATH
    if not source.is_file():
        return [], 0
    runs: list[dict] = []
    skipped = 0
    try:
        lines = source.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        log.warning("technique metrics unreadable: %s", exc)
        return [], 0
    for line in lines[-max(1, limit):]:
        text = line.strip()
        if not text:
            continue
        try:
            row = json.loads(text)
        except ValueError:
            skipped += 1
            continue
        if isinstance(row, dict):
            runs.append(row)
        else:
            skipped += 1
    return runs, skipped


def summary(path: Path | None = None) -> dict:
    """Counts by verdict/pack plus the latest verdict per card."""
    runs, skipped = load_runs(path)
    verdicts = Counter(str(row.get("verdict") or "unknown") for row in runs)
    retests = Counter(str(row.get("retest") or "not_run") for row in runs)
    per_pack: dict[str, dict] = {}
    for row in runs:
        pack = str(row.get("pack_id") or row.get("run_id") or "?")
        entry = per_pack.setdefault(pack, {
            "pack_id": pack, "runs": 0, "requests": 0,
            "last_verdict": "", "last_retest": "", "ground_truth": "",
        })
        entry["runs"] += 1
        try:
            entry["requests"] += int(row.get("requests") or 0)
        except (TypeError, ValueError):
            pass
        for key, field in (("verdict", "last_verdict"),
                           ("retest", "last_retest"),
                           ("ground_truth", "ground_truth")):
            if row.get(key) is not None:
                entry[field] = str(row.get(key))
    packs = sorted(per_pack.values(),
                   key=lambda row: (-row["runs"], row["pack_id"]))
    return {"runs": len(runs), "skipped": skipped,
            "verdicts": dict(sorted(verdicts.items())),
            "retests": dict(sorted(retests.items())),
            "packs": packs}


__all__ = ["METRICS_PATH", "load_runs", "summary"]
