"""One canonical provenance block and the four machine source prefixes.

A5: no new Playbook field. Provenance rides in `source` (namespace) and in
one greppable `PROVENANCE:` note line; machine extraction always lands
confidence=low and the UNTESTED marker.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

UNTESTED = "UNTESTED - methodology only, never auto-run."
SOURCE_PREFIXES = ("writeup:", "mined:", "agent", "manual:")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def mtime_iso(path: Path | str) -> str:
    """Deterministic timestamp for re-minable corpora (source file mtime)."""
    stamp = datetime.fromtimestamp(Path(path).stat().st_mtime, tz=timezone.utc)
    return stamp.isoformat(timespec="seconds")


def notes_block(*, input_kind: str, input_ref: str, extraction: str,
                extracted_at: str | None = None) -> str:
    ref = " ".join(str(input_ref or "").split())[:500]
    stamp = extracted_at or now_iso()
    return (f"PROVENANCE: input_kind={input_kind}; input_ref={ref}; "
            f"extraction={extraction}; extracted_at={stamp}; {UNTESTED}")


def stamp_notes(pb, *, input_kind: str, input_ref: str, extraction: str,
                extracted_at: str | None = None) -> None:
    """Prepend the canonical block; machine paths cannot raise confidence."""
    block = notes_block(input_kind=input_kind, input_ref=input_ref,
                        extraction=extraction, extracted_at=extracted_at)
    rest = (pb.notes or "").strip()
    pb.notes = block + (("\n" + rest) if rest else "")
    pb.confidence = "low"


def source_prefix(source: str | None) -> str:
    """Literal greppable prefix for the reject log ('unknown:' if none)."""
    low = str(source or "").strip().lower()
    for prefix in ("writeup:", "mined:", "agent-proposed:", "agent:", "manual:"):
        if low.startswith(prefix):
            return prefix
    return "unknown:"


def source_namespace(source: str | None) -> str | None:
    """'writeup' | 'mined' | 'agent' | 'manual' | None (unknown prefix)."""
    low = str(source or "").strip().lower()
    for prefix, name in (("writeup:", "writeup"), ("mined:", "mined"),
                         ("agent", "agent"), ("manual:", "manual")):
        if low.startswith(prefix):
            return name
    return None
