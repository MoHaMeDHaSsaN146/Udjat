"""Single-file Target export.

The projection lives in :mod:`app.target_snapshot`; this module only fixes the
public download contract (schema name, filename and the fact that the payload
is the snapshot itself).  Keeping it thin prevents the file and the graph from
drifting apart.
"""

from __future__ import annotations

from app import target_snapshot


def build(project, scan_id: int | None = None) -> dict:
    return target_snapshot.build(project, scan_id)


def filename(project) -> str:
    safe = "".join(ch if ch.isalnum() or ch in "-_." else "-"
                   for ch in str(project.name or "target")).strip("-")
    return f"{safe or 'target'}-target-export.json"


__all__ = ["build", "filename"]
