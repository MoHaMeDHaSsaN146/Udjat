"""Path-tree shadow collector.

Off by default.  ``UDJAT_PATH_TREES=shadow`` (or ``on``/``1``) makes every scan
load the promoted trees, run ``discover()``, exercise ``execute()`` through the
no-role runner, and write ``pathways-shadow.json`` into the run directory.
It returns no Finding, sends no request, and changes no verdict.  A real
role-bound runner is a separate, approved step.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

from app.pathways.shadow import write_report

log = logging.getLogger(__name__)

ENV = "UDJAT_PATH_TREES"


def _enabled() -> bool:
    return os.environ.get(ENV, "").strip().lower() in (
        "shadow", "on", "1", "yes", "true")


def run(project, workdir: Path) -> list:
    if not _enabled():
        log.info("pathways: shadow disabled; set %s=shadow to discover chains",
                 ENV)
        return []
    path, report = write_report(workdir)
    log.info("pathways: shadow report=%s trees=%d chains=%d executable=%d "
             "withheld=%d live_requests=%d findings_changed=%s",
             path, report["trees"], report["chains_total"],
             report["chains_executable"], report["chains_withheld"],
             report["live_requests"], report["findings_changed"])
    return []
