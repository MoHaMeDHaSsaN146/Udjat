"""Run detectors over candidates and enforce the confirmation rule.

A detector never decides whether something is a finding: it proposes one for a
single observation.  This runner owns the N-consecutive-runs rule, the page
budget and the stop conditions, so those rules cannot drift from detector to
detector.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from app.browser.config import Config
from app.browser.detectors import Candidate, Detector, Finding, Probe, build_detectors
from app.browser.guard import NetworkGuard
from app.browser.manager import BrowserManager, Observation
from app.browser.report import stamp

log = logging.getLogger("udjat.browser.runner")


@dataclass
class _Note:
    detector: str
    url: str
    param: str
    note: str
    count: int = 1


@dataclass
class Runner:
    config: Config
    guard: NetworkGuard
    detectors: list[Detector] = field(default_factory=list)
    manager_factory: Callable[..., Any] | None = None
    cookies: list[dict[str, str]] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    notes: dict[tuple[str, str, str], _Note] = field(default_factory=dict)
    pages: int = 0
    probes_started: int = 0
    stopped: str = ""

    def __post_init__(self) -> None:
        if not self.detectors:
            self.detectors = build_detectors(self.config)

    # -- planning --------------------------------------------------------
    def build_probes(self, candidates: list[Candidate]) -> list[tuple[Detector, Probe]]:
        planned: list[tuple[Detector, Probe]] = []
        seen_hosts: set[str] = set()
        for candidate in candidates:
            from urllib.parse import urlsplit

            netloc = urlsplit(candidate.url).netloc.lower()
            for detector in self.detectors:
                if not detector.needs_params and netloc in seen_hosts:
                    continue
                if detector.needs_params and not candidate.params:
                    continue
                probes = detector.probes(candidate)
                if not detector.needs_params and probes:
                    seen_hosts.add(netloc)
                planned.extend((detector, probe) for probe in probes)
        return planned

    # -- execution -------------------------------------------------------
    def _should_stop(self) -> str:
        if self.guard.stop_reason:
            return self.guard.stop_reason
        if self.pages >= self.config.pacing.max_pages:
            return f"page budget reached ({self.config.pacing.max_pages})"
        return ""

    def _record_note(self, detector: Detector, probe: Probe, note: str) -> None:
        if not note:
            return
        key = (detector.name, probe.candidate_url, probe.param)
        existing = self.notes.get(key)
        if existing is None:
            self.notes[key] = _Note(detector.name, probe.candidate_url, probe.param, note)
        else:
            existing.count += 1

    def _observe(self, manager: BrowserManager, probe: Probe) -> Observation:
        self.pages += 1
        obs = manager.observe(probe.url, probe.token, probe.action)
        log.debug("probe %s detector=%s ok=%s final=%s error=%s",
                  probe.url, probe.detector, obs.ok, obs.final_url, obs.error)
        if obs.error.startswith("page budget exhausted"):
            self.pages -= 1
            self.stopped = obs.error
        return obs

    def run(self, candidates: list[Candidate], *, dry_run: bool = False) -> dict[str, Any]:
        unique: list[Candidate] = []
        seen: set[str] = set()
        for candidate in candidates:
            if candidate.url in seen:
                continue
            seen.add(candidate.url)
            unique.append(candidate)

        planned = self.build_probes(unique)
        if dry_run:
            return self._result(unique, [], [], dry_run=True, planned=len(planned))

        confirmed: dict[tuple[str, str, str], Finding] = {}
        unconfirmed: dict[tuple[str, str, str], dict[str, Any]] = {}
        findings: list[Finding] = []

        factory = self.manager_factory or BrowserManager
        factory_kwargs: dict[str, Any] = {"cookies": self.cookies}
        if self.headers:
            factory_kwargs["headers"] = self.headers
        with factory(self.config, self.guard, **factory_kwargs) as manager:
            for detector, probe in planned:
                stop = self._should_stop()
                if stop:
                    self.stopped = stop
                    break
                self.probes_started += 1
                per_run: list[list[Finding]] = []
                runs_done = 0
                for _ in range(self.config.runs.confirmations):
                    if self._should_stop():
                        self.stopped = self._should_stop()
                        break
                    obs = self._observe(manager, probe)
                    runs_done += 1
                    found = detector.evaluate_many(probe, obs)
                    per_run.append(found)
                    if not found:
                        self._record_note(detector, probe, detector.inconclusive(probe, obs))
                    if obs.error and not obs.ok:
                        log.debug("probe error %s: %s", probe.url, obs.error)
                if not per_run:
                    break

                keys: list[tuple[str, str, str]] = []
                for run_findings in per_run:
                    for finding in run_findings:
                        if finding.key() not in keys:
                            keys.append(finding.key())
                for key in keys:
                    examples = [f for run in per_run for f in run if f.key() == key]
                    example = examples[0]
                    found_runs = sum(
                        1 for run in per_run if any(f.key() == key for f in run)
                    )
                    if found_runs == runs_done and runs_done == self.config.runs.confirmations:
                        example.runs_ok = found_runs
                        example.runs_total = runs_done
                        if key not in confirmed:
                            confirmed[key] = example
                            findings.append(example)
                    else:
                        record = {
                            "detector": example.detector,
                            "category": example.category,
                            "url": example.url,
                            "param": example.param,
                            "source": example.source,
                            "sink": example.sink,
                            "evidence": list(example.evidence),
                            "confidence": example.confidence,
                            "runs_ok": found_runs,
                            "runs_total": runs_done,
                        }
                        previous = unconfirmed.get(key)
                        if previous is None or record["runs_ok"] > previous["runs_ok"]:
                            unconfirmed[key] = record

        findings.sort(key=lambda f: (f.detector, f.url, f.param))
        confirmed_keys = set(confirmed)
        unconfirmed_rows = [row for key, row in unconfirmed.items() if key not in confirmed_keys]
        return self._result(unique, findings, unconfirmed_rows)

    def _result(
        self,
        candidates: list[Candidate],
        findings: list[Finding],
        unconfirmed: list[dict[str, Any]],
        *,
        dry_run: bool = False,
        planned: int = 0,
    ) -> dict[str, Any]:
        notes = [
            {"detector": n.detector, "url": n.url, "param": n.param,
             "note": n.note, "count": n.count}
            for n in self.notes.values()
        ]
        notes.sort(key=lambda n: (n["detector"], n["url"], n["param"]))
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "stamp": stamp(),
            "dry_run": dry_run,
            "targets": [c.url for c in candidates],
            "candidate_sources": sorted({c.source for c in candidates if c.source}),
            "stopped": self.stopped or self.guard.stop_reason,
            "stats": {
                "candidates": len(candidates),
                "probes_planned": planned or self.probes_started,
                "probes": self.probes_started,
                "pages": self.pages,
                "findings": len(findings),
                "unconfirmed": len(unconfirmed),
                "notes": len(notes),
            },
            "findings": [f.as_dict(self.config.runs.confirmations) for f in findings],
            "unconfirmed": unconfirmed,
            "notes": notes,
            "guard": self.guard.summary(),
        }
