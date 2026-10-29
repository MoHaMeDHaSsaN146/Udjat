"""DOM data manipulation: a URL value written into the DOM by page script.

Only an instrumented write counts.  A server that renders the same value into
an input's HTML is a reflection, not DOM manipulation; the evidence therefore
comes from the ``value``/``textContent``/``setAttribute`` hooks with a call
stack, never from the raw markup.
"""

from __future__ import annotations

from app.browser.detectors.base import (
    Candidate,
    Detector,
    Finding,
    Probe,
    describe_event,
    sink_events,
)
from app.browser.instrumentation import new_token
from app.browser.manager import Observation

_DATA_SINKS = ("textContent", "innerText", "input.value")


class DomDataManipulationDetector(Detector):
    name = "dom_data_manipulation"
    category = "CLIENT"

    def probes(self, candidate: Candidate) -> list[Probe]:
        probes: list[Probe] = []
        for param in candidate.params:
            token = new_token("domdata")
            probes.append(Probe(
                detector=self.name,
                candidate_url=candidate.url,
                url=candidate.with_param(param, token),
                token=token,
                param=param,
                payload=token,
                note="plain canary written through the DOM data hooks",
            ))
        return probes

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:
        events = [
            e for e in sink_events(obs, probe.token)
            if str(e.get("sink")) in _DATA_SINKS
            or (str(e.get("sink")).startswith("setAttribute[")
                and "href" not in str(e.get("sink")))
        ]
        if not events:
            return None
        return Finding(
            detector=self.name,
            category=self.category,
            url=probe.candidate_url,
            param=probe.param,
            source=f"URL parameter {probe.param!r}",
            sink=str(events[0].get("sink")),
            evidence=(
                describe_event(events[0]),
                f"canary written into the DOM by page script: {probe.token}",
            ),
            confidence="high",
        )

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        html = str(obs.snapshot.get("html") or "")
        if probe.token in html:
            return (f"canary {probe.token} is present in the response markup but no "
                    "instrumented DOM write was observed")
        return ""


DETECTOR = DomDataManipulationDetector()
