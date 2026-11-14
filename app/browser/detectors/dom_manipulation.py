"""DOM link/data manipulation.

The probe plants a ``javascript:`` URL in a parameter and the manager clicks
the first anchor whose href carries the canary.  Proof is the canary handler
running.  An href that merely contains the payload is reported as
inconclusive, because writing a link is not the same as a usable sink.
"""

from __future__ import annotations

from app.browser.detectors.base import (
    Candidate,
    Detector,
    Finding,
    Probe,
    hits_of,
)
from app.browser.instrumentation import new_token
from app.browser.manager import Observation


class DomManipulationDetector(Detector):
    name = "dom_manipulation"
    category = "CLIENT"

    def probes(self, candidate: Candidate) -> list[Probe]:
        probes: list[Probe] = []
        for param in candidate.params:
            token = new_token("domman")
            payload = f"javascript:window.__UDJAT__.hit('dom_manipulation','{token}')"
            probes.append(Probe(
                detector=self.name,
                candidate_url=candidate.url,
                url=candidate.with_param(param, payload),
                token=token,
                param=param,
                payload=payload,
                action="click_token_link",
                note="anchor href carrying a javascript: URL, clicked once",
            ))
        return probes

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:
        hits = hits_of(obs, "dom_manipulation", probe.token)
        if not hits:
            return None
        return Finding(
            detector=self.name,
            category=self.category,
            url=probe.candidate_url,
            param=probe.param,
            source=f"URL parameter {probe.param!r}",
            sink="anchor href (javascript: URL) executed on click",
            evidence=(
                f"clicked anchor whose href carried canary {probe.token}",
                f"javascript: URL executed in the page (hit at {hits[0].get('url')})",
            ),
            confidence="high",
        )

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        html = str(obs.snapshot.get("html") or "")
        if probe.token in html:
            return (f"canary {probe.token} was written into the DOM but no clickable "
                    "anchor carried it or the click did not execute")
        return ""


DETECTOR = DomManipulationDetector()
