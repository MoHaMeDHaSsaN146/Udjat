"""DOM/open redirect.

Proof is a real navigation *attempt* to the canary host.  The network guard
aborts it (the canary host is never allowlisted) and records it as a document
request, which is stronger evidence than a reflected ``<a href>``: the page
actually tried to leave for an attacker-chosen origin.
"""

from __future__ import annotations

from app.browser.detectors.base import (
    Candidate,
    Detector,
    Finding,
    Probe,
    sink_events,
)
from app.browser.instrumentation import new_token
from app.browser.manager import Observation


class DomRedirectDetector(Detector):
    name = "dom_redirect"
    category = "CLIENT"

    def probes(self, candidate: Candidate) -> list[Probe]:
        probes: list[Probe] = []
        for param in candidate.params:
            token = new_token("redir")
            host = f"{token}.udjat.invalid"
            payload = f"https://{host}/redirect"
            probes.append(Probe(
                detector=self.name,
                candidate_url=candidate.url,
                url=candidate.with_param(param, payload),
                token=token,
                param=param,
                payload=payload,
                action="click_location_anchor",
                note=("attacker-origin URL, plus one click on an inert anchor whose "
                      "inline handler uses location"),
            ))
        return probes

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:
        needle = f"{probe.token}.udjat.invalid"
        attempts = obs.blocked_navigation(needle)
        if not attempts:
            return None
        return Finding(
            detector=self.name,
            category=self.category,
            url=probe.candidate_url,
            param=probe.param,
            source=f"URL parameter {probe.param!r}",
            sink="navigation to an attacker-controlled origin",
            evidence=(
                f"page attempted a {attempts[0].get('resource_type')} navigation to {needle}"
                + (" after clicking an inert location-handler anchor"
                   if probe.action == "click_location_anchor" else ""),
                f"guard blocked it: {attempts[0].get('reason')}",
                f"payload: {probe.payload}",
            ),
            confidence="high",
        )

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        if sink_events(obs, probe.token):
            return (f"canary {probe.token} reached a location sink but no navigation "
                    "request was observed")
        return ""


DETECTOR = DomRedirectDetector()
