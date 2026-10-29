"""DOM XSS: the canary must *execute*, not merely appear in the markup."""

from __future__ import annotations

from app.browser.detectors.base import (
    Candidate,
    Detector,
    Finding,
    Probe,
    describe_event,
    hits_of,
    sink_events,
)
from app.browser.instrumentation import new_token
from app.browser.manager import Observation


class DomXssDetector(Detector):
    name = "dom_xss"
    category = "CLIENT"

    def probes(self, candidate: Candidate) -> list[Probe]:
        probes: list[Probe] = []
        for param in candidate.params:
            for template in (
                '<img src=x onerror="window.__UDJAT__.hit(\'dom_xss\',\'{t}\')">',
                "<svg/onload=window.__UDJAT__.hit('dom_xss','{t}')>",
                # A sink that writes into an existing <option>/<select> needs a
                # context break before the handler can run.  Still generic: no
                # target name, just the tag pair that is being escaped.
                "</option></select><img src=x onerror=\"window.__UDJAT__.hit('dom_xss','{t}')\">",
            ):
                token = new_token("xss")
                payload = template.format(t=token)
                probes.append(Probe(
                    detector=self.name,
                    candidate_url=candidate.url,
                    url=candidate.with_param(param, payload),
                    token=token,
                    param=param,
                    payload=payload,
                    note="markup injection whose handler calls the page-side canary",
                ))
        return probes

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:
        hit = hits_of(obs, "dom_xss", probe.token)
        if hit:
            where = hit[0]
            return Finding(
                detector=self.name,
                category=self.category,
                url=probe.candidate_url,
                param=probe.param,
                source=f"URL parameter {probe.param!r}",
                sink="DOM HTML sink followed by script execution",
                evidence=(
                    f"canary {probe.token} executed in the page (hit at {where.get('url')})",
                    f"payload injected through {probe.param!r}: {probe.payload}",
                ),
                confidence="high",
            )
        return None

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        events = sink_events(obs, probe.token)
        if events:
            return (f"canary {probe.token} reached {describe_event(events[0])} "
                    "but no script executed (CSP or an inert sink)")
        return ""


DETECTOR = DomXssDetector()
