"""Client-side prototype pollution.

The probe carries a per-run property name in ``__proto__[...]`` and
``constructor[prototype][...]``.  Instrumentation installs a getter/setter for
that exact name on ``Object.prototype``, so reading the value back from a
*fresh object* is proof that the page wrote to the prototype — not proof that a
parameter was reflected.
"""

from __future__ import annotations

from app.browser.detectors.base import (
    Candidate,
    Detector,
    Finding,
    Probe,
    pp_value,
    sink_events,
)
from app.browser.instrumentation import new_token, prototype_property
from app.browser.manager import Observation


class PrototypePollutionDetector(Detector):
    name = "prototype_pollution"
    category = "CLIENT"

    def probes(self, candidate: Candidate) -> list[Probe]:
        probes: list[Probe] = []
        for param in candidate.params:
            token = new_token("pp")
            prop = prototype_property(token)
            value = f"udjat_polluted_{token}"
            for template in ("__proto__[{prop}]", "constructor[prototype][{prop}]"):
                probes.append(Probe(
                    detector=self.name,
                    candidate_url=candidate.url,
                    url=candidate.with_param(template.format(prop=prop), value),
                    token=token,
                    param=param,
                    payload=value,
                    extra={"property": prop},
                    note="pollutes Object.prototype with a per-run property",
                ))
        return probes

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:
        prop = str(probe.extra.get("property") or "")
        observed = pp_value(obs)
        events = [e for e in sink_events(obs, probe.payload)
                  if str(e.get("sink")) == "Object.prototype"]
        if observed != probe.payload and not events:
            return None
        return Finding(
            detector=self.name,
            category=self.category,
            url=probe.candidate_url,
            param=probe.param,
            source=f"URL query keys __proto__/constructor[prototype] on {probe.param!r}",
            sink=f"Object.prototype.{prop}",
            evidence=(
                f"fresh object read back property {prop} = {observed or probe.payload!r}",
                f"prototype setter observed for {prop} (probe value {probe.payload})",
                f"payload: {probe.payload}",
            ),
            confidence="high",
        )

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        if probe.payload in str(obs.snapshot.get("html") or ""):
            return (f"pollution value {probe.payload} is reflected but a fresh object "
                    "did not inherit it — no prototype write observed")
        return ""


DETECTOR = PrototypePollutionDetector()
