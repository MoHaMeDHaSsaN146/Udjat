"""Client-side template injection.

Proof is arithmetic, not reflection: the page must render the *result* of the
expression next to the canary.  ``{{1337*7}}`` reflecting literally is not a
finding; ``9359`` appearing beside the canary is.
"""

from __future__ import annotations

from app.browser.detectors.base import (
    Candidate,
    Detector,
    Finding,
    Probe,
    text_has,
)
from app.browser.instrumentation import new_token
from app.browser.manager import Observation

_MARKER = "9359"  # 1337 * 7


class CstiDetector(Detector):
    name = "csti"
    category = "CLIENT"

    def probes(self, candidate: Candidate) -> list[Probe]:
        probes: list[Probe] = []
        for param in candidate.params:
            # No str.format here: doubled braces are the payload, not escapes.
            for prefix in ("{{1337*7}}", "${{1337*7}}"):
                token = new_token("csti")
                payload = prefix + token
                probes.append(Probe(
                    detector=self.name,
                    candidate_url=candidate.url,
                    url=candidate.with_param(param, payload),
                    token=token,
                    param=param,
                    payload=payload,
                    note="template expression with a canary suffix",
                ))
        return probes

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:
        surface = ""
        if text_has(obs.text, _MARKER, probe.token, window=40):
            surface = "rendered text"
        elif text_has(str(obs.snapshot.get("html") or ""), _MARKER, probe.token,
                      window=80):
            # Angular (and every other client-side template engine) also
            # interpolates attribute values.  A value of ``9359<canary>`` in
            # the live DOM is evaluation, not reflection - the server only ever
            # received ``{{1337*7}}<canary>``.
            surface = "live DOM attribute"
        if not surface:
            return None
        return Finding(
            detector=self.name,
            category=self.category,
            url=probe.candidate_url,
            param=probe.param,
            source=f"URL parameter {probe.param!r}",
            sink=f"client-side template evaluation ({surface})",
            evidence=(
                f"template expression 1337*7 rendered as {_MARKER} next to canary "
                f"{probe.token} in the {surface}",
                f"payload injected through {probe.param!r}: {probe.payload}",
            ),
            confidence="high",
        )

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        html = str(obs.snapshot.get("html") or "")
        if probe.token in obs.text or probe.token in html:
            return (f"canary {probe.token} is reflected but 1337*7 was not evaluated "
                    f"beside it — reflection, not template injection")
        return ""


DETECTOR = CstiDetector()
