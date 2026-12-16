"""DOM clobbering: markup injection that shadows a named global.

Named-element access is a browser feature, not a vulnerability by itself.  The
finding therefore claims exactly what was observed: an injected element became
``window[token]``, so any page code that reads a global with that name gets the
attacker's element instead of the value it expects.  That is the clobbering
primitive; turning it into an impact needs the page's own use of that global,
which is why the confidence stays medium and the evidence says so.

A token that is reflected but not parsed as an element is inconclusive, and a
token that never reaches the DOM is a negative.  The three states are kept
apart so a sanitizer is never reported as a clobbering finding.
"""

from __future__ import annotations

from app.browser.detectors.base import Candidate, Detector, Finding, Probe
from app.browser.instrumentation import new_token
from app.browser.manager import Observation


class DomClobberingDetector(Detector):
    name = "dom_clobbering"
    category = "CLIENT"
    needs_params = True

    def probes(self, candidate: Candidate) -> list[Probe]:
        probes: list[Probe] = []
        for param in candidate.params:
            token = new_token("clob")
            # An anchor is the smallest element that carries both id and name,
            # so it shadows window[name] and document.forms/name lookups with
            # one tag.  The href is inert and never followed.
            payload = (
                f'<a id="{token}" name="{token}" '
                f'href="https://udjat-invalid.example/clobber">x</a>'
            )
            probes.append(Probe(
                detector=self.name,
                candidate_url=candidate.url,
                url=candidate.with_param(param, payload),
                token=token,
                param=param,
                payload=payload,
                note="injects a named anchor and reads window[token] back",
            ))
        return probes

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:
        clobber = obs.snapshot.get("clobber")
        if not isinstance(clobber, dict) or not clobber.get("isElement"):
            return None
        tag = str(clobber.get("tag") or "?")
        ident = str(clobber.get("id") or "")
        if ident != probe.token:
            return None
        return Finding(
            detector=self.name,
            category=self.category,
            url=probe.candidate_url,
            param=probe.param,
            source=f"URL parameter {probe.param!r} parsed as HTML",
            sink=f"window[{probe.token!r}] resolves to the injected <{tag.lower()}>",
            evidence=(
                f"injected <{tag.lower()} id={probe.token!r} name={probe.token!r}> "
                "became a named global",
                f"window[{probe.token!r}].tagName={tag!r}, id={ident!r}",
                "impact depends on page code reading this global; the primitive "
                "is proven, the consumer is not",
            ),
            confidence="medium",
        )

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        html = str(obs.snapshot.get("html") or "")
        if probe.token in html:
            return (f"canary {probe.token} reached the DOM but window[token] is "
                    "not the injected element — the markup may be escaped into "
                    "text, or another global shadows it")
        return ""


DETECTOR = DomClobberingDetector()
