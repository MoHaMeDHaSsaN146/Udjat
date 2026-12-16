"""Link manipulation: page script builds a link from attacker-controlled data.

The evidence is the instrumented ``anchor.href`` / ``setAttribute[href]`` write.
A link that the server rendered with the same value is not evidence of DOM link
manipulation and is reported as inconclusive.
"""

from __future__ import annotations

from urllib.parse import urlsplit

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


def points_at_payload(value: str, token: str) -> bool:
    """True when ``value`` actually navigates to the canary host.

    A sink write is only link manipulation if the *destination* is attacker
    controlled.  A same-origin URL that merely carries the canary inside its
    query string (``/catalog?searchTerm=https://canary/``) still points at the
    page itself and must not count.
    """
    host = (urlsplit(value).hostname or "").lower()
    if not host:
        return False
    canary = f"{token}.udjat.invalid".lower()
    return host == canary or host.endswith("." + canary)


class LinkManipulationDetector(Detector):
    name = "link_manipulation"
    category = "CLIENT"

    def probes(self, candidate: Candidate) -> list[Probe]:
        probes: list[Probe] = []
        for param in candidate.params:
            token = new_token("linkman")
            payload = f"https://{token}.udjat.invalid/link"
            probes.append(Probe(
                detector=self.name,
                candidate_url=candidate.url,
                url=candidate.with_param(param, payload),
                token=token,
                param=param,
                payload=payload,
                note="attacker URL written into a link by page script",
            ))
        return probes

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:
        events = [
            e for e in sink_events(obs, probe.token)
            if (str(e.get("sink")) == "anchor.href"
                or str(e.get("sink")).lower().startswith("setattribute[href"))
            and points_at_payload(str(e.get("detail") or ""), probe.token)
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
                f"link target controlled by {probe.param!r}: {probe.payload}",
            ),
            confidence="high",
        )

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        writes = [
            e for e in sink_events(obs, probe.token)
            if (str(e.get("sink")) == "anchor.href"
                or str(e.get("sink")).lower().startswith("setattribute[href"))
        ]
        if writes:
            return (f"href was written with a value containing {probe.token}, but the "
                    "link still resolves to the page's own origin (canary only in a "
                    "query string) - not link manipulation")
        html = str(obs.snapshot.get("html") or "")
        if probe.token in html:
            return (f"canary {probe.token} appears in link markup from the server but "
                    "no instrumented href write was observed")
        return ""


DETECTOR = LinkManipulationDetector()
