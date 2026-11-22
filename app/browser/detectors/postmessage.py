"""postMessage: a listener that accepts a foreign origin and executes its data.

The proof is behavioural.  The manager dispatches the same canary payload as a
``MessageEvent`` whose ``origin`` is a host the page does not control, in the
shapes a listener commonly reads.  If the canary executes, the listener took
attacker-controlled data from a foreign origin all the way to an executable
sink; the origin string in the evidence is the one the page accepted, not a
guess about its source code.

A page with no message listener at all is a negative, not an inconclusive: the
surface is absent.  A listener that received the event but kept the payload
inert is inconclusive — the shape may not match, and a sanitizer looks the
same from here.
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

FORGED_ORIGIN = "https://udjat-invalid.example"


class PostMessageDetector(Detector):
    name = "postmessage"
    category = "CLIENT"
    needs_params = False

    def probes(self, candidate: Candidate) -> list[Probe]:
        token = new_token("pm")
        return [Probe(
            detector=self.name,
            candidate_url=candidate.url,
            url=candidate.url,
            token=token,
            action="post_message",
            payload="<img src=x onerror=window.__UDJAT__.hit('postmessage',TOKEN)>",
            note=("dispatches a foreign-origin message in six common shapes and "
                  "one real postMessage call"),
        )]

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:
        hits = hits_of(obs, "postmessage", probe.token)
        if not hits:
            return None
        messages = list(obs.snapshot.get("messages") or [])
        accepted = next(
            (m for m in messages if str(m.get("token")) == "True"
             or m.get("token") is True),
            {},
        )
        origin = str(accepted.get("origin") or FORGED_ORIGIN)
        return Finding(
            detector=self.name,
            category=self.category,
            url=probe.candidate_url,
            param="",
            source=f"message event accepted from origin {origin!r}",
            sink="window message listener reached an executable sink",
            evidence=(
                f"canary {probe.token} executed after a message whose origin was "
                f"{origin!r}",
                f"message listeners observed: "
                f"{obs.snapshot.get('message_listeners', 0)} addEventListener + "
                f"{obs.snapshot.get('message_handlers', 0)} onmessage",
                f"payload shapes sent: string, .html, .data, .message, typed envelope",
            ),
            confidence="high",
        )

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        messages = list(obs.snapshot.get("messages") or [])
        listeners = int(obs.snapshot.get("message_listeners") or 0)
        handlers = int(obs.snapshot.get("message_handlers") or 0)
        if messages:
            return (f"{len(messages)} message event(s) were received, including "
                    f"origin {FORGED_ORIGIN!r}, but the payload never reached an "
                    "executable sink — the listener may expect another shape, or "
                    "it sanitizes the value")
        if listeners or handlers:
            return (f"{listeners} message listener(s) and {handlers} onmessage "
                    "handler(s) are registered but no event was observed — the "
                    "listener may live on another window or be added after load")
        return ""


DETECTOR = PostMessageDetector()
