"""Reflected XSS: the *server* echoed the payload and the browser ran it.

``dom_xss`` deliberately rejects execution that did not pass through a
page-side sink: a query value rendered by the server is reflected XSS, not DOM
XSS.  This detector is the other half of that rule.  It proves two independent
facts from one observation:

* the token is present in the HTTP response body (the server echoed it), and
* the page-side canary recorded a hit for that same token (the browser ran it).

Either fact alone is not a finding.  A token in the body with no execution is a
reflection that a sanitizer, a CSP or an inert context stopped; execution with
no token in the body belongs to a client-side sink and is ``dom_xss``'s
territory.
"""

from __future__ import annotations

from app.browser.detectors.base import (
    Candidate,
    Detector,
    Finding,
    Probe,
    hits_of,
)
from app.browser.detectors.dom_xss import _SCRIPT_DIRECTIVES
from app.browser.instrumentation import new_token
from app.browser.manager import Observation


def _csp_blocked(obs: Observation, token: str) -> dict | None:
    """The CSP violation that explains why the reflected handler did not run."""
    for item in (obs.snapshot.get("csp") or []):
        if not isinstance(item, dict):
            continue
        directive = str(item.get("directive") or "")
        if not directive.startswith(_SCRIPT_DIRECTIVES):
            continue
        sample = str(item.get("sample") or "")
        blocked = str(item.get("blocked") or "")
        if token in sample or token in blocked:
            return item
        if blocked.lower() in ("", "inline", "eval") and token in obs.text:
            return item
    return None


class ReflectedXssDetector(Detector):
    name = "reflected_xss"
    category = "CLIENT"

    def probes(self, candidate: Candidate) -> list[Probe]:
        probes: list[Probe] = []
        for param in candidate.params:
            for template in (
                '<img src=x onerror="window.__UDJAT__.hit(\'reflected_xss\',\'{t}\')">',
                "<svg/onload=window.__UDJAT__.hit('reflected_xss','{t}')>",
                # Attribute context: close the quoted value and the tag before
                # adding the handler that needs no further quotes.
                '"><img src=x onerror="window.__UDJAT__.hit(\'reflected_xss\',\'{t}\')">',
            ):
                token = new_token("refxss")
                payload = template.format(t=token)
                probes.append(Probe(
                    detector=self.name,
                    candidate_url=candidate.url,
                    url=candidate.with_param(param, payload),
                    token=token,
                    param=param,
                    payload=payload,
                    extra={"vector": "server-reflection"},
                    note="payload echoed by the server; proof requires the "
                         "response body and an execution hit",
                ))
        return probes

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:
        hit = hits_of(obs, "reflected_xss", probe.token)
        if not hit:
            return None
        if probe.token not in (obs.response_text or ""):
            # The canary ran but the server did not send it back: a client-side
            # sink, which dom_xss is responsible for proving.
            return None
        where = hit[0]
        return Finding(
            detector=self.name,
            category=self.category,
            url=probe.candidate_url,
            param=probe.param,
            source=f"Server-reflected parameter {probe.param!r}",
            sink="the server response carried the payload; the HTML parser "
                 "created the handler and the browser ran it",
            evidence=(
                f"token {probe.token} appears in the HTTP response body and in "
                f"an execution hit (hit at {where.get('url')})",
                "the server reflected the value without HTML-encoding the "
                "attribute break, and the browser executed the handler",
                f"payload injected through {probe.param!r}: {probe.payload}",
            ),
            confidence="high",
        )

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        executed = bool(hits_of(obs, "reflected_xss", probe.token))
        reflected = probe.token in (obs.response_text or "")
        if executed and not reflected:
            return (f"canary {probe.token} executed but the server response did "
                    "not contain it — this is a client-side sink, not a "
                    "server reflection")
        if reflected and not executed:
            blocked = _csp_blocked(obs, probe.token)
            if blocked:
                return (f"the server reflected canary {probe.token}, but CSP "
                        f"directive {blocked.get('directive') or '(unnamed)'} "
                        "blocked its execution — the reflection exists and the "
                        "policy is the reason nothing ran")
            return (f"the server reflected canary {probe.token}, but no handler "
                    "ran — the value may be in a non-executable context or a "
                    "client-side sanitizer removed it")
        return ""


DETECTOR = ReflectedXssDetector()
