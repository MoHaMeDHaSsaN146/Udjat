"""DOM XSS: the canary must *execute*, not merely appear in the markup.

Besides direct query injection, a candidate that already has a valid query
value gets a fragment-seed probe: the server sees the valid value, while a
page that reads the complete `location.href` still sees the fragment.  This
catches server-side allowlists that leave a client-side sink reachable.
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit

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

# Sinks that turn a string into markup or code.  A write to ``href`` or
# ``textContent`` carries the canary without ever making it executable, so it
# cannot be the reason a DOM XSS finding exists.
_EXECUTABLE_SINKS = {
    "innerHTML", "outerHTML", "insertAdjacentHTML", "write", "writeln",
    "eval", "Function", "setTimeout", "setInterval", "Object.prototype",
}


def _injects_in_fragment(candidate: Candidate) -> bool:
    """True when ``with_param`` writes into a client-only hash route."""
    fragment = candidate.url.partition("#")[2]
    return bool(fragment and (fragment.startswith("/") or "?" in fragment))


#: Directives that can stop a script, an inline handler or a javascript: URL.
_SCRIPT_DIRECTIVES = ("script-src", "default-src")


def _page_text(obs: Observation) -> str:
    return f"{obs.snapshot.get('text') or ''}\n{obs.snapshot.get('html') or ''}"


def _query_seed(candidate: Candidate, param: str) -> str:
    """A non-empty query value already present in the candidate URL."""
    for name, value in parse_qsl(urlsplit(candidate.url).query,
                                keep_blank_values=True):
        if name == param and value:
            return value
    return ""


def csp_blocked(obs: Observation, token: str) -> dict | None:
    """The recorded CSP violation that explains why ``token`` never ran.

    This is evidence about behaviour, not about text: the browser fires
    ``securitypolicyviolation`` only when it actually refused to execute
    something. Reading the policy string would say what the page *intends*;
    the event says what happened.

    Returns ``None`` when no script directive fired for this token, so a
    detector can keep saying "inert sink" without guessing.
    """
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
        # An inline handler is refused with blockedURI 'inline' and an empty
        # sample, so the token is only in the DOM. The violation still proves
        # the browser refused to execute it.
        if blocked.lower() in ("", "inline", "eval") and token in _page_text(obs):
            return item
    return None


class DomXssDetector(Detector):
    name = "dom_xss"
    category = "CLIENT"

    def probes(self, candidate: Candidate) -> list[Probe]:
        probes: list[Probe] = []
        client_fragment = _injects_in_fragment(candidate)
        for param in candidate.params:
            for template in (
                '<img src=x onerror="window.__UDJAT__.hit(\'dom_xss\',\'{t}\')">',
                "<svg/onload=window.__UDJAT__.hit('dom_xss','{t}')>",
                # A sink that writes into an existing <option>/<select> needs a
                # context break before the handler can run.  Still generic: no
                # target name, just the tag pair that is being escaped.
                "</option></select><img src=x onerror=\"window.__UDJAT__.hit('dom_xss','{t}')\">",
                # Single-quoted attribute context: close the quote, close the
                # tag, then use a handler that needs no further quotes.
                "'><svg/onload=window.__UDJAT__.hit('dom_xss','{t}')>",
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
                    extra={"vector": "markup", "client_fragment": client_fragment},
                    note="markup injection whose handler calls the page-side canary",
                ))
            # A parameter can also be consumed as a URL rather than as markup:
            # an inline handler that assigns it to location executes a
            # javascript: URL on click.  Generic sink class, no target name.
            token = new_token("xssjs")
            payload = f"javascript:window.__UDJAT__.hit('dom_xss','{token}')"
            probes.append(Probe(
                detector=self.name,
                candidate_url=candidate.url,
                url=candidate.with_param(param, payload),
                token=token,
                param=param,
                payload=payload,
                action="click_location_anchor",
                extra={"vector": "javascript-url", "client_fragment": client_fragment},
                note="javascript: URL consumed by a location handler, clicked once",
            ))

            # A server may validate the query value while the page's client-side
            # code reads the whole URL.  A fragment is never sent to the server,
            # so a valid seed value can pass the server check while the fragment
            # still reaches a sink such as location.href + document.write.
            seed = _query_seed(candidate, param)
            if seed and not client_fragment:
                for template in (
                    "'><svg/onload=window.__UDJAT__.hit('dom_xss','{t}')>",
                    "'><img src=x onerror=\"window.__UDJAT__.hit('dom_xss','{t}')\">",
                ):
                    token = new_token("xss")
                    payload = template.format(t=token)
                    probes.append(Probe(
                        detector=self.name,
                        candidate_url=candidate.url,
                        url=candidate.with_fragment(payload),
                        token=token,
                        param=param,
                        payload=payload,
                        extra={"vector": "fragment-markup",
                               "client_fragment": True, "seed": seed},
                        note=("fragment payload after a valid query seed; the "
                              "fragment is client-only"),
                    ))
        return probes

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:
        hit = hits_of(obs, "dom_xss", probe.token)
        if not hit:
            return None
        where = hit[0]
        if probe.extra.get("vector") != "javascript-url":
            # Executing server-rendered markup is reflected XSS, not DOM XSS.
            # A DOM finding needs the canary to have passed through one of the
            # page's own markup/code sinks.
            through = [e for e in sink_events(obs, probe.token)
                       if str(e.get("sink")) in _EXECUTABLE_SINKS]
            if not through:
                # A fragment route is never sent to the server: execution of a
                # payload injected there is client-side by construction.  The
                # exact sink may be hidden behind a framework binding we do not
                # instrument, so this is explicitly medium confidence, not a
                # claim about a named sink.  A normal query keeps the stricter
                # rule: execution alone could be server-rendered reflection.
                if not probe.extra.get("client_fragment"):
                    return None
                return Finding(
                    detector=self.name,
                    category=self.category,
                    url=probe.candidate_url,
                    param=probe.param,
                    source=f"URL fragment parameter {probe.param!r}",
                    sink="client-only URL fragment → script execution (sink not instrumented)",
                    evidence=(
                        f"canary {probe.token} executed from the client-only fragment "
                        f"(hit at {where.get('url')})",
                        "the fragment is never sent in the HTTP request; execution is "
                        "therefore DOM-side, though the exact sink was not observed",
                        f"payload injected through {probe.param!r}: {probe.payload}",
                    ),
                    confidence="medium",
                )
            return Finding(
                detector=self.name,
                category=self.category,
                url=probe.candidate_url,
                param=probe.param,
                source=f"URL parameter {probe.param!r}",
                sink="DOM HTML sink followed by script execution",
                evidence=(
                    describe_event(through[0]),
                    f"canary {probe.token} executed in the page (hit at {where.get('url')})",
                    f"payload injected through {probe.param!r}: {probe.payload}",
                ),
                confidence="high",
            )
        if probe.extra.get("vector") == "javascript-url":
            return Finding(
                detector=self.name,
                category=self.category,
                url=probe.candidate_url,
                param=probe.param,
                source=f"URL parameter {probe.param!r} consumed as a URL",
                sink="javascript: URL executed by a location handler on click",
                evidence=(
                    f"canary {probe.token} executed after clicking an inert anchor whose "
                    f"inline handler assigns {probe.param!r} (hit at {where.get('url')})",
                    f"payload: {probe.payload}",
                ),
                confidence="high",
            )
        return None

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        if hits_of(obs, "dom_xss", probe.token) and probe.extra.get("vector") != "javascript-url":
            return (f"canary {probe.token} executed but no page-side markup sink wrote "
                    "it — server-rendered reflection, not DOM XSS")
        blocked = csp_blocked(obs, probe.token)
        if blocked:
            # The old message offered "CSP or an inert sink" as a guess. The
            # violation event names which one, and it means the probe cannot
            # tell a safe page from a vulnerable one behind this policy — a
            # clean result here would be false.
            return (f"canary {probe.token} was injected but Content-Security-Policy "
                    f"directive {blocked.get('directive') or '(unnamed)'} blocked its "
                    "execution — CSP is why nothing ran, not an inert sink; this "
                    "probe cannot distinguish a safe page from a vulnerable one "
                    "behind this policy")
        events = sink_events(obs, probe.token)
        if events:
            return (f"canary {probe.token} reached {describe_event(events[0])} "
                    "but no script executed (no CSP violation was recorded — the "
                    "sink is inert or the handler was stripped)")
        return ""


DETECTOR = DomXssDetector()
