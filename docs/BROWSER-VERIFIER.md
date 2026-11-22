# Browser verifier

A read-only Playwright layer that turns a *candidate* from recon into a
*verified* client-side finding. It is deliberately not a crawler: it receives
URLs and parameter names, performs one isolated observation per probe, and
reports a finding only when the run's unique canary is observed at a named sink
in **every** confirmation run.

Everything it does is controlled by [config/browser-verify.yaml](../config/browser-verify.yaml).
No target, hostname or detector default is hard-coded.

## Files

| Path | Responsibility |
|---|---|
| `app/browser/config.py` | one typed config; strict keys; mandatory allowlist |
| `app/browser/guard.py` | `route()`-level allowlist/method enforcement, 429/403 stop, JSONL log |
| `app/browser/manager.py` | one Chromium process, one fresh context per observation, cleanup in `finally` |
| `app/browser/instrumentation.py` | per-probe init script: canary + sink hooks + runtime snapshot |
| `app/browser/detectors/base.py` | `Candidate`, `Probe`, `Finding`, `Detector` contract |
| `app/browser/detectors/*.py` | one module per class: DOM XSS, CSTI, prototype pollution, postMessage, DOM clobbering, DOM redirect, link execution, data manipulation, link manipulation, JS versions |
| `app/browser/runner.py` | probe planning, N-run confirmation, page budget, stop conditions |
| `app/browser/report.py` | JSON + Markdown evidence report |
| `app/browser/cli.py` | `python -m app.browser` |
| `app/browser/session.py` | host+port binding of saved Cookie/Bearer/custom auth headers |
| `app/web.py` → `/projects/<name>/browser` | operator UI; runs Chromium on the Kali host (no SSH needed) |
| `tests/test_browser_layer.py` | pure-logic tests for the detectors and the guard |

## The two proof rules

1. **Unique canary per probe.** Every probe plants `udjat<12 hex>` in exactly
   one URL parameter. A finding's evidence must contain that token at the named
   sink. A page that merely reflects the token in escaped markup proves
   nothing and is recorded as an inconclusive note.
2. **N consecutive runs.** Default `runs.confirmations: 3`. A detector that
   fires in 2 of 3 runs goes to `unconfirmed`, never to `findings`. The report
   always shows `runs_ok/runs_total` and the notes explain why a silent probe
   was silent.

Confidence is a property of the evidence, not of the detector:

* `high` — execution hit, canary in a sink argument, blocked navigation, or a
  prototype property read back from a fresh object.
* `medium` — version inferred only from a script filename (`js_versions`), or a
  weaker observation that still names the canary.

## Network guard

* `allowlist` is mandatory. Exact hosts or `*.example.com`; schemes other than
  http(s) are always refused. There is no open default.
* `methods` defaults to `GET, HEAD`. A non-safe method listed in the file still
  needs `--allow-method METHOD` on the run.
* Every refused request is appended to `data/browser-verify/guard-<stamp>.jsonl`
  and to the report under "blocked by guard".
* Any 429/403 response sets the stop reason; the runner stops before the next
  probe and exits with status 3.
* Downloads are refused at the context level; service workers are blocked.

`pacing.delay_ms` / `pacing.max_rps` govern probe traffic (documents, XHR,
fetch). Static subresources of an allowed page are not slept on — otherwise a
page with 30 assets would take minutes — but they are still allowlist-checked.

## Change behaviour without code

```bash
# one value
python -m app.browser --url https://shop.example/catalog --param q \
  --allow-host shop.example --set runs.confirmations=5

# disable one detector for a run
python -m app.browser ... --set detectors.csti=false

# widen the scope for this run only
python -m app.browser ... --allow-host new.example
```

Unknown keys and unknown detector/sink names are configuration errors, not
silently ignored. This is intentional: a typo must not disable a check.

## Add a detector

1. Create `app/browser/detectors/<name>.py`.
2. Implement:

```python
class MyDetector(Detector):
    name = "my_detector"
    category = "CLIENT"          # WSTG category
    needs_params = True

    def probes(self, candidate: Candidate) -> list[Probe]:
        token = new_token("mydet")
        return [Probe(detector=self.name, candidate_url=candidate.url,
                      url=candidate.with_param("q", token),
                      token=token, param="q", payload=token)]

    def evaluate(self, probe, obs) -> Finding | None:
        hit = hits_of(obs, "my_kind", probe.token)
        if not hit:
            return None
        return Finding(detector=self.name, category=self.category,
                       url=probe.candidate_url, param=probe.param,
                       source="URL parameter q", sink="the sink I proved",
                       evidence=(f"canary {probe.token} reached the sink",))

DETECTOR = MyDetector()
```

3. Register it in `_FACTORIES` in `app/browser/detectors/__init__.py`.
4. Add the name to `DEFAULT_DETECTORS` in `app/browser/config.py` and to the
   `detectors:` block in `config/browser-verify.yaml`.
5. Add a pure-logic test to `tests/test_browser_layer.py`. A live page test
   needs your own fixture server; none is shipped with the program.

A detector never opens a page, never changes the guard and never writes a
finding directly. If it needs a new evidence source, add a sink hook in
`instrumentation.py` and a name in `DEFAULT_SINKS`; the hook is then
config-controllable like every other one.

## Session reuse (optional)

The browser can reuse an existing, host-locked Udjat session without printing
or storing credentials itself. The session store decides whether the material
is a cookie, `Authorization: Bearer`, or both:

```bash
python -m app.browser --url http://juice.local/#/search?q= \
  --param q --allow-host juice.local \
  --session admin --session-project juice
```

`Cookie` and/or `Authorization` are read from the project's `sessions.json`,
bound to the exact host **and port**, and installed as request headers in every
fresh browser context. They never appear in logs or reports. The session store
is the single policy point: adding a future header-based auth scheme there is
automatically inherited by the browser. A stale or `https_only` mismatch is a
hard error, not a silent anonymous run.

The dashboard exposes the same capability at
`/projects/<name>/browser`: choose the URL, parameter and session, then run it
from the Kali host. It is restricted to the project's exact scheme/host/port and
GET/HEAD, so it cannot become a general-purpose requester. The response shows
findings, unconfirmed results, notes, pages and probes; `Stopped: page budget`
means the run was incomplete, not clean.

## SPA routes

SPAs often keep the vulnerable parameter in the fragment
(`https://shop/#/search?q=`). The verifier injects into the fragment query when
the fragment is a route, instead of accidentally testing the server/API path.
Use the SPA URL, not its JSON endpoint, when the challenge is client-side.

## Live acceptance (2026-11-06)

- The dashboard route `/projects/<name>/browser` launched Chromium on the Kali
  host without SSH/VNC.
- `/#/search?q=` with `dom_xss` and 3 confirmations produced a **medium** finding
  in 3/3 runs (15 pages, 5 probes). The canary executed from the client-only
  fragment; the exact framework sink was not instrumented, so the finding says
  so instead of claiming a named sink.
- The saved `admin` Bearer session was accepted by the same route on
  `/rest/user/whoami` (5 pages, 0 errors). Header values never appeared in the
  page or report.
- The earlier `/rest/products/search?q=` run was a JSON endpoint, not the SPA;
  SPA candidates now get their parameter injected inside the fragment query.

## postMessage and DOM clobbering

`postmessage` dispatches the run payload as a `MessageEvent` whose `origin` is
`https://udjat-invalid.example`, in six shapes a listener commonly reads (a bare
string, `.html`, `.data`, `.message`, and two typed envelopes), then once
through the real `postMessage` path. A hit from the forged event is the proof
that no origin check stands between a foreign window and an executable sink.
The snapshot records the origin the page accepted and the number of message
listeners, so "no listener" is a negative and "listener stayed inert" is an
inconclusive note.

`dom_clobbering` injects a named anchor through a URL parameter and reads
`window[token]` back. A named global that resolves to the injected element is
the clobbering primitive; the finding is **medium** confidence because the
impact depends on page code reading that global, which the browser cannot see.
A token that is reflected but not parsed as an element is inconclusive.

## Limitations (deliberate)

* No out-of-band (DNS/HTTP) interaction: no blind XXE/SSRF proof here.
* No POST or state-changing verification unless the operator explicitly enables
  the method for a run; the verifier is not an exploit runner.
* CSP can stop an injected handler. That is recorded as an inconclusive note,
  never as a finding.
* `js_versions` proves the version and the CVE range; it does not prove
  exploitability of that CVE on the page.
* `runs.parallel_pages` is fixed at 1 so timing-dependent flakiness cannot be
  averaged away.
