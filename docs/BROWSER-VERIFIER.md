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
| `app/browser/detectors/*.py` | one module per class: DOM XSS, CSTI, prototype pollution, DOM redirect, link execution, data manipulation, link manipulation, JS versions |
| `app/browser/runner.py` | probe planning, N-run confirmation, page budget, stop conditions |
| `app/browser/report.py` | JSON + Markdown evidence report |
| `app/browser/cli.py` | `python -m app.browser` |
| `labs/browser-lab/server.py` | local sink fixtures used by the tests and by the gate commands |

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
5. Add a fixture page to `labs/browser-lab/server.py` and a live test in
   `tests/test_browser_live.py`; add any pure-logic test to
   `tests/test_browser_layer.py`.

A detector never opens a page, never changes the guard and never writes a
finding directly. If it needs a new evidence source, add a sink hook in
`instrumentation.py` and a name in `DEFAULT_SINKS`; the hook is then
config-controllable like every other one.

## Session reuse (optional)

The browser can reuse an existing, host-locked Udjat session without printing
or storing cookies itself:

```bash
python -m app.browser --url http://dvwa.local/vulnerabilities/xss_d/ \
  --param default --allow-host dvwa.local \
  --session dvwa --session-project <project>
```

Cookies are read from the project's `sessions.json`, installed into the fresh
context, and never appear in logs or reports. If the session is stale the
browser ends on `login.php`; the report will show zero findings, and the session
must be refreshed outside the browser layer.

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
