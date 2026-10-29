# Four probes on an external target: the first measured run (2026-10-26)

Target: `ginandjuice.shop` (PortSwigger's public Web Security Academy site — the
first target in this project that we did not build). Project:
`real-ginandjuice-kali3`, scan 1. Every probe was approved and executed through
the dashboard's own approval page on Kali (`GET/POST
/projects/{name}/suggestions/{id}/approve` with the tool's `confirm` checkbox),
one at a time, 60 s apart. Detection only: no dump, no data extraction, no
escalation.

## 0. What actually ran (this decides how to read the numbers)

The queue selected four probes: `sqlmap-injection-probe` on `productId`
(`/catalog/product`), `sqlmap-injection-probe` on `search` (`/blog/`),
`sqlmap-injection-probe` on `postId` (`/blog/post` — the corrected class: an
id-shaped query parameter is a sqlmap question, not a reflection question), and
`dalfox-xss-probe` on `searchTerm` (`/catalog`). `transport-hygiene-check` was
excluded as a coverage nudge, not a finding.

**Neither external binary ran.** Every check returned through the
budget-contract refusal:

```
sqlmap did not run — BUDGET BLOCKED: adapter has no enforceable shared
per-request transport; coverage incomplete
dalfox did not run — BUDGET BLOCKED: adapter has no enforceable shared
per-request transport; coverage incomplete
```

The refusal text carries no "not on PATH" note, which `_blocked_note()` appends
when the binary is missing — so both tools are installed on the box and the gate
refuses them on policy (`collectors/_shell.py:budget_blocked`: a tool is
admitted only when a bounded loopback-gateway profile exists *and* the adapter
is live-verified). That gate is deliberate (it is how per-request scope and
budget stay enforceable), but it means **the "sqlmap probe" and the "dalfox
probe" are, in every run, the in-house bounded probes**:

| probe class | what was really sent |
|---|---|
| SQLi (`sqlmap-injection-probe`) | ≤6 GETs: baseline value, `value'`, `value' AND '1'='1`, `value' AND '1'='2` (repeats only when a boolean differential appears) |
| XSS (`dalfox-xss-probe`) | 3 GETs: benign marker, `"><b>marker</b>`, `<marker>`; no script ever sent |

So the statistic below measures the in-house probes. It is not sqlmap's or
dalfox's precision, and calling it that would be wrong.

## 1. Per-probe record

| # | probe | URL submitted | requests | verdict | confidence |
|---|---|---|---|---|---|
| 1 | sqlmap → `productId` | `https://ginandjuice.shop/catalog/product?productId=1` | 4/6 | **inconclusive** — "status/body deltas do not match a stable benign baseline" | low (no conclusion, by design) |
| 2 | sqlmap → `search` | `https://ginandjuice.shop/blog/?search=q` | 4/6 | **not_found** — no error signature on `q'`, true/false controls identical | medium-low (4 GETs, boolean/error only) |
| 3 | sqlmap → `postId` | `https://ginandjuice.shop/blog/post?postId=5` | 4/6 | **inconclusive** — same unstable-baseline reason | low |
| 4 | dalfox → `searchTerm` | `https://ginandjuice.shop/catalog?searchTerm=q` | 3/3 | **not_found** — marker *is* reflected, but only HTML-encoded; `"><b>…</b>` and `<…>` never survive verbatim | **high** for this context (the probe saw the reflection and saw it encoded) |

Details worth keeping:

- Probe 4 is the strongest evidence of the four: the page echoes the marker
  (`searchTerm` reaches the response), and both markup payloads come back
  encoded. That is a real negative result about a real reflection point, not an
  untested path.
- Probes 1 and 3 are honest "I cannot tell": the catalog and the blog-post page
  change between requests in ways the probe's normaliser does not model (rotating
  values / CSRF-style churn), so the boolean controls did not line up with the
  baseline. The probe correctly refused to call that either way.
- `postId` was tested twice: the first attempt used the `http://` URL and the
  baseline came back non-2xx ("SQLi baseline unavailable; refresh session /
  inspect access gate", 1 request sent); the recorded run is the `https://` one
  with a real value.
- `productId` was tested three times, twice with **zero** traffic: the bridge's
  stored URL is the form *action* (no query), so the prefilled URL said
  `…?productId=` and the in-house probe refused ("needs an existing benign
  parameter value; no requests sent"). Fixed in `checks.prefill_fields` — a GET
  observation now appends `param=` when the URL does not already carry it — and
  the probe was then run against an endpoint row that carries `productId=1`.

Total requests to the third-party target across all attempts: **16**
(4 + 4 + 4 + 3 + 1 + 0 + 0). One request per ~60 s window, GET only.

## 2. The statistic

| outcome | n | probes |
|---|---|---|
| true positive (confirmed injection/XSS) | **0** | — |
| false positive (claimed a vuln that is not there) | **0** | — |
| inconclusive | **2** | productId, postId |
| not_found | **2** | search, searchTerm |

- **precision on this target: not computable — no confirmed positive.** 0
  positives means 0/0, and reporting "100%" or "0%" would be arithmetic theatre.
- **false-confirmation rate: 0 of 4.** Nothing the tool could not support was
  promoted; the two inconclusive results are exactly the two cases where the
  evidence did not line up.
- **conclusive rate: 2 of 4 (50%).** This is the number that actually describes
  the run, and its cause is named: the in-house boolean probe has no
  token/nonce normalisation, so a page that changes per request cannot be
  compared to itself.
- **false-negative risk is not measured.** "not_found" here means "no error
  signature and no boolean differential in four GETs"; blind, time-based,
  stacked or POST-body injection were never tested. On a deliberately vulnerable
  practice site a negative must not be read as "clean" — only as "these four
  requests said nothing".

## 3. What this changes in the product

1. **The external-tool path is unreachable, not missing.** Both binaries are
   installed on Kali and the budget gate refuses them on every call. Until a
   bounded (gateway-routed) profile exists for sqlmap/dalfox, every INPVAL
   probe is the 4-request in-house differential, and the queue's
   "sqlmap"/"dalfox" labels describe the *question*, not the engine.
2. **The in-house SQLi probe needs a stable-baseline strategy.** Two of two
   id-shaped pages came back inconclusive for the same reason. A per-request
   normaliser (strip CSRF tokens, nonces, timestamps, cache-busters; compare
   status + normalised length instead of raw text) is the missing piece, and it
   is measurable against these two URLs.
3. **Prefill is fixed** (`checks.prefill_fields` + tests in
   `tests/test_endpoint_inputs.py`): a parameterised probe now gets a URL that
   carries its parameter instead of one the tool must refuse.
4. **The routing rule is fixed** (`scan._input_playbook`): `postId`, `orderID`,
   `user_id`, `id` go to sqlmap; `valid`, `grid`, `VALID` do not; a text field
   stays a reflection question.

## 4. Reporting gap (recorded, not fixed)

The check result page shows the last request line and response excerpt once;
they are not persisted (`execution_events` stores playbook, service, tech and
verdict only; `playbook_matches.result` stores the audit line). So "the payloads
and the responses" can be reconstructed from the code path and the evidence
line, but not quoted verbatim from storage. Persisting the last exchange next to
the verdict would make this kind of report reproducible without re-sending
traffic.
