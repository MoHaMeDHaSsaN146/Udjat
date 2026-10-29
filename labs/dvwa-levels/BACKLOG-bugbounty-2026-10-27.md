# Backlog — Udjat for real bug bounty (not DVWA)

Date: 2026-10-27
Scope: the open items from rounds 1–4, re-ranked by what matters on a real
program instead of by what moves the DVWA number.

## How this was ordered

Three axes, as asked:

* **Time** — S (< 2 h), M (½–1 day), L (2–3 days), XL (> 1 week). Calibrated
  against this round, where one bridge + one playbook + 15 tests + a four-level
  measurement took about 2 hours.
* **Value** — how often the class pays on a real program, and how much of it
  the tool can already reach.
* **Risk** — probability of a false positive, or of a dangerous request, on a
  target nobody described to us.

Order is value per unit of (time × risk), with one tie-breaker: **anything that
silently loses data we already fetched goes first**, because every later rule
inherits that hole.

Everything below was checked against the code today, not recalled. Where I am
guessing, it says so.

---

## Tier 1 — hours, and they unlock capability that already exists

### 1. CORS: the 5 dead files + two headers that are never captured — S

Measured (`labs/dvwa-levels/dead_playbooks.py`): **316 yaml files on disk, 311
load, 5 dead** — and all five are the same one-line cause, `category: CORS`
which is not in the schema enum:

```
opencode4-cors-expose-headers-wildcard
opencode4-cors-http-origin
opencode4-cors-methods-wildcard
opencode4-cors-null-origin
opencode4-cors-wildcard-credentials
```

They are the only dead files in the library, so this single fix is the whole
"revive dead playbooks" class.

**But the enum fix alone revives four, not five.** `SAFE_HEADERS` in
`app/crawl_modes.py` captures `access-control-allow-(origin|credentials|methods)`
and stops there. `access-control-expose-headers` and
`access-control-allow-headers` are **never stored**, so
`opencode4-cors-expose-headers-wildcard` would still be unfireable after the
rename. `vary` is missing too, which is the header the existing
`cache-poisoning-probe` needs.

* value: **5** — CORS misconfiguration (wildcard + credentials, `null` origin,
  reflected origin) is one of the most consistently paid classes, and the tool
  already has `cors-live-probe` and the bridge that sees the observed policy.
* risk: **2** — the rules are narrow (exact header values), and the enum change
  touches nothing else. The real risk is enabling five playbooks that have
  never fired, which is why they need one corpus run before shipping.
* uncertainty: low on effort, **medium on precision** — five unmeasured
  playbooks can only be judged by running them over the non-DVWA corpus.

### 2. Duplicate response headers are collapsed at capture time — S

`app/crawl_modes.py:237`: `dict(response.headers.items())` keeps **only the
last** value of any repeated header. The checks path already knows this and
works around it (`checks.fetch_form_state` uses `headers.get_all("Set-Cookie")`,
with a comment saying so); the capture path does not.

What is lost on a real target: the second and third `Set-Cookie` (so the cookie
inventory is incomplete), duplicate `Access-Control-Allow-Origin`,
`WWW-Authenticate` with two schemes, `Link`.

* value: **4** — it is not a new capability, it is data we already paid for and
  threw away, and every cookie/CORS rule downstream inherits the loss.
* risk: **1** — strictly more data, no new claim.
* uncertainty: low. The fix is the same `get_all` + fallback already written in
  `checks.py`.

---

## Tier 2 — a day or two, and they are the classes that actually pay

### 3. CSRF: a forgery probe, and a general playbook to go with it — M

What exists: `checks.fetch_form_state` already pulls CSRF tokens from hidden
inputs and `<meta csrf-token>`, and round 4 captures `SameSite`/`Secure`/
`HttpOnly` per cookie. What does **not** exist is any test of whether the
server *rejects* a forged request.

The missing piece is one bounded comparison: baseline state-changing POST with
its token → same POST with the token removed **and** `Origin: https://canary.invalid`
→ compare status/body shape. Three outcomes, and the third is the honest one:
accepted (finding), rejected by token (not vulnerable), rejected by something
else (inconclusive).

This is also where "rewrite the CSRF playbook to be general" belongs. The
current draft is literally a truncated PortSwigger title
(`csrf-detection-methodology-state-changing-endpoint-with-no-a`), which is why
it is unreadable and why its indicator is a methodology sentence rather than an
observation.

* value: **4** — CSRF is a standard finding on every program; severity is
  usually low, but it is cheap to report and it chains.
* risk: **3** — it sends state-changing requests. Must be canary-only, must
  never touch a real record, and must stop at the first 2xx. This is the one
  item in the list where the risk is operational, not statistical.
* uncertainty: **medium on effort** — the probe itself is a day; deciding which
  endpoints are safe to touch is the part I cannot size from here.

### 4. authbypass: a second role side, not a new subsystem — M–L

I called this "large" in round 4. That was wrong, and the code says so:

* `app/sessions.py` already stores named sessions **with a role field**, host
  locked, and hands back a cookie header via `jar_for(project, name, host)`.
* `app/authz.py` already runs a bounded authorization matrix
  (`AUTHZ_MAX_COMBINATIONS = 20`, `AUTHZ_MAX_REQUESTS = 60`) with canary
  evidence, plus `mutate_known_id` for operator-supplied IDOR values.
* the capture already stores two sides per endpoint (`anon_json`, `auth_json`).

The only genuinely missing thing is a **third side**: role-B cookies, the same
route, and a shape comparison against role-A. That is a schema change on
`endpoint_captures` (or a small side table) plus one comparison rule.

* value: **5** — BOLA/IDOR is the highest-paying, most common class on modern
  programs, and the tool is one column away from it.
* risk: **3** — a second role legitimately seeing a page is not a bypass, so
  the verdict must be "differs in shape" and never "different role saw 200".
* uncertainty: **medium** — the migration is the unknown, not the logic.

---

## Tier 3 — needs a decision before code

### 5. weak_id: derived session statistics — M

Needs a collector that records **length + entropy/uniqueness across N
requests** and never the value, plus the privacy decision about which derived
statistics may be stored at all. The existing `weak-session-id-probe` only
handles plain decimal sequences, which almost no modern framework emits.

* value: **3** — session predictability is real but rarer now; most paid
  session findings are cookie-attribute issues, which round 4 already captures.
* risk: **1** — statistical, no requests beyond N samples.
* uncertainty: **high on value** — this is the item I would most expect to
  build and then never see pay.

### 6. The tokenizer splits on hyphens — M, but do not touch it alone

`_TOKEN_RE = re.compile(r"[a-z0-9]+")` means `x-api-key`,
`access-control-allow-origin`, `g-recaptcha-response` never exist as single
tokens; they become `api`, `key`, `access`, `control`, `allow`, `origin` — and
most of those land in the web-vocabulary stoplist. This is why the CSP class
needed a bridge instead of a matcher rule, and why the captcha provider-field
playbook measured 0.0000 on all four real shapes.

* value: **4** — it silently weakens matching for every hyphenated identifier,
  which on real targets is most of them.
* risk: **5** — it changes *every* score in the system. Doing this without its
  own full measurement round would invalidate every number we have.
* uncertainty: low on the defect, **very high on the side effects**.

### 7. `finding_df` makes scores corpus-coupled — M

`match_all` folds a per-scan document frequency into the evidence score
(`playbook_engine.py:1601`). Round 4 measured the consequence the hard way: the
same target, same code, two runs, and four marginal pairs appeared and
disappeared. On a real program this means two scans of the same site can
disagree about the same endpoint.

* value: **4** — it is the difference between a tool whose output you can trust
  across a retest and one you cannot.
* risk: **4** — any smoothing change moves thresholds globally.
* uncertainty: medium; it belongs in the same measured round as item 6.

---

## Tier 4 — deliberately last

### 8. Real captcha (state machine) — XL

Multi-step, multi-request, session-bound, and the payoff on a bounty is usually
a chain step rather than a reportable finding. Highest request volume, highest
lockout risk, lowest expected payout. Keep it as a draft with a stated scope
limit, which is where it is now.

* value: **2**, risk: **4**, uncertainty: low.

### 9. Secret **values** from JS — M, but a policy decision first

`capture_hints.extract` already pulls hosts, paths, files, objects, repos,
names, links and routes from up to 200 KB of body, and captures `creds` as
**JSON keys only, never values**. Extracting values would find hardcoded API
keys — a top bounty class — and would also mean the tool stores live
credentials in a SQLite file on the operator's disk.

* value: **5**, risk: **5** (liability, not false positives).
* uncertainty: the engineering is a day; the decision is not mine to make.

---

## Two corrections to what I told you earlier

1. **authbypass is not "large".** Sessions-with-roles, the bounded authz
   matrix and dual-side capture all exist. It is one column and one comparison
   rule. I had not read `authz.py` when I sized it.
2. **"JS body capture" is not the gap I described.** Bodies are already read
   and reduced to `capture_hints` + `body_stats`, and JS assets are captured
   (DVWA's `source/medium.js` is in the store). The real gap is narrower:
   no client-side-validation rule, and no raw body to diff.

## If there were only one day

Item 1 and item 2 in the morning (both are hours, both are pure upside), then
start item 4's migration because it is the only item on the list whose payoff
is a class that pays every week. Item 3 is a close second but it sends
state-changing requests, and that is a different kind of risk to accept.
