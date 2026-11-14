# Phase 2 — Agent B: cookie evidence → `csrf`

**Date:** 2026-10-27 · **Agent:** B · **Tag:** `dvwa14-p2` · **Result:** `csrf` **OK rank1** on medium and high (11/16 each, was 10/16)

## 1. The number in REQUEST-002 was measured with the forbidden mechanism

REQUEST-002 cites `+2 suggestions / +4 modules`, score `0.3748–0.3769`, margin
`0.025`, from `labs/dvwa-levels/measure_cookie_projection.py`. I read that
script before implementing. Its patch is:

```python
def patched(finding):
    out = original(finding)
    ...
    if entry.get("cookies"):
        out.setdefault("hdr:set-cookie", (1.0, "hdr"))   # <-- the banned token
```

So the projection describes **`hdr:set-cookie`** — the token the lead rejected
as "true of any login response in the world" — not `cookie:no-samesite`. Two
consequences, both worth stating before any code:

1. The cited number was evidence for a design that was already refused.
2. That token is not merely too broad; it is **unreachable**. The capture
   redacts `set-cookie`, and `findings_with_cookies`/`hdr:set-cookie` appears in
   **0** stored scans. A draft anchored on it could never fire from real data.

I did not reuse the number. Everything below is measured on the shipped code.

## 2. What shipped (my half of REQUEST-002)

`app/playbook_engine.py`:

- **New structural namespace** `cookie:<attr>`, closed list of four values
  (`no-samesite`, `no-httponly`, `no-secure`, `samesite-none-insecure`),
  recognised in playbook text by `_COOKIE_TOKEN_RE`, class `cookie`, added to
  `TIER_B_CLASSES` and `EVIDENCE_CLASS_MULTIPLIER` (1.25, same as `hdr`).
- **`_response_tokens`** derives the flags from `entry["cookies"]` — the
  per-cookie facts A's whitelist now carries — via `_cookie_attribute_tokens`.
  Values are never read; the facts are name/samesite/secure/httponly only.
- **`set-cookie` is skipped in the header loop, explicitly.** My first test
  failure proved this needed enforcing rather than assuming: with a `set-cookie`
  header in the block, the header loop *did* emit `hdr:set-cookie`. It is now
  skipped by name, with the reason in a comment. Redaction was doing that job by
  accident.

**One deliberate deviation, and why:** `cookie:no-secure` is emitted only when
the response scheme is `https`; unknown fails closed. On a plain-HTTP origin a
missing `Secure` is *correct* (setting it makes the cookie undeliverable), so
flagging it there would fabricate a signal. `no-httponly` and `no-samesite` are
emitted on both schemes because each names a defence that is absent regardless
of transport. This makes the token set slightly narrower than
`signals._cookie_flags`, which has no scheme context.

`playbooks_drafts/csrf-detection-methodology-state-changing-endpoint-with-no-a.yaml`:

- The step that inspects `Set-Cookie` now names `cookie:no-samesite` as the
  matcher token. Without this the token had **no counterpart**: no playbook in
  the library spelled `cookie:*`, so emitting it changed nothing (verified —
  the inventory of that draft contained only `hdr:set-cookie`, which is dead).
  This is a narrowing, not a weakening: the draft's own verification already
  required "the session cookie lacks SameSite=Strict".
- `exclude: [/login]` — see §5.

## 3. Measurement A — the four-level reference, before/after

`dvwa13` (the frozen reference set) has cookie captures but no cookies in its
findings, so the harness injects them from `endpoint_captures` — the same value
a fresh scan writes — and holds findings fixed. Harness:
`labs/duo-round5/agent-b/measure_cookie_narrow.py`.

| level | findings | suggestions before → after | material added | outside `/vulnerabilities/csrf` | score | margin |
|---|---|---|---|---|---|---|
| low | 106 | 5 → 7 | +2 | 0 | 0.3761 | +0.0261 |
| medium | 108 | 5 → 7 | +2 | 0 | 0.3761 | +0.0261 |
| high | 108 | 5 → 7 | +2 | 0 | 0.3748 | +0.0248 |
| impossible | 104 | 5 → 7 | +2 | 0 | 0.3769 | +0.0269 |

Both new rows are the same playbook on `/vulnerabilities/csrf/` and
`/vulnerabilities/csrf/test_credentials.php`. **Zero** material change outside
the csrf module, on all four levels.

Notable: the narrow token reproduces the banned projection's score range
(0.3748–0.3769) almost exactly. The projection was wrong about the *mechanism*,
but its *magnitude* holds — so the design change costs nothing in detection on
this target while removing the universal-login freebie.

**Margin: +0.0248 to +0.0269 — below 0.05, so the prompt's own rule says this
is not a safe single-run number.** The score spread across four independent
populations is 0.0021, i.e. 1/12 of the margin, so the crossing is not
borderline in practice. It is still fragile by the written rule, and every
number above carries that label.

## 4. Measurement B — the live scans (`dvwa14-p2`)

Fresh scans, real crawl, cookie facts written by A's whitelist (34–35 captures
with cookies, findings 108/108):

| level | captures | forms | params | matches | HIT | csrf |
|---|---|---|---|---|---|---|
| medium | 61 + 3 err | 18 | 10 | 23 | **11/16** | **OK rank1** |
| high | 63 + 3 err | 16 | 10 | 21 | **11/16** | **OK rank1** |

Stored match reason (from `playbook_matches.result`, p2-medium):

```
matched 2 keyword(s) [csrf [Tier A], no-samesite (cookie) [Tier B]] (score 0.43 x prior 1.00 = 0.43)
```

That string is the proof the hit came from the **matcher** (my path) and not
from A's `_bridge_session_and_csrf` csrf half.

Module-by-module vs p0: only `csrf` changed (`--` → `OK`). Every other cell is
identical — brute/exec/fi/upload/sqli/sqli_blind/xss_d/xss_r/xss_s/open_redirect
`OK`, `weak_id` none, `csp` --/none, `javascript` --, `authbypass` none,
`cryptography` none. **Zero regression.**

### One match change that is NOT mine

`p0 → p2` on medium is 22 → 23 matches, not 22 → 24: the 2 csrf rows arrived
and `weak-session-id-probe` on `discovered_cookie` at `/` disappeared. That loss
is **A's Phase 3 rewrite** of `_bridge_session_and_csrf` in `app/scan.py` (its
docstring now says the name-match rule "is removed here"), which landed between
my p0 and p2 scans. I am not claiming it as my win, and it is not a regression
from my change — `weak_id` reads `none` in both phases.

## 5. Control — and the false positive it caught

The control rule is "new suggestions on a non-DVWA target must be zero or
justified one by one". A frozen control was **impossible**: every stored
non-DVWA project (`real-ginandjuice*`, `real-firingrange*`, `cybergym-*`,
`matrix-all`) has **0** cookie facts in its captures, so injecting nothing and
observing nothing would prove nothing. I ran a fresh PilotLab scan instead
(127.0.0.1:8081, 41 captures, all with cookie facts).

First result: **1 cookie-anchored suggestion, and it was a false positive.**

```
csrf-detection-...-no-a   /login/
  matched 1 keyword(s) [no-samesite (cookie) [Tier B]] (score 0.55)
```

Why it happened: `_tier_gate` admits a pair on **one Tier-B hit**, so the cookie
token alone was enough — no route word required. Any endpoint that sets a
SameSite-less cookie became a csrf candidate. This is the *same failure class*
the lead predicted for `hdr:set-cookie`, inherited in smaller form: the problem
is not only token breadth, it is **single-Tier-B admission**.

Fix applied: `exclude: [/login]` on the draft, which is exactly what its own
technique text already said ("a LOGIN form is excluded: it creates a session
rather than changing state"). It is machine-readable scope, not a scoring
change.

After the exclusion, re-matched on the same frozen PilotLab findings:

```
suggestions 34 -> 33      csrf rows 1 -> 0      cookie-anchored 1 -> 0
```

Re-checked DVWA after the exclusion: p2-medium 7 suggestions / 2 csrf at
0.3761, p2-high 7 / 2 at 0.3754 — unchanged.

### Residual risk, stated plainly

`cookie:no-samesite` is still a single-anchor admission. On a target that sets
a SameSite-less cookie on any endpoint that is not `/login`, the csrf playbook
can be suggested without a route word. Only **one** control target was measured,
so the FP rate is "0 of 33 suggestions on PilotLab", not a population estimate.
Removing the class properly needs either a second required anchor (engine
change, wider blast radius) or a per-playbook "Tier A required" flag. Both are
bigger than this phase and are recorded as follow-ups, not done here.

## 6. Tests

`tests/test_cookie_evidence.py` (12 tests): scheme gate;
`samesite-none-insecure`; well-configured cookie yields nothing; junk facts;
namespace parsing; cookie facts reach `_response_tokens`; **`hdr:set-cookie` is
never promoted even when the header is present** (this test failed first and
forced the explicit skip); csrf route suggested; `/login` excluded; no cookie
facts -> no suggestion.

Run: `77 tests OK` together with `test_matcher_evidence`,
`test_playbook_category_enum`, `test_doc_copy_guard`.

## 7. Files touched

- `app/playbook_engine.py` — cookie namespace, `_cookie_attribute_tokens`,
  `_response_tokens` call, `set-cookie` header skip, class weight, Tier-B set.
- `playbooks_drafts/csrf-detection-...-no-a.yaml` — token named in the step,
  `exclude: [/login]`.
- `tests/test_cookie_evidence.py` — new.
- `labs/duo-round5/agent-b/{measure_cookie_narrow.py,run_control_pilot.py}` — new.

`app/scan.py` and `app/crawl_modes.py` were **not** touched by me (A's files).

## 8. Exit criteria

| criterion | status |
|---|---|
| `csrf` = OK in all four levels | **met** — dvwa13 all four (0.3748-0.3769) + live p2 medium/high |
| zero regression | **met** — every other cell identical to p0 on both levels |
| control: new suggestions zero or justified | **met after a fix** — 1 FP found, excluded, 0 remaining |
| margin stated | **met** — +0.0248..+0.0269, labelled fragile |

## 9. What I would not claim

- Not "4 modules gained" in the abstract. On DVWA the module count went
  **10 -> 11** per level; the "+4 modules" in REQUEST-002 counted all four
  levels at once, which is consistent but must not be quoted as a per-level gain.
- Not a precision number. One control target, thirty-three suggestions, one FP
  found and fixed. That is an anecdote, not a rate.
