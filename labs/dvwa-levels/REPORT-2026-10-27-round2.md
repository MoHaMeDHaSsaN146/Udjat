# Round 2 — what moved, what was rejected, what needs your decision

Date: 2026-10-27. Branch `dvwa-levels/four-level-assessment`. Nothing pushed.
Commit for this round: **`ee6545b`** (3 files, +111/−21).

---

## 1. Applied and committed — option A

`app/scan.py` `_input_candidates`: a page whose **route** names a vulnerability
class is the one place where an ordinary field name is mechanism evidence. Two
clauses follow: the generic-name gate stops dropping the field, and a `<select>`
is no longer skipped.

| level | before | after |
|---|---|---|
| low | 7/17 (41 %) | **9/17 (53 %)** |
| medium | 5/17 (29 %) | **9/17 (53 %)** |
| high | 5/17 (29 %) | **7/17 (41 %)** |
| impossible | 7/17 (41 %) | **9/17 (53 %)** |

8 improved cells, **0 regressed**. Average **35 % → 50 %**.
Recovered: `xss_r`, `xss_d` (all levels) and `sqli`, `sqli_blind` (medium, via
the `<select>` clause — the match log shows
`form/param bridge: id (select, POST)` → `id` ∈ `_SQLI_INPUTS` → sqlmap).

Also committed: the `budget.py` quarantine fix and the AV `skipTest`.

---

## 2. Measured and **rejected** — the CSRF rule

### What was proposed

`opencode4-csrf-token-missing` (category `SESS`, loads fine) has a prose
indicator, and CSRF is a property of a **missing** token — no token match can
express absence. So it needs a bridge rule: *a state-changing form with no
anti-CSRF field*.

### What the measurement says

`labs/dvwa-levels/propose_rules.py`, four levels:

| level | fires on | verdict |
|---|---|---|
| low | `/brute`, `/captcha`, `/cryptography` ×2, `/csrf` | 5 |
| medium | `/brute`, `/captcha`, `/csrf` | 3 |
| high | — | **0** |
| impossible | — | **0** |

The high/impossible silence is *correct and principled*: DVWA adds a
`user_token` field there, so "no token field" is exactly the defence boundary.
That part is genuinely good.

### Why it is still rejected

`labs/dvwa-levels/measure_live_rules.py` against the non-DVWA PilotLab
(`127.0.0.1:8081`), parsed from its real HTML:

```
/password-reset   POST  CSRF  ['email']
TOTAL  csrf-missing=1
```

One fire, and it is a **likely false positive**: the lab sets
`SameSite=Lax`, which is a real CSRF defence, and it is invisible to the rule
because the capture never records cookie attributes. A token-less form is not
evidence of CSRF on a modern app; `SameSite` and `Origin` checks are.

On DVWA the rule would also fire on `/brute` and `/cryptography` — technically
token-less state-changing forms, but not the class the playbook describes.

**Verdict: the rule cannot be made precise with the evidence we capture.**
Applying it would trade 2 modules on the benchmark for unmeasurable noise on
real targets — the exact trade the project's rules exist to prevent.

**What would make it work:** capture `SameSite` on the session cookie and the
`Origin`/`Referer` the form is submitted with. Then the rule becomes
*state-changing form AND no token AND no SameSite AND no Origin check*, which
is a defensible finding. That is a capture-layer change, not a rule change.

---

## 3. Measured and **deferred to you** — option B (login throttle)

Refined after measuring: the first version ("any form with a password field")
fired on password-*change* forms too, which is a wrong playbook. Requiring an
identity field **and** excluding token fields narrows it to real logins:

| level | fires on |
|---|---|
| low | `/login.php`, `/vulnerabilities/brute/` |
| medium | `/login.php`, `/vulnerabilities/brute/` |
| high | `/login.php`, `/vulnerabilities/brute/` |
| impossible | `/login.php`, `/vulnerabilities/brute/` |

Exactly 2 per level, and `brute` is the expected playbook → **+1 module at every
level**.

Non-DVWA control (PilotLab, real HTML):

```
/login       POST LOGIN ['username','password']
/login/      POST LOGIN ['username','password']
/profile     POST LOGIN ['username','password']   <- serves the login page when unauthenticated
/profile/email POST LOGIN ['username','password'] <- same
TOTAL login-throttle=4
```

Two of the four are the same form served at redirect targets, so a real host
gets ~4 suggestions where 1–2 are meaningful. Noisy, but every one of them *is*
a login surface — this is over-reporting, not a wrong class.

**Projected if approved: 10/10/8/10 = 38/68 = 56 %.**

Decision needed: is "4 login-throttle suggestions on a host with 2 real login
pages" acceptable noise? If not, the fix is dedupe by form identity
(action + field set) rather than by route, which is a small extra change.

---

## 4. Measured and **rejected** — narrowing the dalfox indicator

Your question: can the shared `dalfox-xss-probe` indicator be narrowed without
losing `xss_s` at any level?

**It can — and it would change nothing at all**, because `xss_s` does not depend
on that indicator. Every dalfox match on DVWA comes from the form/param
**bridge**, not from the matcher:

```
dalfox-xss-probe | /instructions.php        | form/param bridge: doc (query, GET)
dalfox-xss-probe | /vulnerabilities/javascript | form/param bridge: phrase (text, POST)
dalfox-xss-probe | /vulnerabilities/xss_d/  | form/param bridge: default (select, GET)
dalfox-xss-probe | /vulnerabilities/xss_r/  | form/param bridge: name (query, GET)
dalfox-xss-probe | /vulnerabilities/xss_s/  | form/param bridge: txtName (text, POST)
```

So narrowing the indicator neither loses `xss_s` nor fixes the wrong-playbook
cases — `javascript` (`phrase`) and `csp` (`include`) are wrong because of
`_input_playbook`'s name→class mapping, not because of the playbook.

**Verdict: leave `dalfox-xss-probe` untouched.** Editing a shared indicator
would alter behaviour for every target that uses it, for zero measured gain.
The wrong-playbook cases are the honest cost of name-based mapping and are
already marked `--` (not counted as hits) in the matrix.

---

## 5. Not reachable this round — with the technical detail for next time

### `weak_id` — blocked by a privacy decision, not by effort

The capture **redacts `Set-Cookie`** on purpose (`app/crawl_modes.py:92`
redacts `cookie|authorization|token|api-key|secret|csrf|session|set-cookie`).
Measured: the `weak_id` finding has `cookies? False` in both the anon and auth
response blocks. So the session identifier is never stored, and no rule can
judge its strength.

This needs a **derived** collector, not a stored one:
- capture the cookie **length** and a **uniqueness/entropy** estimate across
  N requests, never the value;
- a sequential/short ID is then a structural signal (`weak-session-id-probe`);
- it must run in `app/collectors/` and write a `body`/`status`-class evidence
  token, not a new field.

That is a new collector plus a decision about what derived statistics may be
stored. **Open item.**

### `captcha` — there is no playbook to match

`grep -il captcha playbooks/ playbooks_drafts/` returns **nothing**. The
expected playbook in the matrix, `otp-rate-limit-check`, is about 2FA/OTP entry
(`indicator: "a 2FA/OTP entry step is observed"`), not captcha bypass. DVWA's
captcha module is a *captcha-bypass* exercise.

So this is a **coverage gap, not a detection gap**: the library has no playbook
for the class. The matrix entry `EXPECT["captcha"]` is arguably wrong. Needs a
new playbook (content work) before any rule is worth writing. **Open item.**

### `authbypass` — needs a second role, not a signal

Measured capture for `/vulnerabilities/authbypass/`:

```
anon  status 302  location ../../login.php
auth  status 200  location -
```

That is correct access control, not a bypass. DVWA's module is about a
*low-privileged* user reaching admin data — the evidence needed is a
**comparison between two roles**, and `sessions.py` already supports named
sessions with roles. `authorization-matrix` and `role-page-access-probe` both
exist as playbooks. What is missing is the collector that replays the same
route under two roles and compares.

That is a real feature (multi-role capture), not a rule. **Open item.**

---

## 6. Totals

| state | low | medium | high | impossible | average |
|---|---|---|---|---|---|
| confirmed today (committed) | 9/17 | 9/17 | 7/17 | 9/17 | **50 %** |
| + option B (login throttle) | 10/17 | 10/17 | 8/17 | 10/17 | 56 % |
| + `weak_id` collector | 11/17 | 11/17 | 9/17 | 11/17 | 62 % |
| + `captcha` playbook | 12/17 | 12/17 | 10/17 | 12/17 | 68 % |
| + `authbypass` two-role collector | 13/17 | 13/17 | 11/17 | 13/17 | 74 % |

CSRF is excluded from the total on purpose: even with a perfect rule it can
only fire at low and medium, because at high/impossible DVWA *has* the token
and the correct answer is silence.

### A caveat about the target itself

At `high` and `impossible` several DVWA modules are genuinely **not
vulnerable** — CSRF has a token, SQLi has no form, the captcha flow is
protected. The matrix counts a correct silence as a miss. So 17/17 is not
necessarily the right goal; the honest ceiling is closer to the 74 % above,
and some of the remaining gap is the benchmark being wrong rather than the tool.

---

## 7. Needs your decision

| # | item | numbers | risk |
|---|---|---|---|
| 1 | **Option B** — queue `login-throttle-probe` per login form | +4 modules, 50 % → **56 %** | over-reports (~4 suggestions per host, 2 real) |
| 2 | **Dedupe login suggestions by form identity** first, then option B | same +4, fewer duplicates | small extra change |
| 3 | CSRF rule | +2 (low/medium only) | **not recommended** — likely FP without SameSite/Origin capture |
| 4 | `weak_id` derived-cookie collector | +4 | new collector + privacy decision |
| 5 | `captcha` playbook | +4 | content work; `EXPECT` entry likely wrong |
| 6 | `authbypass` two-role collector | +4 | new feature |

Nothing from 1–6 is applied. Only item 1/2 is small enough to ship in a
follow-up like option A; 4–6 are new capabilities.
