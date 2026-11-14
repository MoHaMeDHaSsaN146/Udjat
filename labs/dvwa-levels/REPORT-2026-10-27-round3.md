# Round 3 — dedupe + option B, and the captcha benchmark correction

Date: 2026-10-27. Branch `dvwa-levels/four-level-assessment`. Nothing pushed.
Committed as the single commit described in §6, after the decision in §4 was
taken: **option (a), ship with the change-form guard**.

---

## 1. TASK 1 — what was built

Two changes in `app/scan.py`, both in the form/param bridge. Neither executes
anything; both only decide which *suggestion* is queued, and every suggestion
still goes through the approval page and the same scope/rate gates.

### 1a. Dedupe by form identity

`_login_forms()` returns each login form with an `identity` of
`(action, frozenset(field names))`. The bridge dedupes on
`(host, action, field set)` instead of `(host, route, playbook)`.

Why it matters: the same form is served at every route that redirects to it.
On the PilotLab, `/login`, `/login/`, `/profile` and `/profile/email` all
render `<form action='/login'>`; a route-keyed dedupe counted four surfaces.

### 1b. Option B — queue `login-throttle-probe` per login form

A login form is an **identity slot plus a password slot**. Three guards, in
this order:

1. the form must have a `password`-typed field;
2. a `password` field named `new|conf|confirm|repeat|again|reset|retype`
   means it is a credential **change**, so it is dropped (see §4);
3. an identity field must remain after removing anti-CSRF token fields
   (`user_token` matches "user" and is not a username).

The suggestion is recorded against the identity field, and the captured
`post_fields` travel with it so the approval page prefills the real body.

---

## 2. TASK 1 — the numbers

### 2a. Four DVWA levels (`TAG=dvwa10`, 4 × ~8.6 min, fresh project per level)

| level | dvwa9 | dvwa10 | |
|---|---|---|---|
| low | 9/16 | **10/16** | +`brute` |
| medium | 9/16 | **10/16** | +`brute` |
| high | 7/16 | **8/16** | +`brute` |
| impossible | 9/16 | **10/16** | +`brute` |

**4 improved cells, 0 regressed.** Only `brute` moved, at every level, via
`login-throttle-probe` — exactly the prediction (10/10/8/10).

Same counts against the old 17-module denominator (captcha counted as a miss):
10/17, 10/17, 8/17, 10/17 → **56 %** average, which is the projected number.

Per-module trend: `TREND-2026-10-27-dvwa9-to-dvwa10.md`.

### 2b. Non-DVWA control — the dedupe is real, not theoretical

`labs/dvwa-levels/measure_login_bridge.py` imports the **production**
`scan._login_forms` and applies the same identity dedupe to live HTML on the
PilotLab (`127.0.0.1:8081`), following redirects:

```
/login          -> http://127.0.0.1:8081/login     POST field=username  NEW
/login/         -> http://127.0.0.1:8081/login/    POST field=username  DUP
/profile        -> http://127.0.0.1:8081/login     POST field=username  DUP
/profile/email  -> http://127.0.0.1:8081/login     POST field=username  DUP

RAW=4  DEDUPED=1  collapsed=3
```

4 → 1, measured on the running app. The three collapsed rows are the same form
served at redirect targets.

---

## 3. The rule against every stored target (Hard Rule 8 evidence)

`labs/dvwa-levels/measure_login_corpus.py` runs the production function over
every project that has an endpoint inventory: **84 projects**.

Non-DVWA only (42 projects):

| state | fires | |
|---|---|---|
| rule without the change-form guard | 42 | |
| rule with the guard | **38** | 4 wrong-playbook fires removed |

Every remaining fire is a real login surface (`/login`, `/login.php`,
`/account`, `/c2/login`, `/profile`, plus obfuscated login routes in the
`matrix-all*-renamed` labs).

---

## 4. ⚠️ The false positive this round found — decision needed

While measuring the rule against the corpus I found a new wrong-playbook case
that DVWA cannot show, so per the brief I stopped before committing.

**What fires:** an account-recovery / password-reset form that carries an
identity field:

```
matrix-all-renamed      /alt/191/account-recovery-reset   username + new_password
matrix-all195-exact     /docs/account/reset               username + new_password
matrix-all195b-exact    /docs/account/reset               username + new_password
matrix-all195b-renamed  /alt/191/account-recovery-reset   username + new_password
```

A throttle probe on a password-reset form answers no question — it is not a
login surface, so `login-throttle-probe` is the wrong playbook there.

**The guard (already written, measured, not committed):**

```python
_CHANGE_PASSWORD_RE = re.compile(
    r"new|conf|confirm|repeat|again|reset|retype", re.I)
...
if any(_CHANGE_PASSWORD_RE.search(str(f.get("name") or ""))
       for f in fields
       if str(f.get("type") or "").lower() == "password"):
    continue
```

**Measured effect:**

| | before | after |
|---|---|---|
| non-DVWA fires | 42 | **38** |
| of which reset forms | 4 | **0** |
| DVWA fires per level | 2 | **2 (unchanged)** |

DVWA is provably unaffected: its login and brute forms carry one password
field named `password`, which the pattern cannot match. Verified by re-running
the bridge against all four `dvwa10` inventories after the change.

**Your call:**
- **(a) ship with the guard** — 4 lines, removes 4 measured wrong-playbook
  fires, changes nothing on DVWA. **Chosen.** This is what is committed.
- **(b) ship without it** — the rule as measured in §2, and the reset-form
  false positive stays, logged as an open item. Not taken.

The commit message is in §6.

---

## 5. TASK 2 — captcha

### 5a. Benchmark correction (applied)

`EXPECT["captcha"]` was `["otp-rate-limit-check", "login-throttle-probe"]`.
Neither describes a captcha bypass: the first is a 2FA/OTP entry playbook
(`indicator: "a 2FA/OTP entry step is observed"`), the second is credential
rate limiting. `grep -il captcha playbooks/ playbooks_drafts/` returns
nothing, so the library cannot express the class at all.

It is now `[]`, with an `UNSCORED` table in `analyze.py` explaining why, and
`analyze.py` / `compare_levels.py` / `trend.py` all report it as `n/a` and
keep it out of the denominator.

**This is a correction to the benchmark, not a detection gain.** Raw counts are
untouched. It does move the published percentage, because the denominator
changes — so both are printed:

| tag | raw counts | /17 (old) | /16 scored (new) |
|---|---|---|---|
| dvwa9 | 9/9/7/9 | 50 % | 53 % |
| dvwa10 | 10/10/8/10 | **56 %** | **59 %** |

`analyze.py` prints both lines for every run, so the correction can never be
mistaken for an improvement.

### 5b. Estimate for a `captcha-bypass` playbook (not started)

Full detail in `ESTIMATE-2026-10-27-captcha-playbook.md`. Headline:

The capture sees DVWA's captcha page as `step(hidden), password_new,
password_conf` — the **only** structural difference from DVWA's CSRF module is
one hidden field named `step`. The captcha itself lives at `step=2`, which only
exists after a POST that changes a password, so it is never captured.

| piece | general? | size |
|---|---|---|
| playbook yaml on provider/field names (`g-recaptcha-response`, `h-captcha-response`, `cf-turnstile-response`, `captcha`, `captcha_code`) | yes | **small** — 1 file, ~45 lines, no code |
| `captcha-widget` body-format token (for image captchas with no provider host) | yes | **small–medium** — `BODY_FORMATS` entry + detector + test |
| two-step check (fetch → POST step 1 → parse challenge → POST wrong answer) | yes | **large** — new check kind + approval flow |
| `step`-based indicator to score DVWA | **no** — fires on every wizard form | rejected on the same grounds as the CSRF rule |

**Verdict:** not a playbook task. A playbook written today either does not
fire on DVWA (honest, scores nothing) or keys on `step` (scores DVWA, lies
about every multi-step form). The two-step capability it needs is the same one
`authbypass` needs, so they should be scoped together as one project.

---

## 6. Commit — applied (option a)

```
Queue a login-throttle suggestion per login form (dedupe by form identity)

Option B (app/scan.py, _login_forms + _bridge_form_inputs): a login form is
an identity slot plus a password slot, so it is the one form whose shape
identifies the brute-force question. Three guards, in order: a password
field must exist; a password field named new/conf/confirm/reset makes it a
credential CHANGE and drops it; an identity field must survive the removal
of anti-CSRF token fields (DVWA's user_token matches "user").

Suggestions are deduped by FORM identity (action + field set), not by route:
the same form is served at every route that redirects to it.

Measured on four live DVWA levels (dvwa10, 4 x 8.6 min), against dvwa9:

  low         9/16 -> 10/16
  medium      9/16 -> 10/16
  high        7/16 ->  8/16
  impossible  9/16 -> 10/16

4 improved cells, 0 regressed, all of them `brute` via login-throttle-probe.

Hard Rule 8: this changes bridge behaviour for EVERY target, not just DVWA.
Controls run before committing:

- PilotLab (127.0.0.1:8081), production function on live HTML: RAW=4 ->
  DEDUPED=1, i.e. the four routes serving one form now queue one suggestion.
- 42 non-DVWA stored projects: 42 fires -> 38. The 4 removed are
  `username + new_password` account-recovery forms, where a throttle probe is
  a wrong playbook (matrix-all-renamed /alt/191/account-recovery-reset,
  matrix-all195-exact /docs/account/reset, and their b-variants).
- DVWA fires unchanged at 2 per level: its login/brute forms carry one
  password field named `password`.
```

Files: `app/scan.py`, `tests/test_endpoint_inputs.py` (+6 tests),
`labs/dvwa-levels/analyze.py`, `compare_levels.py`, `trend.py`,
`measure_login_bridge.py`, `measure_login_corpus.py`,
`ESTIMATE-...captcha-playbook.md`, `TREND-...dvwa9-to-dvwa10.md`.

---

## 7. Test status

- `tests.test_endpoint_inputs` — 36 tests, **OK** (6 new in `LoginBridgeTests`)
- `tests.test_matcher_evidence` + `test_evidence` + `test_a23_engine` — 58, **OK**
- full `unittest discover -s tests` — **1621 tests, 1 failure, 1 skipped, 2039 s**

The skip is the antivirus quarantine (`skipTest`, added last round). The one
failure is **pre-existing and unrelated**:

```
FAIL: test_index_is_current (test_curriculum_index)
  File "scripts/build_curriculum_index.py", line 163
    lines.append(f"| Pack | {f'[`{pack.get("id", pack["_dir"])}`]...
                                              ^^
SyntaxError: f-string: unterminated string
```

`scripts/build_curriculum_index.py` is **unmodified** in the working tree
(`git status` clean for it) and line 163 dates from commit `de0200c1`
(2026-10-19). The failure is a parse error in the script itself, before it
imports anything, so it cannot be caused by a change in `app/scan.py`. The
cause is environmental: the project venv is **Python 3.11.9**, which predates
PEP 701, so an f-string may not reuse its own quote character. The fix is one
line — pull the inner expression out of the f-string — but it belongs to the
curriculum subsystem, not this round, so it is left alone.

This is the third failure from the last full run: the §6 failure is gone (that
patch was reverted) and the AV one now skips.
