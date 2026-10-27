# Estimate — a `captcha-bypass` playbook (TASK 2 stage B, not started)

Date: 2026-10-27. Nothing in this document is implemented.

## What the capture actually sees today

From `dvwa9-low` and `dvwa9-high`, the two password modules side by side:

```
/vulnerabilities/captcha/  POST  step(hidden), password_new, password_conf
/vulnerabilities/csrf/     GET   password_new, password_conf

--- at security=high, both add user_token(hidden) ---
/vulnerabilities/captcha/  POST  step, password_new, password_conf, user_token
/vulnerabilities/csrf/     GET   password_new, password_conf, user_token
```

**The only structural difference between DVWA's CSRF module and its CAPTCHA
module, as captured, is one hidden field named `step`.** The captcha itself is
not in the capture at all: DVWA renders the challenge at `step=2`, which only
exists after a POST that changes a password. The crawler never makes that POST,
so the page the matcher sees has no image, no `recaptcha` field and no
provider host.

That single fact decides the estimate. There are three layers, and the hard
one is not the playbook.

## Layer 1 — evidence (the part that is missing)

A matcher can only admit a suggestion from evidence it stores. Today the
`captcha` page offers:

| evidence | class | admits alone? |
|---|---|---|
| route word `captcha` (from `/vulnerabilities/captcha/`) | Tier A (`seg`) | **no** — needs a second distinct Tier A token by design |
| `form-param:password_new`, `form-param:password_conf` | Tier B (`form`) | yes, but identical to the CSRF module |
| `form-param:step[hidden]` | Tier B (`form`) | yes — and it is the only discriminator |

So an indicator that separates captcha from csrf in *our* capture has to key on
`step`. `step` is the generic wizard field of the entire web; making it
mechanism evidence would fire on every multi-step form on every target. That is
the same trade the round-2 CSRF rule was rejected for.

What a general indicator would need instead:

- `form-param:g-recaptcha-response[hidden]` — Google reCAPTCHA v2/v3
- `form-param:h-captcha-response[hidden]` — hCaptcha
- `form-param:cf-turnstile-response[hidden]` — Cloudflare Turnstile
- `param:captcha`, `param:captcha_code`, `param:captcha_text` — self-hosted
- a **new body-format id** (e.g. `captcha-widget`) for "the page loads a
  captcha provider script or renders a challenge image"

The first four already work: `inputs.form_evidence` emits `form-param:*` for
every captured field, so no code is needed. The fifth does **not** exist:
`_response_tokens` promotes only structural classes (status, header names, body
FORMAT ids), and free body text is not a token source. Adding `captcha-widget`
means a new entry in `BODY_FORMATS` plus its detector plus a test.

None of those five would fire on DVWA, because DVWA's captcha is a local
`captcha.php` image with no provider host and no field until step 2.

## Layer 2 — the playbook itself (the cheap part)

Shape, reusing the existing schema (`trigger.indicator`, `trigger.context`,
`steps`, `verification`, `references`):

```yaml
id: captcha-bypass-probe
category: AUTHN
trigger:
  indicator: "a CAPTCHA challenge gate is observed in front of a state-changing action"
  context: "registration, login, password reset, or any form that also carries a captcha field"
technique: "Submit the same request with the challenge answer absent, empty, and
  repeated, and observe whether the state-changing action is still performed."
auto_try: false
requires_second_confirmation: true
```

Exemplars that must be present in `verification`:

- **true positive**: the action is performed with an empty/absent answer, or the
  same answer is accepted twice (no per-challenge state).
- **false positive**: the app rejects the empty answer but the *request* was
  still processed (a bypass of the gate, not of the check); a 200 that is
  actually the error page; a challenge token that is validated server-side but
  the action is idempotent and unchanged.
- **must not be an exemplar**: `step` alone, or `password_new` + `password_conf`
  alone — that is the CSRF module and every wizard form on the internet.

## Layer 3 — the check (the expensive part)

Every existing check is a single request or a single form. A captcha-bypass
check is a **two-step state machine**: fetch step 1 → POST it (a real password
change) → parse the challenge that comes back → POST the challenge with a
deliberately wrong answer → decide. That means:

- a state-changing POST performed by a check, not by a crawler (the crawler is
  deliberately non-mutating);
- per-challenge state tracking (a fresh captcha per attempt, so "same answer
  twice" needs two fetches);
- a decision rule that distinguishes "the gate rejected me" from "the gate let
  me through and the app rejected the payload".

## Verdict and size

| piece | can it be general? | size | notes |
|---|---|---|---|
| playbook yaml, provider/field-name based | **yes** | **small** — 1 file, ~45 lines, no code | fires on real apps, never on DVWA |
| `captcha-widget` body-format token | yes | **small–medium** — 1 `BODY_FORMATS` entry + detector + test | needed only for image-based captchas with no provider host |
| two-step check (state machine + POST) | yes | **large** — new check kind, approval flow, tests | this is what DVWA needs |
| `step`-based indicator to score DVWA | no — it is a false-positive generator | — | rejected on the same grounds as the CSRF rule |

**Recommendation:** do not write this as a playbook task. A playbook written
today either does not fire on DVWA (honest but scores nothing) or keys on
`step` (scores DVWA and lies about every wizard form). The module stays
UNSCORED in the benchmark until a two-step capture capability exists, which is
a project of its own — and the same capability is what `authbypass` needs
(replaying one route under two roles), so the two should be scoped together.

**Cheapest honest first step, if this is ever picked up:** the provider-field
playbook (small) — it is genuinely general, needs no new code, and can be
validated against the Juice Shop checkout already in the tree
(`Deep Seek Test/juice-shop/routes/captcha.ts`): it serves a **self-hosted**
arithmetic captcha over JSON with `captchaId` + `captcha` fields and compares
the answer server-side (`req.body.captcha === captcha.answer`). That is a
better control than a provider widget, because it exercises the `param:captcha`
exemplar and the "same answer accepted twice" check without any third-party
script. It will not move the DVWA number and must not be sold as if it did.
