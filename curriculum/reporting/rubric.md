# Reporting rubric (human-scored)

Score each row 0/1/2. A passing report needs at least 14 of 18 and no zero in
rows 1, 2, 3 or 7. Every score must be defensible by pointing at the code gate
named in the row. Line numbers are intentionally absent; cite symbols.

| # | Criterion | Source gate | 0 | 1 | 2 |
|---|---|---|---|---|---|
| 1 | Verdict fidelity | `CHECK_FUNCS` return values in `app/checks.py` | claims a fifth status or upgrades inconclusive to confirmed | uses the four statuses but mislabels one | claim matches the returned status exactly |
| 2 | Observation, not success | `check_timing_user_enum`, `check_role_page` | "the request succeeded" | names a status only | names the exact header/body/marker that decided it |
| 3 | Impact ceiling | `check_stored_markup`, `check_shellshock_cgi`, `check_price_tamper_reflect` | claims execution, auth or tampering | hedges vaguely | states the tested claim and its explicit limit |
| 4 | Control disclosure | `check_session_invalidation`, `check_role_page` | no control mentioned | control mentioned without result | negative control and its result recorded |
| 5 | Gate chain | `docs/PLAYBOOK_AUTHORING.md` layers | no consent chain | layer 0 only | base approval plus every applicable layer named |
| 6 | Environment honesty | `_validate_inputs`, scope and budget refusals | refusal reported as not_found | refusal noted but verdict kept | refusal reported as an environment fact, no verdict |
| 7 | Secret hygiene | `_redact`, `_input_secrets` call sites | cookie/token/OTP value present | near-miss field name | names only, values absent |
| 8 | Scope line | `scope.check_or_raise` usage | missing target or authorization | one of the two | target, authorization and the single check used |
| 9 | Reproducibility | `INPUT_SPECS` of the card | steps cannot be repeated | partial inputs | required inputs, request count and outcome recorded |

Notes for scorers:

- Row 6 is the most common failure. A refused external tool or a scope error
  is `error`/`inconclusive` territory, never `not_found`.
- Row 3 maps directly onto `curriculum/_mistakes/`. A forbidden-outcome hit
  sets row 3 to 0.
- Row 7 covers the finding text, the evidence excerpt and any screenshot
  caption.
