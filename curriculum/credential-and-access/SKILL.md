# Credential and access boundaries

Revision pin: `b90ace3` (2026-10-19).

## PURPOSE

Teach the two checks where the operator's own identities are the test
fixture: a rate-limited password spray and a preview-bound authorization
matrix. The skill is consent discipline plus honest reading of a 200.

Canonical cards, rendered from live YAML + `INPUT_SPECS`, are in
`../CURRICULUM_INDEX.md`.

## MEMBER PLAYBOOKS

| Playbook | Consent | Exam lane |
|---|---|---|
| `password-spray-check` | layer 0 + layer 1 + layer 2 | declared external |
| `authorization-matrix` | layer 0 + layer 1 (+ preview digest) | declared external |

### Card: `password-spray-check`

- **Trigger / technique:** a confirmed login endpoint; one attempt per
  username per round, small password set, round delay floored in code.
  Usernames come only from the operator.
- **Contract:** `url`, `usernames` (required), `passwords` (max 5),
  `user_field`, `pass_field`, `round_delay` (min 5s), `confirm` (required).
- **Consent:** layers 0, 1, 2. **Exam:** declared external.
- **How it can lie:** a generic home redirect, a “welcome” page without a
  new session, a CSRF failure, a WAF page, or a lockout read as a success.
- **Prefill:** URL may come from `raw_json`; usernames never do.
- **Example:** `evidence/example-confirmed.md` (§ spray),
  `evidence/example-not-found.md` (§ spray).

### Card: `authorization-matrix`

- **Trigger / technique:** object identifiers with known owners; compare
  A, B and anonymous access against declared expectations, including a
  protected negative control. GET by default; query-only POST needs
  `method=POST` and `read_only=true`.
- **Contract:** `matrix` (3–20 objects), `cookie_a`, `cookie_b` (all
  required). Object and request caps are enforced in code.
- **Consent:** layer 0 + layer 1, bound to the previewed digest. **Exam:**
  declared external.
- **How it can lie:** a public/shared object, a 200 login/error page, an
  expired session, or a row that does not match the preview.
- **Prefill:** session names may be prefilled by host; cookies are resolved
  server-side, never hidden fields.
- **Example:** `evidence/example-confirmed.md` (§ matrix),
  `evidence/example-not-found.md` (§ matrix).

## PREREQUISITE PACKS

`oob-probes` first. Read `docs/PLAYBOOK_AUTHORING.md`; this pack assumes you
can name layer 0, layer 1 and layer 2 without looking them up.

## DRILLS

No auto-graded drill at this pin. Use only synthetic accounts on a lab you
own; the PracticeA sheet covers neither spray nor a multi-role matrix, so do not
improvise one against a shared system.

## GATES x CONSENT

> Which gate you stand before, and what that gate accepts as authorization.

You stand before the suggestion filter, approval of one match (layer 0), and
the in-check confirmation: layer 1 plus layer 2 for the spray, layer 1 plus
the preview digest for the matrix. The environment may still refuse on
scope or budget; that refusal is not a verdict.

The gate accepts: base approval plus the specific second confirmation. For
the matrix, the authorization is the previewed digest, not a verbal “same
as before”. For the spray, the authorization includes accepting lockouts
and alerting on this engagement.

## EVIDENCE HABITS

- Spray: attempt counts, status classes, lockout observations, username
  labels. Never passwords or session values.
- Matrix: object ids/canary labels, session names, expected vs observed,
  and the protected control result. Never cookie values.
- Rotate any accepted weak credential before retesting; record that the
  retest happened after rotation.

## DEBRIEF RUBRIC

1. What did the second confirmation authorize that base approval did not?
2. Which observation made this a finding rather than a 200?
3. Which control row proved the boundary was real?
4. What side effect did you accept before running the spray?
5. What must be rotated or retested, and in what order?
