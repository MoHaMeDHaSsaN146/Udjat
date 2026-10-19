# Session lifecycle and credential timing

Revision pin: `b90ace3` (2026-10-19).

## PURPOSE

Teach four checks that need a control before they mean anything: session
fixation, stale-session replay, OTP attempt caps, and username timing. The
skill is proving what the baseline is, then refusing to upgrade a 200.

Canonical cards, rendered from live YAML + `INPUT_SPECS`, are in
`../CURRICULUM_INDEX.md`.

## MEMBER PLAYBOOKS

| Playbook | Consent | Exam lane |
|---|---|---|
| `session-fixation-check` | layer 0 + layer 1 + layer 2 | loopback-graded |
| `session-invalidation-replay` | layer 0 + layer 1 + layer 2 | declared external |
| `otp-rate-limit-check` | layer 0 + layer 1 + layer 2 | loopback-graded |
| `timing-attack-user-enum` | layer 0 + layer 1 + layer 2 | declared external |

### Card: `session-fixation-check`

- **Trigger / technique:** a pre-login cookie and an own-test login. The
  pre-login GET supplies the CSRF state; the check compares pre/post cookies.
- **Confirmed only when:** the same session id survives login, or the server
  adopts a URL-seeded id. Rotated and unadopted is not_found.
- **How it can lie:** a failed login, a non-session preference cookie, or a
  login that reissues cookies but never authenticates.

### Card: `session-invalidation-replay`

- **Trigger / technique:** you change the password/role, then paste the old
  and new cookies. Three capped GETs: anonymous, new, old.
- **Confirmed only when:** the old cookie still returns the private marker
  with 2xx after the change.
- **How it can lie:** the marker is public, the new session never reached it,
  or a 200 without the marker is read as access. See
  `_mistakes/http-200-is-not-access.md`.

### Card: `otp-rate-limit-check`

- **Trigger / technique:** repeated wrong OTPs in one session, with form state
  and a floored delay. Stops on a throttle signal or 403.
- **Confirmed only when:** identical 200/400 responses with no throttle at all.
  This means no observed cap, not a bypass.
- **How it can lie:** a 403 CSRF wall, mixed statuses, or a throttle read as
  a finding instead of a stop.

### Card: `timing-attack-user-enum`

- **Trigger / technique:** at least 10 samples per user; median comparison.
  Both requests are wrong-password attempts with carried CSRF state.
- **Confirmed only when:** the candidate is slower by more than 150ms and
  jitter is below three times that gap.
- **How it can lie:** guard codes, mixed responses, too few samples, or a gap
  swamped by jitter. See `_mistakes/timing-under-guard.md`.

## PREREQUISITE PACKS

`web-boundary` first. This pack assumes you can read a control response and
name which layer of consent a checkbox belongs to.

## DRILLS

Session fixation and the OTP cross-reference run on loopback through
`../training-lab/drills/ordered-drill.md`. Stale-session replay and timing
enumeration have no fixture at this pin: use synthetic accounts you own.

## GATES x CONSENT

> Which gate you stand before, and what that gate accepts as authorization.

You stand before the suggestion filter, base approval (layer 0), the YAML
`requires_second_confirmation` flag (layer 1), and a required `confirm`
checkbox (layer 2). A 403 or a scope refusal is the environment saying no;
it is not a verdict.

The gate accepts base approval plus the specific second confirmation,
including the accepted side effect: a real login, a replayed session, a
wrong-OTP run, or repeated login samples. It does not accept a verbal "same
as before" when the card names the account change you must perform.

## EVIDENCE HABITS

- Record cookie **names** and preserved/rotated/adopted status, never values.
- Record the anonymous control before any authenticated result.
- For OTP and timing, record counts, statuses, stop reason and medians.
- State which control made the result interpretable; without it, say
  inconclusive.

## DEBRIEF RUBRIC

1. What was the negative control, and did it actually deny?
2. Which observation turned a 200 into access or into noise?
3. Which code path stopped the run, and was that a finding or a guard?
4. Was the sample size and jitter budget met before reading the gap?
5. What must be rotated, expired or retested after the drill?
