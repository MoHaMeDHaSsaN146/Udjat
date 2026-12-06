# Evidence-first detection drills

Revision pin: `b90ace3` (2026-10-19).

## PURPOSE

Seven detection cards that write or request as little as possible and often
stop short of a verdict. The skill is reading an inconclusive result honestly
and knowing which single observation would upgrade it — only if obtained by
the right method.

Canonical cards, rendered from live YAML + `INPUT_SPECS`, are in
`../CURRICULUM_INDEX.md`.

## MEMBER PLAYBOOKS

| Playbook | Consent | Exam lane |
|---|---|---|
| `lfi-canary-probe` | layer 0 + layer 1 + layer 2 | declared external |
| `stored-markup-probe` | layer 0 + layer 1 + layer 2 | declared external |
| `weak-session-id-probe` | layer 0 + layer 1 + layer 2 | declared external |
| `login-throttle-probe` | layer 0 + layer 1 + layer 2 | declared external |
| `role-page-access-probe` | layer 0 + layer 1 + layer 2 | declared external |
| `encoding-oracle-probe` | layer 0 + layer 1 + layer 2 | declared external |
| `price-tamper-reflect` | layer 0 | declared external |

### Card: `lfi-canary-probe`

- **Trigger / technique:** a local canary file and a 12+ character marker.
  Baseline, absent-file control, then the canary twice.
- **Confirmed only when:** both canary requests include the marker and the
  control does not. One hit is inconclusive.
- **How it can lie:** the marker already in the page, only one hit, or an
  access gate misread as a negative.

### Card: `stored-markup-probe`

- **Trigger / technique:** one POST of inert `<b>tag</b>` plus an independent
  GET; exact payload must persist unescaped.
- **Confirmed only when:** the GET contains the exact payload absent from the
  baseline. This is stored markup, not script execution.
- **How it can lie:** reflection only in the POST response, escaping on the
  GET, or a login gate. See `_mistakes/reflection-is-not-execution.md`.

### Card: `weak-session-id-probe`

- **Trigger / technique:** six plain decimal identifiers; three training,
  three held out. Confirms a constant arithmetic sequence only.
- **How it can lie:** non-decimal identifiers are inconclusive by design;
  random-looking values do not prove entropy. Never record raw values.

### Card: `login-throttle-probe`

- **Trigger / technique:** exactly three wrong logins for one owned account,
  two seconds apart, stopping on a throttle signal.
- **No confirmed verdict:** three clean rejections stay inconclusive because
  higher thresholds were not tested.

### Card: `role-page-access-probe`

- **Trigger / technique:** anonymous, privileged and restricted GETs against
  one protected marker; read-only, declared roles.
- **Confirmed only when:** anonymous lacks the marker, privileged has it, and
  restricted also reaches it. Page-level authorization only.
- **How it can lie:** public marker, broken privileged session, or same-role
  sessions. See `_mistakes/http-200-is-not-access.md`.

### Card: `encoding-oracle-probe`

- **Trigger / technique:** two fresh plaintext markers; exact Base64 outputs
  must appear and be absent from the baseline.
- **Confirmed only when:** both encodings match exactly. Call it reversible
  encoding, not encryption, and never decryption.

### Card: `price-tamper-reflect`

- **Trigger / technique:** two GETs; one untouched, one with only the price
  parameter replaced. Optionally compare a declared JSON server total.
- **No confirmed verdict:** a changed total is a candidate only. Independent
  amounts and an authoritative operation are required.
- **How it can lie:** display reflection with a fixed total, or a generic URL
  echo. See `_mistakes/reflected-price-is-not-tampering.md`.

## PREREQUISITE PACKS

`web-boundary` first: every card here needs a control response and a clear
consent layer.

## DRILLS

Use `../training-lab/drills/PracticeA-live-drill.md` on PracticeA Low, then the
ordered loopback drill. There is no loopback fixture for these seven cards at
this pin; the PracticeA sheet is the only authored live drill.

## GATES x CONSENT

> Which gate you stand before, and what that gate accepts as authorization.

You stand before the suggestion filter, base approval (layer 0), layer 1 for
six cards, and a required `confirm` checkbox (layer 2). `price-tamper-reflect`
has only base approval because it performs two GETs and changes nothing.

The gate accepts base approval plus the specific second confirmation. For
`stored-markup-probe` and `lfi-canary-probe` that includes writing a marker
record or requesting a file; for `login-throttle-probe` it includes real
failed logins. A scope or budget refusal is not a verdict.

## EVIDENCE HABITS

- Name the control and its result before the positive observation.
- Say "stored markup", "reversible encoding", or "candidate" — never the
  stronger claim the check did not test.
- Never record raw session identifiers, cookie values, OTPs or passwords.
- Delete any inert marker file/record you created, and record that you did.

## DEBRIEF RUBRIC

1. Which card here can actually return confirmed, and which cannot?
2. What control made the positive observation meaningful?
3. What did the check deliberately not test (script execution, entropy,
   checkout)?
4. Which result would you report as inconclusive, and why?
5. What side effect did you create, and how did you clean it up?
