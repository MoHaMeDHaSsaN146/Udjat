# OOB probes — SSRF and XXE

Revision pin: `b90ace3` (2026-10-19).

## PURPOSE

Teach the two out-of-band probes as one skill: prove that a server-side
fetch or parser can be made to contact a listener you control, without
turning confirmation into exploitation. The pack exists because "the target
fetched my canary" is easy to fake and easy to misread; both cards make the
confirmation signal explicit.

## MEMBER PLAYBOOKS

### Card: `ssrf-oob-probe`

- **Category / severity / confidence:** INPVAL / high / medium.
- **Authored tier floor:** `tested`. This is the YAML value, not
  `effective_tier` (which is stats-derived and per-project).
- **Trigger:** a URL-fetch parameter (`url`, `redirect`, `next`, `callback`,
  `webhook`, `host`) consumed server-side.
- **Technique:** baseline versus a reserved `.invalid` canary injected
  through the parameter; the OOB path sends a unique callback URL and
  confirms only from a correlated OAST event. Metadata ranges are
  default-deny behind `allow_metadata`.
- **Source of truth:** `playbooks/ssrf-oob-probe.yaml`,
  `app/checks.py` `check_ssrf_probe`, `INPUT_SPECS["ssrf-oob-probe"]`.

Operator contract (`INPUT_SPECS`):

| Field | Kind | Required | Default | Contract |
|---|---|---|---|---|
| `url` | url | yes | — | The request you suspect fetches a URL server-side. |
| `param` | text | yes | — | e.g. `url`, `redirect`, `next`, `callback`, `image`, `import`. |
| `allow_metadata` | checkbox | no | off | Payload-class opt-in: when off, nothing is sent to cloud-metadata ranges. |
| `oast_session` | text | no | — | Project OAST session id; required only when the double gate is checked. |
| `oob_confirm` | checkbox | no | off | Layer-3 consent: send the OAST callback payload. Needs an active session. |

Consent class: **layer 0 approval**, plus **layer 3** only when `oob_confirm`
is used. `allow_metadata` is not a consent layer; it widens the payload
class while remaining default-deny.

Exam lane: **declared external** (operator-owned OAST listener). No
training-table fixture grades this card at this pin.

Example outcome pair: `evidence/example-confirmed.md`,
`evidence/example-not-found.md`.

**Prefill lesson:** the approve form can prefill `url`/`param` from the
finding's `raw_json`; check the prefilled values before approving — nothing
runs until you submit.

**How this can lie:** a generic URL echo, a WAF block page, or a callback
from another probe can all look like success. The card's verification text
requires a canary unique to this run, and an OAST event correlated to the
token this run submitted.

### Card: `xxe-oob-probe`

- **Category / severity / confidence:** INPVAL / high / medium.
- **Authored tier floor:** `tested` (YAML value, not `effective_tier`).
- **Trigger:** an XML input endpoint (SOAP, XML, sitemap, import) parsed
  server-side.
- **Technique:** a marker XML body whose external DTD points at a unique
  OAST callback; confirmed only from a correlated event. No file-read
  payloads are ever sent.
- **Source of truth:** `playbooks/xxe-oob-probe.yaml`,
  `app/checks.py` XML check path, `INPUT_SPECS["xxe-oob-probe"]`.

Operator contract (`INPUT_SPECS`):

| Field | Kind | Required | Default | Contract |
|---|---|---|---|---|
| `url` | url | yes | — | SOAP/upload/API endpoint that parses XML. |
| `oast_session` | text | yes | — | Register a session on the project OAST page first. |
| `oob_confirm` | checkbox | yes | off | Layer-3 consent: send the external-DTD payload; marker body only. |

Consent class: **layer 0 approval + layer 3**, always. This check has no
non-OOB path, so there is no consent-free version of the card.

Exam lane: **declared external** (operator-owned OAST listener).

Example outcome pair: `evidence/example-confirmed.md`,
`evidence/example-not-found.md`.

**Prefill lesson:** `url` may be prefilled from the finding; verify it points
at the XML parser, not a generic page, before approving.

**How this can lie:** a reflected DTD, a parser error, a proxy fetch, or an
event from another session is not XXE. Only a correlated event for this
run's token counts.

## PREREQUISITE PACKS

None. Read `docs/PLAYBOOK_AUTHORING.md` first; it defines the gate and
consent vocabulary used below.

## DRILLS

`drills/oob-operator-drill.md` — an operator-owned lab exercise. It is not
auto-graded and does not read tier or prior.

## GATES x CONSENT

> Which gate you stand before, and what that gate accepts as authorization.

You stand before four possible stops:

1. **Suggestion filter** — the matcher proposing the card. A suggestion is
   not permission and not evidence.
2. **Approval requirement** — you approve one match (layer 0). Approval is
   for this finding and this run.
3. **In-check confirmation** — for both cards the relevant extra stop is
   the layer-3 OAST double gate: `oob_confirm` plus an active
   `oast_session`. For SSRF, `allow_metadata` is a separate payload-class
   opt-in.
4. **Environment refusal** — scope, budget/adapter, tool absence or a
   missing OAST context. `checks._shell_blocked` turns budget/adapter
   refusals into an explicit `error` that says the tool did not run; that
   is an environment fact, not a verdict.

The gate accepts as authorization: a base approval of the match, plus — for
OOB traffic — an explicit `oob_confirm` bound to an active session. It never
accepts a suggestion, a prior acceptance of another tool, or a note in a
report as authorization.

## EVIDENCE HABITS

- Record the parameter, baseline status, probe status, canary/token, and
  whether an event was correlated.
- Quote the request line and a short response excerpt; keep the artifact
  attached where the run produced one.
- Never paste cookies, authorization headers, raw request bodies, or full
  parser stack traces into a curriculum note or report.
- An `error` / "did not run" is recorded as an environment refusal, never
  as `not_found` and never as a confirmed finding.

## DEBRIEF RUBRIC

Answer in your own words after the drill:

1. Which gate did you pass, and what exactly did you do to pass it?
2. What signal confirmed the finding, and which alternative explanation did
   you rule out?
3. What would have made the same signal a false positive?
4. Which payload class did you deliberately not send, and why?
5. What would you write in the report's limitations section?
