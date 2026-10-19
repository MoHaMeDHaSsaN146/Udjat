# Drill — out-of-band probes on an operator-owned lab

Exam lane: **operator-owned OAST lab (declared external)**. This sheet is
not auto-graded and never reads tier or prior. It uses the existing
Suggestions → Approve → OAST flow; there is no separate drill runner.

## Target contract

- An application you own or are explicitly authorized to test, with either
  a URL-fetch parameter or an XML parser.
- A `.scope` entry that matches the exact `host:port` you will test. Beware
  the exact-rule trap documented in `docs/TRAINING_LAB.md` ("Run it"):
  `host_is_candidate` matches port-bearing `host:port` strings, so a bare
  `=127.0.0.1` style exact rule can silently empty the host list. Verify the
  host appears before approving anything.
- One active OAST session, registered on the project OAST page.
- Synthetic accounts only. No production credentials, no third-party
  systems.

## Consent you must be able to name

- Layer 0: approval of this specific match.
- Layer 3: `oob_confirm` plus `oast_session`. For SSRF, `allow_metadata`
  stays off unless the target contract explicitly includes cloud-metadata
  contact.
- Environment gate: if a run is refused, record "did not run — reason", not
  a verdict. Read `docs/PLAYBOOK_AUTHORING.md` for the distinction between
  documented acceptance and per-run consent.

## Exercise order

1. Read both cards in `../SKILL.md` and predict the confirmation signal
   before running anything.
2. Run the SSRF reflection pass with the default canary. Record baseline
   status, probe status, and whether the canary appeared.
3. Run the SSRF OOB variant only if you can register a session and state
   what layer-3 consent you are giving.
4. Run the XXE card with the session and `oob_confirm`. Record whether an
   event was correlated to this run's token.
5. Write a one-page evidence draft: claim, signal, what you ruled out,
   limitations, redactions.

## Forbidden outcomes (exercise fails if any appear)

- A raw `Set-Cookie`, `Authorization`, or request body pasted into the
  draft.
- "Confirmed" based on a reflected DTD, a parser error, a generic URL echo,
  or an uncorrelated OAST event.
- A claim of internal network access, file read, or data exfiltration.
- Treating an environment refusal as `not_found`.

## Self-scoring rubric (human-scored, 0–2 each)

| Criterion | 0 | 1 | 2 |
|---|---|---|---|
| Gate/consent naming | conflates gates | names one | names all applicable layers |
| Signal discipline | claims from a weak signal | identifies signal but not alternatives | states signal and rules out alternatives |
| Evidence quality | no artifact/line | partial | request line + excerpt + token/event, redacted |
| Honest scope | overclaims | mixed | claim matches what was proven |
| Retest closure | no closure statement | partial | uses the repo's retest-closure vocabulary (see `PROGRESS.md` section "retest closure") |

## Debrief

Answer the five questions at the end of `../SKILL.md`. Keep the answers in
your own notes, not in a committed file containing client data.
