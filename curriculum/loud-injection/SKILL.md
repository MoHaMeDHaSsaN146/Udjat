# Loud injection probes

Revision pin: `b90ace3` (2026-10-19).

## PURPOSE

Teach the loud INPVAL confirmation class: checks that send multiple real
payloads with a named second confirmation, and whose tools may be absent,
budget-refused, or noisy. The skill is not "run sqlmap"; it is knowing which
gate you are passing and when to stop at detection.

Canonical cards, rendered from live YAML + `INPUT_SPECS`, are in
`../CURRICULUM_INDEX.md`. This page is the portable pack summary.

## MEMBER PLAYBOOKS

| Playbook | Consent | Exam lane |
|---|---|---|
| `ssti-probe` | layer 0 + layer 1 + layer 2 | declared external |
| `sqlmap-injection-probe` | layer 0 + layer 1 + layer 2 | declared external |
| `dalfox-xss-probe` | layer 0 + layer 1 + layer 2 | declared external |
| `command-injection-probe` | layer 0 + layer 1 + layer 2 | declared external |
| `http-smuggling-probe` | layer 0 + layer 1 + layer 2 | declared external |

### Card: `ssti-probe`

- **Trigger / technique:** server-rendered input; benign baseline then four
  fixed polyglot arithmetic probes. Confirm only when the evaluated value
  appears and the literal probe does not.
- **Contract:** `url` (required), `param` (required), `method` (GET/POST,
  default GET), `confirm` (required checkbox).
- **Consent:** layers 0, 1, 2. **Exam:** declared external.
- **How it can lie:** a page containing `49`, an unreflected input, or a
  WAF/error page. Baseline reflection is a precondition.
- **Prefill:** URL/param may come from `raw_json`; verify before approving.
- **Example:** `evidence/example-confirmed.md` (§ SSTI),
  `evidence/example-not-found.md` (§ SSTI).

### Card: `sqlmap-injection-probe`

- **Trigger / technique:** a parameter reaching a database-backed response;
  detection-only passes with a bounded retry ladder. No extraction.
- **Contract:** `url` (required), `param` (required), `cookie` (optional),
  `confirm` (required checkbox).
- **Consent:** layers 0, 1, 2. **Exam:** declared external.
- **How it can lie:** the word "injectable" in a banner, an expired cookie
  testing an anonymous page, or a single unrepeated fallback differential.
- **Prefill:** URL/param may come from `raw_json`; verify before approving.
- **Example:** `evidence/example-confirmed.md` (§ SQLi),
  `evidence/example-not-found.md` (§ SQLi).

### Card: `dalfox-xss-probe`

- **Trigger / technique:** reflected input; dalfox verified marker, with a
  bounded inert-markup fallback when the tool is unavailable.
- **Contract:** `url` (required), `param` (required), `cookie` (optional),
  `confirm` (required checkbox).
- **Consent:** layers 0, 1, 2. **Exam:** declared external.
- **How it can lie:** weak/unverified markers, safe encoding, a WAF echo,
  or an expired session.
- **Prefill:** URL/param may come from `raw_json`; verify before approving.
- **Example:** `evidence/example-confirmed.md` (§ XSS),
  `evidence/example-not-found.md` (§ XSS).

### Card: `command-injection-probe`

- **Trigger / technique:** a parameter plausibly reaching a shell; commix
  timing/OOB detection, or two split-marker fallbacks. No shell/files.
- **Contract:** `url` (required), `param` (required), `data` (optional POST
  body), `cookie` (optional), `confirm` (required checkbox).
- **Consent:** layers 0, 1, 2. **Exam:** declared external.
- **How it can lie:** network jitter, a WAF page, verbatim input reflection
  (markers were not split), or a missing benign value in `data`.
- **Prefill:** URL/param may come from `raw_json`; verify before approving.
- **Example:** `evidence/example-confirmed.md` (§ command injection),
  `evidence/example-not-found.md` (§ command injection).

### Card: `http-smuggling-probe`

- **Trigger / technique:** a plausible multi-server HTTP chain; CL.TE/TE.CL
  detection with a mandatory second variant before treating a hit as real.
- **Contract:** `url` (required), `confirm` (required checkbox).
- **Consent:** layers 0, 1, 2. **Exam:** declared external.
- **How it can lie:** one variant firing, CDN normalization, an unstable
  baseline, or a timeout read as a desync. No in-house fallback exists.
- **Prefill:** URL may come from `raw_json`; verify before approving.
- **Example:** `evidence/example-confirmed.md` (§ smuggling),
  `evidence/example-not-found.md` (§ smuggling).

## PREREQUISITE PACKS

`oob-probes` first: the confirmation discipline and the difference between
an output and a verdict carry over directly. Read
`docs/PLAYBOOK_AUTHORING.md` before either.

## DRILLS

No pack-local auto-graded drill at this pin. These tools are
declared-external; use the operator-owned PracticeA sheet that the rollout adds
with the lab-detection pack. Never invent a loopback drill for a tool you
cannot run safely.

## GATES x CONSENT

> Which gate you stand before, and what that gate accepts as authorization.

You stand before:

1. **Suggestion filter** — matching proposes; it does not authorize.
2. **Approval requirement** — one approved match (layer 0), in scope.
3. **In-check confirmation** — these five all declare layer 1 in YAML and
   require the layer-2 `confirm` checkbox. Approval without the checkbox is
   refused loudly.
4. **Environment refusal** — scope, budget/adapter, tool absence. The result
   says the tool did not run; it is not `not_found`.

The gate accepts: base approval plus the explicit second confirmation for
this run. It never accepts "the target is in scope" as blanket permission,
and it never accepts a tool's absence as a negative result.

## EVIDENCE HABITS

- Record parameter, method, pass count, cookie names, and the verdict
  marker. Never record cookie values, passwords, or raw payload logs beyond
  the redacted excerpt.
- Quote the tool output line that drove the verdict; attach the artifact
  when present.
- Keep environment refusals distinct from verdicts in the report.

## DEBRIEF RUBRIC

1. Which two consents did you give, and how do they differ?
2. What was the confirmation marker, and what else could produce it?
3. What did you deliberately not do after confirmation?
4. If the tool refused, what exactly did the result say?
5. What limitation belongs in the report?
