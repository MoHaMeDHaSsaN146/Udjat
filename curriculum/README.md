# Curriculum packs

Revision pin: `b90ace3` (2026-10-19).

This directory packages existing playbooks as teachable bundles. It is a
sibling of `playbooks/`, never a child: the loader globs every `*.yaml`
under `playbooks/` and `playbooks_drafts/`, so a manifest placed there
would be parsed as a playbook forever.

Nothing here is read by the engine. Packs are documentation, manifests and
drills; playbook matching, approval, scope and verdicts are unchanged.

## Units

- **CARD** — one playbook rendered as a teaching artifact: YAML fields,
  the `INPUT_SPECS` operator contract, consent layers, exam lane, an
  example outcome pair, and a "how this can lie" note.
- **PACK** — a directory with `pack.yaml` (member playbook ids, never
  paths), `SKILL.md`, optional `evidence/` and `drills/`.
- **PATH** — ordered packs with prerequisite edges; a docs-only reading
  order, not a runtime graph.
- **DRILL** — one exercise instance: a loopback fixture run or an
  operator-owned lab session, plus a debrief keyed to the fixture id.

The authoring rules, gate/consent vocabulary, citation rules and review
checklist live in `docs/PLAYBOOK_AUTHORING.md`. Read it before adding a
pack.

## Layout

```
curriculum/
  <pack-id>/
    SKILL.md          # purpose, members, prerequisites, drills,
                      # gates x consent, evidence habits, debrief rubric
    pack.yaml         # manifest
    evidence/         # example-confirmed.md / example-not-found.md
    drills/           # optional operator-owned drill sheets
  _mistakes/          # code-anchored FP/FN gallery + README index
```

Per-pack manifests are deliberate: a pack is portable as one folder. There
is no global `packs.yaml`.

## Packs at this pin

| Pack | Members | Type | Exam lane |
|---|---|---|---|
| `oob-probes` | `ssrf-oob-probe`, `xxe-oob-probe` | runnable | operator-owned OAST lab (declared external) |
| `loud-injection` | SSTI, sqlmap, dalfox, command injection, smuggling | runnable | declared external |
| `credential-and-access` | `password-spray-check`, `authorization-matrix` | runnable | operator-owned lab |
| `web-boundary` | CORS, open redirect, OAuth redirect, transport hygiene, HTTP methods, JWT, GraphQL, weak TLS | runnable | loopback-graded + declared external |
| `session-hygiene` | session fixation, invalidation replay, OTP cap, timing enum | runnable | loopback-graded + declared external |
| `lab-detection` | canary LFI, stored markup, weak session, throttle, role page, encoding oracle, price reflect | runnable | operator-owned PracticeA lab |
| `file-and-path` | traversal reflect, file upload, IIS shortname, Shellshock | runnable | declared external |
| `reporting` | none (human-scored) | human-scored | no runner by design |

`_mistakes/` seeds five traps anchored to the verdict code (`check_role_page`,
`check_timing_user_enum`, `check_shellshock_cgi`, `check_price_tamper_reflect`,
`check_open_redirect` and friends). Packs link the relevant entry.

## Adding a pack

1. Author or enrich the member playbooks (`steps`, `verification`,
   `references`) within the loader caps.
2. Render the cards from the YAML and `INPUT_SPECS`; never paraphrase
   check logic.
3. Write `pack.yaml` with ids only, then `SKILL.md` with the mandatory
   gate/consent sentence.
4. Add a redacted example pair and, when the pack has a runnable exercise,
   a drill sheet with scope, consent, evidence and debrief sections.
5. Run `python scripts/update_docs.py --check` and the playbook regression
   tests. Curriculum content must produce zero `.py` diff.
