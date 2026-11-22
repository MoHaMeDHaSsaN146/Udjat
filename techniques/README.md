# Technique packs

A technique pack is YAML, not code: preconditions, a probe, an oracle with a
control, references, and a maturity tier.  The loader validates it; a future
runner consumes it.  Nothing in this directory is executed by the loader.

## Tiers

| Tier | Requirement | Behaviour |
|---|---|---|
| `draft` | valid schema, references, one control | lab / review only; never runnable |
| `tested` | `draft` + an existing `lab_fixture` | runnable if the pack is not critical |
| `trusted` | `tested` + `false_positive_notes` | runnable if the pack is not critical |

`lab_fixture` is a path relative to the repository root.  Absolute paths and
`..` are rejected.  A pack that claims `tested` or `trusted` without an
existing fixture fails validation; a pack without a fixture cannot be
promoted by editing the tier alone.

The blueprint's "no false positive in the last 100 runs" condition is an
operational record, not a YAML field.  The loader enforces the structural
part of the ladder and does not pretend to verify run history.

## Safety

A pack is **critical** when its `safety_class` is `state_change` or its
`severity` is `critical`.  A critical pack is dossier-only by construction:
`runnable` is always false.  It may still be `tested` (it has a fixture), but
it is never executed by an agent.

`AUTHN` and `auth_attempt` packs are not dossier-only, but
`requires_second_confirmation` is true: a runner may use them only after the
separate operator confirmation, never automatically.  A `read_only` pack
must use `GET` or `HEAD`; declaring `read_only` and sending `DELETE` or
`POST` is a schema error, not a label.  `auth_attempt` may use `POST`; a
`state_change` pack may use any method but remains a dossier.

The pack itself is an expectation list, not an authorization to send
anything.

## Validation

```bash
python -m unittest tests.test_techniques -v
```

`load_packs()` returns the valid packs plus per-file errors.  `strict=True`
raises on the first scan if any file is invalid; duplicate ids are errors, not
silent overwrites.
