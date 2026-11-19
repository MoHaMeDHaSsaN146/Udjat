# Levels3 design record

## Decisions

- The lab is a new directory and does not import any existing lab.
- Stack: FastAPI + Uvicorn + SQLite + PyJWT. Three processes, three ports,
  three database files.
- 16 detector families; 13 capability modules plus CORS, GraphQL and open
  redirect from the safe active-web layer.
- Level 1: exact conventional shape.
- Level 2: renamed route/field/object shape with genuine UUIDs and envelopes.
- Level 3: structurally different vulnerable transport. Explicitly not a
  secure decoy. A miss is a real detector coverage result.
- No detector edits and no threshold changes. Profiles only map the lab's
  routes/fields/object values into the existing generic modules.

## Gated families

`SSRF`, `JWT alg=none`, `OTP reset`, `refund`, `balance inflation` and
`internal property update` are built as real level endpoints but are not
executed. `AGENTS.md` classifies them as critical/state-changing and forbids
the agent from sending those requests, even on a local lab. The runner passes
`allow_state_change=False` and `allow_critical=False`, so the modules return
`dossier` before sending anything.

The table reports those cells as `dossier`; it does not label them `failed` or
`not measured` without explanation.

## Level 3 examples

- BOLA path: GET object replay is replaced by a POST-only/GraphQL object
  transport; the generic GET replay is blocked.
- BOLA query: POST body lookup instead of a GET query parameter.
- Excessive data: `contacts[]` entries with `type`/`value` instead of
  PII-named fields; the PII field-name heuristic does not fire.
- Internal property: manifest fields (`storage_tier`, `processing`) rather
  than declared conversion/transcode fields.
- BFLA: batch action route with no per-object DELETE shape; only the safe
  OPTIONS half is tested.
- Coupon SQLi: nested `coupon.code`; the generic top-level field probe gets
  422 and is not detected.
- GraphQL: POST-only introspection; the safe GET detector sees 405.
- Open redirect: meta refresh instead of a 3xx Location.

## Measurement

`run_matrix.py` logs in real accounts, builds a `Context` with a real urllib
opener, runs the selected modules unchanged, and records verdicts plus raw
module results. `MATRIX.md` is generated from that JSON. No cell is typed by
hand.

## Verification

- Focused tests: `tests/test_levels3_lab.py`.
- Full suite on Kali before the final table commit; zero failures/errors.
- No push, no `main` changes.
