# Track D1 — TechniqueRunner acceptance evidence (2026-11-22)

**Scope.** `app/technique_runner.py` reads one validated `TechniquePack`,
checks its preconditions, runs the declared probe through an injected `fetch`,
applies the pack oracle through `app.oracles.decide`, and returns a result
that converts to a `CoverageCell`.

**Target.** `labs/omni/technique_fixture.json` only. The fixture is a local
JSON response map; no socket is opened, no external host is named, and no
session or credential is used. The runner itself does not import a transport.

## Focused tests

Command on Kali `192.168.1.19` (venv `/home/kali/udjat-venv`):

```text
cd ~/hgfs/Udjat
export PYTHONPATH=$PWD:$PWD/tests PYTHONDONTWRITEBYTECODE=1
~/udjat-venv/bin/python -m unittest tests.test_technique_runner -v
```

Observed:

```text
Ran 17 tests in 0.105s

OK
RC=0
```

### Review-fix regressions (F1–F5)

| Finding | Regression |
|---|---|
| F1 owner baseline invalid | owner 401 + bob 200 → `inconclusive`; no bob probe is sent |
| F2 control evidence | control requests are present in `result.requests` with `phase=control` |
| F3 zero-request coverage | no-control `inconclusive` → `blocked_gate`, not `bounded_probe` |
| F4 HTTP control | the control carries no probe `Authorization`; the probe still does |
| F5 dossier secrets | Authorization/Cookie and credential-shaped body fields are redacted |

Full suite on Kali after these fixes: `Ran 3979 tests in 1002.806s`,
`OK (skipped=2)`, `EXIT=0` (`/tmp/suite_d1_fixes.log`).

## The three seed packs against the fixture

A small harness loaded the three YAML packs with `load_packs()` and ran each
pack with a `TargetContext(lab=True, owner_identity="a")` and the fixture
fetcher. Observed JSON (abridged to the decision fields):

```json
{
  "graphql": {
    "controls": [true, true],
    "coverage": "bounded_probe",
    "evidence_id": "accept-gql:graphql-field-authz",
    "last_run": "2026-11-22T12:00:00+00:00",
    "leak_status": 200,
    "requests": 5,
    "verdict": "candidate"
  },
  "idor": {
    "controls": [true, true],
    "coverage": "bounded_probe",
    "evidence_id": "accept-idor:idor-numeric-neighbour",
    "last_run": "2026-11-22T12:00:00+00:00",
    "leak_status": 200,
    "requests": 11,
    "verdict": "candidate"
  },
  "jwt": {
    "coverage": "manual",
    "dossier_notice": "MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN",
    "evidence_id": "accept-jwt:jwt-jwk-header-injection",
    "last_run": "2026-11-22T12:00:00+00:00",
    "requests": 0,
    "verdict": "requires_approval"
  }
}
```

`RC=0`.

### What each verdict means

- **IDOR** — the owner (`a`) reads object `1001` with 200 and content, the
  random-object control is 404, the negative `b`/anonymous controls pass, and
  `b` also reads `1001` with the owner's shape. `content_similarity` is a
  medium oracle, so `decide` returns **candidate**, not confirmed. 11 requests
  = 2 controls + 9 matrix cells.
- **GraphQL** — the owner reads `node-1`, the missing-node control is 404,
  and `b` receives the same node shape. **candidate**. 5 requests = 2 controls
  + 3 cells.
- **JWT JWK** — the pack is `auth_attempt`. The safety gate returns
  **requires_approval** with the dossier notice **before any control or
  probe**; `requests` is 0. The dossier is evidence for a manual check, not a
  finding.

The JWT result is deliberate: the acceptance target says "run the three
packs", and running this one means refusing to execute it automatically and
producing the dossier. No forged JWT was sent anywhere.

## What this evidence does not prove

- A `candidate` is not a confirmed vulnerability; it is one bounded positive
  with a passing control.
- The fixture is a fixed response map, not a live application. The real
  transport/session bridge is Track D2, not this runner.
- The runner does not choose sessions, follow redirects, retry, or persist
  evidence; `to_coverage_cell()` only maps the observation status.
