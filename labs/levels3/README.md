# Levels3 — isolated three-level generic-detector lab

This lab is deliberately independent of crAPI, the Phase 1/2 playbook work,
`labs/omni`, Nuclei and the critical queue. It does not import or edit any
detector. The detectors remain in `app/capabilities/` and `app/active_web.py`
exactly as shipped.

## What it is

Three **real** FastAPI/Uvicorn applications with separate SQLite files:

| Level | Port | Shape |
|---|---|---|
| 1 | 9511 | conventional REST, numeric/short ids, flat JSON |
| 2 | 9512 | renamed routes, UUIDs, nested envelopes, alternate field names |
| 3 | 9513 | structurally different transport (GraphQL POST, POST lookup, share token, contacts array, manifest, batch action, meta refresh) |

Every level has real login, JWT sessions, two tenants (alice/bob), an admin,
orders, wallets, vehicles, reports and videos. Bodies and evidence are
synthetic; no real user data or credentials are used.

The run is loopback-only (`127.0.0.1`). The lab does not need crAPI, Docker,
Nuclei or any external service.

## Run

On the Kali host, from the repository root:

```bash
cd /mnt/hgfs/Udjat
PY=/home/kali/udjat-venv/bin/python
$PY -m labs.levels3.labapp.main --level 1 --port 9511 --db /tmp/levels3-l1.db
$PY -m labs.levels3.labapp.main --level 2 --port 9512 --db /tmp/levels3-l2.db
$PY -m labs.levels3.labapp.main --level 3 --port 9513 --db /tmp/levels3-l3.db
```

Then measure with real HTTP:

```bash
PYTHONPATH=/mnt/hgfs/Udjat $PY labs/levels3/run_matrix.py
```

The runner writes `labs/levels3/results/matrix.json`,
`labs/levels3/results/MATRIX.md` and `labs/levels3/results/DOSSIERS.md`. It does
not use FastAPI's TestClient; the only HTTP transport in the measurement is
urllib to the three Uvicorn listeners.

## Detector families

The matrix has 16 rows:

- 13 capability modules: unauthenticated object read, BOLA path read, BOLA
  query read, excessive data, internal property read, BFLA, coupon SQLi,
  SSRF, JWT alg=none, OTP reset, refund without return, balance inflation,
  internal property update.
- 3 active-web safe families: CORS, GraphQL introspection, open redirect.

Level 3 is a **vulnerable but structurally different** implementation. It is
not a secure decoy; a detector miss there is a real miss, not a correct
negative.

## Safety boundary

The agent does not set `UDJAT_CAPABILITY_STATE=allow` or
`UDJAT_CAPABILITY_CRITICAL=allow`. The six families below are built and
documented but return `dossier` without sending a request:

- SSRF URL fetch
- JWT alg=none
- OTP reset flow
- Refund without return
- Balance inflation
- Internal property update

This follows `AGENTS.md`: critical/AUTHN/state-changing checks are
dossier-only, even against a local lab. The table records `dossier` with the
reason; it never turns that into `confirmed` or `failed`. Each gated family
renders a ready-to-run request, the expected weak response, the false-positive
discriminator and the limits into `results/DOSSIERS.md`; the detector itself
still sends nothing.

BFLA only sends the safe `OPTIONS` half. The destructive `DELETE` is never
sent.

## Limits

- The target is loopback and synthetic. A detector result proves the
  detector's behaviour on this transport, not on a real customer system.
- Level 3 intentionally exercises shapes the generic detectors may not
  express. `blocked` or `not detected` is evidence about detector coverage,
  not a reason to change a detector.
- Browser DOM detectors, playbooks, critical queues and Nuclei are out of
  scope for this lab.
