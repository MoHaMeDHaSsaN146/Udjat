# Omni — independent detection-coverage lab

A loopback-only, synthetic target for the **active detection surface** of the
project. It is not a product clone, it never contacts an external host, and it
does not touch `labs/crapi`.

The first phase answers two separate questions:

1. Can the 22 read-only checks actually return `confirmed` through the real
   `checks.run_check` path, scope gate, budget and audit?
2. Can each loaded playbook be suggested from its own declared trigger text
   (a matcher contract, not a live-vulnerability claim)?

Critical checks are listed in `CRITICAL-QUEUE.md` and are **never executed**.
That file starts with `MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN` and is a
queue, not a finished dossier.

## Run on Kali

```bash
cd /mnt/hgfs/Udjat
PYTHONPATH=/mnt/hgfs/Udjat:/mnt/hgfs/Udjat/tests \
  /home/kali/udjat-venv/bin/python labs/omni/run_matrix.py --port 9401
```

The runner starts and stops the lab itself. It writes:

- `matrix-2026-11-19.json`
- `MATRIX-2026-11-19.md`
- `CRITICAL-QUEUE.md`

To run the target separately:

```bash
/home/kali/udjat-venv/bin/python labs/omni/lab_app.py --port 9401
```

## Current scope

| Surface | Count | Status |
|---|---:|---|
| Registered checks | 65 | 22 read-only checks executed; 43 critical queued |
| Loaded playbooks | 442 | 63 active + 379 drafts; suggestion contract only |
| Active Web | 15 | 12 safe contract findings; 3 gated dossiers, not executed |
| Browser detectors | 8 | 8 evaluator contracts; Chromium not launched |
| Capabilities | 13 | 6 confirmed, 1 candidate, 6 dossiers; critical requests 0 |

The 22 executable checks are the fail-closed allow-list in `catalog.py`. They
are read-only: header reflection, CORS/CSP hygiene, public disclosure files,
GET-only object comparisons, and similar one/two-response observations. No
account, order, session, upload, cache or log state is changed.

Phase 2 is a **contract/evaluator** matrix, not a live target result:

```bash
/home/kali/udjat-venv/bin/python labs/omni/phase2.py
```

It drives the 12 safe Active Web families through their real `Probe`, feeds the
8 browser detectors a synthetic `Observation`, and invokes all 13 capability
modules with a local profile. The 6 read-only capabilities confirm, `admin_bfla`
returns its safe OPTIONS candidate, and the 6 critical/state-changing modules
return dossiers without sending a request. The report is
`PHASE2-2026-11-19.md` / `.json`.

## What the matrix does not prove

- A `confirmed` row is a synthetic-fixture result, not a claim about a real
  product version.
- The playbook contract uses the playbook's own trigger prose. Bridge-only,
  body-format-required and live-structural-signal playbooks are marked
  `not contract-testable`, not counted as false negatives.
- The browser rows are evaluator contracts: no Chromium process, page load or
  network guard was exercised. Live browser efficacy remains unverified.
- The Active Web fixtures are in-memory responses; the 3 gated families were
  not called. The capability gated rows are dossiers, not findings.
- The 379 drafts are loaded playbooks, not validated techniques.
- The 183 check-pilot modules are not part of this phase's executable
  surface. The 381 draft YAML files yield 379 loaded drafts; they are matched
  but not validated. Nuclei templates are external and excluded.
- Critical checks have no automated finding. They remain manual evidence only.

## Known transport caveat

`checks._http` keeps urllib's default `User-agent` in
`unredirected_hdrs` and also sets the caller's `User-Agent` in `headers`; the
wire request can contain both. The `/lab/ua` fixture reads the explicit
non-urllib value to exercise the User-Agent check's intent. The duplicate-header
behaviour is a genuine transport finding and is recorded in the matrix; it is
not a detector fix.
