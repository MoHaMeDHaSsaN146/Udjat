# Levels3 verification record

## Real-target run

The three apps were started as separate Uvicorn processes on the Kali host:

```text
127.0.0.1:9511  level 1
127.0.0.1:9512  level 2
127.0.0.1:9513  level 3
```

Each had its own SQLite file under `/tmp` and its own seeded users/objects.
The runner logged in as alice (tenant-a) and bob (tenant-b), then used the
unchanged capability modules and the safe active-web checks over real urllib
requests. The Uvicorn access logs recorded the requests (for example
`OPTIONS /api/v1/admin/videos/vid-a`, `POST /api/v1/coupons/apply`,
`GET /graphql?query=...`, `GET /login?next=...`, `GET /out?url=...`).

The generated table is `results/MATRIX.md`; the per-cell raw evidence is
`results/matrix.json`.

## Safety checks

- `allow_state_change` and `allow_critical` were both false.
- The six gated families returned `dossier` without a request:
  SSRF, JWT alg=none, OTP reset, refund without return, balance inflation
  and internal property update.
- BFLA sent only the safe `OPTIONS` half; the destructive `DELETE` was not
  sent.
- No detector file in `app/` was modified.
- After the run, every level still had both wallets at `100.0` and all five
  seeded orders in `placed` state; the read-only measurement did not change
  target state.

## Full regression suite

Executed on Kali from the repository root:

```bash
PYTHONPATH=/mnt/hgfs/Udjat:/mnt/hgfs/Udjat/tests \
  /home/kali/udjat-venv/bin/python -m unittest discover -s tests -v
```

Result:

```text
Ran 3472 tests in 1240.295s

OK (skipped=1)
```

The single skip is the pre-existing declared skip. There were no failures or
errors, including the six new `tests/test_levels3_lab.py` checks.

## Limits

- The lab is loopback and synthetic; results prove detector behavior on these
  transports, not on a customer system.
- Level 3 is intentionally vulnerable but structurally different. The
  `blocked` and `not detected` cells are coverage findings, not detector
  bugs and not reasons to change detector logic.
- The six `dossier` cells are policy-gated, not executed. They are not
  `failed` and not evidence of a false negative.
