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

## 2026-11-19 — open-redirect meta-refresh improvement

The generic `_open_redirect` check in `app/active_web.py` now treats an HTML
meta refresh on a 2xx response as the same navigation primitive as a 3xx
`Location`. The pre-change matrix was reproduced exactly before editing
(L1/L2/L3 = `confirmed`/`confirmed`/`not detected`). After the change:

| Detector | Level 1 | Level 2 | Level 3 |
|---|---|---|---|
| Open redirect | confirmed | confirmed | confirmed |

L1 and L2 still confirm through the 3xx path; L3 confirms through
`<meta http-equiv="refresh" content="0;url=https://example.org/...">` on a
200 response. The other fifteen rows are unchanged. Focused regression:
`tests/test_active_web.py`, `tests/test_active_web_controls.py` and the new
`tests/test_active_web_meta_refresh.py` — 16 tests OK. The full-suite result
for this change: **Ran 3474 tests in 1111.476s — OK (skipped=1)** (Kali,
`PYTHONPATH=/mnt/hgfs/Udjat:/mnt/hgfs/Udjat/tests`).

## Limits

- The lab is loopback and synthetic; results prove detector behavior on these
  transports, not on a customer system.
- Level 3 is intentionally vulnerable but structurally different. The
  `blocked` and `not detected` cells are coverage findings, not detector
  bugs and not reasons to change detector logic.
- The six `dossier` cells are policy-gated, not executed. They are not
  `failed` and not evidence of a false negative.
