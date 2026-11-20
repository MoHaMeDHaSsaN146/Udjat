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

## 2026-11-20 — transport, ownership, PII and dossiers

The five L3 cells that were `blocked` or `not detected` now confirm, and the six
gated families produce a runnable dossier. The measurement is still real HTTP
only, `allow_state_change`/`allow_critical` stayed false, and the lab was
restarted from empty SQLite files before the run.

| Detector | Level 1 | Level 2 | Level 3 | How L3 is reached |
|---|---|---|---|---|
| BOLA object read | confirmed | confirmed | confirmed | `405 Allow: POST` -> declared GraphQL query; owner field names alice while the peer session is bob |
| BOLA query read | confirmed | confirmed | confirmed | `405 Allow: POST` -> JSON body `ref=rep-a` |
| Excessive data exposure | confirmed | confirmed | confirmed | PII value under `contacts[].value` |
| Internal property read | confirmed | confirmed | confirmed | declared `storage_tier`; the vocabulary alone reports `candidate` |
| GraphQL introspection | confirmed | confirmed | confirmed | POST `__schema` query after the GET 405 |
| Coupon SQLi | confirmed | candidate | confirmed | profile declares the dotted body path `coupon.code` |

The other ten rows are unchanged from the previous run: CORS, open redirect
and unauthenticated object read stay confirmed on all three levels; BFLA stays
candidate; coupon SQLi keeps L2 at `candidate` because its 500 carries no named
SQL marker. The six gated families stay `dossier` and now point at
`results/DOSSIERS.md` (18 blocks, each starting with
`MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN`).

Confirmed on the lab itself after the run: both wallets are still `100.0` and
all seeded orders are still `placed`, so the extra detection requests were
read-only.

Focused regressions on Kali: capability modules 71 tests OK, active-web 18
tests OK. Full suite after the round:

```text
Ran 3489 tests in 1428.126s

OK (skipped=1)
```

## 2026-11-20 — Level 0 negative control

Level 0 is the hardened twin of level 3: the same routes and transports with
owner-only lookups and receipts, public share links disabled, no server-side
manifest fields, an authorized OPTIONS on the admin route, a parameterized
coupon lookup, an import host allowlist, no CORS headers, introspection
disabled and a same-origin redirect allowlist. It is measured exactly like the
other levels and must stay `not detected`/`blocked`; `confirmed`, `candidate`
and `failed` are specificity failures.

| Row group | Level 0 |
|---|---|
| 10 executable families | not detected (`blocked` for BOLA object read before the GraphQL-null fix) |
| 6 gated families | dossier, no request sent |

`results/NEGATIVE_CONTROL.md`: **PASS**, 16 rows, 0 failing. Levels 1-3 kept
their previous verdicts. `run_matrix.py` writes that file and exits 2 on any
unclean level 0 row; `scripts/gate.py` re-checks it without touching the lab.

The control exposed one real gap: a GraphQL denial is `200` plus `null`, and
`bola_object_read` reported that as `blocked` instead of `negative`. The
detector now treats a 2xx that carries neither the object nor its owner as a
negative (`test_null_graphql_object_for_the_peer_is_a_negative`).

Focused regressions after the change: capability 73 tests OK, levels3 14 tests
OK, gate 4 tests OK. Full suite on Kali: **3503 tests in 1125.627s, OK
(skipped=1)**; `scripts/gate.py` reports PASS.

## Limits

- The lab is loopback and synthetic; results prove detector behavior on these
  transports, not on a customer system.
- Level 0 is a single hardened implementation. It raises the cost of a false
  positive; it does not enumerate every safe way an API can answer.
- Level 3 is intentionally vulnerable but structurally different. A
  `blocked` or `not detected` cell is a coverage finding, not a detector bug
  and not a reason to change detector logic.
- Ownership attribution depends on declared accounts in the profile
  (`owner_subject`/`peer_subject`); an undeclared account keeps a
  non-object-bound route `blocked` on purpose.
- The six `dossier` cells are policy-gated, not executed. They are not
  `failed` and not evidence of a false negative; the operator runs them from
  `results/DOSSIERS.md` and signs off.
