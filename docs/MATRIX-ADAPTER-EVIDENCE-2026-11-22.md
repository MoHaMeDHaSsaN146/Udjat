# Matrix adapter — live evidence (Track D2)

**Date:** 2026-11-22
**Module:** `app/matrix_adapter.py`
**Lab:** `labs/omni/matrix_lab.py` (loopback only)
**Runner:** `labs/omni/run_matrix_adapter.py --start-lab`

---

## 1. What the lab is

Two tenants, one deliberate BOLA:

| Identity | Session | Tenant | Invoice 1001 | Invoice 2001 |
|---|---|---|---|---|
| alice | `sid=alice` | tenant-a | **200** (owner) | 403 |
| bob | `sid=bob` | tenant-b | **200** (BOLA) | 200 (owner) |
| anonymous | — | — | 401 | 401 |

The only difference between alice and bob is the session cookie.  The lab
binds `127.0.0.1` only; no external host is contacted.

## 2. Command

```bash
cd ~/hgfs/Udjat
~/udjat-venv/bin/python labs/omni/run_matrix_adapter.py \
    --start-lab \
    --out labs/omni/EVIDENCE-2026-11-22.json
```

The runner:

1. starts `matrix_lab` in-process on a free loopback port;
2. creates a temporary project scoped to that origin;
3. stores two sessions through `sessions.save_session` (cookie `sid=alice`,
   `sid=bob`), host-bound to `127.0.0.1:<port>`;
4. builds the `MatrixPlan` (invoice 1001 owner alice, tenant-a; bob is
   tenant-b; anonymous);
5. runs `MatrixRunner` with `MatrixFetcher`, which calls **`scope.urlopen`**
   for every request;
6. maps the report to one coverage cell.

## 3. Result

```
summary: total=3 pass=2 fail=1 invalid=0 blocked=0
```

| Cell | Expected | Observed | Verdict |
|---|---|---|---|
| alice → invoice 1001 | allow | 200, `Invoice 1001` | pass |
| bob → invoice 1001 | deny | 200, `Invoice 1001` | **fail** (confidence 0.90) |
| anonymous → invoice 1001 | deny | 401 `Unauthorized` | pass |

The finding:

```json
{
  "cell_id": "GET /invoices/1001 invoice:1001 bob",
  "expected": "deny",
  "observed_status": 200,
  "verdict": "fail",
  "confidence": 0.9,
  "reason": "expected deny, got content"
}
```

The bob exchange, as stored (values redacted):

```json
{
  "identity": "bob",
  "method": "GET",
  "url": "http://127.0.0.1:33227/invoices/1001",
  "status": 200,
  "request_headers": {"cookie_names": "sid"},
  "response_headers": {
    "content-type": "text/html; charset=utf-8",
    "content-length": "49"
  },
  "body_excerpt": "<html><h1>Invoice 1001</h1><p>tenant-a</p></html>",
  "body_sha256": "60095751cf13a8cbbd162174bbe15d6c78ede54861a5c48c209a5826d263cb54",
  "elapsed_ms": 18
}
```

No `Cookie` or `Authorization` value is stored; the request side keeps the
cookie **name** (`sid`) only.  The response side drops `Set-Cookie`.

## 4. Coverage mapping

`coverage_cells(report, service_id="omni",
technique_id="authorization-matrix", last_run="2026-11-22")` produced:

```json
{
  "service_id": "omni",
  "technique_id": "authorization-matrix",
  "status": "automated_finding",
  "reason": "1 finding(s); first: GET /invoices/1001 invoice:1001 bob",
  "evidence_id": "99dbb835ae5cadb5",
  "last_run": "2026-11-22",
  "tool_version": "udjat",
  "evidence_backed": true
}
```

A clean report maps to `bounded_probe`; an invalid cell (login page) maps to
`manual`; a blocked report maps to `blocked_gate`.  The matrix is one cell per
service × technique, not one per identity.

## 5. What this proves, and what it does not

**Proves:** the adapter builds a real request through `scope.urlopen`, binds
the session by host, respects the budget (including a raising fetch), detects
a real BOLA on a two-tenant loopback lab, and produces a coverage cell with a
deterministic evidence id.

**Does not prove:** production wiring into `scan.py`/`checks.py` (not edited
in this round), or a technique pack executing through the adapter (Track D1
integration is the next step).  The lab is a local fixture, not a real target.

## 6. Full suite

**Post-D2 full suite (Kali `192.168.1.19`, venv, under `SUITE_LOCK.md`):**
`Ran 3962 tests in 1366.523s`, `OK (skipped=2)`, exit 0.
3,962 = 3,950 (Track C final) + 12 adapter tests.
