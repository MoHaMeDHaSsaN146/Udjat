# Crawl-modes lab — anonymous vs authenticated, on a real login-gated target

The operator rule this lab exists to prove: **a page reached by the crawler may
be user-specific, so the program must crawl/observe each route in BOTH modes —
without the session and with it — and the comparison must be data the operator
can read.** A route the anonymous crawl never sees is a blind spot, not a clean
result.

The target (`app.py`) is a real server, not a marker fixture:

| route | anonymous | with `session=alice-lab` |
|---|---|---|
| `/` | 200 index | 200 index |
| `/public` | 200 | 200 |
| `/account` | **302 → `/login?next=/account`** | 200 "My account" |
| `/admin` | **401 + `WWW-Authenticate`** | 200 "Admin panel" |
| `/api/me` | **401 JSON** | 200 JSON |

## Run it

```
python labs/crawl-modes-lab/verify.py
```

It starts the server on a free loopback port, writes a project whose scope is
`127.0.0.1` + `http://127.0.0.1:<port>/*`, saves one operator session, then runs
the **real** pipeline (`crawler` → `crawl_modes`) with `--session`. No HTTP is
mocked; no evidence string is injected.

## Recorded result (2026-10-24, final code)

```
scan 1 · 4 routes observed · 5 findings

route             anon    auth    classification
/account          302     200     auth-gated
/admin            401     200     auth-gated
/api/me           401     200     auth-gated
/public           200     200     same

endpoint findings carrying response evidence: 4/4
  /account   auth-gated  tokens: -   (302 to login is navigation, not content; P2)
  /admin     auth-gated  tokens: status:401, status:4xx
  /api/me    auth-gated  tokens: status:401, status:4xx
  /public    same        tokens: -

suggestions from the full library: 0
```

What that shows, in order of importance:

1. The three login-gated routes are **identified as gated** by the tool, from
   the target's own answers — not from a list.
2. The observation is attached to the **endpoint finding the matcher reads**
   (4/4). Statuses and headers are recorded, but the calibration rules keep a
   relative `Location: /login` and a generic `WWW-Authenticate: Basic` from
   acting as Tier B partners — which is why this clean target produces **0**
   suggestions instead of 11, while the real recall target keeps its hits.
3. `same` routes stay `same`: the comparison is not inflating everything into a
   finding.
4. The run directory gets `crawl-modes.json` with the same rows the dashboard
   shows — one source, two views.

## What is NOT claimed

- `auth-gated` is not an authorization verdict. A login wall is a fact about
  reachability; IDOR/BOLA still needs the authorization matrix.
- Without a saved session the authenticated half cannot exist. Those routes are
  recorded as `uncompared` and the page shows "no session bound" — never
  "no difference".
- Header evidence is header NAMES plus redacted values. Cookies, authorization
  and API-key values are never stored in the comparison.
