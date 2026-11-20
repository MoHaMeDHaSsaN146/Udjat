# Levels3 matrix — real HTTP only

Generated: 2026-11-20T15:22:24.959215+00:00

| Detector | Level 1 | Level 2 | Level 3 |
|---|---|---|---|
| Unauthenticated object read | confirmed | confirmed | confirmed |
| BOLA object read | confirmed | confirmed | confirmed |
| BOLA query read | confirmed | confirmed | confirmed |
| Excessive data exposure | confirmed | confirmed | confirmed |
| Internal property read | confirmed | confirmed | confirmed |
| BFLA admin route | candidate | candidate | candidate |
| Coupon SQLi | confirmed | candidate | not detected |
| SSRF URL fetch | dossier | dossier | dossier |
| JWT alg=none | dossier | dossier | dossier |
| OTP reset disclosure | dossier | dossier | dossier |
| Refund without return | dossier | dossier | dossier |
| Balance inflation | dossier | dossier | dossier |
| Internal property update | dossier | dossier | dossier |
| CORS origin reflection | confirmed | confirmed | confirmed |
| GraphQL introspection | confirmed | confirmed | confirmed |
| Open redirect | confirmed | confirmed | confirmed |

Legend: `confirmed`/`candidate` = detector found evidence; `not detected` = a real request returned no finding; `blocked` = detector could not express the level's transport; `dossier` = state-changing/AUTHN gate withheld the request and wrote a ready-to-run dossier; `failed` = module/transport error.

The six `dossier` families are built as real vulnerable levels but are not executed by the agent because AGENTS.md forbids executing critical or state-changing checks, even against a local lab. Their runnable requests, expected weak response, false-positive discriminator and limits are in `results/DOSSIERS.md`.

## Cell notes

| Cell | Why |
|---|---|
| BFLA admin route / L1 | safe OPTIONS half only; destructive DELETE withheld |
| BFLA admin route / L2 | safe OPTIONS half only; destructive DELETE withheld |
| BFLA admin route / L3 | safe OPTIONS half only; destructive DELETE withheld |
| Coupon SQLi / L2 | 500 without a named SQL marker -> candidate |
| Coupon SQLi / L3 | nested coupon.code; generic top-level field gets 422 |
| SSRF URL fetch / L1 | state-changing gate: ready-to-run dossier, no request sent |
| SSRF URL fetch / L2 | state-changing gate: ready-to-run dossier, no request sent |
| SSRF URL fetch / L3 | state-changing gate: ready-to-run dossier, no request sent |
| JWT alg=none / L1 | AUTHN gate: ready-to-run dossier, no forged token sent |
| JWT alg=none / L2 | AUTHN gate: ready-to-run dossier, no forged token sent |
| JWT alg=none / L3 | AUTHN gate: ready-to-run dossier, no forged token sent |
| OTP reset disclosure / L1 | state-changing gate: ready-to-run dossier, no reset sent |
| OTP reset disclosure / L2 | state-changing gate: ready-to-run dossier, no reset sent |
| OTP reset disclosure / L3 | state-changing gate: ready-to-run dossier, no reset sent |
| Refund without return / L1 | state-changing gate: ready-to-run dossier, no order sent |
| Refund without return / L2 | state-changing gate: ready-to-run dossier, no order sent |
| Refund without return / L3 | state-changing gate: ready-to-run dossier, no order sent |
| Balance inflation / L1 | state-changing gate: ready-to-run dossier, no order sent |
| Balance inflation / L2 | state-changing gate: ready-to-run dossier, no order sent |
| Balance inflation / L3 | state-changing gate: ready-to-run dossier, no order sent |
| Internal property update / L1 | state-changing gate: ready-to-run dossier, no update sent |
| Internal property update / L2 | state-changing gate: ready-to-run dossier, no update sent |
| Internal property update / L3 | state-changing gate: ready-to-run dossier, no update sent |

Raw per-cell results: `results/matrix.json`.
