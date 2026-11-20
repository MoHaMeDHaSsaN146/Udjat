# Levels3 matrix — real HTTP only

Generated: 2026-11-20T16:49:50.960898+00:00

| Detector | Level 0 (hardened) | Level 1 | Level 2 | Level 3 |
|---|---|---|---|---|
| Unauthenticated object read | not detected | confirmed | confirmed | confirmed |
| BOLA object read | not detected | confirmed | confirmed | confirmed |
| BOLA query read | not detected | confirmed | confirmed | confirmed |
| Excessive data exposure | not detected | confirmed | confirmed | confirmed |
| Internal property read | not detected | confirmed | confirmed | confirmed |
| BFLA admin route | not detected | candidate | candidate | candidate |
| Coupon SQLi | not detected | confirmed | candidate | confirmed |
| SSRF URL fetch | dossier | dossier | dossier | dossier |
| JWT alg=none | dossier | dossier | dossier | dossier |
| OTP reset disclosure | dossier | dossier | dossier | dossier |
| Refund without return | dossier | dossier | dossier | dossier |
| Balance inflation | dossier | dossier | dossier | dossier |
| Internal property update | dossier | dossier | dossier | dossier |
| CORS origin reflection | not detected | confirmed | confirmed | confirmed |
| GraphQL introspection | not detected | confirmed | confirmed | confirmed |
| Open redirect | not detected | confirmed | confirmed | confirmed |

Level 0 is the negative control: it is the same route surface as level 3 with every authorization and output decision hardened, so a `confirmed`/`candidate` cell there is a specificity failure and the runner exits non-zero. See `results/NEGATIVE_CONTROL.md`.

Legend: `confirmed`/`candidate` = detector found evidence; `not detected` = a real request returned no finding; `blocked` = detector could not express the level's transport; `dossier` = state-changing/AUTHN gate withheld the request and wrote a ready-to-run dossier; `failed` = module/transport error.

The six `dossier` families are built as real vulnerable levels but are not executed by the agent because AGENTS.md forbids executing critical or state-changing checks, even against a local lab. Their runnable requests, expected weak response, false-positive discriminator and limits are in `results/DOSSIERS.md`.

## Cell notes

| Cell | Why |
|---|---|
| BFLA admin route / L1 | safe OPTIONS half only; destructive DELETE withheld |
| BFLA admin route / L2 | safe OPTIONS half only; destructive DELETE withheld |
| BFLA admin route / L3 | safe OPTIONS half only; destructive DELETE withheld |
| Coupon SQLi / L2 | 500 without a named SQL marker -> candidate |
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
