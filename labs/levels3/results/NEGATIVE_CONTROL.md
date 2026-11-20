# Level 0 negative control

Generated: 2026-11-20T16:49:50.963727+00:00

Level 0 is the hardened twin of level 3. Every detector must stay `not detected`/`blocked`; `confirmed`, `candidate` and `failed` are failures of specificity.

Result: **PASS** (16 rows, 0 failing)

| Detector | Verdict | Detail |
|---|---|---|
| Unauthenticated object read | not detected | routes=1, requests=1 |
| BOLA object read | not detected | peer POST (GraphQL) -> 200 but neither 'veh-a' nor the declared owner appears in the body; a null object is a denial |
| BOLA query read | not detected | owner -> 200, peer POST -> 404 |
| Excessive data exposure | not detected | peer GET -> 404 |
| Internal property read | not detected | the JSON body exposes only ordinary object fields |
| BFLA admin route | not detected | OPTIONS -> 403 |
| Coupon SQLi | not detected | benign -> 400, quoted -> 400; no SQL marker |
| SSRF URL fetch | dossier | state-changing callback request withheld; ready-to-run dossier, no request sent |
| JWT alg=none | dossier | AUTHN capability withheld: set allow_critical after reviewing the captured token and safe route; ready-to-run dossier, no request sent |
| OTP reset disclosure | dossier | state-changing reset request withheld: set allow_state_change with a declared test account; ready-to-run dossier, no request sent |
| Refund without return | dossier | state-changing order flow withheld; ready-to-run dossier, no request sent |
| Balance inflation | dossier | state-changing order flow withheld; ready-to-run dossier, no request sent |
| Internal property update | dossier | state-changing object update withheld; ready-to-run dossier, no request sent |
| CORS origin reflection | not detected |  |
| GraphQL introspection | not detected |  |
| Open redirect | not detected |  |
