# Known-class recall (real target, real pipeline)

scan 1 | findings 40 | suggestions 19 (full library)

- drafts tested: 26
- routes reached by the crawler: 26
- fired with Tier B: 10
- fired Tier A-only: 0
- false negatives: 16
- of those FNs, would fire with the REAL captured response (counterfactual, not pipeline): 8/16
  - collector gap (would fire): 8
  - by design (needs check execution): 6
  - matcher/storage tuning gap: 2

| draft | cat | fired? | score | evidence (raw) |
|---|---|---|---|---|
| `exposed-debug-log-file` | CONFIG | YES | 0.55 | debug.log [Tier B] |
| `iis-web-config-file-exposure` | AUTHN | YES | 0.55 | web.config [Tier B] |
| `javascript-source-map-file-exposure` | INFO | YES | 0.5585 | app.js.map [Tier B]; sources (parameter) [Tier B] |
| `java-web-inf-descriptor-exposure` | INFO | YES | 0.7975 | web-inf [Tier A]; web.xml [Tier B] |
| `phpinfo-page-exposed` | INFO | YES | 0.5044 | phpinfo.php [Tier B] |
| `node-package-manifest-file-exposure` | INFO | YES | 0.55 | package.json [Tier B] |
| `swagger-ui-exposed` | INFO | YES | 0.55 | swagger-ui.html [Tier B] |
| `crossdomain-wildcard-trust-observation` | CONFIG | YES | 0.55 | crossdomain.xml [Tier B] |
| `directory-listing-exposure` | INFO | NO | - | collector gap: captured path only (no body); counterfactual with the real response FIRES | counterfactual: score 0.58 uploads [Tier A]; 200 (status) [Tier B]; 2xx (status) [Tier B] |
| `apache-status-page-anonymous-access` | INFO | NO | - | collector gap: captured path only (no body); counterfactual with the real response FIRES | counterfactual: score 0.58 server-status [Tier A]; 200 (status) [Tier B]; 2xx (status) [Tier B] |
| `spring-actuator-exposure` | AUTHN | NO | - | collector gap: captured path only (no body); counterfactual with the real response FIRES | counterfactual: score 0.58 actuator [Tier A]; 200 (status) [Tier B]; 2xx (status) [Tier B] |
| `dot-env-file-anonymous-read-check` | AUTHN | YES | 0.55 | env [Tier B] |
| `exposed-git-config` | INFO | YES | 0.7975 | git [Tier B]; config [Tier A] |
| `nginx-alias-off-by-slash` | INPVAL | NO | - | collector gap: captured path only (no body); counterfactual with the real response FIRES | counterfactual: score 0.58 static [Tier A]; 200 (status) [Tier B]; 2xx (status) [Tier B] |
| `docker-registry-v2-anonymous` | AUTHN | NO | - | matcher/storage gap: real header present but the recorded weight keeps it below the gate | counterfactual: score 0.38 docker-distribution-api-version (header) [Tier B]; 200 (status) [Tier B]; 2xx (status) [Tier B] |
| `grafana-anon-dashboards` | AUTHN | NO | - | collector gap: captured path only (no body); counterfactual with the real response FIRES | counterfactual: score 0.83 dashboards [Tier A]; home [Tier A]; api [Tier A]; 200 (status) [Tier B]; 2xx (status) [Tier B] |
| `oauth-state-parameter-missing` | AUTHN | NO | - | collector gap: captured path only (no header); counterfactual with the real response FIRES | counterfactual: score 0.81 oauth2 [Tier A]; authorize [Tier A]; location (header) [Tier B] |
| `unauth-protected-endpoint` | AUTHN | NO | - | collector gap: captured path only (no body); counterfactual with the real response FIRES | counterfactual: score 0.90 tickets [Tier A]; latest [Tier A]; internal [Tier A] |
| `opencode3-open-redirect` | INPVAL | NO | - | matcher/storage gap: real header present but the recorded weight keeps it below the gate | counterfactual: score 0.55 redirect [Tier A]; next [Tier A] |
| `opencode3-ssti-arithmetic` | INPVAL | NO | - | by design: behavior class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
| `opencode3-xxe-internal-entity` | INPVAL | NO | - | by design: behavior class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
| `opencode3-reflected-xss-marker` | INPVAL | NO | - | by design: behavior class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
| `clickjacking-frame-protection-missing` | CLIENT | NO | - | by design: absence class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
| `cors-live-probe` | CLIENT | NO | - | collector gap: captured path only (no header); counterfactual with the real response FIRES | counterfactual: score 0.38 access-control-allow-origin (header) [Tier B]; access-control-allow-credentials (header) [Tier B]; control [Tier A]; allow [Tier A]; origin [Tier A]; access [Tier A]; 2xx (status) [Tier B] |
| `session-cookie-attribute-hygiene-spot-check` | SESS | NO | - | by design: absence class needs the check to run, matching cannot decide it | counterfactual: score 0.15 set-cookie (header) [Tier B] |
| `weak-session-id-probe` | SESS | NO | - | by design: absence class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
