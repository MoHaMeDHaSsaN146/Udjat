# Known-class recall (real target, real pipeline)

scan 1 | findings 40 | suggestions 45 (full library)

- drafts tested: 26
- routes reached by the crawler: 26
- fired with Tier B: 19
- fired Tier A-only: 0
- false negatives: 7
- of those FNs, would fire with the REAL captured response (counterfactual, not pipeline): 1/7
  - collector gap (would fire): 1
  - by design (needs check execution): 6
  - matcher/storage tuning gap: 0

| draft | cat | fired? | score | evidence (raw) |
|---|---|---|---|---|
| `exposed-debug-log-file` | CONFIG | YES | 0.55 | debug.log [Tier B] |
| `iis-web-config-file-exposure` | AUTHN | YES | 0.55 | web.config [Tier B] |
| `javascript-source-map-file-exposure` | INFO | YES | 0.7297 | app.js.map [Tier B]; mappings (parameter) [Tier B]; sources (parameter) [Tier B] |
| `java-web-inf-descriptor-exposure` | INFO | YES | 0.7975 | web-inf [Tier A]; web.xml [Tier B] |
| `phpinfo-page-exposed` | INFO | YES | 0.6825 | phpinfo.php [Tier B]; phpinfo (body format) [Tier B] |
| `node-package-manifest-file-exposure` | INFO | YES | 0.7078 | package.json [Tier B]; dependencies (parameter) [Tier B] |
| `swagger-ui-exposed` | INFO | YES | 0.682 | api-docs [Tier A]; openapi (parameter) [Tier B] |
| `crossdomain-wildcard-trust-observation` | CONFIG | YES | 0.55 | crossdomain.xml [Tier B] |
| `directory-listing-exposure` | INFO | YES | 0.6075 | uploads [Tier A]; autoindex (body format) [Tier B] |
| `apache-status-page-anonymous-access` | INFO | YES | 0.7069 | server-status [Tier A]; apache-status (body format) [Tier B] |
| `spring-actuator-exposure` | AUTHN | YES | 0.8444 | actuator [Tier A]; spring-actuator (body format) [Tier B]; _links (parameter) [Tier B] |
| `dot-env-file-anonymous-read-check` | AUTHN | YES | 0.55 | env [Tier B] |
| `exposed-git-config` | INFO | YES | 0.8922 | git [Tier B]; config [Tier A]; git-config (body format) [Tier B] |
| `nginx-alias-off-by-slash` | INPVAL | YES | 0.6584 | static [Tier A]; autoindex (body format) [Tier B] |
| `docker-registry-v2-anonymous` | AUTHN | YES | 0.55 | docker-distribution-api-version (header) [Tier B] |
| `grafana-anon-dashboards` | AUTHN | YES | 0.9257 | dashboards [Tier A]; home [Tier A]; grafana-dashboard (body format) [Tier B]; dashboard (parameter) [Tier B]; api [Tier A] |
| `oauth-state-parameter-missing` | AUTHN | YES | 0.8473 | oauth2 [Tier A]; authorize [Tier A]; location (header) [Tier B] |
| `unauth-protected-endpoint` | AUTHN | NO | - | collector gap: captured path only (no body); counterfactual with the real response FIRES | counterfactual: score 0.90 tickets [Tier A]; latest [Tier A]; internal [Tier A] |
| `opencode3-open-redirect` | INPVAL | YES | 0.422 | location (header) [Tier B]; 3xx (status) [Tier B] |
| `opencode3-ssti-arithmetic` | INPVAL | NO | - | by design: behavior class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
| `opencode3-xxe-internal-entity` | INPVAL | NO | - | by design: behavior class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
| `opencode3-reflected-xss-marker` | INPVAL | NO | - | by design: behavior class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
| `clickjacking-frame-protection-missing` | CLIENT | NO | - | by design: absence class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
| `cors-live-probe` | CLIENT | YES | 0.7388 | access-control-allow-origin (header) [Tier B]; access-control-allow-credentials (header) [Tier B] |
| `session-cookie-attribute-hygiene-spot-check` | SESS | NO | - | by design: absence class needs the check to run, matching cannot decide it | counterfactual: score 0.15 set-cookie (header) [Tier B] |
| `weak-session-id-probe` | SESS | NO | - | by design: absence class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
