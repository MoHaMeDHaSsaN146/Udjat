# Known-class recall (real target, real pipeline)

scan 1 | findings 49 | suggestions 64 (full library)

- drafts tested: 26
- routes reached by the crawler: 26
- fired with Tier B: 18
- fired Tier A-only: 1
- false negatives: 7
- of those FNs, would fire with the REAL captured response (counterfactual, not pipeline): 1/7
  - collector gap (would fire): 1
  - by design (needs check execution): 6
  - matcher/storage tuning gap: 0

| draft | cat | fired? | score | evidence (raw) |
|---|---|---|---|---|
| `exposed-debug-log-file` | CONFIG | YES | 0.699 | debug.log [Tier B]; stack-trace (body format) [Tier B] |
| `iis-web-config-file-exposure` | AUTHN | YES | 0.55 | web.config [Tier B] |
| `javascript-source-map-file-exposure` | INFO | YES | 0.8041 | app.js.map [Tier B]; sourcemap-json (body format) [Tier B]; mappings (parameter) [Tier B]; sources (parameter) [Tier B] |
| `java-web-inf-descriptor-exposure` | INFO | YES | 0.7975 | web-inf [Tier A]; web.xml [Tier B] |
| `phpinfo-page-exposed` | INFO | YES | 0.6961 | phpinfo.php [Tier B]; phpinfo (body format) [Tier B] |
| `node-package-manifest-file-exposure` | INFO | YES | 0.7078 | package.json [Tier B]; dependencies (parameter) [Tier B] |
| `swagger-ui-exposed` | INFO | YES | 0.8096 | api-docs [Tier A]; openapi-spec (body format) [Tier B]; openapi (parameter) [Tier B] |
| `crossdomain-wildcard-trust-observation` | CONFIG | YES | 0.7288 | crossdomain.xml [Tier B]; crossdomain-policy (body format) [Tier B] |
| `directory-listing-exposure` | INFO | YES | 0.6075 | uploads [Tier A]; autoindex (body format) [Tier B] |
| `apache-status-page-anonymous-access` | INFO | YES | 0.7111 | server-status [Tier A]; apache-status (body format) [Tier B] |
| `spring-actuator-exposure` | AUTHN | YES | 0.7205 | actuator [Tier A]; _links (parameter) [Tier B]; spring-actuator (body format) [Tier B] |
| `dot-env-file-anonymous-read-check` | AUTHN | YES | 0.44 | env [Tier B] |
| `exposed-git-config` | INFO | YES | 0.8325 | git [Tier B]; git-config (body format) [Tier B]; config [Tier A] |
| `nginx-alias-off-by-slash` | INPVAL | YES | 0.6193 | static [Tier A]; autoindex (body format) [Tier B] |
| `docker-registry-v2-anonymous` | AUTHN | YES | 0.4967 | docker-distribution-api-version (header) [Tier B] |
| `grafana-anon-dashboards` | AUTHN | YES | 0.9218 | dashboards [Tier A]; home [Tier A]; grafana-dashboard (body format) [Tier B]; dashboard (parameter) [Tier B]; api [Tier A] |
| `oauth-state-parameter-missing` | AUTHN | YES | 0.7692 | oauth2 [Tier A]; authorize [Tier A]; location (header) [Tier B] |
| `unauth-protected-endpoint` | AUTHN | NO | - | collector gap: captured path only (no body); counterfactual with the real response FIRES | counterfactual: score 0.90 tickets [Tier A]; latest [Tier A]; internal [Tier A] |
| `opencode3-open-redirect` | INPVAL | YES | 0.3959 | redirect [Tier A]; host [Tier A]; next [Tier A] |
| `opencode3-ssti-arithmetic` | INPVAL | NO | - | by design: behavior class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
| `opencode3-xxe-internal-entity` | INPVAL | NO | - | by design: behavior class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
| `opencode3-reflected-xss-marker` | INPVAL | NO | - | by design: behavior class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
| `clickjacking-frame-protection-missing` | CLIENT | NO | - | by design: absence class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
| `cors-live-probe` | CLIENT | YES | 0.7467 | access-control-allow-origin (header) [Tier B]; access-control-allow-credentials (header) [Tier B] |
| `session-cookie-attribute-hygiene-spot-check` | SESS | NO | - | by design: absence class needs the check to run, matching cannot decide it | counterfactual: score 0.15 set-cookie (header) [Tier B] |
| `weak-session-id-probe` | SESS | NO | - | by design: absence class needs the check to run, matching cannot decide it | counterfactual: score 0.00 no tier-qualified evidence |
