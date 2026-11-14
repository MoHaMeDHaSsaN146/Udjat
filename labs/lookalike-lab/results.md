# Lookalike pairs: exact trigger, renamed real, and decoy

Target: `http://127.0.0.1:8137`. For each class the fixture serves the real mechanism under the write-up's own trigger name (exact), the same mechanism under a different name (renamed), and a route with the same name shape but no mechanism (decoy). Only the mechanism differs.

## Fixture proof (direct requests, before the scan)

| check | result |
|---|---|
| phpinfo exact has PHP Version + phpinfo | PASS |
| phpinfo renamed has PHP Version + phpinfo | PASS |
| phpinfo decoy has no PHP Version block | PASS |
| autoindex exact says Index of / | PASS |
| autoindex renamed says Index of / | PASS |
| autoindex decoy has no Index of / | PASS |
| git exact has repositoryformatversion | PASS |
| git renamed has repositoryformatversion | PASS |
| git decoy has no repositoryformatversion | PASS |
| metrics exact has HELP + TYPE | PASS |
| metrics renamed has HELP + TYPE | PASS |
| metrics decoy has no exposition markers | PASS |
| openapi real has openapi: and paths: | PASS |
| openapi decoy has no spec | PASS |
| real admin redirects anonymous to login.php | PASS |
| real admin serves the console with the session | PASS |
| admin decoy is a soft denial (200, no redirect) | PASS |
| admin decoy body does not change with the session | PASS |
| sqli real: true condition returns alpha | PASS |
| sqli real: quote is a SQL error | PASS |
| sqli decoy: same input returns no row | PASS |
| sqli decoy: quote is not an error | PASS |
| xss real reflects the tag raw | PASS |
| xss decoy escapes the tag | PASS |
| lfi real reads outside public/ | PASS |
| lfi decoy refuses the traversal | PASS |

## Scan result

scan 1 | 31 endpoints | 29 dual-mode routes | 19 suggestions | session survived the crawl: True

| class | layer | exact real | renamed real | decoy | verdict |
|---|---|---|---|---|---|
| `phpinfo` | structural | php-info-page-exposure-check, phpinfo-page-exposed, opencode2-info-debug-page | opencode2-info-debug-page, php-info-page-exposure-check, phpinfo-page-exposed | — | **detected** |
| `autoindex` | structural | directory-listing-exposure, web-root-autoindex-directory-listing-probe | directory-listing-exposure, web-root-autoindex-directory-listing-probe | — | **detected** |
| `git-config` | structural | exposed-git-config, broad-git-head-served, opencode2-info-git-history | exposed-git-config | — | **detected** |
| `prometheus` | structural | prometheus-metrics-exposed | prometheus-metrics-exposed | — | **detected** |
| `openapi` | api-doc | opencode2-api-doc-exposure, swagger-ui-exposed | — | — | **detected** |
| `login-wall` | dual-mode | — | — | — | **correct** |
| `sqli` | behavioral | — | — | — | **miss** |
| `xss` | behavioral | — | — | — | **miss** |
| `lfi` | behavioral | — | — | — | **miss** |

## Reading

- pairs: 9
- structural exact trigger: 4/4 detected
- structural renamed route, same mechanism: 4/4 detected
- behavioral / API-doc classes: 1/4 detected
- decoy fired (false positive): 0
- dual-mode pairs classified correctly: 1/1

### The answer in three lines

1. **Similarity alone is not enough** — 0/9 decoys fired even though each carries the same route vocabulary and page furniture as its real sibling.
2. **The mechanism is enough, with or without the trigger name** — 4/4 exact structural routes and 4/4 renamed routes were suggested; a complete body fingerprint stands alone.
3. **The silence is elsewhere** — behavioral and API-doc classes: 1/4 detected. Those need inputs/checks, not a better route-name match.

### Why the silent rows are silent

Highest single-playbook `match_score` for the route (a diagnostic score, **not** the production score `match_all` uses); entries below 0.2 are hidden as metadata noise.

| class | route | best score | playbook | matched evidence |
|---|---|---|---|---|
| `sqli` | `/search` | 0.0 | — | — |
| `xss` | `/comment` | 0.0 | — | — |
| `lfi` | `/download` | 0.0 | — | — |

## How to read this

- A decoy hit is the costly outcome: the lookalike carries the same words and route shape, so firing on similarity alone would flag it.
- An exact real miss is a broken detector for that class.
- A renamed real miss means the mechanism was present but the route name did not match the write-up's trigger and the response evidence alone did not clear the threshold — that is where 'must it be exact?' lives.
