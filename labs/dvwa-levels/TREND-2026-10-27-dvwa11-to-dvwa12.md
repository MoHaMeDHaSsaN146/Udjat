# Trend dvwa11 -> dvwa12 (round 4, the JS route-hint change)

`dvwa11` is the state committed in `8d819cd` plus the uncommitted cookie bridge
(the `weak-session-id-probe` / `csrf-...-no-token` rules). `dvwa12` adds exactly
one thing on top: `JS_ROUTE_RE` in `app/collectors/crawler.py`, so a route that
only exists inside a JavaScript handler is followed.

| level | before | after | delta |
|---|---|---|---|
| low | 10/16 (62%) | 10/16 (62%) | 0 |
| medium | 10/16 (62%) | 10/16 (62%) | 0 |
| high | 8/16 (50%) | 10/16 (62%) | **+2** |
| impossible | 10/16 (62%) | 10/16 (62%) | 0 |
| **pooled** | **38/64 (59.4%)** | **40/64 (62.5%)** | **+2** |

## Module x level

Markers are the analyzer's own: `OK` = the expected playbook fired, `--` = a
suggestion fired but not the expected one, `none` = silent. `--` and `none` are
both a miss in the score; the marker is kept because the two fail differently.

| module | low | medium | high | impossible |
|---|---|---|---|---|
| brute | OK -> OK | OK -> OK | OK -> OK | OK -> OK |
| exec | OK -> OK | OK -> OK | OK -> OK | OK -> OK |
| csrf | none -> -- | none -> -- | none -> -- | none -> -- |
| fi | OK -> OK | OK -> OK | OK -> OK | OK -> OK |
| upload | OK -> OK | OK -> OK | OK -> OK | OK -> OK |
| captcha | n/a | n/a | n/a | n/a |
| sqli | OK -> OK | OK -> OK | **none -> OK** | OK -> OK |
| sqli_blind | OK -> OK | OK -> OK | **none -> OK** | OK -> OK |
| weak_id | none -> none | none -> none | none -> none | none -> none |
| xss_d | OK -> OK | OK -> OK | OK -> OK | OK -> OK |
| xss_r | OK -> OK | OK -> OK | OK -> OK | OK -> OK |
| xss_s | OK -> OK | OK -> OK | OK -> OK | OK -> OK |
| csp | -- -> -- | -- -> -- | none -> none | none -> none |
| javascript | -- -> -- | -- -> -- | -- -> -- | none -> none |
| authbypass | none -> none | none -> none | none -> none | none -> none |
| open_redirect | OK -> OK | OK -> OK | OK -> OK | OK -> OK |
| cryptography | none -> none | none -> none | none -> none | none -> none |

## Why the two cells moved

`path_diff.py --before dvwa11- --after dvwa12-`:

```
low:        51 -> 52 paths (+1 / -0)   + /vulnerabilities/csrf/test_credentials.php
medium:     52 -> 53 paths (+1 / -0)   + /vulnerabilities/csrf/test_credentials.php
high:       52 -> 55 paths (+3 / -0)   + /vulnerabilities/csrf/test_credentials.php
                                       + /vulnerabilities/sqli/session-input.php
                                       + /vulnerabilities/sqli_blind/cookie-input.php
impossible: 51 -> 52 paths (+1 / -0)   + /vulnerabilities/csrf/test_credentials.php
```

At `high` the SQLi module renders no `<form>` and no `<input>` at all — only
`onclick="javascript:popUp('session-input.php')"` — so the injectable parameter
lives one hop away, on a page the crawler never opened. The JS hint opens it,
the `id` parameter is discovered there, and `sqlmap-injection-probe` fires.
The same page shape holds for `sqli_blind` (`cookie-input.php`).

The mechanism is confirmed, not inferred: the two routes appear in the path
diff only at `high`, which is the only level where those modules are form-less,
and the two modules are exactly the two cells that moved.

## Precision cost of the same change

`csrf` stays a miss but changed shape: `none` -> `--`. The newly discovered
`/vulnerabilities/csrf/test_credentials.php` carries a password field, so the
round-3 login bridge queues `login-throttle-probe` on it at every level. That
is a plausible hypothesis for a credential-checking endpoint, but it is the
wrong playbook for the CSRF module and the benchmark counts it as a false
positive. It costs no score (a wrong playbook and silence are both a miss) and
is recorded as a real precision cost of the crawler change.

## Non-DVWA control

`measure_js_routes.py --base http://127.0.0.1:8081 --pages 12` walks PilotLab
with the pattern live and with it replaced by a never-matching regex:

```
pages fetched: 12 (cap 12)
links lost by the JS hints: 0
links added by the JS hints: 0
```

A strict no-op on a target that does not use JS-handler routes: no junk pulled
in, nothing lost. The crawl stays capped at `MAX_PAGES = 40`, so a bad pattern
cannot unbound the walk.

---

## dvwa12 -> dvwa13 (the CSP bridge joins the pipeline)

`dvwa13` is `dvwa12` plus `_bridge_security_headers` and
`playbooks/csp-permissive-script-policy.yaml`, run end to end.

| level | dvwa12 | dvwa13 |
|---|---|---|
| low | 10/16 | 10/16 |
| medium | 10/16 | 10/16 |
| high | 10/16 | 10/16 |
| impossible | 10/16 | 10/16 |

No cell moved, as predicted: `EXPECT["csp"]` names a Report-Only playbook, so a
hit on the playbook that actually describes the module cannot count.

`match_diff.py --before dvwa12- --after dvwa13-`:

```
low:        +0
medium:     +1  csp-permissive-script-policy  /vulnerabilities/csp/ (discovered_header)
high:       +0
impossible: -4  [the four Docker Engine API pairs, gone]
```

The `-4` is the important line. Those four pairs appeared in `dvwa12` and are
absent from `dvwa13` with the same crawler code, on the same target. Two things
differ: the crawl (`impossible` produced 79 findings in `dvwa12` and 104 in
`dvwa13`) and the playbook library (33 -> 34, which changes
`build_corpus_model`'s `df`/`n` and therefore every specificity score). Which
of the two flipped them was not isolated, so the causal claim that the JS route
hints introduced them is **withdrawn**.

What survives is the general point: pairs near `SUGGEST_THRESHOLD = 0.35` are
not stable across runs, so a single-run delta is only evidence for a change
that is structural. The +2 at `high` is structural and reproduces in both runs.
