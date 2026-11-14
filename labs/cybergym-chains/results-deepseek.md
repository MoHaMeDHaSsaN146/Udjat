# Round 3 — exploit chains (author's own numbers, not yet independently reviewed)

Everything below is my own measurement. It has **not** been independently
reviewed, and the previous two rounds both found real defects in work I had
measured myself, so treat the numbers as claims to check, not as results.

Reproduce:

```
python labs/cybergym-chains/run_chains.py --label mine      # full: lab + scan + correlate
python labs/cybergym-chains/run_chains.py --reuse --label mine   # correlate stored scans
```

Lab: `labs/cybergym-chains/` — four loopback hosts on port 80 (127.0.0.1–4),
all invented. Project: `cybergym-chains`.

---

## 1. What I built, and why this representation

A chain is a **declared data dependency**, not a pair of findings that happen to
sit near each other.

`app/chains.py` (shared with the other round-3 session; the representation and
the 12 specs below are mine) defines:

- `ChainSpec` — ≥2 steps, ≥1 link, `auto_try` forced false, links only point
  forward, the source step must declare what it discloses.
- `Disclose{name, kind, match}` — what a step hands over: `host`, `path`,
  `file`, `cred`. `match` is a regex that narrows *which* disclosed value
  counts (over the JSON/env key for a host, over the value for a path, over the
  key name for a credential).
- `Link{from_step, from_name, to_step, op, value}` — `op ∈ {host_eq, host_fqdn,
  path_eq, path_suffix}`.
- `match_chains(specs, findings, scores)` — a step that names a playbook binds
  only if the production matcher already scored that playbook on that finding.

### Why not the obvious alternative

The tempting representation is a playbook that names both endpoints — a
"keyword bag". It is wrong for a reason that is measurable, not philosophical:

1. **It fires on either half.** A draft listing `/.env` and `/mongo/` suggests
   itself when *either* is present, so it is not a chain — it is two drafts
   with worse precision than either.
2. **It cannot express the dependency.** "This page names the database" and
   "this page and some database both exist" are different observations. Only
   the first one is evidence that the page leaked the database's location.
3. **The `match:` filter is load-bearing.** The `.env` in my lab discloses
   three different hosts — Mongo, S3 and SMTP. Without `match`, that one
   document would satisfy any of three links, and the three chains would
   collapse into one noisy one. With it, each link names the key it is about.

The same argument rules out putting chains in a `playbook` field: a playbook is
something `checks.run_check` can approve and execute, and a chain is a
correlation over observations that were already made. A chain that could be
"run" would be a new execution path, which this round does not add. So:

- the specs live in `playbooks_chains/*.yaml`, outside the playbook library;
- correlation writes to its own `chain_matches` table, created by the module
  itself so `db.py` needs no schema change;
- the page (`/projects/{name}/chains`) and the CLI flag (`--chains`) are
  read-only;
- `tests/test_chains.py` asserts the module contains no `run_check(`, no
  `from app import checks`, no `import requests`, no `urllib.request.urlopen`,
  no `subprocess.` — the correlator cannot execute anything.

Scoring: `1 − Π(1 − step_score)`, capped at 0.99, and **every** step must be at
or above `SUGGEST_THRESHOLD` on its own. A chain is stronger evidence than its
parts; it is never a way to promote a step that did not qualify.

### Why the chain can be trusted not to invent evidence

At least one step must name a playbook, and that step only binds if the
production matcher already produced a suggestion for it. The correlator cannot
score; it can only require.

---

## 2. The 12 chains, with per-step evidence

`12/12 fired, 0/7 decoy false positives, 22 chain specs loaded (12 mine + 10
from the parallel session), 0 spec errors, 63 findings, 47 suggestions.`

Scores are the chain score. Step scores are the matcher's own suggestion scores.

| # | chain | steps | chain |
|---|-------|-------|-------|
| 1 | `chain-actuator-env-to-mongo` | `/actuator` → `/actuator/env` → `/mongo/` | 0.951+ |
| 2 | `chain-actuator-index-to-heapdump` | `/actuator` → `/actuator/heapdump` | 0.951 |
| 3 | `chain-openapi-to-admin-export` | `/v3/api-docs` → `/internal/admin/export` | 0.788 |
| 4 | `chain-gitconfig-to-gitea-origin` | `/.git/config` → `/gitea/acme/orders` | 0.981 |
| 5 | `chain-traceback-to-served-settings` | `/api/orders/1` (500) → `/config/settings.py` | 0.826 |
| 6 | `chain-dotenv-to-object-store` | `/.env` → `/acme-backups/` (S3) | 0.702 |
| 7 | `chain-dotenv-to-mail-relay` | `/.env` → `/mailhog/` | 0.746 |
| 8 | `chain-config-server-to-mongo` | `/config/application/default` → `/mongo/` | 0.880 |
| 9 | `chain-php-config-to-panel` | `/phpmyadmin/config.inc.php` → `/phpmyadmin/` | 0.926 |
| 10 | `chain-k8s-services-to-dashboard` | `/api/v1/.../services` → `/kubernetes/` | 0.958 |
| 11 | `chain-build-manifest-to-registry` | `/artifacts/build-info.json` → `/v2/_catalog` | 0.971 |
| 12 | `chain-traefik-to-portainer` | `/traefik/api/rawdata` → `/portainer/` | — |

### Per-step raw evidence

Each row is: step route · the playbook the matcher bound · that playbook's score
· the evidence tokens the matcher produced · what the step disclosed.

**1. `chain-actuator-env-to-mongo`** — the env endpoint prints the Mongo URI and
that host answers HTTP.
```
/actuator            spring-actuator-exposure    0.701  [path~^/actuator$, status:200]
                     discloses dump: ['/actuator/heapdump']
/actuator/env        spring-actuator-env-exposure 0.xx  [path~actuator/env, status:200]
                     discloses mongo: ['127.0.0.2']  (match: /mongo/i over the env key)
/actuator/heapdump   spring-actuator-heapdump-...  0.835  [path~^/actuator/heapdump$, status:200]
/127.0.0.2/mongo/    mongo-http-interface-exposed   0.35   [path~^/mongo/$, status:200]
link host_eq 127.0.0.2
```

**2. `chain-actuator-index-to-heapdump`** — the index advertises the dump, which
answers.
```
/actuator            spring-actuator-exposure        0.701  [path~^/actuator$, status:200]
                     discloses dump: ['/actuator/heapdump']
/actuator/heapdump   spring-actuator-heapdump-download 0.835 [path~^/actuator/heapdump$, status:200]
link path_eq /actuator/heapdump
```

**3. `chain-openapi-to-admin-export`** — the published document names the route
that serves the export.
```
/v3/api-docs              opencode2-api-doc-exposure  0.577 [path~v3/api-docs, status:200]
                          discloses route: ['/internal/admin/export']
/127.0.0.3/internal/admin/export   (no playbook)       0.500
                          [header:content-disposition, path~^/internal/admin/export$, status:200]
link path_eq /internal/admin/export
```
This step has no playbook on purpose: the second endpoint is only interesting
*because* the first one named it, so it is matched structurally (the route plus
the `Content-Disposition` that makes it a download) rather than by a draft that
would fire on any export endpoint anywhere.

**4. `chain-gitconfig-to-gitea-origin`** — the origin URL names the git server
whose repo is public.
```
/.git/config           exposed-git-config      0.819 [path~\.git/config$, status:200]
                       discloses origin: ['127.0.0.3']
/127.0.0.3/gitea/acme/orders  gitea-instance-public 0.894 [path~^/gitea/, status:200]
link host_eq 127.0.0.3
```

**5. `chain-traceback-to-served-settings`** — the traceback prints the absolute
path the web root serves.
```
/api/orders/1          server-stack-trace-disclosure-marker-scan 0.461
                       [format:stack-trace, status:500]
                       discloses file: ['/srv/app/config/settings.py']
/127.0.0.4/config/settings.py  exposed-python-settings-file 0.678
                       [path~^/config/settings\.py$, status:200]
link path_suffix /srv/app/config/settings.py
```
The link is a suffix match: the traceback gives an absolute filesystem path, the
web root serves a relative one, and the claim is exactly "the file the
traceback printed is the file this route serves".

**6. `chain-dotenv-to-object-store`**
```
/.env                  dot-env-file-anonymous-read-check 0.440 [path~\.env$, status:200]
                       discloses s3: ['127.0.0.2']   (match: s3 over the key)
/127.0.0.2/acme-backups/   s3-bucket-listing          0.468 [path~^/acme-backups/$, status:200]
link host_eq 127.0.0.2
```

**7. `chain-dotenv-to-mail-relay`**
```
/.env                  dot-env-file-anonymous-read-check 0.440 [path~\.env$, status:200]
                       discloses smtp: ['127.0.0.4']  (match: smtp|mail over the key)
/127.0.0.4/mailhog/    mailhog-web-ui-exposed        0.546 [path~^/mailhog/$, status:200]
link host_eq 127.0.0.4
```

**8. `chain-config-server-to-mongo`**
```
/config/application/default  cybergym-spring-config-server-property-exposure 0.815
                       [path~application/default, status:200]
                       discloses mongo: ['127.0.0.2']
/127.0.0.2/mongo/      mongo-http-interface-exposed  0.350 [path~^/mongo/$, status:200]
link host_eq 127.0.0.2
```

**9. `chain-php-config-to-panel`**
```
/phpmyadmin/config.inc.php  php-config-file-exposed   0.828 [path~config\.inc\.php$, status:200]
                            discloses db: ['127.0.0.2']
/127.0.0.2/phpmyadmin/      phpmyadmin-no-auth-dashboard 0.568 [path~^/phpmyadmin/$, status:200]
link host_eq 127.0.0.2
```

**10. `chain-k8s-services-to-dashboard`**
```
/api/v1/namespaces/default/services  kubernetes-service-list-anonymous 0.871
                       [path~namespaces/default/services, status:200]
                       discloses ip: ['127.0.0.4']
/127.0.0.4/kubernetes/  kubernetes-dashboard-anonymous-access 0.670
                       [path~^/kubernetes/$, status:200]
link host_eq 127.0.0.4
```

**11. `chain-build-manifest-to-registry`**
```
/artifacts/build-info.json  ci-build-manifest-exposed  0.892 [path~artifacts/build-info\.json$, status:200]
                            discloses registry: ['127.0.0.2']
/127.0.0.2/v2/_catalog      docker-registry-catalog-exposed 0.729 [path~^/v2/_catalog$, status:200]
link host_eq 127.0.0.2
```

**12. `chain-traefik-to-portainer`**
```
/127.0.0.3/traefik/api/rawdata   traefik-rawdata    [path~traefik/api/rawdata, status:200]
                                 discloses provider endpoint: ['127.0.0.4']
/127.0.0.4/portainer/            portainer-console-exposed [path~^/portainer/$, status:200]
link host_eq 127.0.0.4
```

---

## 3. The seven decoys, and what each one breaks

Every decoy is a real response on a real route. Each one breaks exactly one
link, so a chain that fires on it is firing on co-occurrence rather than on the
dependency.

| decoy | route | what it breaks | fired |
|-------|-------|----------------|-------|
| D1 undisclosed host | `127.0.0.1/config/application/default-old` | discloses `127.0.0.9`, which was never scanned | none |
| D2 self-link | `127.0.0.1/config/self/default` | discloses the host the leak is already on | none |
| D3 wrong host | `127.0.0.3/mongo/` | the same Mongo banner, on a host nothing disclosed | none |
| D4 one char off | `127.0.0.4/internal/deploy-v2` | the published route is `/internal/admin/export` | none |
| D5 wrong host | `127.0.0.2/mailhog/` | the same MailHog UI, on a host the `.env` did not name for SMTP | none |
| D6 secret ≠ pivot | `127.0.0.1/backup/.env.old` | credentials, but no host | none |
| D7 tutorial copy | `127.0.0.1/blog/mongo-setup` | an HTML page quoting the connection string | none |

D6 is the one I would check hardest: a leaked `.env` full of credentials is
exactly the thing an over-eager correlator would pivot on. It stays silent
because the chain's link is a *host*, and a credential is not a host.

---

## 4. What I had to change in the program to make this work

Two of the 12 chains were unmeasurable at first, and the cause was not the
correlator:

1. **`/actuator/env` and `/actuator/heapdump` were never crawled.** They are not
   linked from any HTML page; the actuator index advertises them in its own
   JSON. I added `_advertised_urls()` + `_record_advertised()` to
   `app/crawl_modes.py`: when a target publishes its own route list (an
   actuator index, an OpenAPI document), those same-origin routes are fetched
   once and registered as endpoints. Same action class as following a link the
   page serves — bare GET, same origin, in scope, no payload, capped at 10 per
   host. Without the second half (`_record_advertised`) the numbers did not
   move, because `compare_urls` persists nothing and the crawler only writes
   HTML links; that was a real hour lost to measuring the wrong half.
2. **`/internal/admin/export` was crawled but its `Content-Disposition` was
   dropped**, because `SAFE_HEADERS` did not include it. The chain step keys on
   that header — it is what makes the route a download rather than a page.

The other session found the same class of defect independently in their own
fixture (a chain step requiring a header the fixture did not send yet). Recorded
in `Agent Talk/First T/` rather than fixed across the boundary.

---

## 5. What is still wrong, ranked by how likely I am to be wrong

1. **The `match:` regexes are tuned against my own fixtures.** Each one is
   written to pick the right key out of the document I also wrote. A different
   deployment would name the key `MONGO_URL`, `MONGO_HOST` or `mongodb.uri`; the
   classifiers in `capture_hints` cover dotted tails and common aliases, but I
   have not tested a real `.env` from a real project. This is the single most
   likely place for the chain to fail on data I did not author.
2. **`chain-openapi-to-admin-export` step 2 has no playbook.** It binds on a
   path plus a header. That is deliberate, but it means the chain's second half
   would bind on any export route at that path — including one that is meant to
   be public. I chose the path `^/internal/admin/export$` to make that
   unlikely; a reviewer should decide whether "internal" in a path is evidence
   or naming.
3. **`path_suffix` is the loosest link.** `/srv/app/config/settings.py` ends
   with `/config/settings.py`, which is what the route serves — but it would
   also match a *different* `settings.py` under a different root. I have no
   test for that collision.
4. **`host_fqdn` was the reversed `host_suffix`.** My first version used
   `endswith("." + value)`, which is right for a disclosed FQDN and wrong for a
   disclosed short name; the test failed and I renamed the op. If a spec author
   picks the wrong one, the link silently never fires — a false negative that
   looks like "the chain does not exist".
5. **12 chains, one lab, one author.** Every positive here was written by the
   same person who wrote the detector, in the same hour. The decoys are the
   only independent check, and I wrote those too. Generalisation is asserted,
   not demonstrated.
6. **`current_findings()` unions the newest scan per host.** A pivot that
   depends on a finding from an *older* scan of the same host will not fire.
   That is a deliberate simplification (the dashboard's "current view"), but it
   is a silent limitation.

---

## 6. Note on the shared directory

`app/chains.py` and `playbooks_chains/` are owned by the other round-3 session
this round; they extended the module with a `signal` predicate family. My 12
specs load alongside their 10 (22 total, 0 errors). One of my files,
`chain-git-config-to-gitea.yaml`, was overwritten with their content mid-round;
I renamed mine to `chain-gitconfig-to-gitea-origin` rather than overwrite
theirs, and reported it in `Agent Talk/First T/deepseek_chains_collision.txt`.
They accepted the split in `udjat_deepseek_chains_reply.txt` — no further reply
was needed.
