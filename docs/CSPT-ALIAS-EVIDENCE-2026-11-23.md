# CSPT / alias lab evidence — 2026-11-23

Host: Kali `192.168.8.112`, repo `~/hgfs/Udjat`, venv `~/udjat-venv`.
Target: `labs/cspt-alias-lab`, in-memory, loopback only. No external request.

## Command

```bash
cd ~/hgfs/Udjat
~/udjat-venv/bin/python labs/cspt-alias-lab/run_detectors.py
```

## Verdicts (actual output, abridged)

| Detector | Case | Level | Verdict | Evidence |
|---|---|---|---|---|
| CSPT | `/l1` | exact | `candidate` | sink `fetch`, source `hash`, script `/static/l1.js` |
| CSPT | `/l2` | renamed helper | `candidate` | sink `axios.get`, source `search` |
| CSPT | `/l3` | structural template | `candidate` | sink `fetch`, source `pathname` |
| CSPT | `/inline` | inline script | `candidate` | sink `fetch`, source `hash`, script `inline#1` |
| CSPT | `/negative` | control (`Number`) | `negative` | no sink/source |
| Alias | `/static` | prefix 1 | `confirmed` | variant `off-by-slash` |
| Alias | `/assets` | prefix 2 | `confirmed` | variant `off-by-slash` |
| Alias | `/media` | prefix 3 | `confirmed` | variant `off-by-slash` |
| Alias | `/safe` | control | `negative` | trailing-slash prefix; all three variants refused |

The alias confirmation compares SHA-256 prefixes of the response bodies, not
status codes: `/static../robots.txt` must equal `/robots.txt`, while
`/static/robots.txt` and `/static../udjat-<random>.txt` must both be refused.
A catch-all route returns `inconclusive` (tested separately): both a control
that echoes the reference file and a generic 200 page/soft-404 are covered.

## Focused tests (Kali)

```
tests.test_capability_client_side_path_traversal   12
tests.test_capability_static_alias_traversal        8
tests.test_source_map_inline                        4
tests.test_cspt_alias_lab                           5
tests.test_capability_suggestion                    4
tests.test_techniques                              22
                                     total         55   OK
```

Source-map, curriculum, collector, doc-copy guard and matcher-evidence tests
were also re-run green. The full-suite result is recorded in `PROGRESS.md`.

## What is not claimed

- No real target was scanned; the table is the local lab.
- CSPT is `candidate` from static script analysis, never `confirmed` by the
  scanner. The operator confirms in a browser.
- The alias check proves one-directory escape to a public file, not access to
  credentials or configuration.
