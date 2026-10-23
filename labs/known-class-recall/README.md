# Known-class recall lab (real target, real pipeline)

Measures the operator's actual bar: **if the target really has an instance of
a registered draft, does the tool surface it?** This is not the
false-positive labs (exposure-library, 33-vuln); those measure precision on
crafted or semi-crafted data and cannot validate this criterion.

## What it does

1. `lab_app.py` serves 26 **genuine** instances on `127.0.0.1:80` — a real
   autoindex, a real `.git/config`, a real Prometheus exposition page, a real
   unauthenticated management JSON, a login form that really answers
   differently for known/unknown users, a search box that really reflects
   unescaped markup, and so on. Nothing is a marker-only fixture.
2. `run_recall.py` starts it, runs the real CLI scan
   (`live_hosts,crawler,tech_fingerprint`, budget-isolated), reads the
   findings the collectors actually stored, and runs the production matcher
   (`playbook_engine.match_all`) over them.
3. Each ground-truth draft is reported as fired (Tier B / Tier A-only) or a
   false negative, with the raw matched labels.
4. For every false negative, a **counterfactual** fetches the real response
   (headers + body head, redirects never followed) and re-runs the matcher.
   That separates "the collector never kept the evidence" from "the matcher
   cannot use it even when present".

## Reproduce

```bash
# port 80 must be free; the pipeline builds URLs from the hostname alone
python labs/known-class-recall/lab_app.py --port 80     # optional, runner does it
python labs/known-class-recall/run_recall.py
```

Outputs `results.json` and `results.md`. A draft whose instance is present but
which does not fire is a **false negative on the metric the operator cares
about**, ranked above generic noise concerns.

## Latest measured result

26 drafts tested across CONFIG/INFO/AUTHN/INPVAL/CLIENT/SESS:

- routes reached by the crawler: 26/26
- fired with Tier B evidence: 10/26
- fired Tier A-only: 0/26
- false negatives: 16/26
  - collector gap (counterfactual with the real response fires): 8
  - by design (behaviour/absence class; matching cannot decide, the check
    must run): 6
  - matcher/storage tuning gap: 2

The top-priority gap is therefore **collector evidence capture**, not the
tier gate: endpoint findings store path only, so header/body classes cannot
match no matter how good the drafts are.
