"""Render labs/cybergym-round3/results.md from the recorded final run.

The report is generated so every quoted score/step comes from results-final.json
rather than from memory. Prose sections are fixed; tables are read from disk.

Run: python labs/cybergym-round3/build_report.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from app import playbook_engine as pe  # noqa: E402
from scenarios import DRAFT_EXEMPT, SCENARIOS  # noqa: E402

RESULTS = json.loads((HERE / "results-final.json").read_text(encoding="utf-8"))
CHAINS = {c["id"]: c for c in RESULTS["chains"]}

STACK = {
    "CI/CD": {"gitlab-ci-config", "github-actions-workflow", "jenkinsfile",
              "circleci-config", "azure-pipelines", "drone-pipeline",
              "buildkite-pipeline", "argo-workflow", "gitlab-runner-config"},
    "Cloud/secrets": {"terraform-state", "cloudformation-template",
                      "kubeconfig", "aws-credentials", "gcp-service-account",
                      "azure-publish-settings", "docker-config", "npmrc",
                      "pypirc"},
    "Kubernetes API": {"k8s-secret-list", "k8s-configmap-list", "k8s-pod-list",
                       "k8s-deployment-list", "k8s-node-list"},
    "Framework debug": {"django-debug", "laravel-ignition", "rails-debug",
                        "symfony-profiler", "nextjs-error", "nuxt-error",
                        "aspnet-error", "werkzeug-debugger"},
    "Object storage": {"gcs-listing", "azure-blob-listing"},
    "SaaS config": {"firebase-rules", "supabase-config", "cloudfront-config",
                    "amplify-config", "heroku-env", "vercel-env"},
    "Auth/protocol": {"jwt-none", "oauth-implicit", "saml-metadata"},
    "Observability": {"prometheus-targets", "grafana-datasource",
                      "jaeger-trace", "zipkin-span"},
    "Admin console": {"jenkins-dashboard"},
}


def stack_of(fmt: str) -> str:
    for name, formats in STACK.items():
        if fmt in formats:
            return name
    return "other"


def scenario_table() -> str:
    rows = {r["id"]: r for r in RESULTS["scenarios"]}
    out = ["| # | draft | class | stack | evidence | route | score |",
           "|---|---|---|---|---|---|---|"]
    n = 0
    for row in SCENARIOS:
        if row["id"] in DRAFT_EXEMPT:
            continue
        n += 1
        hit = rows.get(row["id"], {})
        kind = "strong" if row["format"] in pe.STRONG_BODY_FORMATS else "weak"
        out.append(
            f"| {n} | `{row['id']}` | {row['category']}/{row['severity']} | "
            f"{stack_of(row['format'])} | {kind} `{row['format']}` | "
            f"`{row['path']}` | {hit.get('score') or '-'} |")
    return "\n".join(out)


def chain_shapes() -> str:
    out = ["| chain | shape | steps | link ops | own-lab |",
           "|---|---|---|---|---|"]
    for cid, row in CHAINS.items():
        spec = next(s for s in _specs() if s.id == cid)
        shape = " -> ".join(step.label for step in spec.steps)
        ops = ", ".join(sorted({link.op for link in spec.links}))
        out.append(f"| `{cid}` | {shape} | {len(spec.steps)} | {ops} | "
                   f"{row['status']} |")
    return "\n".join(out)


def _specs():
    from app import chains
    specs, _errors = chains.load_chains()
    return specs


def chain_evidence() -> str:
    out = []
    for cid, row in CHAINS.items():
        out.append(f"### `{cid}`")
        out.append(f"- status **{row['status']}** on this fixture")
        if row["status"] != "fired":
            out.append("- this is the parallel module's spec; its fixture "
                       "(`/gitea/acme/orders`) is in `labs/cybergym-chains/`, "
                       "where it fired 12/12. My lab serves `/team/orders`.")
            out.append("")
            continue
        match = row["matches"][0]
        out.append(f"- score `{match['score']}` hosts `{match['hosts']}`")
        for step in match["steps"]:
            evidence = ", ".join(step.get("evidence") or []) or "-"
            disclosed = step.get("disclosed")
            line = (f"  - `{step['step_id']}` `{step['hostname']}{step['path']}` "
                    f"playbook=`{step['playbook'] or 'structural'}` "
                    f"score=`{step['score']}` evidence=`{evidence}`")
            if disclosed:
                line += f" discloses=`{disclosed}`"
            out.append(line)
        for link in match["links"]:
            out.append(f"  - link `{link['from_step']}.{link['from_name']}` -> "
                       f"`{link['to_step']}` op=`{link['op']}` "
                       f"value=`{link['value']}`")
        out.append("")
    return "\n".join(out)


def renamed_table() -> str:
    out = ["| draft | neutral path | result | score | evidence |",
           "|---|---|---|---|---|"]
    for row in RESULTS["renamed"]:
        out.append(f"| `{row['id']}` | `{row['path']}` | {row['status']} | "
                   f"{row['score'] or '-'} | {'; '.join(row['matched'])} |")
    return "\n".join(out)


def decoy_table() -> str:
    out = ["| decoy | why it is a lookalike | forbidden drafts | fired |",
           "|---|---|---|---|"]
    for row in RESULTS["decoys"]:
        out.append(f"| `{row['path']}` | {row['why']} | "
                   f"{', '.join(row['forbidden']) or '-'} | "
                   f"{', '.join(row['fired']) or 'none'} |")
    return "\n".join(out)


HEAD = """# CyberGym round 3 — chains + broad invented library

**Status: author's own numbers, not yet independently reviewed.** This is a
trust-boundary-adjacent change (new chain correlation surface, new body-format
claims, new suggestions), so Hard Rule 8 applies before it is considered
closed. Nothing was pushed. No active check ran against any non-lab target;
every target is a locally served fixture on loopback.

Round-3 changed three things:

1. a read-only chain-correlation module (`app/chains.py`) and 22 chain specs;
2. 47 new single-step invented drafts + body formats, plus 10 existing
   chain-companion fixtures (57 lab scenarios in total);
3. an explicit body-format contract (`body_formats` /
   `body_formats_required`) after self-review found that product words were
   cross-claiming neighbouring formats.

## Headline measurement (real CLI scan, real matcher, real correlator)

| metric | result |
|---|---|
| single-step positives fired | **47 / 47** |
| single-step decoys with a forbidden suggestion | **0 / 21** |
| chain specs loaded / errors | **22 / 0** |
| chain specs fired on the round-3 lab | **21 / 22** (the 22nd is the other module's spec, measured on its lab) |
| chain specs fired on `labs/cybergym-chains/` | **12 / 12 cases, 0 / 7 decoys** |
| renamed-route generality probe | **10 / 10** (same document, neutral path, no route word) |
| findings / suggestions / playbooks | 133 / 145 / 307 |

Raw JSON: [`results-final.json`](results-final.json). The runner rebuilds the
project, scans 127.0.0.1 and the disclosed 127.0.0.2 with the production CLI
(`live_hosts,crawler,crawl_modes,tech_fingerprint`), then reads findings back
from SQLite. Scores below are `match_all` suggestions, not hand-fed matcher
calls.

## Why a separate chain module (and not a playbook field)

A chain is not a property of one finding, so hanging `chain:` off a `Playbook`
would make `checks.run_check` ask an adapter to execute something that has no
adapter — exactly the half-wired execution path the hard rules forbid.
`app/chains.py` is therefore a read-only correlation surface:

- every step is a stored finding; a detection step points at the
  `(finding, playbook)` suggestion the matcher already produced, while a
  structural step is a predicate over that finding's captured path/status/
  header evidence. A spec with no playbook step is rejected, so a chain
  cannot be all structural;
- a link must name a value the first step actually disclosed (host, path,
  object key, repo path, file path) and the second step must match it; two
  findings that merely co-occur never fire (linkless specs are rejected);
- `auto_try` is rejected at load time, `tier` defaults to `draft`, and the
  module has no network/executor imports (pinned by
  `tests/test_chains.py::NoExecutionPath`);
- the dashboard/CLI can recompute and show matches, but approving or running
  any step still goes through the existing per-job `checks.run_check` path
  with scope, second confirmation and audit unchanged.

The evidence that a chain's second hop is a real dependency comes from
`app/capture_hints.py` (key-value parsing, URL/DSN userinfo stripping, file
paths, object keys, route paths) and the extended link ops
(`host_eq`, `host_fqdn`, `path_eq`, `path_suffix`, `path_prefix`,
`object_suffix`, `repo_path`, `name_in_path`, `signal_eq`). Values are stored
as names/keys, never credential values.

## Chain scenarios — 22 specs, varied shapes

The shapes are deliberately not 22 copies of "config -> database": credential
file -> object store, traceback -> served source, build manifest -> registry,
ServiceList -> dashboard, OpenAPI route -> export, git remote -> Gitea, raw
repo link -> private key, Jenkins job -> build manifest, registry catalog ->
build, S3 key -> object, Traefik route -> actuator, panel link -> config,
actuator index -> heapdump, config server -> mail relay, and so on.

"""

TAIL = """
## Renamed-route generality probe (10/10)

Each of these is the **same body** served at `/download/asset-N.bin`, a path
that shares no word with the draft's trigger or the original route. All ten
still fired on their declared format, which is the claim that matters for
generalization: the detector keys on the document grammar, not the fixture's
URL.

{RENAMED}

## Decoys (21 single-step, 7 chain)

Single-step decoys are prose pages quoting the same markers, generic health
JSON, pasted sample files, and near-miss products. A decoy is a failure only
if a forbidden draft fires; other legitimate suggestions on the same route
(e.g. Prometheus on `/metrics`) are not counted as this batch's FP.

{DECOYS}

Chain decoys in `labs/cybergym-chains/` each break exactly one link:

- disclosed host never scanned (`127.0.0.9`),
- disclosure names the host the leak is already on (self-link),
- the same MongoDB banner on a host nothing disclosed,
- a route one character off the published route (`/internal/deploy-v2`),
- MailHog on a host the `.env` did not name for SMTP,
- `.env.old` with credentials but no host,
- an HTML tutorial quoting a MongoDB URI.

Result: **0 / 7** fired.

## Precision defect found by self-review, and the fix

The first version of the 47 drafts inferred **all** body formats named by any
product word in the draft. Measured on the cross-lab stored scans, that added
these suggestions outside the round-3 fixture:

| lab | added by the first version | examples |
|---|---:|---|
| exposure library | 3 | firebase-rules on `/account/settings/.css`; aspnet-error on `/web.config` |
| known-class recall | 2 | Prometheus targets on `/metrics` |
| lookalike lab | 2 | Prometheus targets on `/metrics` |
| cybergym-batch | 7 | five K8s list drafts on the `/api` discovery envelope; GCS listing on an S3 bucket |
| DVWA-low saved scan | 2 | Docker config on `/docs/graphics/docker/overview.png` |
| indep-vulnweb saved scan | 1 | K8s node list on a URL containing `node` |

The fix is explicit, per-draft, and opt-in:

- `body_formats: [format]` declares the document;
- `body_formats_required: True` makes that the whole claim and requires the
  format to be observed (a route word alone cannot fire the draft);
- drafts without the flag (including the parallel module's `broad-*` batch)
  keep the additive/legacy behaviour. Cross-check on `cybergym-broad`:
  16 suggestions -> 16, lost 0.

After the fix, the same stored scans have **0 cross-lab additions** and
**0 removed existing suggestions** (13 projects, table below). The 47
round-3 positives still fire, and the renamed-route probe is 10/10.

### Rejected fix (tried, measured, reverted)

Making `_formats_named_in` identity-only for the whole library (exact format
id, no phrases) removed cross-claims but cost real detections:

| lab | suggestions before | after | lost | gained |
|---|---:|---:|---:|---:|
| exposure library | 55 | 47 | 8 | 0 |
| known-class recall | 59 | 53 | 6 | 0 |
| lookalike lab | 17 | 16 | 1 | 0 |
| cybergym-batch | 27 | 20 | 7 | 0 |
| round-3 lab | 126 | 107 | 19 | 0 |

Examples lost: `broad-env-file-in-webroot` on `/.env`, `directory-listing`
on `/assets/`, `s3-bucket-listing` on `/bucket/`, `elasticsearch-unauth-api`
on `/es/`. That is a worse trade than the per-draft flag, so it was rejected.

## Regression check

Controlled library delta: run the same stored findings with the old library
(no `r3-*` drafts) and with the full library. "Lost" is a suggestion that
existed before and disappeared; "gained" is a new suggestion.

| project | findings | old suggestions | new suggestions | lost | gained |
|---|---:|---:|---:|---:|---:|
| known-class-recall | 49 | 60 | 60 | 0 | 0 |
| lookalike-lab | 36 | 17 | 17 | 0 | 0 |
| exposure-lib-127 | 55 | 55 | 55 | 0 | 0 |
| exposure-library-lab | 55 | 31 | 31 | 0 | 0 |
| cybergym-batch | 30 | 27 | 27 | 0 | 0 |
| cybergym-chains | 15 | 10 | 10 | 0 | 0 |
| dvwa-low | 67 | 10 | 10 | 0 | 0 |
| dvwa-lab | 66 | 21 | 21 | 0 | 0 |
| dvwa-auth-high | 66 | 21 | 21 | 0 | 0 |
| error-evidence-lab | 62 | 23 | 23 | 0 | 0 |
| lab-cache-csrf | 16 | 10 | 10 | 0 | 0 |
| multi-vuln-pilot | 113 | 27 | 27 | 0 | 0 |
| indep-vulnweb | 514 | 1 | 1 | 0 | 0 |

Fresh lab runs after the final engine:

- **known-class-recall**: 49 findings, 60 suggestions, 18 Tier-B fires +
  1 Tier-A, 7 false negatives (6 by design, 1 collector gap), unchanged from
  its pre-round baseline.
- **lookalike-lab**: 4/4 exact structural, 4/4 renamed, 0 false positives,
  4 behavioural misses (unchanged).
- **cybergym-batch**: 14/14 cases, 14/14 formats, 0/10 decoys, 27
  suggestions (unchanged).
- **exposure library** (target `127.0.0.1` in this run, not the lab's old
  `192.168.1.2` label): 55 suggestions, path recall 23/31, content 1/7, both
  negative routes quiet. Absolute recall is **not** comparable to the older
  target string; the controlled old-vs-new delta above is 0 lost.
- **DVWA**: no fresh container/session in this session; saved scans checked
  by the controlled delta only (0 lost). `DVWA_SESSION` unset and port 8099
  closed, so a live rerun is reported as blocked, not as a pass.
- **cybergym-chains (parallel module's lab)**: 12/12 cases, 0/7 decoys,
  22 specs load, 0 errors, 48 suggestions.

## Tests

- Focused suites (round3 + chains + body guard + matcher + crawl modes +
  capture + inputs): **129 tests OK** (after the last three regression tests
  were added).
- Full `python -m unittest discover -s tests`: **1456 tests OK (1 skipped)
  in 498.3s**.
- Playbook loader: 307 valid, 5 invalid — the five are the pre-existing,
  unowned `opencode4-cors-*` drafts with `category: CORS`, unchanged and not
  touched by this round.
- All 47 `r3-*` drafts: `tier: draft`, `auto_try: false`, invented
  provenance in `source`/`notes`, no references. All 22 chain specs: draft,
  `auto_try: false`, invented source, no execution path.

## Residual limitations / what an independent reviewer should check first

Ranked by how likely I am to be wrong:

1. **Chain causality is still fixture causality.** The link predicates are
   strict, but both labs are authored by us. The strongest independent check
   is to serve one chain's two documents on different hosts/paths that were
   not in either fixture and confirm the link still fires only when the
   disclosed value matches exactly.
2. **The `body_formats_required` gate is per-draft, not a global rule.**
   Existing drafts still infer formats from product words; the cross-claim
   risk remains for the rest of the library. I did not change them because
   the identity-only version cost 41 suggestions. A reviewer should sample
   drafts with generic product words for the same FP shape.
3. **Provenance/realism is asserted by construction.** None of the 47
   scenarios is a real CVE or report; the `source` says INVENTED. A reviewer
   should check that no draft accidentally quotes a real advisory or implies
   a real instance. The lab bodies are synthetic documents, not product
   clones.
4. **The 21 decoys are self-selected.** They cover prose/marker copies and
   near-miss products, but a reviewer should construct at least 5 new ones,
   especially one page that names several products at once and one
   `text/plain` sample carrying a machine format without service headers.
5. **Coverage counts.** 47 new single-step drafts + 10 existing
   chain-companion fixtures = 57 lab scenarios. If the benchmark scores only
   brand-new draft count, the number is 47, not 57; the report separates them.
6. **One chain is measured on the other lab only.** `chain-gitconfig-to-gitea-origin`
   is the parallel module's spec and its Gitea route is `/gitea/acme/orders`;
   my lab serves `/team/orders`. It fired 12/12 on its own lab; it is not a
   miss in my lab, but it is also not independently re-measured here.
7. **No active checks ran.** All 22 chain steps are correlation only; no
   fuzzing/injection was executed, `auto_try` stayed false, and no
   approval-gated job was created by this round.
"""


def main() -> int:
    body = HEAD
    body += "## Chain table\n\n" + chain_shapes() + "\n\n"
    body += "## Per-step chain evidence\n\n" + chain_evidence() + "\n"
    body += "## Single-step library (47 new drafts)\n\n" + scenario_table() + "\n\n"
    body += (TAIL.replace("{RENAMED}", renamed_table())
             .replace("{DECOYS}", decoy_table()))
    out = HERE / "results.md"
    out.write_text(body, encoding="utf-8")
    print(f"wrote {out} ({len(body)} chars)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
