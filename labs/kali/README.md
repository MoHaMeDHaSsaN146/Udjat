# Driving the Kali dashboard over HTTP

The checkout is a **shared folder**: code edited on Windows is the code Kali
runs. What must happen *on Kali* is the scan itself, and the only interface is
the dashboard's HTTP API on `http://192.168.8.49:8000`.

Measured 2026-10-26 from this Windows host:

```
tcp connect   192.168.8.49:8000  OPEN (0.01 s)
GET /         401  server: uvicorn  www-authenticate: Basic realm="Udjat"
GET /         401 with a wrong Basic password (no bypass; do not brute-force —
              app/security.py rate-limits repeated failures per peer)
```

Auth is HTTP Basic: user `operator`, password = the server's
`UDJAT_ACCESS_TOKEN`. `labs/kali/remote_scan.py` reads `UDJAT_ACCESS_TOKEN`
from the environment first, then from `.kali-token` in the repo root
(git-ignored). It never prints the value.

## Endpoints that matter for a scan

| step | call | notes |
|---|---|---|
| reach/auth check | `GET /` | 200 when the token is accepted |
| create project | `POST /projects` form `name`, `target` | 302 → `/projects/{name}`; a name may be omitted (derived from the target) |
| scope (optional) | `POST /projects/{name}/scope/import` form `source`, `format=rules`, `mapping={}`, `resolutions={}`, `action=apply`, `digest`, `confirm=on` | two-step preview → apply; the scan route also accepts `scope_mode=custom` + `scope_text` |
| start scan | `POST /projects/{name}/scan` form `target`, `scope_mode=auto|custom`, `scope_text`, `include_subdomains=on|off`, `collectors` (repeated), `perf_profile=low|balanced|max`, `fuzz_mode=off`, `approved_by` | 302 → `/projects/{name}/scans/{id}/live`; the id is in that Location |
| poll progress | `GET /api/projects/{name}/scans/{id}/status` | JSON: `scan.status`, `counts.findings/endpoints`, `suggestions` (count), `done`, `events`, `eta` |
| findings + endpoints | `GET /api/projects/{name}/scans/{id}/findings` | JSON, capped at 2000 rows, session values redacted |
| full report | `GET /projects/{name}/report.md` | markdown; includes the suggested queue (playbook id, host, finding value) |
| suggestions UI | `GET /projects/{name}/suggestions?show=suggested` | HTML rows with match id, score, evidence |
| review a suggestion | `POST /projects/{name}/suggestions/{match_id}/approve` (also `/reject`, `/exclude`) | operator review; nothing auto-submits |
| reload edited code | `POST /system/restart` form `confirm=on` (`force=on` if a job is running) | respawns with a fresh interpreter — required after local edits |
| budget | `POST /system/budgets` form `host`, `rate`, `burst`, `inflight` | the server has one shared ledger; a scan can be refused when its budget is spent |

Write calls can require a same-origin `Origin` header (`UDJAT_REQUIRE_ORIGIN=1`);
the client always sends the dashboard's own origin.

## The measurement sequence

```bash
# 1. the shared folder is already up to date; make Kali reload the Python
python labs/kali/remote_scan.py restart

# 2. fresh scan, same collectors/profile as the local harness
python labs/kali/remote_scan.py scan --target ginandjuice.shop \
    --project real-ginandjuice-kali --profile low --wait

# 3. collect the raw payloads + numbers
python labs/kali/remote_scan.py results --project real-ginandjuice-kali \
    --scan-id 1 --out labs/real-world/results-kali-ginandjuice.json
```

Compare with the local numbers (0 suggestions, 182 findings, 175 endpoint rows,
78 distinct paths). A difference is the information: the Kali box has katana,
hakrawler and a different budget ledger, so its crawl can be wider or narrower.

## Rules

- A number produced on Windows by driving `app.cli` directly is a **harness
  number**; the authoritative run for "does the tool behave on the real box" is
  the API run above. Quote which one it is.
- `run_real.py` isolates the budget ledger in a temp file; the server does not.
  A remote scan therefore shares permits with whatever ran before it.
- Never commit `.kali-token`; it is already in `.gitignore`.
