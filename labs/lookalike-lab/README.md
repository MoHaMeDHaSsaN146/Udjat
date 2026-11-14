# Lookalike lab — does Udjat need the exact write-up shape?

A stdlib HTTP fixture that implements the same class three ways, so the answer
comes from the pipeline instead of from opinion:

| variant | what it is |
|---|---|
| **exact** | the write-up's own trigger name + the real mechanism |
| **renamed** | the same real mechanism under a different, plausible name |
| **decoy** | the same name shape and page furniture, **no** mechanism |

If the matcher fired on similarity, decoys would light up. If it needed the
write-up verbatim, exact would fire and renamed would stay dark. The run
measures which one is true, per class.

## Run

```bash
python labs/lookalike-lab/run_scan.py
```

The runner:

1. starts `app.py` on `127.0.0.1:8137` (override with `--port`);
2. proves every pair with direct requests — real pages must exhibit the
   mechanism, decoys must not — and refuses to scan a broken fixture;
3. logs in as `admin` / `password`, saves the session, and runs the real Udjat
   collectors (`live_hosts,crawler,crawl_modes,tech_fingerprint`);
4. writes [`results.md`](results.md) and `results.json` here and prints the
   matrix.

Nothing leaves loopback. All data is synthetic; the only "secret" is the
`secret.txt` marker used by the LFI pair.

## Route map

| class | exact | renamed | decoy |
|---|---|---|---|
| phpinfo | `/phpinfo.php` | `/leak/phpinfo-page.php` | `/leak/phpinfo-safe.php` |
| autoindex | `/uploads/` | `/leak/albums/` | `/leak/uploads-safe/` |
| git config | `/.git/config` | `/leak/repo/config` | `/leak/git-safe/config` |
| prometheus | `/metrics` | `/leak/stats` | `/leak/metrics-safe` |
| OpenAPI doc | `/api/openapi.yaml` | — | `/api/openapi-safe.yaml` |
| login wall | `/admin/` | — | `/admin-safe/` (soft 200) |
| SQL injection | `/search?id=` (concatenated SQL) | — | `/search-safe?id=` (bound) |
| reflected XSS | `/comment?q=` (raw) | — | `/comment-safe?q=` (escaped) |
| LFI | `/download?page=` (traversal) | — | `/download-safe?page=` (allowlist) |

`/admin/` is linked from the authenticated console to `/logout.php`; the crawl
must skip that route with cookies or the session dies mid-scan (the runner
checks the session after the scan).

## Reading the result

- **Decoy fired** → false positive: similarity alone was enough. This is the
  costly failure for a scanner that is supposed to be evidence-gated.
- **Exact real silent** → the class is broken even on the write-up's own shape.
- **Renamed real silent** → the mechanism is present, but the route name does
  not carry the trigger token and the response evidence alone did not clear
  the production gate. This is where "must it be exact?" is answered.

The current run and the per-route diagnostic scores are in
[`results.md`](results.md).
