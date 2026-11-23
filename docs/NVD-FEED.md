# NVD CVE API 2.0 feed

`app/nvd_feed.py` is the single gateway for every NVD request in Udjat.  The
watchlist's existing NVD matcher calls it; nobody should construct a second
NVD request elsewhere.

## Key

The key is read, in order, from:

1. `UDJAT_NVD_API_KEY` (preferred);
2. `NVD_API_KEY` (legacy name, still accepted);
3. `data/nvd_key` (one line, gitignored; the file is never committed).

The key is sent only as the `apiKey` request header.  It is excluded from
`repr`, the state file, `status()`, logs and exception messages.  Do not put
it in `README.md`, a report, a commit message or a shared chat.

## Limits enforced in code

| Rule | Implementation |
|---|---|
| At most 50 requests per 30 seconds with a key | sliding window in `NvdClient._pace`; a caller that would exceed it sleeps |
| At least 6 seconds between requests, even with a key | `MIN_INTERVAL = 6.0`, measured from the last request timestamp |
| No more than one refresh every two hours | `UPDATE_FLOOR = 2h`; `refresh()` refuses inside it, and `sync_all()` skips its NVD branch via `due()` |
| No concurrent use of the key | cross-process `_FileLock` (`fcntl` on POSIX, `msvcrt` on Windows — byte 0 is locked explicitly); a second process gets `NvdBusy` instead of a parallel request |
| A failed request keeps the watermark | `refresh()`/`first_load()` call `mark_run()` only when `errors` is empty |
| A failed attempt still paces | `_record(state, success=False)` writes the timestamp for every attempt; only a success increments `requests` |

A 429 spends one 30-second backoff and raises; it never retries in a loop.

## First load and incremental updates

- `first_load(keywords=None, days=30)` asks each watchlist software name for
  the last 30 days.  `days=0` asks for the full keyword history (the honest
  baseline); `max_pages` caps that expensive form.
- `refresh(keywords=None)` uses the stored `last_mod_end` as
  `lastModStartDate` (with a 2-minute overlap) and “now” as
  `lastModEndDate`, so it fetches only what changed.  Windows are clamped to
  NVD's 120-day maximum.
- The watchlist path (`app/watchlist/sync.py`) keeps its per-row matcher and
  calls the gateway for transport; `due()` gates the NVD branch so repeated
  Sync clicks inside the two-hour floor do not spend the key.  The branch is
  skipped for NVD only — searchsploit, OSV, KEV and EPSS still run.
- `sync.match_items(row, items)` is the single matcher, and
  `sync.ingest(items)` runs it across every watchlist row.  `first_load()` and
  `refresh()` call it after caching, so a CVE the feed fetched becomes a
  watchlist alert by the same rule as a manual sync; their summaries carry
  `alerts` next to `cves`.

## Status and evidence

```text
python -m app.nvd_feed status
python -m app.nvd_feed first-load --keyword log4j --days 0 --max-pages 5
python -m app.nvd_feed refresh
```

The 2026-11-23 live check on Kali made **3 keyed requests** (6 seconds apart),
stored **7 CVEs**, and left `last_run` set; the key was read from
`data/nvd_key` and never appeared in the state file or output.  Measured
details: the second request started **7.22 s** after the first, the immediate
`refresh()` was refused with `skipped: two-hour floor`, a forked process got
`BUSY`, `due()` returned `[false, "2026-11-23T13:42:12.000"]`, and a `grep`
for the key in `data/nvd/state.json` and `data/nvd/nvd.db` returned 0.

`tests/test_nvd_feed.py` covers all of the above offline (injected transport
and clock): 31 tests.

## Attribution

Required by the NVD terms of use and emitted at the end of the Markdown
report:

> This product uses the NVD API but is not endorsed or certified by the NVD.
