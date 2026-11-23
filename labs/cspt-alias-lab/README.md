# CSPT + static-alias lab (loopback only)

Local fixture for the two writeup-derived detectors:

- `app/capabilities/client_side_path_traversal_probe.py`
- `app/capabilities/static_alias_traversal_probe.py`

Run it on **Kali** (never on Windows):

```bash
cd ~/hgfs/Udjat
~/udjat-venv/bin/python labs/cspt-alias-lab/lab_app.py --port 8788
```

## Levels

| Route | Class | Level | What it demonstrates |
|---|---|---|---|
| `/l1` | CSPT | exact | a literal prefix joined to `location.hash`, then `fetch` |
| `/l2` | CSPT | renamed | a helper returns a query value, then `axios.get` |
| `/l3` | CSPT | structural | a template literal builds the path, then `fetch` |
| `/negative` | CSPT | control | a numeric allow-list guards the value |
| `/inline` | CSPT | inline | the same sink in an inline script |
| `/static` | alias | L1 | `location /static` without a trailing slash |
| `/assets` | alias | L2 | a second unsafe prefix |
| `/media` | alias | L3 | a third unsafe prefix |
| `/safe/` | alias | control | `/safe../robots.txt` is 404 |

The alias branch reproduces the string-prefix behaviour of an nginx `alias`
without a trailing slash: `/static../robots.txt` resolves to the document
root, while `/static/robots.txt` is 404 and `/static/a.css` is a normal asset.

The reference file is `/robots.txt` (public, non-HTML, stable). The detectors
never request a sensitive path, and the lab answers only on `127.0.0.1`.

## Reproduce the verdict table

```bash
cd ~/hgfs/Udjat
~/udjat-venv/bin/python labs/cspt-alias-lab/run_detectors.py
```

Expected: `candidate` for `/l1`, `/l2`, `/l3` and `/inline`; `negative` for
`/negative`; `confirmed` for `/static`, `/assets` and `/media`; `negative` for
`/safe`.
