# Multi-vulnerability pilot lab

Diagnostic fixture for the 33 candidates in `Lab Prep Talk/LAB_TRIAGE.md`.
One stdlib HTTP server, synthetic data only, no outbound traffic, no product
binaries. The point is to see which candidate flaws Udjat's real pipeline
(crawl -> collector -> matcher -> suggestion -> approval -> check) reaches and
recognises, not to test a real product version.

## Run

```powershell
python labs/multi-vuln-pilot-lab/app.py                  # 0.0.0.0:80 (scan target)
$env:LAB_PORT='8081'; python labs/multi-vuln-pilot-lab/app.py   # proof copy
```

Port 80 is required for scanning because `app/scan.py::ensure_project` strips
the port from the target. Scan target: `http://192.168.1.2/` (Windows host) or
`http://127.0.0.2/` from this host.

## Manual proof (before Udjat)

```powershell
$env:LAB_PROOF_PORT='8081'; python labs/multi-vuln-pilot-lab/prove.py
```

29/29 passed on 2026-10-22. #15 (subdomain takeover) is intentionally skipped:
it needs a real DNS zone and a deprovisioned provider slot.

One host-specific note: the Windows web-shield/filter on port 80 resets any
request whose URI contains `classLoader`, including against a stock
`python -m http.server 80` (reproduced). That is why the proof copy listens on
:8081. The lab itself is unchanged; a scanner on another host (Kali ->
192.168.1.2:80) is not affected by this local proxy filter, but if it is, the
Spring4Shell row is an environment failure, not a lab failure.

## Route map

| # | Route | Trigger |
|---|---|---|
| 1 | `/` | cached; unkeyed `X-Forwarded-Host` |
| 2 | `POST /forgot-password` | `Host` used in reset link |
| 3 | `POST /profile/email` | cookie-only state change |
| 4 | `/cgi-bin/.%2e/.../etc/passwd` | encoded traversal |
| 5 | `POST /struts/upload.action` | OGNL canary in Content-Type |
| 6 | `/spring/?class.module.classLoader...` | binder error differential |
| 7 | `/api/v2/cmdb/system/admin` | `Forwarded: for=127.0.0.1` |
| 8 | `/public/plugins/alertlist/../../../../../VERSION` | plugin traversal |
| 9 | `/api/v1/configuration/.../bookmark` | empty 403 signature |
| 10 | `/api/index.php/v1/config/application?public=true` | JSON config |
| 11 | `/login/` | session signed with default key |
| 12 | `/php/ztp_gate.php/.js.map` | `X-PAN-AUTHCHECK: off` |
| 13 | `/owa/auth/x.js` | anon-resource cookie -> BETarget |
| 14/30 | `/oauth/callback?next=` | CRLF reaches Set-Cookie |
| 16 | `/account.css`, `/account/.css` | authenticated body, cacheable |
| 17 | `/actuator`, `/actuator/env` | env/heapdump/mappings |
| 18 | `POST /password-reset` | known vs unknown email |
| 19 | `/internal/reports` | `X-Forwarded-For: 127.0.0.1` |
| 20 | `/admin` | `X-Original-Url: /admin` |
| 21/24 | `/.git/config` | `[core]` exposed |
| 22 | `/dashboard/tickets` | anonymous ticket list |
| 23/33 | `/files/` | autoindex |
| 25 | `/.env` | synthetic KEY= lines |
| 26 | `/plain` | no CSP/XFO/XCTO/HSTS |
| 27 | `/login` | `sid` without HttpOnly/Secure |
| 28 | `POST /login` | invalid-password vs unknown-user |
| 29 | `/api/users/1`, `/api/users/2` | two users, one session |
| 31 | `/debug/error` | Python traceback |
| 32 | `/search?q=` | quote -> XPathException |

Home page links every route. State/mailbox for proofs: `/__lab/state`
(loopback only).
