# Cache / CSRF / Host-header lab

Local, disposable lab for the three classes registered from `Lab Prep Talk`.
No external host is contacted and no real account exists.

## Run

```powershell
python labs/cache-csrf-hostheader-lab/app.py
```

Defaults: `0.0.0.0:80` (`LAB_HOST` / `LAB_PORT` override). State is in memory;
`mailbox.log` is the toy inbox for reset links.

## Ground truth

| ID | Class | Endpoint | Safe twin |
|---|---|---|---|
| CACHE-XFH | cache poisoning via unkeyed `X-Forwarded-Host` | `GET /` | none (fresh query key per attempt) |
| CSRF-EMAIL | CSRF on email change | `POST /profile/email` | `POST /profile/email-safe` |
| HOST-RESET | password-reset link built from `Host` | `POST /forgot-password` | `POST /forgot-password-safe` |
| HYGIENE | cookie hygiene positive control | `GET /` | n/a |

`ground_truth.json` has the exact signals and the expected Udjat handling.

## Manual evidence

```powershell
# cache: poison first, then replay without the header (fresh key each time)
curl.exe -s -D - "http://127.0.0.1/?cb=LAB1" -H "X-Forwarded-Host: udjat-lab.invalid"
curl.exe -s -D - "http://127.0.0.1/?cb=LAB1"

# CSRF: login, then change email with only the cookie
curl.exe -s -c cookies.txt -d "username=alice&password=password" http://127.0.0.1/login
curl.exe -s -b cookies.txt -d "email=changed@lab.test" http://127.0.0.1/profile/email
curl.exe -s -b cookies.txt http://127.0.0.1/profile

# host header: canary Host changes the emailed link
curl.exe -s -d "username=alice" -H "Host: canary.lab.invalid" http://127.0.0.1/forgot-password
Get-Content labs/cache-csrf-hostheader-lab/mailbox.log -Tail 1
```

Critical checks (cache, CSRF, host-header) are dossier-only under the
2026-10-20 operator directive. The lab is for the operator to run those
commands; transport hygiene is the non-critical executable control.
