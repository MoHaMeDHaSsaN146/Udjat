MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# bWAPP row 52 — XSS Reflected (Login Form), `xss_login.php`

## Why this is a dossier, not an automated check

The page does not echo the submitted `login` field. It runs

```sql
SELECT * FROM heroes WHERE login = '<login>' AND password = '<password>'
```

and only prints `row["login"]` / `row["secret"]` when a row is returned.
A normal login with an XSS payload is therefore a clean `not_found` (proven
on 2026-11-12). Reaching the sink requires a **critical SQL injection**
(`UNION SELECT`), so the agent must not execute it under the check
classification rule.

## Exact request to send

Use the isolated bWAPP lab at `http://127.0.0.1:8081` only. Replace the
session cookie with the operator's own lab session; never use a real account.

```bash
curl -i -sS \
  -b 'PHPSESSID=<lab-session>; security_level=0' \
  --data-urlencode "login=' UNION SELECT 999,'<script id=\"udjat-dossier\">udjat-dossier</script>','x','y' -- -" \
  --data-urlencode 'password=x' \
  --data-urlencode 'form=submit' \
  'http://127.0.0.1:8081/xss_login.php'
```

The same request as a browser form POST:

- Method: `POST`
- URL: `http://127.0.0.1:8081/xss_login.php`
- Body (URL-encoded): `login=' UNION SELECT 999,'<script id="udjat-dossier">udjat-dossier</script>','x','y' -- -&password=x&form=submit`
- Cookie: the lab's low-security session (`security_level=0`)

## Expected response if the target is weak

HTTP 200 HTML containing the exact raw string:

```html
<script id="udjat-dossier">udjat-dossier</script>
```

inside the `<b>` element that follows `Welcome`. The browser would parse it
as executable markup. If the tag is HTML-encoded (`&lt;script&gt;`) or absent,
the row is **not** proven by this request.

## How to distinguish a false positive

- A 200 page that merely contains the text `script` in JavaScript/HTML
  boilerplate is not evidence; require the exact `id="udjat-dossier"` tag.
- A SQL error or a login failure page means the `UNION` did not return a row;
  adjust only the column count/order (the table has four columns:
  `id`, `login`, `password`, `secret`) and retry once.
- Do not count the page's own stored hero rows as XSS; the marker must be the
  injected one.

## Limits and warnings

- This is a **critical** SQL injection test. It is read-only by construction
  (`UNION SELECT`), but the query is still an injection and may be logged.
  Run it only against the operator's isolated lab, never production.
- Do not use `INTO OUTFILE`, `LOAD_FILE`, stacked queries, writes, or any
  time-based/DoS payload.
- Do not paste real credentials. `neo` / `trinity` are bWAPP's public demo
  heroes, not secrets; the payload above does not need them.
- A browser alert is not required to prove the finding; the raw tag in the
  response is the evidence. If a browser is used, use a throwaway profile.
