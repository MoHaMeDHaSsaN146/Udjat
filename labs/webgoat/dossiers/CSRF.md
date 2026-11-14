MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# CSRF — WebGoat `csrf/basic-get-flag`

Classification: **critical** under `AGENTS.md` (state-changing request; even a
lesson flag mutation outlives the request). The agent must not execute this.
The lesson page and form were read-only inventoried in
`labs/webgoat/probes-2026-11-14.json` as `csrf-surface`.

## Why this target

The lesson page exposes `POST /WebGoat/csrf/basic-get-flag` with a hidden
field `csrf=false` and no anti-CSRF token in that form. This is the lesson's
intentional weak endpoint. A successful request would change the lesson's
flag state, so it is not an automatic scan action.

## Exact request for the operator

Set `WG_COOKIE` to the authenticated Cookie header in a local shell. Do not
paste the password or cookie into a report, screenshot or Git.

```bash
curl -sS -i \
  -H "Cookie: $WG_COOKIE" \
  -H "Origin: http://127.0.0.1:8080" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data 'csrf=false' \
  'http://127.0.0.1:8080/WebGoat/csrf/basic-get-flag'
```

Expected if weak: HTTP 200 with JSON whose `lessonCompleted` is `true` and
feedback indicating the CSRF flag was submitted.

False-positive distinction: a 200 HTML login page, a 403, or a JSON response
with `lessonCompleted:false` is not a confirmation. The request must be
authenticated and the state change must be visible in the lesson/menu.

## Limits and warnings

- This changes lab lesson state. Back up the project DB or accept that the
  lesson flag advances; do not run it on a shared lab.
- Do not use a victim account, browser session or external site. This is a
  direct manual verification only.
- Do not chain this into account changes, password resets or logout.
- One request only; no replay loop.

## Human sign-off checklist

- [ ] I understand this is state-changing and critical.
- [ ] I used a throwaway local account and a local loopback target.
- [ ] I captured the raw request and response.
- [ ] I confirmed `lessonCompleted:true` and can explain the state change.
- [ ] I did not use a real user's session or external resource.
