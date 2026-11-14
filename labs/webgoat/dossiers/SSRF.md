MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# SSRF — WebGoat `/SSRF/task1` and `/SSRF/task2`

Classification: **critical** under `AGENTS.md`, and separately blocked by the
operator's rule that any real SSRF which requests external resources needs
explicit approval. The agent did not submit either form. Only the lesson page
was read (`ssrf-surface` in `labs/webgoat/probes-2026-11-14.json`).

## Why this target

`task1` posts a hidden `url=images/tom.png`; `task2` posts a hidden
`url=images/cat.png`. The lesson text explicitly asks the learner to make the
server fetch `http://ifconfig.pro`, which is an external service. That external
request is exactly what needs the operator's explicit permission.

## Exact request for the operator

Do not run this until the operator approves external SSRF traffic.

```bash
curl -sS -i \
  -H "Cookie: $WG_COOKIE" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode 'url=http://ifconfig.pro' \
  'http://127.0.0.1:8080/WebGoat/SSRF/task1'
```

Expected if weak: the response contains the external page's content or the
application feedback says the cheese was stolen; a server-side fetch occurred.

False-positive distinction: the string `ifconfig.pro` in the request/response
echo, or a browser-side redirect the local client follows, is not proof that
the server fetched it. The response body must contain content only the server
could obtain, and the external request must be observed in the target log.

## Limits and warnings

- **Explicit operator approval is required before this command.** This is a
  real external request from the WebGoat process.
- Use only a reserved documentation host or a local service if the operator
  narrows approval; do not fetch arbitrary third-party URLs.
- Do not point this at cloud metadata, internal admin services, files or a
  production host.
- One request only; no callback loop.

## Human sign-off checklist

- [ ] I explicitly approve one external SSRF request from the local lab.
- [ ] I chose a safe, non-sensitive destination.
- [ ] I captured the raw request, response and server log line.
- [ ] I proved the fetch was server-side, not client-side.
- [ ] I did not target metadata, local admin, files or production.
