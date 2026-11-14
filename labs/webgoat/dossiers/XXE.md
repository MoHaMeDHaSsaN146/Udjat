MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# XXE — WebGoat `/xxe/simple`

Classification: **critical** (XML external entity can read local files and, in
some parsers, reach SSRF or code-execution chains). The agent must not execute
this request. Only the lesson page was read (`xxe-surface` in
`labs/webgoat/probes-2026-11-14.json`).

## Why this target

The lesson exposes `POST /WebGoat/xxe/simple`, `content-type` and `blind` XML
forms. The page contains `DOCTYPE`/`ENTITY` terminology and a file path under
the WebGoat data directory, which is enough to identify the surface but not to
claim an entity was expanded.

## Exact request for the operator

This uses a harmless local canary (`/etc/hostname`), not an external URL and
not a command. Stop if the local file is not a disposable lab file.

```bash
curl -sS -i \
  -H "Cookie: $WG_COOKIE" \
  -H "Content-Type: application/xml" \
  --data-binary @- \
  'http://127.0.0.1:8080/WebGoat/xxe/simple' <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE root [
  <!ENTITY udjat SYSTEM "file:///etc/hostname">
]>
<comment><text>&udjat;</text></comment>
XML
```

Expected if weak: the response reflects the hostname (or otherwise resolves
`&udjat;`) instead of an XML parse error. A generic 400, a parser error that
does not include the canary, or a response with no entity expansion is not a
confirmation.

False-positive distinction: the literal string `&udjat;` or `file:///etc/hostname`
in an error message is not proof of expansion. The canary value must appear
where the XML value is rendered.

## Limits and warnings

- Do not use an external entity, OAST callback, internal metadata service or
  any network URL. The operator's SSRF/external-resource red line applies.
- Do not attempt a command-execution gadget. This dossier stops at local file
  expansion.
- One request only. XML parsers may log the full body and file content.
- The local file path is host-specific; confirm it exists before running.

## Human sign-off checklist

- [ ] I approve local file expansion on this disposable lab.
- [ ] I verified the canary file exists and contains no secret.
- [ ] I captured the raw XML request and the raw response.
- [ ] I checked that the canary is absent from a baseline XML request.
- [ ] I did not use an external entity, OAST or command payload.
