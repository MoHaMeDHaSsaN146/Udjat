MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Check dossier — `document-rendering-escape`

Classification: **critical** (P1)
Reason: `INPVAL` — once a renderer interprets markup, the same input can read a
local file, reach a cloud metadata endpoint or execute inside the rendering
engine. The scanner stops at "does the tag survive" (`document_render_probe`);
everything below that line is manual because it reads files or internal
services.

Category: `INPVAL`
Draft/YAML: `not authored`
Scope line: a target you own or are explicitly authorized to test, with a
document feature you can generate repeatedly (invoice, report, ticket, export).

## 1. What would be sent

The scanner already established that `<b>MARKER</b>` survives into the
document. Confirm the renderer's capability one step at a time:

```bash
# 1. does the renderer load an external resource? (your own listener)
curl -i 'https://TARGET/export?field=%3Cimg%20src%3D%22https%3A%2F%2FYOUR-LISTENER%2Fx.png%22%3E' \
  -H 'Cookie: <YOUR_SESSION>'

# 2. does it run script?
curl -i 'https://TARGET/export?field=%3Cscript%3Edocument.write(navigator.userAgent)%3C%2Fscript%3E' \
  -H 'Cookie: <YOUR_SESSION>'

# 3. local file — only after 1 and 2, and only on a target you own
curl -i 'https://TARGET/export?field=%3Ciframe%20src%3D%22file%3A%2F%2F%2Fetc%2Fpasswd%22%3E' \
  -H 'Cookie: <YOUR_SESSION>'
```

Read the generated document, not the HTTP response: the evidence is in the PDF
or image the endpoint returns.

## 2. Expected if the target is weak

Step 1 produces a hit on your listener (the renderer fetched the image). Step 2
puts the renderer's user agent into the document, which also names its version.
Step 3 shows the file's contents in the rendered page.

## 3. How to tell it apart from a false positive

A PDF that embeds the raw HTML as an attachment, or an endpoint that returns the
source template instead of the rendered document, will show the payload without
the renderer ever executing it. Check the document metadata (`Producer`,
`Creator` with `pdfinfo`/`exiftool`): if it names a headless browser or a
conversion library, the renderer is real. A request that never leaves the
server (no hit on your listener) means external resources are disabled — that is
a mitigation, not a finding.

## 4. Limits and warnings

- Step 3 reads a file from the target host. Treat what you retrieve as sensitive
  and do not store it in the report.
- Never point the renderer at a third-party host; use your own listener.
- Do not run this against an endpoint that emails the document to a real
  address.

## 5. Human sign-off

- [ ] target is in scope
- [ ] the listener is mine and is reachable from the target
- [ ] any file content retrieved is handled as sensitive
- [ ] the endpoint does not send the document to a third party
