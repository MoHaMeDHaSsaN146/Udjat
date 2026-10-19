# Example outcome — confirmed (synthetic, redacted)

Reserved example hosts; placeholder cookies. These are reading exercises,
not transcripts from a live client.

## SSTI (`ssti-probe`)

- Endpoint: `https://portal.example.test/greet?name=alice`
- Parameter: `name`
- Baseline marker: `UdjatProbe7` appeared in the response.
- Probe 1: `{{7*7}}` → response contained `49` and omitted `{{7*7}}`.
- Result: template evaluation confirmed; stopped after probe 1.
- Why it counts: the baseline proved the input is rendered, and the
  evaluated value appeared where the literal probe did not.

## SQL injection (`sqlmap-injection-probe`)

- Endpoint: `https://shop.example.test/item?id=1`
- Parameter: `id`; detection-only, low level/risk.
- Tool output (quoted): `Parameter 'id' is 'Generic UNION query (NULL) - 1 to 20 columns' injectable`.
- Result: confirmed, detection only; no dump, no file read.
- Why it counts: the output names the parameter and a payload class, not a
  banner.

## Reflected XSS (`dalfox-xss-probe`)

- Endpoint: `https://blog.example.test/search?q=term`
- Parameter: `q`; authenticated session supplied as a cookie (name only:
  `[REDACTED]`).
- Tool output: verified marker for `q`.
- Result: confirmed reflection; no exploit chain, no cookie theft.
- Why it counts: the verified marker is the tool’s own proof of reflection/
  execution, not a weak hint.

## Command injection (`command-injection-probe`)

- Endpoint: `https://lab.example.test/ping` (POST body carries `ip`).
- Method: POST with the existing benign `ip=127.0.0.1` value.
- Signal: commix reports the parameter injectable by timing/OOB detection.
- Fallback note: when the tool is absent, two split markers must be printed
  by the command processor and absent from the control. No shell or file
  was created.
- Result: confirmed, detection only.

## HTTP request smuggling (`http-smuggling-probe`)

- Target: `https://edge.example.test/` behind a proxy/origin pair.
- Variant 1: CL.TE reported; treated as a candidate only.
- Variant 2: independent TE.CL probe reproduced the boundary disagreement.
- Result: confirmed after the second variant; no queue poisoning or cache
  manipulation was attempted.

## Reporting notes

- Every claim is scoped to detection: evaluation, injectability,
  reflection, command execution signal, or desync — not data access.
- Redaction: `Cookie: [REDACTED]`, `Authorization: [REDACTED]`; no
  passwords or session values appear.
