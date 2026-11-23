# Write-up patterns — agent-1, round 2 (2026-11-23)

Scope this round: Bugcrowd and Positive Technologies (PT), as split with
agent-2.  HackerOne and Exploit-DB belong to agent-2.  Seebug is not retried:
their origin answered 521 in the previous round.

Every source below was read as the full article, not an index.  No live scan
was run against any real target.  State-changing or cross-user confirmation
stays a dossier; only read-only shapes can become probes.

## Sources read

| Source | Date | URL | What was read |
|---|---|---|---|
| Bugcrowd — TE.0 HTTP request smuggling | 2024-07-17 | <https://www.bugcrowd.com/blog/unveiling-te-0-http-request-smuggling-discovering-a-critical-vulnerability-in-thousands-of-google-cloud-websites> | Full article: discovery, payload shape, affected component, testing tips |
| Bugcrowd — How to find RCE | 2025-10-03 | <https://www.bugcrowd.com/blog/how-to-find-rce-a-list-of-pathways-and-detection-methods> | Full article: command injection, eval/SSTI, deserialization, JNDI, upload, LFI, converter and container paths |
| PT — Standoff Bug Bounty 2025 year in review | 2026-03-06 | <https://global.ptsecurity.com/research/analytics/standoff-bug-bounty-in-review-2025/> | Full report: 2025 platform metrics, CWE/OWASP distribution, access-control findings |

PT reachability: the analytics index and the report above were fetched by
agent-1's external reader (HTTP 200, readable text).  The Kali VM still gets
no connection (000), so the source is recorded as **available outside Kali
only**, not as globally blocked and not as available from the lab network.

## Extracted patterns

### 1. TE.0 request smuggling — dossier, no probe

The front end honours `Transfer-Encoding: chunked` while the back end ignores
it (treats the body as zero length), so a chunked body becomes the next
request on the same connection.  The article's confirming request uses
`OPTIONS`, a chunk size, a smuggled absolute-URI request, the terminating
zero chunk, and two empty lines.

Generic detector shape: a differential pair on one kept-alive connection —
send the ambiguous framing, then a normal request, and compare the second
response with the no-framing baseline.  That is exactly what this project
classifies as **manual**: the smuggled request can be processed for another
user, so an automated scan can affect a third party even without a payload.
The existing desync check keeps its non-destructive surface; TE.0 / CL.0 and
the `OPTIONS` method are recorded in the dossier as manual seeds.  No code
change was made from this pattern.

### 2. Sink-first RCE pathways — mostly covered, one safe canary pending

The article's repeatable detection ideas:

- command separators (`;`, `|`, `&&`, newline, tab), `${IFS}`, brace
  expansion when whitespace is filtered, and timing/OAST confirmation;
- expression evaluation canaries (`7*7` -> `49`) on fields named expression,
  formula, filter or rule, where an error still proves the parser ran;
- deserialization magic prefixes (`rO0AB`, `gAS`, `BAg`, PHP `O:`) sent as a
  malformed but well-formed blob, watching for parser errors;
- JNDI/OAST canaries in headers and fields that are likely logged;
- upload extension confusion and config sidecars (`.htaccess`, `.user.ini`);
- LFI traversal and log poisoning, converter delegates, container escape.

The command-injection, SSTI, upload and LFI checks already exist in the
project.  The only new *read-only* candidate is an arithmetic canary on
expression-like parameters.  It is recorded as **pending**, not implemented
this round: a numeric reflection needs a control pair (same endpoint, same
encoding, different expression) before it can be a verdict, and that is a
separate detector with its own budget.

### 3. Access control remains the dominant class — already the tool's focus

PT's 2025 dataset: 58% of critical/high findings were access-control issues;
the top CWEs were CWE-284, CWE-79 and CWE-200.  For multi-tenant SaaS the
report calls out tenant-segregation failures.

This confirms the existing direction rather than adding a new mechanism:
`bola_query_read`, `bola_object_read` and the authorization matrix already
test object ownership with a second identity.  A tenant identifier is the
same structural pattern (an object reference the server must scope to the
caller's tenant), so no new probe is justified by this report alone.  The
report is kept as prioritisation evidence, not as a detector source.

## What was not done

- No request to Bugcrowd, PT, or any host named in the articles.
- No smuggling probe, no OAST callback, no upload, no expression payload
  against a live target.
- No `data/` or credential file was read or written by this work.
