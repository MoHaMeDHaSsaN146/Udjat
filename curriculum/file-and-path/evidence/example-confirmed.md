# Example outcome — confirmed (synthetic, redacted)

Own lab. No file contents appear. Three of four cards have no confirmed
state and say so.

## Traversal reflect (`lfi-traversal-probe`)

- No confirmed state. One dotdot spelling returned a different status from
  the plain marker.
- Result: inconclusive reflect signal only; no file was requested.

## Upload (`file-upload-probe`)

- POST accepted the inert `udjat-1a2b3c4d.html` marker; the fetch-back GET
  returned 200 with the marker and `Content-Type: text/html`.
- Result: confirmed stored-XSS upload surface. Marker deleted after the run;
  no script was ever sent.

## IIS shortname (`iis-shortname-enum`)

- No confirmed state. A tilde path answered differently from the
  definitely-missing baseline.
- Result: inconclusive; the differential must be reproduced twice by hand
  before rating it.

## Shellshock (`shellshock-cgi-probe`)

- No confirmed state. The harmless marker appeared only in the crafted
  User-Agent response, not in the baseline.
- Result: inconclusive, consistent with CVE-2014-6271; isolated-copy
  verification required.

## Reporting notes

- "Stored-XSS upload surface" is stated without claiming script execution.
- Cleanup (deleting the uploaded marker) is part of the evidence.
