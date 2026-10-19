# Example outcome — not_found (synthetic, redacted)

Own lab.

## Traversal reflect (`lfi-traversal-probe`)

- All four dotdot spellings were handled identically to the plain marker.
- Result: not_found for this approximation; no file content was requested.

## Upload (`file-upload-probe`)

- The endpoint rejected the multipart marker with 400.
- A second run against a different field stored the file but served it as
  `application/octet-stream`.
- Result: not_found for the stored-HTML class (the upload exists without the
  HTML risk).

## IIS shortname (`iis-shortname-enum`)

- Both tilde paths matched the missing-file baseline status and body.
- Result: not_found; no differential worth double-confirming.

## Shellshock (`shellshock-cgi-probe`)

- The crafted User-Agent produced no marker in the response.
- Result: not_found for this header vector; not a general Shellshock verdict.

## Debrief prompts

1. Which differential would you refuse to report without a second run?
2. Why is "upload accepted" not the same finding as "served as text/html"?
3. What cleanup did you perform, and where did you record it?
