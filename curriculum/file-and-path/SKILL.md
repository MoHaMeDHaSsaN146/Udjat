# Files, paths and legacy handlers

Revision pin: `b90ace3` (2026-10-19).

## PURPOSE

Four cards where the payload touches a file or a legacy handler. Two can
return confirmed; two never do. The skill is knowing which side of that line
you are on before you approve, and leaving the target as you found it.

Canonical cards, rendered from live YAML + `INPUT_SPECS`, are in
`../CURRICULUM_INDEX.md`.

## MEMBER PLAYBOOKS

| Playbook | Consent | Exam lane |
|---|---|---|
| `lfi-traversal-probe` | layer 0 + layer 1 + layer 2 | declared external |
| `file-upload-probe` | layer 0 + layer 1 + layer 2 | declared external |
| `iis-shortname-enum` | layer 0 | declared external |
| `shellshock-cgi-probe` | layer 0 | declared external |

### Card: `lfi-traversal-probe`

- **Trigger / technique:** four bounded requests with harmless nonexistent
  marker filenames: plain baseline plus three dotdot spellings.
- **No confirmed verdict:** a status/body delta is a reflect signal only, and
  is returned as inconclusive. No file content is requested.
- **How it can lie:** a generic URL echo or a custom error page. See
  `_mistakes/host-and-path-lookalikes.md`.

### Card: `file-upload-probe`

- **Trigger / technique:** one multipart POST with an inert `.html` marker,
  then one fetch-back GET. The confirmation authorizes writing the file.
- **Confirmed only when:** the marker is retrievable with 200 and served as
  `text/html`. Delete the marker afterwards.
- **How it can lie:** a 4xx rejection, a marker served as text/plain, no
  derivable fetch-back URL, or a fetch-back behind a login gate.

### Card: `iis-shortname-enum`

- **Trigger / technique:** three GETs: one definitely-missing `.aspx` and two
  wildcard tilde paths. No filename brute-force.
- **No confirmed verdict:** any differential is inconclusive because custom
  404 pages create false positives. Confirm the differential twice by hand.
- **How it can lie:** a custom 404 that changes cosmetic text, or a WAF block
  page answering every path alike.

### Card: `shellshock-cgi-probe`

- **Trigger / technique:** zero-input, only on a `/cgi-bin/` path. Baseline
  and crafted-User-Agent GET with a harmless echoed marker.
- **No confirmed verdict:** a marker only in the probe is inconclusive and
  requires isolated-copy verification of CVE-2014-6271.
- **How it can lie:** input reflection (marker in both), no marker at all, or
  a WAF page. See `_mistakes/reflection-is-not-execution.md`.

## PREREQUISITE PACKS

`lab-detection` first. That pack teaches the control-before-positive habit
these four cards depend on.

## DRILLS

No loopback fixture at this pin. Do the PracticeA file-inclusion and file-upload
modules on Low, then write your own cleanup note; do not run the upload card
on a target you cannot clean up.

## GATES x CONSENT

> Which gate you stand before, and what that gate accepts as authorization.

You stand before the suggestion filter, base approval (layer 0), and for
traversal/upload also layer 1 plus a required `confirm` checkbox (layer 2).
Shortname and Shellshock are zero-input and need base approval only.

The gate accepts base approval plus the specific second confirmation. For the
upload card that means accepting that one inert marker file is written; for
traversal it means accepting dotdot-shaped requests. Neither card accepts
permission to read a real system file or upload script content. A scope or
budget refusal is not a verdict.

## EVIDENCE HABITS

- Traversal: the four statuses and whether a delta occurred; never file data.
- Upload: POST/GET statuses, fetch-back URL and content type; never the body.
- Shortname: the three statuses and whether bodies differed; never brute-force
  results.
- Shellshock: both marker flags and the cgi-bin path; never the marker value.
- Remove uploaded markers and say so in the note.

## DEBRIEF RUBRIC

1. Which two cards can return confirmed, and which two cannot?
2. What control made the differential or marker meaningful?
3. What side effect did you authorize, and how did you reverse it?
4. Which result would you refuse to report as a finding?
5. What is the next manual step, and what is out of scope for this pack?
