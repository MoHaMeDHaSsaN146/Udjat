# Example outcome — confirmed (synthetic, redacted)

Own lab. No file contents, session identifiers or private data appear; two
cards have no confirmed state and say so.

## LFI canary (`lfi-canary-probe`)

- Control path absent from the response; both canary requests returned 200
  with the exact 16-character marker.
- Result: confirmed local file inclusion for this parameter. No system file
  was requested.

## Stored markup (`stored-markup-probe`)

- POST wrote `<b>udj1a2b3c4d5</b>`; an independent GET returned 200 containing
  the exact payload, which the baseline lacked.
- Result: confirmed stored markup injection. Browser script execution was
  not tested.

## Weak session id (`weak-session-id-probe`)

- Six plain decimal ids with a constant delta; the first three predicted the
  three held-out values exactly.
- Result: confirmed predictable arithmetic identifier. Raw values omitted.

## Login throttle (`login-throttle-probe`)

- No confirmed state. Three clean wrong-password rejections were recorded as
  inconclusive because thresholds above three were not tested.

## Role page (`role-page-access-probe`)

- Anonymous lacked the protected marker; privileged saw it; the declared
  restricted role also saw it with 200.
- Result: confirmed page-level authorization bypass. No object writes.

## Encoding oracle (`encoding-oracle-probe`)

- Two fresh plaintext markers each appeared as their exact Base64 encoding,
  absent from the baseline.
- Result: confirmed reversible encoding, not encryption.

## Price tamper (`price-tamper-reflect`)

- No confirmed state. The canary was reflected and the declared JSON server
  total changed across two independent amounts.
- Result: inconclusive candidate only; human validation with a second amount
  and the real payment flow is required.

## Reporting notes

- Two of seven cards stop before confirmed by design. That is the intended
  lesson, not a broken drill.
