# Trend dvwa8 -> dvwa9

| module | low before | low after | trend | medium before | medium after | trend | high before | high after | trend | impossible before | impossible after | trend |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| brute | — → — | same | — → — | same | — → — | same | — → — | same |
| exec | OK → OK | same | OK → OK | same | OK → OK | same | OK → OK | same |
| csrf | — → — | same | — → — | same | — → — | same | — → — | same |
| fi | OK → OK | same | OK → OK | same | OK → OK | same | OK → OK | same |
| upload | OK → OK | same | OK → OK | same | OK → OK | same | OK → OK | same |
| captcha | — → — | same | — → — | same | — → — | same | — → — | same |
| sqli | OK → OK | same | — → OK | IMPROVED | — → — | same | OK → OK | same |
| sqli_blind | OK → OK | same | — → OK | IMPROVED | — → — | same | OK → OK | same |
| weak_id | — → — | same | — → — | same | — → — | same | — → — | same |
| xss_d | — → OK | IMPROVED | — → OK | IMPROVED | — → OK | IMPROVED | — → OK | IMPROVED |
| xss_r | — → OK | IMPROVED | — → OK | IMPROVED | — → OK | IMPROVED | — → OK | IMPROVED |
| xss_s | OK → OK | same | OK → OK | same | OK → OK | same | OK → OK | same |
| csp | — → — | same | — → — | same | — → — | same | — → — | same |
| javascript | — → — | same | — → — | same | — → — | same | — → — | same |
| authbypass | — → — | same | — → — | same | — → — | same | — → — | same |
| open_redirect | OK → OK | same | OK → OK | same | OK → OK | same | OK → OK | same |
| cryptography | — → — | same | — → — | same | — → — | same | — → — | same |

- **low**: 7/17 → 9/17 (41% → 53%)
- **medium**: 5/17 → 9/17 (29% → 53%)
- **high**: 5/17 → 7/17 (29% → 41%)
- **impossible**: 7/17 → 9/17 (41% → 53%)
