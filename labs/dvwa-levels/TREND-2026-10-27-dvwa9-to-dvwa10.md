# Trend dvwa9 -> dvwa10

| module | low before | low after | trend | medium before | medium after | trend | high before | high after | trend | impossible before | impossible after | trend |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| brute | — → OK | IMPROVED | — → OK | IMPROVED | — → OK | IMPROVED | — → OK | IMPROVED |
| exec | OK → OK | same | OK → OK | same | OK → OK | same | OK → OK | same |
| csrf | — → — | same | — → — | same | — → — | same | — → — | same |
| fi | OK → OK | same | OK → OK | same | OK → OK | same | OK → OK | same |
| upload | OK → OK | same | OK → OK | same | OK → OK | same | OK → OK | same |
| captcha | n/a → n/a | same | n/a → n/a | same | n/a → n/a | same | n/a → n/a | same |
| sqli | OK → OK | same | OK → OK | same | — → — | same | OK → OK | same |
| sqli_blind | OK → OK | same | OK → OK | same | — → — | same | OK → OK | same |
| weak_id | — → — | same | — → — | same | — → — | same | — → — | same |
| xss_d | OK → OK | same | OK → OK | same | OK → OK | same | OK → OK | same |
| xss_r | OK → OK | same | OK → OK | same | OK → OK | same | OK → OK | same |
| xss_s | OK → OK | same | OK → OK | same | OK → OK | same | OK → OK | same |
| csp | — → — | same | — → — | same | — → — | same | — → — | same |
| javascript | — → — | same | — → — | same | — → — | same | — → — | same |
| authbypass | — → — | same | — → — | same | — → — | same | — → — | same |
| open_redirect | OK → OK | same | OK → OK | same | OK → OK | same | OK → OK | same |
| cryptography | — → — | same | — → — | same | — → — | same | — → — | same |

- **low**: 9/16 → 10/16 (56% → 62%)
- **medium**: 9/16 → 10/16 (56% → 62%)
- **high**: 7/16 → 8/16 (44% → 50%)
- **impossible**: 9/16 → 10/16 (56% → 62%)
