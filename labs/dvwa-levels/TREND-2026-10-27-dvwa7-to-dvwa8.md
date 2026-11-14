# Trend dvwa7 -> dvwa8

| module        | low before | low after | trend   | medium before | medium after | trend | high before | high after | trend | impossible before | impossible after | trend |
| ------------- | ---------- | --------- | ------- | ------------- | ------------ | ----- | ----------- | ---------- | ----- | ----------------- | ---------------- | ----- |
| brute         | — → —      | same      | — → —   | same          | — → —        | same  | — → —       | same       |       |                   |                  |       |
| exec          | OK → OK    | same      | OK → OK | same          | OK → OK      | same  | OK → OK     | same       |       |                   |                  |       |
| csrf          | — → —      | same      | — → —   | same          | — → —        | same  | — → —       | same       |       |                   |                  |       |
| fi            | OK → OK    | same      | OK → OK | same          | OK → OK      | same  | OK → OK     | same       |       |                   |                  |       |
| upload        | OK → OK    | same      | OK → OK | same          | OK → OK      | same  | OK → OK     | same       |       |                   |                  |       |
| captcha       | — → —      | same      | — → —   | same          | — → —        | same  | — → —       | same       |       |                   |                  |       |
| sqli          | OK → OK    | same      | — → —   | same          | — → —        | same  | OK → OK     | same       |       |                   |                  |       |
| sqli_blind    | OK → OK    | same      | — → —   | same          | — → —        | same  | OK → OK     | same       |       |                   |                  |       |
| weak_id       | — → —      | same      | — → —   | same          | — → —        | same  | — → —       | same       |       |                   |                  |       |
| xss_d         | — → —      | same      | — → —   | same          | — → —        | same  | — → —       | same       |       |                   |                  |       |
| xss_r         | — → —      | same      | — → —   | same          | — → —        | same  | — → —       | same       |       |                   |                  |       |
| xss_s         | OK → OK    | same      | OK → OK | same          | OK → OK      | same  | OK → OK     | same       |       |                   |                  |       |
| csp           | — → —      | same      | — → —   | same          | — → —        | same  | — → —       | same       |       |                   |                  |       |
| javascript    | — → —      | same      | — → —   | same          | — → —        | same  | — → —       | same       |       |                   |                  |       |
| authbypass    | — → —      | same      | — → —   | same          | — → —        | same  | — → —       | same       |       |                   |                  |       |
| open_redirect | OK → OK    | same      | OK → OK | same          | OK → OK      | same  | OK → OK     | same       |       |                   |                  |       |
| cryptography  | — → —      | same      | — → —   | same          | — → —        | same  | — → —       | same       |       |                   |                  |       |

- **low**: 7/17 → 7/17 (41% → 41%)
- **medium**: 5/17 → 5/17 (29% → 29%)
- **high**: 5/17 → 5/17 (29% → 29%)
- **impossible**: 7/17 → 7/17 (41% → 41%)
