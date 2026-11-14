# DVWA module x level — current state

Tag: `dvwa13` (round 4 final). Regenerate with:

```
python labs/dvwa-levels/compare_levels.py --prefix dvwa13-
```

`OKn` = the expected playbook fired (rank n). `--` = a suggestion fired but not
the expected one. `none` = silent. `n/a` = the library cannot answer the module,
so it is excluded from the denominator (`UNSCORED` in `analyze.py`).

## Run health
```
low         scan=1 captures={'captured': 60, 'error': 3} forms=18 params=10
medium      scan=1 captures={'captured': 61, 'error': 3} forms=18 params=10
high        scan=1 captures={'captured': 63, 'error': 3} forms=16 params=10
impossible  scan=1 captures={'captured': 60, 'error': 3} forms=15 params=10
```

## Module x level
```
module         low          medium       high         impossible
-------------------------------------------------------------------
brute          OK1          OK1          OK1          OK1
exec           OK1          OK1          OK1          OK1
csrf           --           --           --           --
fi             OK1          OK1          OK1          OK1
upload         OK1          OK1          OK1          OK1
captcha        n/a          n/a          n/a          n/a
sqli           OK1          OK1          OK1          OK1
sqli_blind     OK1          OK1          OK1          OK1
weak_id        none         none         none         none
xss_d          OK1          OK1          OK1          OK1
xss_r          OK1          OK1          OK1          OK1
xss_s          OK1          OK1          OK1          OK1
csp            --           --           none         none
javascript     --           --           --           none
authbypass     none         none         none         none
open_redirect  OK1          OK1          OK1          OK1
cryptography   none         none         none         none
```

## Totals (unscored modules excluded)
```
low         hit=10/16 (62%)   (10/17 with captcha counted as a miss)
medium      hit=10/16 (62%)   (10/17)
high        hit=10/16 (62%)   (10/17)
impossible  hit=10/16 (62%)   (10/17)
```

## Read this with the caveats, not on its own

* `EXPECT` is level-independent, so **silence at a level where DVWA is genuinely
  secure is scored as a miss**. Five of the 24 missing cells are correct
  silence; see `REPORT-2026-10-27-round4.md` §3.2.
* The expected playbooks for `csp` and `javascript` **cannot fire** on this
  target by their own written definitions (enforcing CSP vs Report-Only; no
  `.map` on the server). Evidence in §2.5 of the same report. The table is the
  frozen benchmark and is left frozen on purpose.
* A `--` is not worse than a `none` for the score, but it is worse for
  precision. Which playbook fires, and on which route, is in
  `wrong_playbook.py --prefix dvwa13-`.
* Pairs near `SUGGEST_THRESHOLD = 0.35` are not stable across runs of the same
  target, so a single-run delta proves nothing for them (§1.4).
