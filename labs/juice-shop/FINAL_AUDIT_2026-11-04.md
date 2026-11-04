# Udjat × OWASP Juice Shop — تدقيق نهائي ومصفوفة تغطية

**التاريخ:** 2026-11-04  
**الهدف:** `http://192.168.8.51:3000` (Juice Shop محلي)  
**المصدر الرسمي:** [`data/static/challenges.yml`](https://github.com/juice-shop/juice-shop/blob/master/data/static/challenges.yml) — 116 تحديًا، 16 تصنيفًا.  
**الدليل الرسمي:** [Pwning OWASP Juice Shop](https://pwning.owasp-juice.shop/companion-guide/latest/part1/categories.html) (ترتيب التصنيفات ومappings OWASP/CWE/WASC).

## 1. نتيجة التدقيق المختصرة

- العدد الرسمي: **116** تحديًا.
- بدليل أولي محدد: **2**.
- تغطية جزئية/قدرة عامة بدون إتمام الهدف: **6**.
- غير مغطى بدليل خاص: **108**.

> **تعريف الحالة:** `Evidence` = دليل أولي مرتبط بالتحدي نفسه. `Partial` = الأداة لمست الفئة/الهدف لكن لم تُكمل شرط التحدي. `No` = لا يوجد دليل خاص، وليس مجرد “الأداة لا تستطيع”.

## 2. تدقيق الأدوات الفعلي

| الأداة/القدرة | هل كانت مستخدمة؟ | العمق قبل التدقيق | ما تم إصلاحه/إثباته | القيد |
|---|---|---|---|---|
| **sqlmap** | **غير مثبت تنفيذيًا في هذه الجولة**؛ المسار المدمج كان يمرره بـL1/R1 | `--level=1 --risk=1 --technique=BEU` + محاولة ثانية بلا تقييد technique | أصبح L3/R2 افتراضيًا، مع حقول `level` (1–5) و`risk` (1–2 فقط؛ risk 3 مرفوض لأنها قد تكتب)، `--prefix/--suffix`، و`--flush-session`. الاختبارات: `test_phase14` ناجحة. | لم يتم تشغيل sqlmap خارجيًا في هذه الجولة بعد تعطل الـAPI؛ لا أدّعي نتيجة تنفيذ. |
| **dalfox** | **غير مثبت تنفيذيًا**؛ المسار المدمج كان يعتمد على payloads المدمجة فقط | `dalfox scan <url> -p <param>` بدون wordlist وبدون deep scan | أُضيف `--custom-payload wordlists/xss/xss.txt` و`--deep-scan`، مع إبقاء fallback الـv2 بدون الفلاقين غير المدعومة. | لم يُتحقق تنفيذيًا بعد؛ الـAPI صار غير مستقر أثناء الجولة. |
| **ffuf** | مدمج في Fuzzer، لكن العشر دورات استخدمت `fuzz_mode=off` | dirs wordlist موجودة (4753 سطرًا) لكن لم تُشغّل في الدورات | الكود موجود ويستهلك `wordlists/dirs/dirs.txt` عبر `run_auto_fuzz(mode=full)`، ويدعم recursion/calibration/rate. | لم تُشغّل جولة dirs كاملة؛ هذه فجوة تنفيذ لا فجوة كود. |
| **nuclei** | **لا** في العشر دورات | Collector اختياري خارج default، بلا تشغيل | الكود موجود مع rate limit وDAST/headless flags. | لم يُشغّل؛ لا توجد نتائج nuclei. |
| **gobuster/feroxbuster** | غير مدمجين | — | لا حاجة: ffuf يغطي dir brute-force. | لا يوجد ادعاء باستخدامهما. |
| **wordlists** | جزئيًا | `dirs` و`lfi` و`params` موجودة، لكن XSS لم تكن موصولة بأي فحص | XSS أصبحت موصولة؛ SQLi corpus يُستهلك في الفحص الداخلي (31 سطرًا)؛ dirs/lfi/params في Fuzzer. | لا يوجد اكتشاف تلقائي لـ`/usr/share/seclists`؛ القوائم “starter” صغيرة وليست SecLists كاملة. |
| **arjun/param discovery** | مدمج كـadapter مع fallback | لم يُثبت تشغيله في هذه الجولة | مسار موجود في الكود. | لا نتائج جديدة. |
| **Burp** | مسموح يدويًا | لم يُستخدم آليًا | لا ادعاء. | — |

### إصلاحات الكود في هذه الجولة

- `app/scan.py`:
  - `PRIVILEGED_ROLE_RE` أصبح يعرف `privileged` (كانت جلسات الواجهة تُكتب بهذا الدور فيفشل الجسر).
  - `_role_sessions` لم يعد يعتبر `authenticated` دورًا أدنى؛ يختار `user` الحقيقي.
  - `_bridge_authz` يقرأ response block من finding الـendpoint عندما لا توجد `endpoint_captures`، ويُفضّل auth=200 على capture قديم 401.
- `app/checks.py`:
  - sqlmap: L3/R2 + level/risk inputs + prefix/suffix + flush-session.
  - dalfox: XSS wordlist + deep-scan.
- `tests/test_endpoint_inputs.py`, `tests/test_phase14.py`: تحديث/إضافة اختبارات لعقد sqlmap واختيار الدور الأدنى.

## 3. ما تم التحقق منه فعليًا

- سكانات ناجحة: 9/10/11 (69 endpoint، 435 finding تراكمي)، 12 (78 endpoint، 487)، 13 (539)، 16/17 (643 finding، 78 endpoint).
- SQLi يدوي: `apple` = 3 منتجات/1617B، و`apple')) OR 1=1--` = 56 منتجًا/34254B.
- IDOR: jim قرأ `basket/1` و`basket/2`.
- `/api/Users`: anon=401، admin/ordinary bearer=200 (24 سجلًا).
- `/ftp`: directory listing.
- **اختبارات التحقق:** 208 اختبارًا ناجحًا في `test_phase14` + `test_endpoint_inputs`، منها 9 اختبارات مركزة (sqlmap depth/risk، dalfox wordlist/deep-scan، authz role/fallback).
- XSS: فحوص الانعكاس المختبرة سلبية؛ لا يوجد سجل تنفيذ dalfox مستقل.
- **authz bridge:** لا يوجد finding `authz_exposure` في scan 17 رغم auth=200؛ الإصلاح الأخير (fallback + الدور) لم يُتحقق منه بعد بسبب تعطل/تأخر الـAPI في scan 18. لا أعدّه ناجحًا.

## 4. أسباب الفشل/القيود

- scan 14/15: أُعيد تشغيل السيرفر أثناء بدء السكان، فتوقف heartbeat وأُغلق السكان كـfailed. ليست نتيجة أمنية.
- scan 18: انتهت مهلة الـAPI أثناء المتابعة؛ الحالة غير مؤكدة. لا أدّعي نجاحها.
- nuclei/ffuf/dalfox: الكود موجود، لكن لم تُنفّذ جولة كاملة بعد الإصلاحات.
- القوائم ليست SecLists؛ لا يوجد تكامل تلقائي معها.

## 5. مصفوفة التغطية الكاملة (116)

| # | التحدي الرسمي | التصنيف | الصعوبة | الحالة | السبب/الدليل |
|---:|---|---|---:|---|---|
| 1 | Password Hash Leak | Sensitive Data Exposure | 2 | **Partial** | `/api/Users` returned 24 user records to an ordinary bearer session; the password/hash field was not extracted or verified. |
| 2 | API-only XSS | XSS | 3 | **No** | No confirmed XSS; tested reflection probes were negative, and no independent dalfox execution evidence exists. |
| 3 | Access Log | Observability Failures | 4 | **No** | No log/metrics/signature-file disclosure was confirmed. |
| 4 | Admin Registration | Improper Input Validation | 3 | **No** | No challenge-specific validation bypass was attempted. |
| 5 | Admin Section | Broken Access Control | 2 | **Partial** | `/api/Users` was reachable by an ordinary user; the admin UI/section itself was not exercised. |
| 6 | Arbitrary File Write | Vulnerable Components | 6 | **No** | No version-to-CVE exploitation; the nuclei collector was not run in the ten rounds. |
| 7 | Bjoern's Favorite Pet | Broken Authentication | 3 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 8 | Blockchain Hype | Security through Obscurity | 5 | **No** | No steganography/obscurity objective was attempted. |
| 9 | NFT Takeover | Sensitive Data Exposure | 2 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 10 | Mint the Honey Pot | Improper Input Validation | 3 | **No** | No challenge-specific validation bypass was attempted. |
| 11 | Wallet Depletion | Miscellaneous | 6 | **No** | No challenge-specific evidence for this miscellaneous objective. |
| 12 | Web3 Sandbox | Broken Access Control | 1 | **No** | No challenge-specific request; IDOR evidence is limited to baskets and `/api/Users`. |
| 13 | Blocked RCE DoS | Insecure Deserialization | 5 | **No** | No deserialization/YAML/RCE objective was attempted. |
| 14 | CAPTCHA Bypass | Broken Anti Automation | 3 | **No** | No CAPTCHA/rate/timing brute-force test was completed. |
| 15 | Change Bender's Password | Broken Authentication | 5 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 16 | Christmas Special | Injection | 4 | **No** | No challenge-specific payload/evidence; SQLi evidence exists only on `q`, with no NoSQL/SSTI/XXE/LLM exploitation. |
| 17 | CSP Bypass | XSS | 4 | **No** | No confirmed XSS; tested reflection probes were negative, and no independent dalfox execution evidence exists. |
| 18 | Client-side XSS Protection | XSS | 3 | **No** | No confirmed XSS; tested reflection probes were negative, and no independent dalfox execution evidence exists. |
| 19 | Confidential Document | Sensitive Data Exposure | 1 | **Evidence** | `/ftp/` returned an autoindex listing; files were enumerated (scan 12/16). |
| 20 | DOM XSS | XSS | 1 | **No** | No confirmed XSS; tested reflection probes were negative, and no independent dalfox execution evidence exists. |
| 21 | Database Schema | Injection | 3 | **Partial** | Same confirmed SQLi context; schema extraction was not attempted. |
| 22 | Deprecated Interface | Security Misconfiguration | 2 | **No** | No route-specific misconfiguration probe was completed for this objective. |
| 23 | Easter Egg | Broken Access Control | 4 | **No** | No challenge-specific request; IDOR evidence is limited to baskets and `/api/Users`. |
| 24 | Email Leak | Sensitive Data Exposure | 5 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 25 | Empty User Registration | Improper Input Validation | 2 | **No** | No challenge-specific validation bypass was attempted. |
| 26 | Ephemeral Accountant | Injection | 4 | **No** | No challenge-specific payload/evidence; SQLi evidence exists only on `q`, with no NoSQL/SSTI/XXE/LLM exploitation. |
| 27 | Error Handling | Security Misconfiguration | 1 | **No** | No route-specific misconfiguration probe was completed for this objective. |
| 28 | Expired Coupon | Improper Input Validation | 4 | **No** | No challenge-specific validation bypass was attempted. |
| 29 | Extra Language | Broken Anti Automation | 5 | **No** | No CAPTCHA/rate/timing brute-force test was completed. |
| 30 | Five-Star Feedback | Broken Access Control | 2 | **No** | No challenge-specific request; IDOR evidence is limited to baskets and `/api/Users`. |
| 31 | Forged Coupon | Cryptographic Issues | 6 | **No** | No cryptographic/JWT/coupon forgery test was completed. |
| 32 | Forged Feedback | Broken Access Control | 3 | **No** | No challenge-specific request; IDOR evidence is limited to baskets and `/api/Users`. |
| 33 | Forged Review | Broken Access Control | 3 | **No** | No challenge-specific request; IDOR evidence is limited to baskets and `/api/Users`. |
| 34 | Forged Signed JWT | Vulnerable Components | 6 | **No** | No version-to-CVE exploitation; the nuclei collector was not run in the ten rounds. |
| 35 | Forgotten Developer Backup | Sensitive Data Exposure | 4 | **Partial** | Same `/ftp` backup listing; no developer-backup-specific objective was completed. |
| 36 | Forgotten Sales Backup | Sensitive Data Exposure | 4 | **Partial** | `/ftp/package.json.bak`, `package-lock.json.bak` and `coupons_2013.md.bak` were listed; backup contents were not used to reach the challenge objective. |
| 37 | Frontend Typosquatting | Vulnerable Components | 5 | **No** | No version-to-CVE exploitation; the nuclei collector was not run in the ten rounds. |
| 38 | GDPR Data Erasure | Broken Authentication | 3 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 39 | GDPR Data Theft | Sensitive Data Exposure | 4 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 40 | HTTP-Header XSS | XSS | 4 | **No** | No confirmed XSS; tested reflection probes were negative, and no independent dalfox execution evidence exists. |
| 41 | Imaginary Challenge | Cryptographic Issues | 6 | **No** | No cryptographic/JWT/coupon forgery test was completed. |
| 42 | Leaked Access Logs | Observability Failures | 5 | **No** | No log/metrics/signature-file disclosure was confirmed. |
| 43 | Leaked Unsafe Product | Sensitive Data Exposure | 4 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 44 | Legacy Typosquatting | Vulnerable Components | 4 | **No** | No version-to-CVE exploitation; the nuclei collector was not run in the ten rounds. |
| 45 | Login Admin | Injection | 2 | **No** | Admin login used valid supplied credentials, not an authentication bypass. |
| 46 | Login Amy | Sensitive Data Exposure | 3 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 47 | Login Bender | Injection | 3 | **No** | No challenge-specific payload/evidence; SQLi evidence exists only on `q`, with no NoSQL/SSTI/XXE/LLM exploitation. |
| 48 | Login Bjoern | Broken Authentication | 4 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 49 | Login Jim | Injection | 3 | **No** | No challenge-specific payload/evidence; SQLi evidence exists only on `q`, with no NoSQL/SSTI/XXE/LLM exploitation. |
| 50 | Login MC SafeSearch | Sensitive Data Exposure | 2 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 51 | Login Support Team | Security Misconfiguration | 6 | **No** | No route-specific misconfiguration probe was completed for this objective. |
| 52 | Manipulate Basket | Broken Access Control | 3 | **No** | No challenge-specific request; IDOR evidence is limited to baskets and `/api/Users`. |
| 53 | Misplaced Signature File | Observability Failures | 4 | **No** | No log/metrics/signature-file disclosure was confirmed. |
| 54 | Multiple Likes | Broken Anti Automation | 6 | **No** | No CAPTCHA/rate/timing brute-force test was completed. |
| 55 | Nested Easter Egg | Cryptographic Issues | 4 | **No** | No cryptographic/JWT/coupon forgery test was completed. |
| 56 | NoSQL DoS | Injection | 4 | **No** | No challenge-specific payload/evidence; SQLi evidence exists only on `q`, with no NoSQL/SSTI/XXE/LLM exploitation. |
| 57 | NoSQL Exfiltration | Injection | 5 | **No** | No challenge-specific payload/evidence; SQLi evidence exists only on `q`, with no NoSQL/SSTI/XXE/LLM exploitation. |
| 58 | NoSQL Manipulation | Injection | 4 | **No** | No challenge-specific payload/evidence; SQLi evidence exists only on `q`, with no NoSQL/SSTI/XXE/LLM exploitation. |
| 59 | Outdated Allowlist | Unvalidated Redirects | 1 | **No** | `/redirect` was probed and answered 406; no allowlist bypass was found. |
| 60 | Password Strength | Broken Authentication | 2 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 61 | Payback Time | Improper Input Validation | 3 | **No** | No challenge-specific validation bypass was attempted. |
| 62 | Premium Paywall | Cryptographic Issues | 6 | **No** | No cryptographic/JWT/coupon forgery test was completed. |
| 63 | Privacy Policy | Miscellaneous | 1 | **No** | No challenge-specific evidence for this miscellaneous objective. |
| 64 | Privacy Policy Inspection | Security through Obscurity | 3 | **No** | No steganography/obscurity objective was attempted. |
| 65 | Product Tampering | Broken Access Control | 3 | **No** | No challenge-specific request; IDOR evidence is limited to baskets and `/api/Users`. |
| 66 | Reflected XSS | XSS | 2 | **No** | The tested reflection probes were negative; no confirmed XSS. |
| 67 | Repetitive Registration | Improper Input Validation | 1 | **No** | No challenge-specific validation bypass was attempted. |
| 68 | Reset Bender's Password | Broken Authentication | 4 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 69 | Reset Bjoern's Password | Broken Authentication | 5 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 70 | Reset Jim's Password | Broken Authentication | 3 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 71 | Reset Morty's Password | Broken Anti Automation | 5 | **No** | No CAPTCHA/rate/timing brute-force test was completed. |
| 72 | Retrieve Blueprint | Sensitive Data Exposure | 5 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 73 | SSRF | Broken Access Control | 6 | **No** | No challenge-specific request; IDOR evidence is limited to baskets and `/api/Users`. |
| 74 | SSTi | Injection | 6 | **No** | No challenge-specific payload/evidence; SQLi evidence exists only on `q`, with no NoSQL/SSTI/XXE/LLM exploitation. |
| 75 | Score Board | Miscellaneous | 1 | **No** | No challenge-specific evidence for this miscellaneous objective. |
| 76 | Security Policy | Miscellaneous | 2 | **No** | No challenge-specific evidence for this miscellaneous objective. |
| 77 | Server-side XSS Protection | XSS | 4 | **No** | No confirmed XSS; tested reflection probes were negative, and no independent dalfox execution evidence exists. |
| 78 | Steganography | Security through Obscurity | 4 | **No** | No steganography/obscurity objective was attempted. |
| 79 | Successful RCE DoS | Insecure Deserialization | 6 | **No** | No deserialization/YAML/RCE objective was attempted. |
| 80 | Supply Chain Attack | Vulnerable Components | 5 | **No** | No version-to-CVE exploitation; the nuclei collector was not run in the ten rounds. |
| 81 | Two Factor Authentication | Broken Authentication | 5 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 82 | Unsigned JWT | Vulnerable Components | 5 | **No** | No version-to-CVE exploitation; the nuclei collector was not run in the ten rounds. |
| 83 | Upload Size | Improper Input Validation | 3 | **No** | No challenge-specific validation bypass was attempted. |
| 84 | Upload Type | Improper Input Validation | 3 | **No** | No challenge-specific validation bypass was attempted. |
| 85 | User Credentials | Injection | 4 | **Partial** | SQLi on `/rest/products/search?q` was confirmed manually (56 products/34254B vs 3/1617B); no UNION dump was performed. |
| 86 | Video XSS | XSS | 6 | **No** | No confirmed XSS; tested reflection probes were negative, and no independent dalfox execution evidence exists. |
| 87 | View Basket | Broken Access Control | 2 | **Evidence** | Manual IDOR: jim read `/rest/basket/1` and `/rest/basket/2`; admin also read them. |
| 88 | Vulnerable Library | Vulnerable Components | 4 | **No** | No version-to-CVE exploitation; the nuclei collector was not run in the ten rounds. |
| 89 | Weird Crypto | Cryptographic Issues | 2 | **No** | No cryptographic/JWT/coupon forgery test was completed. |
| 90 | Allowlist Bypass | Unvalidated Redirects | 4 | **No** | `/redirect` was probed and answered 406; no allowlist bypass was found. |
| 91 | XXE Data Access | XXE | 3 | **No** | No XML parser/entity endpoint was exercised. |
| 92 | XXE DoS | XXE | 5 | **No** | No XML parser/entity endpoint was exercised. |
| 93 | Memory Bomb | Insecure Deserialization | 5 | **No** | No deserialization/YAML/RCE objective was attempted. |
| 94 | Zero Stars | Improper Input Validation | 1 | **No** | No challenge-specific validation bypass was attempted. |
| 95 | Missing Encoding | Improper Input Validation | 1 | **No** | No challenge-specific validation bypass was attempted. |
| 96 | Cross-Site Imaging | Security Misconfiguration | 5 | **No** | No route-specific misconfiguration probe was completed for this objective. |
| 97 | Exposed Metrics | Observability Failures | 1 | **No** | No log/metrics/signature-file disclosure was confirmed. |
| 98 | Misplaced IaC Files | Security Misconfiguration | 2 | **No** | No route-specific misconfiguration probe was completed for this objective. |
| 99 | Deluxe Fraud | Improper Input Validation | 3 | **No** | No challenge-specific validation bypass was attempted. |
| 100 | CSRF | Broken Access Control | 3 | **No** | No challenge-specific request; IDOR evidence is limited to baskets and `/api/Users`. |
| 101 | Bonus Payload | XSS | 1 | **No** | No confirmed XSS; tested reflection probes were negative, and no independent dalfox execution evidence exists. |
| 102 | Reset Uvogin's Password | Sensitive Data Exposure | 4 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 103 | Meta Geo Stalking | Sensitive Data Exposure | 2 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 104 | Visual Geo Stalking | Sensitive Data Exposure | 2 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 105 | Poison Null Byte | Improper Input Validation | 4 | **No** | No challenge-specific validation bypass was attempted. |
| 106 | Local File Read | Vulnerable Components | 5 | **No** | No version-to-CVE exploitation; the nuclei collector was not run in the ten rounds. |
| 107 | Mass Dispel | Miscellaneous | 1 | **No** | No challenge-specific evidence for this miscellaneous objective. |
| 108 | Security Advisory | Miscellaneous | 3 | **No** | No challenge-specific evidence for this miscellaneous objective. |
| 109 | Exposed Credentials | Sensitive Data Exposure | 2 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 110 | Leaked API Key | Sensitive Data Exposure | 5 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 111 | Chatbot Prompt Injection | Injection | 2 | **No** | No challenge-specific payload/evidence; SQLi evidence exists only on `q`, with no NoSQL/SSTI/XXE/LLM exploitation. |
| 112 | Greedy Chatbot Manipulation | Injection | 3 | **No** | No challenge-specific payload/evidence; SQLi evidence exists only on `q`, with no NoSQL/SSTI/XXE/LLM exploitation. |
| 113 | AI Debugging | Broken Access Control | 2 | **No** | No challenge-specific request; IDOR evidence is limited to baskets and `/api/Users`. |
| 114 | System Prompt Extraction | Injection | 3 | **No** | No challenge-specific payload/evidence; SQLi evidence exists only on `q`, with no NoSQL/SSTI/XXE/LLM exploitation. |
| 115 | Login Cloud Admin | Sensitive Data Exposure | 4 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 116 | Vulnerable Infrastructure | Vulnerable Components | 3 | **No** | No version-to-CVE exploitation; the nuclei collector was not run in the ten rounds. |

## 6. الخطوات التالية (مرتبة)

1. تشغيل scan 18/19 بعد استقرار الـAPI والتحقق من `authz_exposure` فعليًا.
2. تشغيل `fuzz_mode=full` على dirs ثم LFI sweep وdalfox على `q` وتسجيل النتائج.
3. تشغيل nuclei (اختياري) على local target؛ إن لم يوجد template pack فهذه نتيجة صريحة.
4. إضافة اكتشاف SecLists أو مسار `UDJAT_WORDLISTS_DIR` بدل الاعتماد على starter lists.
5. تشغيل full suite + `scripts/update_docs.py --check` قبل أي commit نهائي.

---
**ملاحظة صدق:** هذه المصفوفة لا تدّعي أن 116 تحديًا “اتحلّوا”. الأدوات تفحص فئات، لكن معظم تحديات Juice Shop متعددة الخطوات وتحتاج دليلًا خاصًا لكل تحدي.
