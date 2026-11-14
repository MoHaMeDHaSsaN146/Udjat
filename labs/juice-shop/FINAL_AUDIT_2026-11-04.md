# Udjat × OWASP Juice Shop — تدقيق نهائي ومصفوفة تغطية

**التاريخ:** 2026-11-04 (التدقيق الأصلي) — 2026-11-05 (تشغيل آلي جديد)
**الهدف الأصلي:** `http://192.168.8.51:3000` (Juice Shop محلي)
**هدف التشغيل الجديد:** `http://192.168.1.2:3000` (Juice Shop محلي؛ كالي `192.168.1.4/24`)
**المصدر الرسمي:** [`data/static/challenges.yml`](https://github.com/juice-shop/juice-shop/blob/master/data/static/challenges.yml) — 116 تحديًا، 16 تصنيفًا.
**الدليل الرسمي:** [Pwning OWASP Juice Shop](https://pwning.owasp-juice.shop/companion-guide/latest/part1/categories.html) (ترتيب التصنيفات ومappings OWASP/CWE/WASC).

## 1. نتيجة التدقيق المختصرة

- العدد الرسمي: **116** تحديًا.
- بدليل أولي محدد: **2**.
- تغطية جزئية/قدرة عامة بدون إتمام الهدف: **6**.
- غير مغطى بدليل خاص: **108**.
- **Finding عرضي جديد:** `authz_exposure` #775 على `/api/Users` (24 سجلًا لدور `user`)؛ finding حقيقي، لكنه ليس تحديًا مستقلًا في القائمة ولم يغيّر عدّ 2/6/108.

> **تعريف الحالة:** `Evidence` = دليل أولي مرتبط بالتحدي نفسه. `Partial` = الأداة لمست الفئة/الهدف لكن لم تُكمل شرط التحدي. `No` = لا يوجد دليل خاص، وليس مجرد “الأداة لا تستطيع”.

### 1.1 تحديث 2026-11-05 — تشغيل آلي جديد من السكان العادي

- **المشروع:** `juice-local-20261105-1`، scan 1، على `http://192.168.1.2:3000` بعد انتقال كالي إلى `192.168.1.4/24`.
- **الإعداد المحفوظ على المشروع:** `target_budget = {rate: 20.0, burst: 20, inflight: 20}` و`auto_checks = ["sqlmap-injection-probe"]`، مع `fuzz_mode=full` و`fuzz_rate=20`.
- **الحصيلة النهائية:** scan 1 انتهى **partial** في 19:14 UTC (لا crash): **103 finding، 59 endpoint، 7 hosts، 16 match**، و**9 ffuf hits**. الـpartial سببه تحذيرات collectors خارجية (`live_hosts`/`tech_fingerprint`/`waf_detect`/`wayback` بلا transport adapter، وDNS timeout)؛ لم يفشل sqlmap أو ffuf. لم يغيّر أي finding جديد عدّ المصفوفة (2 Evidence / 6 Partial / 108 No).
- **sqlmap آلي:** `auto_checks` نفّذ فحصًا واحدًا (`executed=1`)، match **#11** على finding **#91** (`/rest/products/search?q=apple`)، verdict **confirmed**، `approved_by=auto-scan`. التأكيد: boolean-based blind على `q`، SQLite، **171 طلبًا**، ضمن سقف 300s. هذا دليل end-to-end من داخل scan عادي، وليس استدعاءً يدويًا لاحقًا.
- **ffuf آلي:** job **#1** أُنشئ تلقائيًا (`approved_by=operator (auto)`) على `http://192.168.1.2:3000/FUZZ`، `engine=ffuf`، **done**، **9 hits** و**2 suggestions**، بسرعة 20، ومدة ~24 دقيقة. الـhits: `/.well-known/security.txt` (200)، `/security.txt` (200)، `/robots.txt` (200)، `/Video` (200)، `/Media` و`/media` و`/assets` (301)، و`/assets/private` و`/assets/public` (301). الاقتراحان الناتجان: `keybase-txt-config-disclosure` و`oauth-dynamic-client-registration-open` على `/.well-known/security.txt`.
- **الفرق الصريح عن التشغيل اليدوي السابق:** الهدف والـsubnet تغيّرا (`192.168.8.51` → `192.168.1.2`)، والعدّ 103/59 يختلف عن 52/53/40 في الدورات القديمة؛ لذلك ليست النتائج متطابقة حرفيًا. الفرق الجوهري هو أن sqlmap أنتج `confirmed` داخل السكان الآلي نفسه، بينما match #155 السابق أُنشئ بعد السكان عبر مشروع `c1`؛ وffuf أنتج 9 hits آليًا مقابل 6/18 في التشغيل اليدوي السابق. لم يُكمل أي تحدي جديد، وما زال SQLi دليلًا على قابلية الحقن لا على استخراج البيانات.

## 2. تدقيق الأدوات الفعلي

| الأداة/القدرة | هل كانت مستخدمة؟ | العمق قبل التدقيق | ما تم إصلاحه/إثباته | القيد |
|---|---|---|---|---|
| **sqlmap** | **نعم — داخل Udjat** | `--level=1 --risk=1 --technique=BEU` + محاولة ثانية بلا تقييد technique | L3/R2 + `--flush-session`؛ match #155 داخل Udjat: **confirmed** boolean-based blind على `q` وSQLite، 165 طلبًا، 93s، 173 سطرًا في gateway audit، بلا `BUDGET BLOCKED`. | risk=3 لم يُستخدم؛ التحقق على match قديم (finding #745) وليس scan جديدًا كاملًا. |
| **dalfox** | **نعم — تشغيل مباشر** | `dalfox scan <url> -p <param>` بدون wordlist وبدون deep scan | `--custom-payload wordlists/xss/xss.txt --deep-scan --workers 1`؛ اكتمل في 421.5s، وجد انعكاس `q` لكن **0 XSS**. | محوّل Udjat يقصّ عند 180s؛ التشغيل المباشر تجاوز السقف فقط. |
| **ffuf** | **نعم — داخل Udjat** | dirs wordlist موجودة (4753 سطرًا) لكن لم تُشغّل في الدورات | job #3 `engine=ffuf` مع `-x` و6 hits (بـ`-ac`)؛ job #4 `engine=ffuf` بلا `-ac` و18 hit، منها `/api/Users/1` 401 و`/rest/memories` 200 و`/ftp` 200. | 4753 كلمة @20/s لا تكتمل تحت budget 2/s (683 refused)؛ 30/30 اليدوي احتسب SPA fallback وكان bypass. |
| **nuclei** | **لا** في العشر دورات | Collector اختياري خارج default، بلا تشغيل | الكود موجود مع rate limit وDAST/headless flags. | لم يُشغّل؛ لا توجد نتائج nuclei. |
| **gobuster/feroxbuster** | غير مدمجين | — | لا حاجة: ffuf يغطي dir brute-force. | لا يوجد ادعاء باستخدامهما. |
| **wordlists** | **SecLists مكتشفة** | `dirs` و`lfi` و`params` موجودة، لكن XSS لم تكن موصولة بأي فحص | أُضيف اكتشاف `/usr/share/seclists`: common.txt (4749)، raft-small-words.txt (43007)، burp-parameter-names.txt (6453)، LFI-Jhaddix.txt (930)؛ ظهرت في Fuzzer بعد إعادة التحميل. | لا ننسخ SecLists إلى المشروع، والقائمة المختارة 4 ملفات لا 184؛ المسار قابل للتغيير بـ`UDJAT_SECLISTS_DIR`. |
| **arjun/param discovery** | مدمج كـadapter مع fallback | لم يُثبت تشغيله في هذه الجولة | مسار موجود في الكود. | لا نتائج جديدة. |
| **Burp** | مسموح يدويًا | لم يُستخدم آليًا | لا ادعاء. | — |

### التحقق بعد إصلاح البوابة (2026-11-04)

| القياس | قبل | بعد |
|---|---|---|
| sqlmap داخل Udjat | in-house probe فقط، ثم `BUDGET BLOCKED` | match #155: **confirmed** boolean-based blind على `q`، 165 طلبًا، 93s، 173 سطرًا في `projects/c1/gateway/crawler-gateway.jsonl`، بلا `BUDGET BLOCKED` |
| ffuf داخل Udjat | job #1: `python-fallback`، 26 hit | job #3: `engine=ffuf` مع `-x http://127.0.0.1:59357`، 6 hits بعد `-ac`؛ job #4: `engine=ffuf` بلا `-ac`، 18 hit، 97s، لا fallback |
| ffuf كامل 4753 كلمة @20/s | لم يُشغّل | job #2: `engine=ffuf`، لكن 683 `refused-budget` و2 hits؛ السقف 2/s |

**الآلية المركزية:** `_shell.run` و`run_streaming` يبدآن بوابة `gateway.metered` تلقائيًا ويحقنان `loopback_flag` المعلن في بروفايل الأداة (`--proxy` لـsqlmap، `-x` لـffuf، `--proxy` لـdalfox). البروفايل يعلن `transport_only=True`، والقبول مبني على transport موثّق + بوابة مسجلة، لا على استثناء لكل أداة. البوابة تقرأ الجسم (Content-Length/chunked) وتحتسب كل طلب في الـbudget. الفرق عن dalfox: dalfox كان يمر عبر profile + live acceptance؛ sqlmap/ffuf الآن يمران عبر profile + gateway audit فقط، بلا حاجة إلى live acceptance.

**قيد القياس:** التشغيل اليدوي السابق لـffuf (30/30 @5/s) كان خارج البوابة. داخل Udjat، `-ac` يفلتر صفحات SPA المتطابقة (3250B) فبقي 6 نتائج مميزة؛ وبلا `-ac` عاد 18/30 لأن الـbudget يبطئ عند 403 على ملفات `.bak` (transition 200→403) وبعض الطلبات تنتهي بمهلة ffuf (10s). هذه حدود معدل/سياسة budget، وليست رفض transport.

### إصلاحات الكود في هذه الجولة

- `app/scan.py`:
  - `PRIVILEGED_ROLE_RE` أصبح يعرف `privileged` (كانت جلسات الواجهة تُكتب بهذا الدور فيفشل الجسر).
  - `_role_sessions` لم يعد يعتبر `authenticated` دورًا أدنى؛ يختار `user` الحقيقي.
  - `_bridge_authz` يقرأ response block من finding الـendpoint عندما لا توجد `endpoint_captures`، ويُفضّل auth=200 على capture قديم 401.
- `app/checks.py`:
  - sqlmap: L3/R2 + level/risk inputs + prefix/suffix + flush-session.
  - dalfox: XSS wordlist + deep-scan.
- `tests/test_endpoint_inputs.py`, `tests/test_phase14.py`: تحديث/إضافة اختبارات لعقد sqlmap واختيار الدور الأدنى.
- `app/scan.py`: `_urlsplit_safe` يتجاهل capture URL المشوّه (`http://[192.168.8.51:3000]:3000/...`) بدل إسقاط الـbridge كله.
- `app/fuzzer/words.py`: `SECLISTS_ROOT`، تصنيف `seclists`، و`resolve` مقيّد داخل جذر SecLists.
- `tests/test_seclists_detection.py`, `tests/test_authz_capture_url.py`: 4 اختبارات مركزة جديدة.

## 3. ما تم التحقق منه فعليًا (2026-11-04)

- **ثبات الـAPI:** السبب كان تغيّر DHCP lease من `192.168.8.57` إلى `.58`، وليس crash. ثُبّت `192.168.8.58/24` كـmanual عبر NetworkManager، وبقي الـAPI على `:8000`. scan 18 اكتمل: **52 finding / 40 endpoint**؛ scan 19 اكتمل: **53 finding / 40 endpoint** بعد إضافة finding #775.
- **sqlmap (داخل Udjat):** match #155، L3/R2 على `q=apple`؛ **confirmed** `boolean-based blind - WHERE or HAVING clause`، 165 طلبًا، 93s؛ 173 سطرًا في `projects/c1/gateway/crawler-gateway.jsonl`؛ لا `BUDGET BLOCKED`. التشغيل المباشر السابق (`/tmp/direct-sqlmap.log`) بقي مرجعًا للمقارنة.
- **dalfox:** تشغيل مباشر بالـwordlist و`--deep-scan --workers 1`؛ اكتمل في **421.545s**، سجّل انعكاس `q`، والنتيجة **0 XSS**. محوّل Udjat كان قد قطع عند 180s.
- **ffuf (داخل Udjat):** job #3 `engine=ffuf` مع `-x http://127.0.0.1:59357`، 6 hits بعد `-ac` (صفوف SPA المكررة 3250B استُبعدت)؛ job #4 `engine=ffuf` بلا `-ac`، 18 hit، 97s، منها `/api/Users/1` 401 و`/rest/memories` 200 و`/ftp` 200. التشغيل اليدوي 30/30 كان bypass وخارج البوابة.
- **authz:** `_bridge_authz` نفسها على scan 19 أنتجت **finding #775**: `admin` (privileged) = 200/24 سجلًا، `jim` (user) = 200/24 سجلًا، anon = 401. المفاتيح المشتركة: `email`, `username`, `role`, `deluxeToken`, ...؛ **لا يوجد `password`/hash**.
- **LFI sweep:** 930 payload من `LFI-Jhaddix.txt` على `q`؛ 837 سجل نتيجة، كلها 200 بحجم 30B `{"status":"success","data":[]}`. فحوص يدوية لثلاثة payloads (بما فيها `../../../../etc/passwd`) أعادت `NO_SIGNATURE`. واجهة LFI sweep لم تُنشئ jobs في هذه الجولة.
- **SecLists:** اكتُشفت 4 قوائم في `/usr/share/seclists`، وظهرت تحت `seclists/...` في Fuzzer بعد إعادة التحميل.
- **الاختبارات:** 4 اختبارات جديدة ناجحة (`test_seclists_detection.py` و`test_authz_capture_url.py`)، و**114/114** في `test_phase14.py`؛ `compileall` و`update_docs.py --check` ناجحان. لم أُعد تشغيل الـfull suite كاملًا في هذه الجولة.
- **حدود المصفوفة:** لم أرفع أي صف إلى Evidence بدون شرط التحدي؛ `/api/Users` لا يحتوي password/hash، وSQLi لم يُستخدم لعمل dump.

## 4. أسباب الفشل/القيود

- **API:** الانقطاع كان DHCP lease وليس crash؛ تم تثبيت `.58/24`. لا توجد حاجة لإعادة تشغيل عشوائية.
- **معدل ffuf مقابل الـbudget:** البوابة تمرر sqlmap/ffuf فعليًا، لكن ffuf @20/s على 4753 كلمة يتجاوز budget 2/s؛ job #2 أنهى 2 hits مع 683 `refused-budget`. التشغيل @1–5/s على 30 مسارًا يعمل. كما أن 403 على ملفات `.bak` بعد 200 يفعّل backoff (`transition_200_403`)، وهو سلوك budget لا رفض transport.
- **dalfox داخل Udjat:** سقف 180s يقطع deep scan؛ التشغيل المباشر احتاج 421.5s.
- **LFI sweep:** الواجهة أنشأت 0 jobs؛ التنفيذ المباشر على `q` هو الدليل المتاح، ولم يثبت LFI.
- **SecLists:** الاكتشاف محلي ومقصود (4 ملفات)؛ لا توجد نسخة داخل المشروع ولا فهرسة كاملة لكل 184 ملفًا.
- **nuclei:** لم يُشغّل في هذه الجولة؛ لا نتائج.
- **scan 2026-11-05 partial:** `live_hosts` و`tech_fingerprint` و`waf_detect` و`wayback_urls` ما زالت ترفضها البوابة بـ`BUDGET BLOCKED: adapter has no enforceable shared per-request transport`، و`mail_hygiene` انتهت DNS lookup بمهلة. هذا نقص تغطية صريح، وليس فشل sqlmap/ffuf؛ لهذا الـscan `partial` وليس `done`.
- **scan 19:** أُضيف finding #775 يدويًا عبر استدعاء الـbridge على نفس scan، وليس عبر scan جديد كامل؛ لذلك لا أدّعي end-to-end scan جديد.

## 5. مصفوفة التغطية الكاملة (116)

| # | التحدي الرسمي | التصنيف | الصعوبة | الحالة | السبب/الدليل |
|---:|---|---|---:|---|---|
| 1 | Password Hash Leak | Sensitive Data Exposure | 2 | **Partial** | Finding #775: role `user` read 24 records from `/api/Users` (email, username, deluxeToken; **no password/hash field**), so the challenge condition is not met. |
| 2 | API-only XSS | XSS | 3 | **No** | No confirmed XSS; direct dalfox (wordlist + deep scan, 421.5s) found 0 XSS after `q` reflected. |
| 3 | Access Log | Observability Failures | 4 | **No** | No log/metrics/signature-file disclosure was confirmed. |
| 4 | Admin Registration | Improper Input Validation | 3 | **No** | No challenge-specific validation bypass was attempted. |
| 5 | Admin Section | Broken Access Control | 2 | **Partial** | Finding #775 proves ordinary-user access to `/api/Users`; the admin UI/section itself was not exercised. |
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
| 17 | CSP Bypass | XSS | 4 | **No** | No confirmed XSS; direct dalfox (wordlist + deep scan, 421.5s) found 0 XSS after `q` reflected. |
| 18 | Client-side XSS Protection | XSS | 3 | **No** | No confirmed XSS; direct dalfox (wordlist + deep scan, 421.5s) found 0 XSS after `q` reflected. |
| 19 | Confidential Document | Sensitive Data Exposure | 1 | **Evidence** | `/ftp/` returned an autoindex listing; files were enumerated (scan 12/16). The 2026-11-05 scan independently listed `/ftp`, `/ftp/`, and `/ftp/quarantine`. |
| 20 | DOM XSS | XSS | 1 | **No** | No confirmed XSS; direct dalfox (wordlist + deep scan, 421.5s) found 0 XSS after `q` reflected. |
| 21 | Database Schema | Injection | 3 | **Partial** | sqlmap direct confirmed boolean-blind SQLi on `q` and SQLite (165 requests); the 2026-11-05 scan auto-confirmed the same class on `q` (171 requests, SQLite, match #11). Schema extraction was not performed. |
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
| 40 | HTTP-Header XSS | XSS | 4 | **No** | No confirmed XSS; direct dalfox (wordlist + deep scan, 421.5s) found 0 XSS after `q` reflected. |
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
| 66 | Reflected XSS | XSS | 2 | **No** | Direct dalfox (wordlist + deep scan, 421.5s) found 0 XSS; reflection on `q` was not exploitable. |
| 67 | Repetitive Registration | Improper Input Validation | 1 | **No** | No challenge-specific validation bypass was attempted. |
| 68 | Reset Bender's Password | Broken Authentication | 4 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 69 | Reset Bjoern's Password | Broken Authentication | 5 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 70 | Reset Jim's Password | Broken Authentication | 3 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 71 | Reset Morty's Password | Broken Anti Automation | 5 | **No** | No CAPTCHA/rate/timing brute-force test was completed. |
| 72 | Retrieve Blueprint | Sensitive Data Exposure | 5 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 73 | SSRF | Broken Access Control | 6 | **No** | No challenge-specific request; IDOR evidence is limited to baskets and `/api/Users`. |
| 74 | SSTi | Injection | 6 | **No** | No challenge-specific payload/evidence; SQLi evidence exists only on `q`, with no NoSQL/SSTI/XXE/LLM exploitation. |
| 75 | Score Board | Miscellaneous | 1 | **No** | No challenge-specific evidence for this miscellaneous objective. |
| 76 | Security Policy | Miscellaneous | 2 | **No** | ffuf found `/security.txt` and `/.well-known/security.txt` (200, 483B), but the challenge condition was not independently verified; not promoted to Evidence. |
| 77 | Server-side XSS Protection | XSS | 4 | **No** | No confirmed XSS; direct dalfox (wordlist + deep scan, 421.5s) found 0 XSS after `q` reflected. |
| 78 | Steganography | Security through Obscurity | 4 | **No** | No steganography/obscurity objective was attempted. |
| 79 | Successful RCE DoS | Insecure Deserialization | 6 | **No** | No deserialization/YAML/RCE objective was attempted. |
| 80 | Supply Chain Attack | Vulnerable Components | 5 | **No** | No version-to-CVE exploitation; the nuclei collector was not run in the ten rounds. |
| 81 | Two Factor Authentication | Broken Authentication | 5 | **No** | No auth-bypass/reset/2FA/weak-password test with challenge-specific evidence. |
| 82 | Unsigned JWT | Vulnerable Components | 5 | **No** | No version-to-CVE exploitation; the nuclei collector was not run in the ten rounds. |
| 83 | Upload Size | Improper Input Validation | 3 | **No** | No challenge-specific validation bypass was attempted. |
| 84 | Upload Type | Improper Input Validation | 3 | **No** | No challenge-specific validation bypass was attempted. |
| 85 | User Credentials | Injection | 4 | **Partial** | sqlmap direct: boolean-blind on `q`, payload `apple%' AND 8426=8426 AND 'vFzk%'='vFzk`, 165 requests, SQLite; the 2026-11-05 auto-check confirmed `q` with `') AND 9698=9698 AND ('vGWx' LIKE 'vGWx`, 171 requests. No UNION/credential dump. |
| 86 | Video XSS | XSS | 6 | **No** | No confirmed XSS; direct dalfox (wordlist + deep scan, 421.5s) found 0 XSS after `q` reflected. |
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
| 101 | Bonus Payload | XSS | 1 | **No** | No confirmed XSS; direct dalfox (wordlist + deep scan, 421.5s) found 0 XSS after `q` reflected. |
| 102 | Reset Uvogin's Password | Sensitive Data Exposure | 4 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 103 | Meta Geo Stalking | Sensitive Data Exposure | 2 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 104 | Visual Geo Stalking | Sensitive Data Exposure | 2 | **No** | No challenge-specific artifact beyond the `/ftp` listing and `/api/Users` response. |
| 105 | Poison Null Byte | Improper Input Validation | 4 | **No** | No challenge-specific validation bypass was attempted. |
| 106 | Local File Read | Vulnerable Components | 5 | **No** | 930 SecLists LFI payloads on `q`: 837 results, all 200/30B empty JSON; three manual traversal payloads returned `NO_SIGNATURE`. |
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

1. ضبط معدل ffuf (أو سقفه في الواجهة) بما لا يتجاوز budget المضيف؛ 4753 كلمة @20/s لا تكتمل تحت 2/s. **تحديث 2026-11-05:** أصبح السقف لكل مشروع — 20/20/20 هنا — وأكمل ffuf 9 hits في ~24 دقيقة.
2. تشخيص لماذا لم تُنشئ واجهة LFI sweep أي jobs، ثم إعادة تشغيلها عبر الواجهة.
3. إعادة scan كامل بعد إصلاح `_urlsplit_safe` للتأكد أن finding #775 يظهر تلقائيًا في scan جديد، لا باستدعاء يدوي فقط.
4. توسيع فهرس SecLists أو إتاحة اختيار ملفات إضافية تحت `seclists/` مع اختبارات المسارات.
5. تشغيل full suite + `scripts/update_docs.py --check` قبل commit نهائي.

---
**ملاحظة صدق:** هذه المصفوفة لا تدّعي أن 116 تحديًا “اتحلّوا”. الأدوات تفحص فئات، لكن معظم تحديات Juice Shop متعددة الخطوات وتحتاج دليلًا خاصًا لكل تحدي.
