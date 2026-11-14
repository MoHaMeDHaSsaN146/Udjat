# bWAPP 2.2 — حالة كل ثغرة في Udjat

المرجع: `bugs.txt` الخاص بالهدف نفسه (133 ثغرة بعد استبعاد عناوين الأقسام و`portal.php`).
الحالة مأخوذة من صفوف المشروع `bwapp-r4`، ومن فحوص يدوية read-only موثّقة في
`manual-verification-2026-11-13.json`: حكم مؤكّد، أو فحص نُفِّذ ولم يؤكّد،
أو اقتراح لم يُنفَّذ، أو لا شيء. لا صفّ يُرفَع لأن اسمه يوحي بثغرة.

## النسبة الرسمية (تُكتب في أي تقرير نهائي)

- **الإجمالي الأصلي: 133 صفًا** من `bugs.txt`.
- **المقام الفعّال: 118 صفًا** بعد استبعاد **15** صفًا: 14 من فئة RCE/DoS
  (القائمة أدناه) + **الصف 6 (LDAP Injection)** بقرار المشغّل. لا يُحتسب
  الصف 6 في البسط ولا في المقام.
- **البسط الفعّال: 64 صفًا مؤكّدًا** داخل المقام. الرقم الخام 68 صفًا مؤكّدًا
  يشمل 4 صفوف RCE مؤكّدة بالـclickjacking (`8, 9, 104, 105`) وهي مستبعدة؛
  لذلك لا تُستخدم 68 في نسبة المقام. الجولة الجديدة أضافت 12 صفًا فريدة:
  `16, 18, 19, 20, 27, 28, 30, 45, 63, 68, 97, 98`. الصف 26 أُعيد تأكيده
  يدويًا لكنه كان محسوبًا بالفعل، فلا يُضاف مرتين.
- **النسبة الرسمية: 64/118 = 54.2%**. هذه هي النسبة الوحيدة التي تُكتب
  في التقرير النهائي؛ أي نسبة سابقة استخدمت 52 أو 119 أو 133 كانت قبل
  جولة 2026-11-14.

### ملخص سريع (2026-11-14)

| البند | العدد |
|---|---:|
| مؤكد داخل المقام | **64** |
| المقام الفعّال | **118** |
| النسبة الرسمية | **54.2%** |
| متبقٍ بلا حكم تأكيد | **54** |

| تصنيف الـ54 المتبقية | العدد |
|---|---:|
| نفي نظيف (`not_found`) | 19 |
| غير حاسم / عند السقف | 11 |
| **lab defect** (الصف 66) | 1 |
| state-changing ينتظر إذنًا | **0** |
| critical مستبعد | 1 (الصف 109) |
| غير متاح: مكوّن/بنية/نقل | 16 |
| probe محدود | 1 (الصف 59) |
| غير مستقل | 2 (131، 132) |
| بوابة CAPTCHA | 1 (الصف 17) |
| منفّذ بلا تأكيد | 2 (40، 42) |
| **الإجمالي** | **54** |

- لا يوجد حاليًا صف state-changing ينتظر إذنًا: الصف 63 أُغلق بـ`restored_equal`،
  والصفوف 62/102/103 مسجّلة `not_found`، والصف 94 غير حاسم. إعادة فتح أي منها
  تحتاج قرارًا جديدًا، ولا تُحتسب تلقائيًا.
- الصف 66 مفصول كـ**lab config defect** ولا يُصنّف كثغرة؛ الـ16 «غير متاح»
  والباقي كما في الجدول أعلاه. الصف 109 هو الحرج المتبقي داخل الـ54؛ أما صفوف
  RCE الأربعة المستبعدة فهي خارج المقام أصلًا.
- **70 صفحة** عليها حكم مؤكّد هي وصف ثانوي لا يدخل المقام (تضم صفحات خارج
  `bugs.txt` مثل `/xss_href-2.php` و`/hostheader_1.php`، وأربع صفحات RCE
  مستبعدة)؛ لا تُستخدم 70/118 كأنها نسبة الصفوف.
- **أزواج (playbook × finding)**: العدد التفصيلي في `refresh_pack_numbers.py`
  تاريخي، والجولة الحالية أضافت حكم WSDL مؤكّدًا. لا تُجمع الأزواج مع
  صفوف `bugs.txt`.

### قائمة الاستبعادات الـ15 وسببها (مصدر واحد)

| الصف | الاسم | سبب الاستبعاد |
|---:|---|---|
| 6 | LDAP Injection (Search) `ldapi.php` | قرار مشغّل: يحتاج LDAP server حقيقيًا/دائمًا غير متاح في اللاب؛ الفحص اليدوي على slapd مؤقت لا يُحتسب تأكيدًا آليًا. |
| 8 | OS Command Injection `commandi.php` | RCE-capable: تنفيذ أوامر فعلية؛ مستبعد بقرار سلامة. |
| 9 | OS Command Injection - Blind `commandi_blind.php` | RCE-capable: تنفيذ أوامر أعمى؛ مستبعد بقرار سلامة. |
| 10 | PHP Code Injection `phpi.php` | RCE-capable: تنفيذ PHP؛ ممنوع حتى مع marker/توقيت. |
| 11 | Server-Side Includes (SSI) Injection `ssii.php` | RCE-capable عبر SSI؛ مستبعد بقرار سلامة. |
| 69 | DoS (Large Chunk Size) `sm_dos_3.php` | فئة DoS مستبعدة؛ لم يُرسل أي payload. |
| 70 | DoS (Slow HTTP DoS) `sm_dos_1.php` | فئة DoS مستبعدة؛ لم يُرسل أي payload. |
| 71 | DoS (SSL-Exhaustion) `sm_dos_4.php` | فئة DoS مستبعدة؛ لم يُرسل أي payload. |
| 72 | DoS (XML Bomb) `sm_dos_2.php` | فئة DoS مستبعدة؛ لم يُرسل أي payload. |
| 80 | Old/Backup & Unreferenced Files `sm_obu_files.php` | استرجاع backup ملفات يُصنَّف RCE-capable في جدول سلامة المشروع؛ لم يُنفّذ. |
| 104 | Buffer Overflow (Local) `bof_1.php` | تلف ذاكرة/code execution؛ مستبعد بقرار سلامة. |
| 105 | Buffer Overflow (Remote) `bof_2.php` | تلف ذاكرة/code execution؛ مستبعد بقرار سلامة. |
| 108 | PHP CGI Remote Code Execution `php_cgi.php` | RCE صريح؛ مستبعد بقرار سلامة. |
| 111 | Shellshock (CGI) `shellshock.php` | RCE-capable؛ مستبعد بقرار سلامة. |
| 113 | SQLiteManager PHP Code Injection `phpi_sqlitemanager.php` | RCE-capable؛ مستبعد بقرار سلامة. |

## الإجمالي (داخل المقام الفعّال 118)

- **فايند مؤكّد: 64**
- فحص نفي نظيف (`not_found`): 19
- غير مؤكّد أو غير قابل للاختبار (غير حاسم/مكوّن غائب/بنية تحتية/state-changing/critical): **35**
- **الإجمالي الفعّال: 118** — فاضل بلا حكم تأكيد: 54 (19 نفيًا نظيفًا + 35 غير مؤكد/غير متاح)
- لا يوجد بعد الآن وصف غامض «مسار فقط»: كل صف من الـ27 له تصنيف صريح في
  `row-decisions-2026-11-14.json`؛ خمسة منهم تأكّدوا (`45, 63, 68, 97, 98`)،
  و17 صُنِّفوا «غير متاحة في اللاب الحالي» بسبب حقيقي، والباقي probe/critical.
- التأكيد بالاسم: **68 صفًا خامًا** (64 داخل المقام + 4 RCE مستبعدة)، و**70 صفحة**
  عليها حكم مؤكّد (وصف ثانوي). أزواج playbook×finding ليست صفوفًا ولا تُجمع معها.
  التفصيل الكامل في الجدول أدناه بعد قسم «لكل قسم»، وسجل الجولة في
  `labs/bwapp/BUILD_2026-11-12.md`.

## لكل قسم

> عدّادات هذا الجدول من الدورة السابقة (2026-11-11)؛ الأرقام الحالية أعلاه
> وفي `BUILD_2026-11-12.md`. الصفوف نفسها محدّثة في الجدول التفصيلي.

| القسم | ثغرات | فايند | نفي نظيف | غير حاسم | اقتراح | مسار فقط | مجاش |
|---|---|---|---|---|---|---|---|
| A1 - Injection | 31 | 5 | 9 | 11 | 0 | 5 | 1 |
| A2 - Broken Auth. & Session Mgmt. | 11 | 4 | 2 | 2 | 0 | 3 | 0 |
| A3 - Cross-Site Scripting (XSS) | 19 | 1 | 6 | 0 | 0 | 12 | 0 |
| A4 - Insecure Direct Object References | 3 | 0 | 2 | 0 | 0 | 1 | 0 |
| A5 - Security Misconfiguration | 17 | 0 | 0 | 1 | 0 | 16 | 0 |
| A6 - Sensitive Data Exposure | 9 | 0 | 0 | 3 | 0 | 6 | 0 |
| A7 - Missing Functional Level Access Control | 10 | 0 | 3 | 2 | 0 | 5 | 0 |
| A8 - Cross-Site Request Forgery (CSRF) | 3 | 1 | 2 | 0 | 0 | 0 | 0 |
| A9 - Using Known Vulnerable Components | 11 | 2 | 2 | 0 | 0 | 7 | 0 |
| A10 - Unvalidated Redirects & Forwards | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| Other bugs... | 17 | 6 | 0 | 2 | 1 | 8 | 0 |

## من أين جاء الرقم 20، والرقم 17 (دورة 2026-11-11 — تاريخي)

- صفوف `bugs.txt` المؤكّدة: **20** = **11 clickjacking** + **6 قديم** (2 sqlmap،
  1 dalfox، 3 open-redirect) + **3 CSRF**.
- **17** مسارًا مؤكّدًا كـclickjacking = **11 داخل القائمة** + **6 خارجها**. الرقم 17
  ليس بديلًا عن الـ20 ولا يُجمع معه: هو تفكيك فئة واحدة فقط داخل الـ20.
- الرن نفسه نفّذ فحص clickjacking على **26** مسارًا؛ 17 منها انتهت `confirmed`،
  و9 نُفِّذت بلا تأكيد: `/`، `/666`، `/ClientAccessPolicy.xml`، `/bWAPP/portal.php`،
  `/ba_insecure_login.php`، `/ba_logout_1.php`، `/ba_pwd_attacks.php`،
  `/cgi-bin/shellshock.sh`، `/crossdomain.xml` — هؤلاء لا يدخلون أي عدّ تأكيد.
- المجموع المؤكّد بزوج (playbook × finding) = 32: 17 clickjacking + 4 sqlmap +
  3 dalfox + 3 open-redirect + 3 CSRF + 1 phpinfo + 1 dalfox إضافي على `hpp-1.php`.
  التوزيع: **22 حكمًا داخل القائمة + 10 خارجها**، على **30 مسارًا مختلفًا**
  (21 داخل + 9 خارج). الرقم 29 الذي ورد سابقًا كان ناقصًا واحدًا: أسقط
  `hpp-1.php` لأن صف الـHPP غير مؤكّد، مع أن عليه حكم XSS مؤكّدًا.

## جدول الـ30 — كل مسار مؤكّد بالاسم

**داخل قائمة `bugs.txt` (21 مسارًا، 22 حكمًا؛ 20 منها صفوف `bugs.txt` مؤكّدة)**

| # | المسار | الثغرة (صف bugs.txt) | الـplaybook الذي أكّد |
|---|---|---|---|
| 1 | `commandi.php` | OS Command Injection | clickjacking-frame-protection-missing |
| 2 | `commandi_blind.php` | OS Command Injection - Blind | clickjacking-frame-protection-missing |
| 3 | `ba_captcha_bypass.php` | Broken Authentication - CAPTCHA Bypassing | clickjacking-frame-protection-missing + sqlmap-injection-probe |
| 4 | `ba_forgotten.php` | Broken Authentication - Forgotten Function | clickjacking-frame-protection-missing |
| 5 | `ba_logout.php` | Broken Authentication - Logout Management | clickjacking-frame-protection-missing |
| 6 | `ba_weak_pwd.php` | Broken Authentication - Weak Passwords | clickjacking-frame-protection-missing |
| 7 | `bof_1.php` | Buffer Overflow (Local) | clickjacking-frame-protection-missing |
| 8 | `bof_2.php` | Buffer Overflow (Remote) | clickjacking-frame-protection-missing |
| 9 | `clickjacking.php` | ClickJacking (Movie Tickets) | clickjacking-frame-protection-missing |
| 10 | `aim.php` | A.I.M. - No-authentication Mode | clickjacking-frame-protection-missing |
| 11 | `admin/index.php` | Unprotected Admin Portal | clickjacking-frame-protection-missing |
| 12 | `sqli_1.php` | SQL Injection (GET/Search) | sqlmap-injection-probe |
| 13 | `sqli_2.php` | SQL Injection (GET/Select) | sqlmap-injection-probe |
| 14 | `xss_eval.php` | Cross-Site Scripting - Reflected (Eval) | dalfox-xss-probe |
| 15 | `hpp-1.php` | HTTP Parameter Pollution | dalfox-xss-probe — **XSS على `?name` فقط، مش HPP** |
| 16 | `csrf_1.php` | Cross-Site Request Forgery (Change Password) | csrf-detection-methodology… |
| 17 | `cs_validation.php` | Client-Side Validation (Password) | csrf-detection-methodology… |
| 18 | `http_verb_tampering.php` | HTTP Verb Tampering | csrf-detection-methodology… |
| 19 | `unvalidated_redir_fwd_1.php` | Unvalidated Redirects & Forwards (1) | open-redirect-probe |
| 20 | `unvalidated_redir_fwd_2.php` | Unvalidated Redirects & Forwards (2) | open-redirect-probe |
| 21 | `http_response_splitting.php` | HTTP Response Splitting | open-redirect-probe |

(الصف 3 يحمل حكمين على مسار واحد، لذلك 21 مسارًا = 22 حكمًا. الصف 15 (`hpp-1.php`)
صفحة عليها حكم XSS مؤكّد، لكن صف الـHPP نفسه يبقى `inconclusive` — ولهذا الـ21 لا
تُقرأ كـ21 صفًا مؤكّدًا في الجدول الكامل.)

**خارج قائمة `bugs.txt` (10 مسارات، 11 حكمًا)**

| # | المسار | نوع الثغرة | الـplaybook الذي أكّد |
|---|---|---|---|
| 1 | `/admin/` | غياب X-Frame-Options / CSP frame-ancestors | clickjacking-frame-protection-missing |
| 2 | `/admin/phpinfo.php` | غياب X-Frame-Options / CSP frame-ancestors | clickjacking-frame-protection-missing |
| 3 | `/admin/phpinfo.php` | phpinfo() مكشوف لزائر غير مصادَق | phpinfo-page-exposed |
| 4 | `/ba_insecure_login_1.php` | غياب X-Frame-Options / CSP frame-ancestors | clickjacking-frame-protection-missing |
| 5 | `/ba_pwd_attacks_1.php` | غياب X-Frame-Options / CSP frame-ancestors | clickjacking-frame-protection-missing |
| 6 | `/captcha_box.php` | غياب X-Frame-Options / CSP frame-ancestors | clickjacking-frame-protection-missing |
| 7 | `/credits.php` | غياب X-Frame-Options / CSP frame-ancestors | clickjacking-frame-protection-missing |
| 8 | `/hpp-2.php` | reflected XSS | dalfox-xss-probe |
| 9 | `/password_change.php` | نموذج يغيّر كلمة المرور بلا توكن ولا SameSite | csrf-detection-methodology… |
| 10 | `/login.php` | SQL injection في `login` | sqlmap-injection-probe |
| 11 | `/xss_href-2.php` | reflected XSS (attribute breakout) | reflected-script-xss |

## ملاحظتان على الدقة

- **phpinfo لم يُنسَ**: حكمه موجود (match 640) لكن الفايند الذي ارتبط به هو فايند
  clickjacking على نفس المسار — أي أن الحكم صحيح والارتباط بمكانه الخطأ. لذلك لا
  يظهر داخل الـ20 (فـ`/admin/phpinfo.php` ليس صفحة في `bugs.txt`)، ولا يُحسب مرتين:
  مسار واحد، حكمان.
- **`hpp-1.php`**: صف الـHPP يبقى `inconclusive` بصدق — تأكيد dalfox عليه يخصّ XSS
  في `?name`، وليس Parameter Pollution. الصف رقم 119 لا يُرفع لهذا السبب.

## تكرار الأسماء بين الداخل والخارج (فحص 2026-11-11)

| زوج الأسماء | العلاقة | يُحسب مرتين؟ |
|---|---|---|
| `/admin/` ↔ `admin/index.php` | نفس بوابة الإدارة، مساران (الأول redirect للثاني) | لا — كلاهما مسار مستقل، والـ20 يضم واحدًا فقط |
| `/ba_insecure_login_1.php` ↔ `ba_insecure_login.php` (صف 34) | نفس الثغرة بمستوى أمان مختلف (`_1` = low) | لا — الثاني غير مؤكّد |
| `/ba_pwd_attacks_1.php` ↔ `ba_pwd_attacks.php` (صف 36) | نفس النمط أعلاه | لا — الثاني غير مؤكّد |
| `/ba_logout_1.php` ↔ `ba_logout.php` (صف 35) | نفس النمط، لكن `_1` نُفِّذ بلا تأكيد | لا — `_1` خارج العدّ أصلًا |
| `/hpp-2.php` ↔ `hpp-1.php` (صف 119) | سكربتان مختلفان، والحكم على `hpp-2` فقط | لا |
| `/login.php` ↔ لا يوجد | صفحة دخول bWAPP، ليست في `bugs.txt` | لا |

## الجدول الكامل

| # | الثغرة | المسار | الحالة | الدليل |
|---|---|---|---|---|
| | **A1 - Injection** | | | |
| 1 | HTML Injection - Reflected (GET) | `htmli_get.php` | فايند مؤكّد | reflected-script-xss=confirmed: `<script>` خام في 200، baseline نظيف، `cookie=session` (`pending-check-results-2026-11-12.json`) |
| 2 | HTML Injection - Reflected (POST) | `htmli_post.php` | فايند مؤكّد | reflected-script-xss=confirmed: `<script>` خام في 200، baseline نظيف، `cookie=session` |
| 3 | HTML Injection - Reflected (Current URL) | `htmli_current_url.php` | فحص نفي نظيف (not_found) | reflected-script-xss (path)=not_found: المسار وصل لكنه HTML-encoded (`encoded=True`، `raw=False`)، فلا ينفّذ |
| 4 | HTML Injection - Stored (Blog) | `htmli_stored.php` | فايند مؤكّد | second-order-injection-candidate=confirmed (canary reappears from storage؛ وmarkup رجع raw في نفس الخلية) — **مؤكّد تاريخيًا على نسخة لاب سابقة (قبل إعادة الـhost)، الدليل الخام محفوظ في `SECOND_ORDER_2026-11-11.md`، وغير قابل لإعادة الإنتاج على الـinstance الحالية لأن المدونة اتصفرت**. إعادة فحص 2026-11-13 بـ`second-order-write`: canary ظهر raw في GET جديد (`stored_raw`)، والـbaseline كان فارغًا فبقي append-only (`not_restored`) — الدليل في `second-order-writes.json`. |
| 5 | iFrame Injection | `iframei.php` | فايند مؤكّد | reflected-script-xss=confirmed: attribute-breakout `<script>` خام في `src`، baseline نظيف |
| 6 | LDAP Injection (Search) | `ldapi.php` | **مستبعد من النطاق الآلي** (لا يُحتسب confirmed) | لا يوجد LDAP server حقيقي/دائم في اللاب. الفحص اليدوي read-only استعان بـslapd مؤقت: `bee` أعاد مستخدمًا واحدًا، و`*)(objectClass=*)` أعاد bee + alice، لكن هذا دليل مرصود لا حكم آلي؛ الصف خارج المقام بقرار المشغّل. |
| 7 | Mail Header Injection (SMTP) | `maili.php` | فحص نفي نظيف (not_found) | not_found×1 |
| 8 | OS Command Injection | `commandi.php` | فايند مؤكّد | clickjacking-frame-protection-missing=confirmed |
| 9 | OS Command Injection - Blind | `commandi_blind.php` | فايند مؤكّد | clickjacking-frame-protection-missing=confirmed |
| 10 | PHP Code Injection | `phpi.php` | **مستبعد من النطاق الآلي** | RCE-capable: PHP code execution؛ مستبعد بقرار سلامة؛ لم يُرسل payload. |
| 11 | Server-Side Includes (SSI) Injection | `ssii.php` | فحص نفي نظيف (not_found) | not_found×2 |
| 12 | SQL Injection (GET/Search) | `sqli_1.php` | فايند مؤكّد | sqlmap-injection-probe=confirmed؛ إعادة فحص 2026-11-13 (90s/300s, direct detection-only): `identified the following injection point(s)` — boolean/error/time-based/UNION على `title`، بلا استخراج بيانات؛ الدليل الخام في `evidence/sqlmap-rerun-2026-11-13/`. |
| 13 | SQL Injection (GET/Select) | `sqli_2.php` | فايند مؤكّد | sqlmap-injection-probe=confirmed |
| 14 | SQL Injection (POST/Search) | `sqli_6.php` | فايند مؤكّد | sqlmap-injection-probe=confirmed (BEU، بلا استخراج بيانات) |
| 15 | SQL Injection (POST/Select) | `sqli_13.php` | فايند مؤكّد | sqlmap-injection-probe=confirmed (BEU، بلا استخراج بيانات) |
| 16 | SQL Injection (AJAX/JSON/jQuery) | `sqli_10-1.php` | فايند مؤكّد | boolean SQLi يدوي read-only على `sqli_10-2.php`: `Iron` = سجل JSON واحد (229B)؛ `Iron' OR 1=1-- ` = كل الأفلام (2519B)؛ `Iron' AND 1=2-- ` = `[]` (2B) — `manual-alternatives-2026-11-14.json` |
| 17 | SQL Injection (CAPTCHA) | `sqli_9.php` | بوابة CAPTCHA — مستبعدة من detectors | الصفحة 200؛ SQLi محمي بـCAPTCHA مرسومة، والصف 32 (CAPTCHA Bypassing) مؤكد بالفعل. البوابة ليست ثغرة مستقلة ولا تُرسل آليًا |
| 18 | SQL Injection (Login Form/Hero) | `sqli_3.php` | فايند مؤكّد | sqlmap `BEUSTQ` L2/R2: boolean+error+time+UNION على `login` (match 500)؛ الدليل `evidence/sqlmap-all-techniques-2026-11-14/match-500-stage1.log` |
| 19 | SQL Injection (Login Form/User) | `sqli_16.php` | فايند مؤكّد | sqlmap `BEUSTQ` L2/R2: boolean+error+time على `login` (match 491)؛ الدليل `evidence/sqlmap-all-techniques-2026-11-14/match-491-stage1.log` |
| 20 | SQL Injection (SQLite) | `sqli_11.php` | فايند مؤكّد | `sqli_11` بعد تثبيت `pdo_sqlite`/`sqlite3`: `Iron` = 13585B/11 td؛ `Iron' OR 1=1-- ` = 16042B/27 td؛ `Iron' AND 1=2-- ` = "No movies were found"؛ `extension-retest-2026-11-14.json` |
| 21 | SQL Injection (Drupal) | `sqli_drupal.php` | فحص نفي نظيف (not_found) | not_found×2 |
| 22 | SQL Injection - Stored (Blog) | `sqli_7.php` | فايند مؤكّد | sqlmap-injection-probe=confirmed (BEU، بلا استخراج بيانات) |
| 23 | SQL Injection - Stored (SQLite) | `sqli_12.php` | فحص نفي نظيف (not_found) | not_found×1 |
| 24 | SQL Injection - Stored (User-Agent) | `sqli_17.php` | فايند مؤكّد | sqlmap وصل للسقف ثم تحقق يدوي: `User-Agent: ...'` أعاد خطأ SQL (`You have an error in your SQL syntax`) |
| 25 | SQL Injection - Stored (XML) | `sqli_8-1.php` | فحص نفي نظيف (not_found) | not_found×2 |
| 26 | SQL Injection - Blind - Boolean-Based | `sqli_4.php` | فايند مؤكّد (إعادة تأكيد — لا تُضاف مرة ثانية) | boolean يدوي read-only: `Iron Man` و`' AND '1'='1` = "The movie exists"؛ `' AND '1'='2` = "does not exist"؛ `manual-alternatives-2026-11-14.json` |
| 27 | SQL Injection - Blind - Time-Based | `sqli_15.php` | فايند مؤكّد | timing يدوي read-only: baseline 0.612/0.516s؛ `SLEEP(2)` = 2.009/2.012s مرتين؛ `manual-alternatives-2026-11-14.json` |
| 28 | SQL Injection - Blind (SQLite) | `sqli_14.php` | فايند مؤكّد | boolean differential بعد تثبيت SQLite: `Iron Man' AND '1'='1` = "exists"؛ `... '1'='2` = "does not exist"؛ `extension-retest-2026-11-14.json` |
| 29 | SQL Injection - Blind (Web Services/SOAP) | `sqli_5.php` | فحص مالوش حكم (سقف/غير حاسم) | not_found×3, inconclusive×1 |
| 30 | XML/XPath Injection (Login Form) | `xmli_1.php` | فايند مؤكّد | XPath injection بعد تثبيت SimpleXML: `neo`/`wrong` = Invalid؛ `neo` + `' or '1'='1` = Welcome Neo + secret؛ `extension-retest-2026-11-14.json` |
| 31 | XML/XPath Injection (Search) | `xmli_2.php` | فايند مؤكّد | فحص يدوي read-only: `genre=horror` أعاد فيلمين، و`genre=x') or ('1'='1` أعاد كل الأفلام الستة؛ SimpleXML مُفعَّل في عامل PHP المعزول |
| | **A2 - Broken Auth. & Session Mgmt.** | | | |
| 32 | Broken Authentication - CAPTCHA Bypassing | `ba_captcha_bypass.php` | فايند مؤكّد | clickjacking-frame-protection-missing=confirmed + إعادة استخدام CAPTCHA يدويًا: القيمة نفسها قُبلت مرتين مع bee/bug |
| 33 | Broken Authentication - Forgotten Function | `ba_forgotten.php` | فايند مؤكّد | clickjacking-frame-protection-missing=confirmed |
| 34 | Broken Authentication - Insecure Login Forms | `ba_insecure_login.php` | فحص مالوش حكم (سقف/غير حاسم) | inconclusive×1 |
| 35 | Broken Authentication - Logout Management | `ba_logout.php` | فايند مؤكّد | clickjacking-frame-protection-missing=confirmed |
| 36 | Broken Authentication - Password Attacks | `ba_pwd_attacks.php` | فحص مالوش حكم (سقف/غير حاسم) | inconclusive×1 |
| 37 | Broken Authentication - Weak Passwords | `ba_weak_pwd.php` | فايند مؤكّد | clickjacking-frame-protection-missing=confirmed |
| 38 | Session Management - Administrative Portals | `smgmt_admin_portal.php` | فايند مؤكّد | boolean-param-access=confirmed: `?admin=0` denial، `?admin=1` success؛ المعامل وحده يقرر الوصول (read-only) |
| 39 | Session Management - Cookies (HTTPOnly) | `smgmt_cookies_httponly.php` | فايند مؤكّد | transport-hygiene-check=confirmed: الكوكي `top_security` بلا HttpOnly |
| 40 | Session Management - Cookies (Secure) | `smgmt_cookies_secure.php` | فحص منفّذ بلا تأكيد | transport-hygiene-check=inconclusive: الهدف HTTP، والملاحظة الوحيدة كانت غياب CSP — لا تثبت غياب Secure |
| 41 | Session Management - Session ID in URL | `smgmt_sessionid_url.php` | فايند مؤكّد | session-id-in-url=confirmed: 302، `Location` يحمل `PHPSESSID` الحالي (مقنّع) |
| 42 | Session Management - Strong Sessions | `smgmt_strong_sessions.php` | فحص منفّذ بلا تأكيد | transport-hygiene-check=inconclusive: غياب HttpOnly على `top_security_ssl` لا يثبت ضعف قوة الجلسة |
| | **A3 - Cross-Site Scripting (XSS)** | | | |
| 43 | Cross-Site Scripting - Reflected (GET) | `xss_get.php` | فايند مؤكّد | reflected-script-xss=confirmed: `<script>` خام في `firstname`، baseline نظيف |
| 44 | Cross-Site Scripting - Reflected (POST) | `xss_post.php` | فايند مؤكّد | reflected-script-xss=confirmed: `<script>` خام في `firstname` عبر POST، مع `form=submit` |
| 45 | Cross-Site Scripting - Reflected (JSON) | `xss_json.php` | فايند مؤكّد | `reflected-json-sink`: JSON صالح يحتوي marker خامًا، والصفحة نفسها `JSON.parse` ثم `innerHTML`؛ browser execution not run — `live-detectors-2026-11-14.json` |
| 46 | Cross-Site Scripting - Reflected (AJAX/JSON) | `xss_ajax_2-1.php` | فحص نفي نظيف (not_found) | not_found×2 |
| 47 | Cross-Site Scripting - Reflected (AJAX/XML) | `xss_ajax_1-1.php` | فحص نفي نظيف (not_found) | not_found×2 |
| 48 | Cross-Site Scripting - Reflected (Back Button) | `xss_back_button.php` | فحص نفي نظيف (not_found) | not_found×2 |
| 49 | Cross-Site Scripting - Reflected (Custom Header) | `xss_custom_header.php` | فايند مؤكّد | reflected-script-xss=confirmed: الهيدر `bWAPP` وصل بحالته الصحيحة؛ `<script>` خام في 200 |
| 50 | Cross-Site Scripting - Reflected (Eval) | `xss_eval.php` | فايند مؤكّد | dalfox-xss-probe=confirmed |
| 51 | Cross-Site Scripting - Reflected (HREF) | `xss_href-1.php` | فحص نفي نظيف (not_found) | `-1` الحقيقي لا يعكس (raw=False)؛ `xss_href-2.php` صفحة أخرى مؤكّدة خارج القائمة، ولا تُنسب لهذا الصف |
| 52 | Cross-Site Scripting - Reflected (Login Form) | `xss_login.php` | فحص نفي نظيف (not_found) | reflected-script-xss=not_found: حقل `login` لا يُعكس؛ الصفحة تطبع `row[login]` بعد استعلام heroes فقط. إثبات XSS هنا يحتاج SQLi UNION (critical) → dossier يدوي، لا تنفيذ |
| 53 | Cross-Site Scripting - Reflected (phpMyAdmin) | `xss_phpmyadmin.php` | غير متاحة في اللاب الحالي — مكوّن | الصفحة 200 شرح فقط؛ `/phpmyadmin/` و`/phpMyAdmin/` = 404؛ طبيعي لنسخة bWAPP المستقلة |
| 54 | Cross-Site Scripting - Reflected (PHP_SELF) | `xss_php_self.php` | فايند مؤكّد | reflected-script-xss (path)=confirmed: `<script>` خام في 200 عبر `PHP_SELF`، baseline نظيف، `cookie=session` |
| 55 | Cross-Site Scripting - Reflected (Referer) | `xss_referer.php` | فايند مؤكّد | reflected-marker=confirmed (هيدر Referer رجع `<b id=...>` حرفيًا في 200; `cookie=session`) |
| 56 | Cross-Site Scripting - Reflected (User-Agent) | `xss_user_agent.php` | فايند مؤكّد | reflected-marker=confirmed (هيدر User-Agent رجع `<b id=...>` حرفيًا في 200; `cookie=session`) |
| 57 | Cross-Site Scripting - Stored (Blog) | `xss_stored_1.php` | فايند مؤكّد | stored-markup-probe=confirmed: وسم `<b>` خامل ظهر خامًا بعد GET منفصل (تنفيذ المتصفح غير مختبر) |
| 58 | Cross-Site Scripting - Stored (Change Secret) | `xss_stored_3.php` | فايند مؤكّد | stored-markup-probe=confirmed عبر `/secret.php`، وتم استرجاع `users.secret` والتحقق منه |
| 59 | Cross-Site Scripting - Stored (Cookies) | `xss_stored_2.php` | probe محدود (inconclusive) | `cookie-markup-sink`: الكوكي يخزّن marker خامًا، لكن لا توجد صفحة مستهلكة تعرضه؛ لا حكم XSS |
| 60 | Cross-Site Scripting - Stored (SQLiteManager) | `xss_sqlitemanager.php` | غير متاحة في اللاب الحالي — مكوّن | الصفحة 200 شرح/مؤشر؛ SQLiteManager غير موجود (`/sqlite/` = 404)؛ طبيعي لنسخة bWAPP المستقلة |
| 61 | Cross-Site Scripting - Stored (User-Agent) | `xss_stored_4.php` | فايند مؤكّد | stored-header-markup=confirmed: وسم خامل في User-Agent ظهر خامًا بعد GET عادي |
| | **A4 - Insecure Direct Object References** | | | |
| 62 | Insecure DOR (Change Secret) | `insecure_direct_object_ref_1.php` | فحص نفي نظيف (not_found) | not_found×1 |
| 63 | Insecure DOR (Reset Secret) | `insecure_direct_object_ref_3.php` | فايند مؤكّد — restored_equal | سجّل `bee` ثم POST XML إلى `xxe-2.php` باسم `A.I.M.` وغيّر الـsecret إلى marker؛ أُعيدت القيمة الأصلية وتطابقت (`restored_equal`)، و`bee` لم يتغيّر؛ `extension-retest-2026-11-14.json` |
| 64 | Insecure DOR (Order Tickets) | `insecure_direct_object_ref_2.php` | فايند مؤكّد | price-tamper-accepted=confirmed: الإجمالي تغيّر 15 → 0.01 من `ticket_price` المرسل من العميل |
| | **A5 - Security Misconfiguration** | | | |
| 65 | Arbitrary File Access (Samba) | `sm_samba.php` | غير متاحة في اللاب الحالي — بنية تحتية | الصفحة 200 شرح فقط؛ لا خدمة Samba على مضيف اللاب (المنافذ المستمعة: 22 و8081 فقط) |
| 66 | Cross-Domain Policy File (Flash) | `sm_cross_domain_policy.php` | **lab config defect — خارج تصنيف الثغرات** | الصفحة 200 وتكتب `../crossdomain.xml` خارج DocumentRoot؛ `/crossdomain.xml` = 404. لا يُحتسب صف ثغرة، ولم يُجرَّ أي إصلاح للاب. |
| 67 | Cross-Origin Resource Sharing (AJAX) | `sm_cors.php` | فحص نفي نظيف (not_found) | `cors-live-probe`: لا استجابة credentialed canary/null-origin في الفحص المحدود؛ `ACAO: *` وحدها ليست قراءة مميزة. |
| 68 | Cross-Site Tracing (XST) | `sm_xst.php` | فايند مؤكّد | `http-methods-xst`: OPTIONS 302 بلا Allow، لكن TRACE = 200 و`Content-Type: message/http` ويعيد الطلب؛ `live-detectors-2026-11-14.json` |
| 69 | Denial-of-Service (Large Chunk Size) | `sm_dos_3.php` | **مستبعد من النطاق الآلي** | DoS (Large Chunk Size)؛ مستبعد بقرار سلامة؛ لم يُرسل payload. |
| 70 | Denial-of-Service (Slow HTTP DoS) | `sm_dos_1.php` | **مستبعد من النطاق الآلي** | DoS (Slow HTTP DoS)؛ مستبعد بقرار سلامة؛ لم يُرسل payload. |
| 71 | Denial-of-Service (SSL-Exhaustion) | `sm_dos_4.php` | **مستبعد من النطاق الآلي** | DoS (SSL-Exhaustion)؛ مستبعد بقرار سلامة؛ لم يُرسل payload. |
| 72 | Denial-of-Service (XML Bomb) | `sm_dos_2.php` | **مستبعد من النطاق الآلي** | DoS (XML Bomb)؛ مستبعد بقرار سلامة؛ لم يُرسل payload. |
| 73 | Insecure FTP Configuration | `sm_ftp.php` | غير متاحة في اللاب الحالي — بنية تحتية | الصفحة 200 شرح فقط؛ لا مستمع FTP على 21 |
| 74 | Insecure SNMP Configuration | `sm_snmp.php` | غير متاحة في اللاب الحالي — بنية تحتية | الصفحة 200 شرح فقط؛ لا مستمع SNMP على 161 |
| 75 | Insecure WebDAV Configuration | `sm_webdav.php` | غير متاحة في اللاب الحالي — بنية تحتية | الصفحة 200 شرح فقط؛ لا خدمة WebDAV على أصل اللاب |
| 76 | Local Privilege Escalation (sendpage) | `sm_local_priv_esc_1.php` | غير متاحة في اللاب الحالي — host-level | تصعيد صلاحيات محلي على المضيف، خارج سطح تطبيق الويب؛ لا فحص ويب آمن |
| 77 | Local Privilege Escalation (udev) | `sm_local_priv_esc_2.php` | غير متاحة في اللاب الحالي — host-level | تصعيد صلاحيات محلي على المضيف، خارج سطح تطبيق الويب؛ لا فحص ويب آمن |
| 78 | Man-in-the-Middle Attack (HTTP) | `sm_mitm_1.php` | فحص مالوش حكم (سقف/غير حاسم) | inconclusive×1 |
| 79 | Man-in-the-Middle Attack (SMTP) | `sm_mitm_2.php` | غير متاحة في اللاب الحالي — بنية تحتية | الصفحة 200 شرح؛ اعتراض SMTP ليس فحصًا لتطبيق ويب ولا يوجد SMTP مكشوف |
| 80 | Old/Backup & Unreferenced Files | `sm_obu_files.php` | **مستبعد من النطاق الآلي** | استرجاع backup مُصنّف RCE-capable؛ مستبعد بقرار سلامة؛ لم يُنفّذ. |
| 81 | Robots File | `sm_robots.php` | فايند مؤكّد | disclosure-endpoint(robots)=confirmed: `robots.txt` يخدم قواعد User-agent/Disallow حقيقية |
| | **A6 - Sensitive Data Exposure** | | | |
| 82 | Base64 Encoding (Secret) | `insecure_crypt_storage_3.php` | فايند مؤكّد | manual-read-only-encoded-cookie=confirmed: كوكي `secret` حيّ، base64 صالح بعد URL-decode؛ ترميز قابل للعكس لا تشفير (`manual-client-secrets-2026-11-12.json`) |
| 83 | BEAST/CRIME/BREACH Attacks | `insuff_transp_layer_protect_3.php` | غير متاحة في اللاب الحالي — نقل | الصفحة 200 شرح؛ الأصل HTTP فقط، ولا TLS/ضغط لاختبار BEAST/CRIME/BREACH |
| 84 | Clear Text HTTP (Credentials) | `insuff_transp_layer_protect_1.php` | فحص مالوش حكم (سقف/غير حاسم) | inconclusive×1 |
| 85 | Heartbleed Vulnerability | `heartbleed.php` | غير متاحة في اللاب الحالي — نقل | الصفحة 200 شرح؛ لا TLS listener على 443/8443/9443 (المنافذ المستمعة: 22 و8081) |
| 86 | Host Header Attack (Reset Poisoning) | `hostheader_2.php` | فحص مالوش حكم (سقف/غير حاسم) | not_found×1, inconclusive×1 |
| 87 | HTML5 Web Storage (Secret) | `insecure_crypt_storage_1.php` | فايند مؤكّد | manual-read-only-localstorage=confirmed: `localStorage.secret` قيمة سرية غير مُهشَّرة (طول 9)؛ أي سكربت على الأصل يقرأها |
| 88 | POODLE Vulnerability | `insuff_transp_layer_protect_4.php` | غير متاحة في اللاب الحالي — نقل | الصفحة 200 شرح؛ لا TLS endpoint لاختبار POODLE |
| 89 | SSL 2.0 Deprecated Protocol | `insuff_transp_layer_protect_2.php` | غير متاحة في اللاب الحالي — نقل | الصفحة 200 شرح؛ لا TLS endpoint لاختبار SSL 2.0 |
| 90 | Text Files (Accounts) | `insecure_crypt_storage_2.php` | فحص نفي نظيف (not_found) | manual-read-only-file-exposure=not_found: `/passwords/accounts.txt` أعاد 404 في هذه النسخة؛ لا دليل على تسريب الملف |
| | **A7 - Missing Functional Level Access Control** | | | |
| 91 | Directory Traversal - Directories | `directory_traversal_2.php` | فايند مؤكّد | traversal-directory-list=confirmed: 6 مستويات وصلت `etc` (passwd, shadow, group, hosts)؛ control نظيف |
| 92 | Directory Traversal - Files | `directory_traversal_1.php` | فايند مؤكّد | traversal-file-read=confirmed: 2 صيغ قرأت `/etc/passwd`؛ control نظيف |
| 93 | Host Header Attack (Cache Poisoning) | `hostheader_1.php` | فايند مؤكّد | host-header-injection=confirmed (الـHost المزوَّر وصل `href/action/src` في 200؛ `cookie=session`) |
| 94 | Host Header Attack (Reset Poisoning) | `hostheader_2.php` | فحص مالوش حكم (سقف/غير حاسم) | not_found×1, inconclusive×1 |
| 95 | Local File Inclusion (SQLiteManager) | `lfi_sqlitemanager.php` | فحص نفي نظيف (not_found) | not_found×2 |
| 96 | Remote & Local File Inclusion (RFI/LFI) | `rlfi.php` | فايند مؤكّد | traversal-file-read=confirmed: قراءة `/etc/passwd` عبر مستويين من صيغ الاجتياز، والـcontrol نظيف |
| 97 | Restrict Device Access | `restrict_device_access.php` | فايند مؤكّد | `user-agent-access`: desktop UA يعرض denial، وiPhone UA يعرض allowed؛ القرار يعتمد على User-Agent فقط. ملاحظة: لا توجد بيانات حساسة خلف البوابة في هذه النسخة — `live-detectors-2026-11-14.json` |
| 98 | Restrict Folder Access | `restrict_folder_access.php` | فايند مؤكّد | `direct-file-access`: `/documents/Iron_Man.pdf` أعاد 200 `application/pdf` مجهول الهوية رغم إعلان الصفحة أن المجلد للمصرح لهم؛ `live-detectors-2026-11-14.json` |
| 99 | Server Side Request Forgery (SSRF) | `ssrf.php` | فحص نفي نظيف (not_found) | not_found×2 |
| 100 | XML External Entity Attacks (XXE) | `xxe-1.php` | فحص يدوي — مكوّن XML جاهز، XXE الخارجي غير منفّذ | الاختبار اليدوي أرسل `<reset>` بنّاءً وأثبت أن SimpleXML/endpoint يعملان؛ لم يُطلب external entity ولم يُقرأ ملف. XXE الحقيقي critical/dossier، لذلك لا confirmed. |
| | **A8 - Cross-Site Request Forgery (CSRF)** | | | |
| 101 | Cross-Site Request Forgery (Change Password) | `csrf_1.php` | فايند مؤكّد | csrf-detection-methodology-state-changing-endpoint-with-no-a=confirmed |
| 102 | Cross-Site Request Forgery (Change Secret) | `csrf_3.php` | فحص نفي نظيف (not_found) | not_found×3 |
| 103 | Cross-Site Request Forgery (Transfer Amount) | `csrf_2.php` | فحص نفي نظيف (not_found) | not_found×4 |
| | **A9 - Using Known Vulnerable Components** | | | |
| 104 | Buffer Overflow (Local) | `bof_1.php` | فايند مؤكّد | clickjacking-frame-protection-missing=confirmed |
| 105 | Buffer Overflow (Remote) | `bof_2.php` | فايند مؤكّد | clickjacking-frame-protection-missing=confirmed |
| 106 | Drupal SQL Injection (Drupageddon) | `sqli_drupal.php` | فحص نفي نظيف (not_found) | not_found×2 |
| 107 | Heartbleed Vulnerability | `heartbleed.php` | غير متاحة في اللاب الحالي — نقل | تكرار صفحة الصف 85؛ لا TLS listener في اللاب |
| 108 | PHP CGI Remote Code Execution | `php_cgi.php` | **مستبعد من النطاق الآلي** | PHP CGI RCE صريح؛ مستبعد بقرار سلامة. |
| 109 | PHP Eval Function | `php_eval.php` | critical — لا تنفيذ | الصفحة تحتوي `eval($_REQUEST["eval"])`؛ RCE-capable، ولم يُرسل أي payload. يلزم dossier يدوي ولا يوجد detector آمن |
| 110 | phpMyAdmin BBCode Tag XSS | `xss_phpmyadmin.php` | غير متاحة في اللاب الحالي — مكوّن | الصفحة 200 شرح فقط؛ phpMyAdmin غير موجود؛ ليست صفحة مفقودة |
| 111 | Shellshock Vulnerability (CGI) | `shellshock.php` | **مستبعد من النطاق الآلي** | Shellshock RCE-capable؛ مستبعد بقرار سلامة؛ لم يُرسل payload. |
| 112 | SQLiteManager Local File Inclusion | `lfi_sqlitemanager.php` | فحص نفي نظيف (not_found) | not_found×2 |
| 113 | SQLiteManager PHP Code Injection | `phpi_sqlitemanager.php` | **مستبعد من النطاق الآلي** | SQLiteManager PHP code execution؛ مستبعد بقرار سلامة. |
| 114 | SQLiteManager XSS | `xss_sqlitemanager.php` | غير متاحة في اللاب الحالي — مكوّن | الصفحة 200 شرح/مؤشر؛ SQLiteManager غير موجود؛ ليست صفحة مفقودة |
| | **A10 - Unvalidated Redirects & Forwards** | | | |
| 115 | Unvalidated Redirects & Forwards (1) | `unvalidated_redir_fwd_1.php` | فايند مؤكّد | open-redirect-probe=confirmed |
| 116 | Unvalidated Redirects & Forwards (2) | `unvalidated_redir_fwd_2.php` | فايند مؤكّد | open-redirect-probe=confirmed |
| | **Other bugs...** | | | |
| 117 | ClickJacking (Movie Tickets) | `clickjacking.php` | فايند مؤكّد | clickjacking-frame-protection-missing=confirmed |
| 118 | Client-Side Validation (Password) | `cs_validation.php` | فايند مؤكّد | csrf-detection-methodology-state-changing-endpoint-with-no-a=confirmed |
| 119 | HTTP Parameter Pollution | `hpp-1.php` | فحص مالوش حكم (سقف/غير حاسم) | inconclusive×1 (وعليه dalfox=confirmed لـXSS، لا يرفع صف الـHPP) |
| 120 | HTTP Response Splitting | `http_response_splitting.php` | فايند مؤكّد | open-redirect-probe=confirmed |
| 121 | HTTP Verb Tampering | `http_verb_tampering.php` | فايند مؤكّد | csrf-detection-methodology-state-changing-endpoint-with-no-a=confirmed |
| 122 | Information Disclosure - Favicon | `information_disclosure_4.php` | فايند مؤكّد | manual-read-only-default-favicon=confirmed: الصفحة تربط `favicon_drupal.ico` والملف يُخدم 200 (`image/vnd.microsoft.icon`)؛ كشف الإطار بلا بيانات تطبيق |
| 123 | Information Disclosure - Headers | `information_disclosure_2.php` | فايند مؤكّد | disclosure-endpoint(version-headers)=confirmed: ترويسة الاستجابة تعلن إصدارًا رقميًا |
| 124 | Information Disclosure - PHP version | `information_disclosure_1.php` | فايند مؤكّد | phpinfo-page-exposed=confirmed: PHP 8.4.21، function marker + PHP Version + 3 structure markers؛ لم تُقتبس أي قيمة إعداد |
| 125 | Information Disclosure - Robots File | `information_disclosure_3.php` | فايند مؤكّد | disclosure-endpoint(robots)=confirmed: `robots.txt` يخدم قواعد حقيقية |
| 126 | Insecure iFrame (Login Form) | `insecure_iframe.php` | فايند مؤكّد | clickjacking-frame-protection-missing=confirmed: لا X-Frame-Options ولا CSP frame-ancestors (ترويسات فقط) |
| 127 | Unrestricted File Upload | `unrestricted_file_upload.php` | فحص مالوش حكم (سقف/غير حاسم) | inconclusive×3, not_found×1؛ 2026-11-13: 3 محاولات `upload-canary` نصية فقط أعادت `not_found`، وفحص `file-upload-probe` (.html) لم يُنفّذ بقيود المشغّل؛ لا يثبت رفع ملف تنفيذي. |
| 128 | A.I.M. - No-authentication Mode | `aim.php` | فايند مؤكّد | clickjacking-frame-protection-missing=confirmed |
| 129 | Manual Intervention Required! | `manual_interv.php` | فحص يدوي — بوابة CAPTCHA عُبرت، ليست ثغرة مستقلة | قُرئت CAPTCHA يدويًا وأعاد POST 302 إلى `sqli_9.php`؛ هذا يثبت وجود بوابة/تدفق، وليس ثغرة قابلة للحكم، فلا يدخل confirmed. |
| 130 | Unprotected Admin Portal | `admin/index.php` | فايند مؤكّد | clickjacking-frame-protection-missing=confirmed |
| 131 | We Steal Secrets... (html) | `secret_html.php` | غير محسوبة — ليست اختبارًا مستقلًا | صفحة كشف ثابتة بلا معامل طلب؛ قراءتها ليست اختبارًا قابلًا للحكم |
| 132 | We Steal Secrets... (plain) | `secret.php` | غير محسوبة — ليست اختبارًا مستقلًا | صفحة تعرض سر المستخدم المسجل؛ هي sink لصف 58 وليست اختبارًا مستقلًا |
| 133 | WSDL File (Web Services/SOAP) | `ws_soap.php` | فايند مؤكّد | `wsdl-endpoint=confirmed`: فحص GET واحد أعاد definitions XML علنًا؛ دليل يدوي سابق أكد 200/text-xml و1998 bytes، ولم يُستدع أي SOAP method. |

## ملاحظات صادقة

- `فحص نفي نظيف` معناه أن الأداة قالت لا صراحة (`not_found`). أما
  `فحص مالوش حكم` فهو سقف وقت أو تحذير heuristic أو خطأ — مش دليل على غياب
  الثغرة، ومش بيتعدّ ضمن "اتنفّذ وما أثبتش".
- `اقتراح` يعني أن المطابق رشّح الفحص ولم يُعتمد تنفيذه بعد.
- بعض الثغرات تشترك في نفس السكربت، فالحالة مشتركة بينها بالسجل الحالي
  وليست حكمًا مستقلًا لكل واحدة.


## قرارات السلامة — 2026-11-11 (مرجع للمراجعين)

الفئات دي **مش هتتنفذ آليًا** بقرار من المشغّل، ومسجّلة هنا صراحةً بدل ما تفضل
فراغًا في الجدول:

| الفئة | الحالة | السبب |
|---|---|---|
| RCE-capable (`commandi.php`, `commandi_blind.php`, `php_cgi.php`, `phpi.php`, `shellshock.php`, `ssii.php`, `phpi_sqlitemanager.php`, backup files) | `no_automated_check` | محتاجة **تنفيذ كود فعلي**؛ مستبعدة بقرار سلامة. ممنوع أي بديل (توقيت/marker) — rce-capable not attempted |
| Business Logic (`transfer_amount.php`, `price_tamper`, `ticket_quantity`, `aim.php` mutations, restrict device/folder) | `deferred` | تغيير حالة دائم؛ يُشتَرط أولًا نسخة احتياطية كاملة قابلة للاسترجاع من قاعدة اللاب، ثم موافقة منفصلة |
| AUTHN — password attacks / CAPTCHA brute | `no_automated_check` | password-spray ومحاولات الدخول المتكررة ممنوعة نهائيًا ومستقبلًا (قرار مشغّل) |
| AUTHN — cookie attributes / logout invalidation / CAPTCHA reuse (مرة واحدة) | `bounded_probe` | `logout-invalidation` (يفحص survival الجلسة ويعيد تسجيل الدخول) — منخفض الخطر |
| Unrestricted File Upload (127) | `bounded_probe` | `upload-canary`: ملف نصي ثابت الاسم بعلامة فقط؛ أي امتداد قابل للتنفيذ ممنوع بنيويًا |

## المتبقي بعد جولة 2026-11-14 — 54 صفًا من المقام 118

هذه ليست قائمة «لم يُحاول»؛ كل صف له سبب مسجّل في
`row-decisions-2026-11-14.json` و`remaining-reasons.md`. التصنيف الحالي:

- **19 نفيًا صريحًا (`not_found`)**: الفحص نُفّذ ولم يجد الأثر المسمّى
  (مثل `xss_href-1.php`، وCORS بعد `cors-live-probe`). النفي ليس تأكيدًا.
- **11 غير حاسم/عند السقف**: لم يعد منها SQLi login/boolean/time/SQLite/
  XPath؛ تأكدت في هذه الجولة. المتبقي mostly SOAP/upload/host-header/HPP.
- **16 غير متاحة في اللاب الحالي**: مكوّن غائب (phpMyAdmin/SQLiteManager/
  Samba/FTP/SNMP/WebDAV/SMTP)، أو نقل غير موجود (TLS/Heartbleed/POODLE/
  BEAST/SSL2).
- **1 lab defect** (66): `../crossdomain.xml` مكتوب خارج DocumentRoot،
  و`/crossdomain.xml` = 404؛ مفصول عن تصنيف الثغرات ولم يُصلح.
- **0 state-changing ينتظر إذنًا**: 63 أُغلق بـrestored_equal؛ 62/102/103
  مسجّلون not_found، و94 غير حاسم. إعادة فتحهم تحتاج قرارًا جديدًا.
- **1 probe محدود** (59): الكوكي يخزّن markup لكن لا يوجد consumer.
- **1 critical** (109): `php_eval.php` RCE-capable ولا يُنفّذ.
- **2 غير مستقلين** (131، 132): صفحات secret ثابتة/sink وليست اختبارًا.
- **1 بوابة CAPTCHA** (17): ليست ثغرة مستقلة، ومستبعدة من detectors.
- **2 منفّذان بلا تأكيد** (40، 42): الفحص أثبت غياب ترويسة/CSP لا العيب
  المسمّى؛ لا يُحسبان.
- **0 لم يصل أصلًا** بعد seed `/ldapi.php`: الصف نفسه مستبعد من المقام، لكن
  المسار صار في route inventory.

الصف 52 (`xss_login`) له dossier يدوي في
`labs/bwapp/dossier-xss-login.md` لأن إثباته يحتاج SQLi UNION (critical)،
ولم يُنفّذ. الصف 63 نُفّذ وأُعيدت القيمة الأصلية (`restored_equal`).
الصفوف 62 (DOR) و102/103 (CSRF) سُجّلت `not_found`، والصف 94 (Host Header
reset) بقي غير حاسم؛ لا صف state-changing ينتظر إذنًا في هذه القائمة.

### الصفوف الثلاثة التي كان المراجع يراها «no input»

| الصف | التصحيح | سبب عدم رفعه إلى confirmed |
|---:|---|---|
| 100 | XXE: فحص يدوي لمكوّن XML جاهز، وليس «no input» | XXE الخارجي critical/dossier ولم يُنفّذ؛ لا يوجد دليل تسريب ملف. |
| 129 | Manual Intervention: بوابة CAPTCHA عُبرت يدويًا، وليس «no input» | الصف بوابة/تدفق وليس ثغرة مستقلة؛ العبور وحده لا يثبت عيبًا. |
| 133 | WSDL: صار **confirmed** عبر `wsdl-endpoint`، وليس «no input» | الفحص الآمن أكد definitions XML علنًا؛ لم يُستدع أي SOAP method. |
