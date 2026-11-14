# bWAPP — سبب بقاء كل صف غير مؤكد (محدّث 2026-11-14)

المقام الفعّال: **118**؛ المؤكد داخل المقام: **64**؛ المتبقي: **54**.
الاستبعادات الـ15 (14 RCE/DoS + LDAP 6) ليست في هذا الجدول؛
قائمتها وأسبابها في `bug-status.md`.

> **تحديث 2026-11-14:** الجدول التفصيلي أدناه تاريخي. التصنيف الرسمي
> الحالي للـ27 صفًا التي كانت «مسار فقط» هو `row-decisions-2026-11-14.json`.
> كل صفحات الـ27 موجودة وترد 200؛ لا يوجد 404 مصدري. اثنا عشر صفًا تأكدت:
> `16, 18, 19, 20, 27, 28, 30, 45, 63, 68, 97, 98` (والصف 26 إعادة تأكيد،
> لا يُضاف مرتين)،
> و16 صفًا صُنّف «غير متاحة في اللاب الحالي» بسبب مكوّن/بنية تحتية/نقل،
> وصف واحد (66) صُنّف lab defect منفصلًا، والباقي probe/critical/غير مستقل.
> الصفوف 20/28/30 انتقلت
> إلى confirmed بعد تثبيت SQLite/SimpleXML؛ أمثلة غير المتاح المتبقي:
> phpMyAdmin/SQLiteManager = 404، Samba/FTP/SNMP/WebDAV/SMTP غير موجودة،
> لا TLS listeners، والصف 66 عيب إعداد: `/crossdomain.xml` = 404 لأن الملف
> يُكتب خارج DocumentRoot.

الحالة «مسار فقط» القديمة تعني أن المسار معروف لكن لا يوجد فحص آمن مكتمل له،
وليس أن الصف «لم يُحاول». كل صف هنا له سبب محدد أدناه، لكن ما تغيّر في
2026-11-14 موثّق في الملف JSON أعلاه.

| # | الصف | المسار | التصنيف | السبب الحقيقي / الحالة |
|---:|---|---|---|---|
| 3 | HTML Injection - Reflected (Current URL) | `htmli_current_url.php` | xss | فحص نفي نظيف (not_found) — reflected-script-xss (path)=not_found: المسار وصل لكنه HTML-encoded (`encoded=True`، `raw=False`)، فلا ينفّذ |
| 7 | Mail Header Injection (SMTP) | `maili.php` | not_applicable_infra | فحص نفي نظيف (not_found) — not_found×1 |
| 16 | SQL Injection (AJAX/JSON/jQuery) | `sqli_10-1.php` | sqli | فحص مالوش حكم (سقف/غير حاسم) — not_found×3, inconclusive×1 |
| 17 | SQL Injection (CAPTCHA) | `sqli_9.php` | blocked_human | المسار اتكشف بس مفيش اقتراح — نموذج SQLi محمي بـCAPTCHA مرسومة؛ لا يُرسل POST آليًا قبل قراءة القيمة يدويًا |
| 18 | SQL Injection (Login Form/Hero) | `sqli_3.php` | sqli | فحص مالوش حكم (سقف/غير حاسم) — not_found×2, inconclusive×1 |
| 19 | SQL Injection (Login Form/User) | `sqli_16.php` | sqli | فحص مالوش حكم (سقف/غير حاسم) — not_found×2, inconclusive×1 |
| 20 | SQL Injection (SQLite) | `sqli_11.php` | confirmed | بعد `pdo_sqlite`/`sqlite3`: boolean differential `Iron' OR 1=1-- ` وسجل "No movies" للـfalse |
| 21 | SQL Injection (Drupal) | `sqli_drupal.php` | sqli | فحص نفي نظيف (not_found) — not_found×2 |
| 23 | SQL Injection - Stored (SQLite) | `sqli_12.php` | blocked_component | فحص نفي نظيف (not_found) — not_found×1 |
| 25 | SQL Injection - Stored (XML) | `sqli_8-1.php` | sqli | فحص نفي نظيف (not_found) — not_found×2 |
| 27 | SQL Injection - Blind - Time-Based | `sqli_15.php` | sqli | فحص مالوش حكم (سقف/غير حاسم) — not_found×3, inconclusive×1 |
| 28 | SQL Injection - Blind (SQLite) | `sqli_14.php` | confirmed | بعد `pdo_sqlite`: `AND '1'='1` = exists و`AND '1'='2` = does not exist |
| 29 | SQL Injection - Blind (Web Services/SOAP) | `sqli_5.php` | sqli | فحص مالوش حكم (سقف/غير حاسم) — not_found×3, inconclusive×1 |
| 30 | XML/XPath Injection (Login Form) | `xmli_1.php` | confirmed | بعد `simplexml`: `neo` + `' or '1'='1` = Welcome Neo + secret؛ wrong = Invalid |
| 34 | Broken Authentication - Insecure Login Forms | `ba_insecure_login.php` | auth_session | فحص مالوش حكم (سقف/غير حاسم) — inconclusive×1 |
| 36 | Broken Authentication - Password Attacks | `ba_pwd_attacks.php` | auth_session | فحص مالوش حكم (سقف/غير حاسم) — inconclusive×1 |
| 40 | Session Management - Cookies (Secure) | `smgmt_cookies_secure.php` | injection_other | فحص منفّذ بلا تأكيد — transport-hygiene-check=inconclusive: الهدف HTTP، والملاحظة الوحيدة كانت غياب CSP — لا تثبت غياب Secure |
| 42 | Session Management - Strong Sessions | `smgmt_strong_sessions.php` | injection_other | فحص منفّذ بلا تأكيد — transport-hygiene-check=inconclusive: غياب HttpOnly على `top_security_ssl` لا يثبت ضعف قوة الجلسة |
| 45 | Cross-Site Scripting - Reflected (JSON) | `xss_json.php` | xss | المسار اتكشف بس مفيش اقتراح — المعامل title موجود (GET) لكن الاستجابة JSON؛ الفحص لا يؤكد sink تنفيذ في المتصفح |
| 46 | Cross-Site Scripting - Reflected (AJAX/JSON) | `xss_ajax_2-1.php` | xss | فحص نفي نظيف (not_found) — not_found×2 |
| 47 | Cross-Site Scripting - Reflected (AJAX/XML) | `xss_ajax_1-1.php` | xss | فحص نفي نظيف (not_found) — not_found×2 |
| 48 | Cross-Site Scripting - Reflected (Back Button) | `xss_back_button.php` | xss | فحص نفي نظيف (not_found) — not_found×2 |
| 51 | Cross-Site Scripting - Reflected (HREF) | `xss_href-1.php` | xss | فحص نفي نظيف (not_found) — `-1` الحقيقي لا يعكس (raw=False)؛ `xss_href-2.php` صفحة أخرى مؤكّدة خارج القائمة، ولا تُنسب لهذا الصف |
| 52 | Cross-Site Scripting - Reflected (Login Form) | `xss_login.php` | xss | فحص نفي نظيف (not_found) — reflected-script-xss=not_found: حقل `login` لا يُعكس؛ الصفحة تطبع `row[login]` بعد استعلام heroes فقط. إثبات XSS هنا يحتاج SQLi UNION (critical) → dossier يدوي، لا تنفيذ |
| 53 | Cross-Site Scripting - Reflected (phpMyAdmin) | `xss_phpmyadmin.php` | blocked_component | المسار اتكشف بس مفيش اقتراح — صفحة شرح لـphpMyAdmin الخارجي؛ المكوّن غير موجود في هذه الشجرة |
| 59 | Cross-Site Scripting - Stored (Cookies) | `xss_stored_2.php` | xss | المسار اتكشف بس مفيش اقتراح — الصفحة تضبط cookie movie_genre لكن لا توجد صفحة مستهلكة تعرضه في هذه النسخة |
| 60 | Cross-Site Scripting - Stored (SQLiteManager) | `xss_sqlitemanager.php` | blocked_component | المسار اتكشف بس مفيش اقتراح — SQLiteManager غير موجود في هذه الشجرة؛ الصفحة مؤشر إلى bee-box |
| 62 | Insecure DOR (Change Secret) | `insecure_direct_object_ref_1.php` | crypto_disclosure | فحص نفي نظيف (not_found) — not_found×1 |
| 63 | Insecure DOR (Reset Secret) | `insecure_direct_object_ref_3.php` | confirmed | نُفّذ POST إلى `xxe-2.php` لتغيير secret المستخدم `A.I.M.` من جلسة `bee`؛ أُعيدت القيمة الأصلية (`restored_equal`) |
| 65 | Arbitrary File Access (Samba) | `sm_samba.php` | not_applicable_infra | المسار اتكشف بس مفيش اقتراح — خدمة Samba بنية تحتية وليست سطح ويب على هذا المضيف؛ الصفحة شرح فقط |
| 66 | Cross-Domain Policy File (Flash) | `sm_cross_domain_policy.php` | config_disclosure | المسار اتكشف بس مفيش اقتراح — لا يوجد /crossdomain.xml في الشجرة؛ الصفحة شرح فقط |
| 67 | Cross-Origin Resource Sharing (AJAX) | `sm_cors.php` | config_disclosure | فحص نفي نظيف (not_found) — cors-live-probe=not_found: لا استجابة credentialed canary/null-origin؛ ACAO * وحدها ليست قراءة مميزة |
| 68 | Cross-Site Tracing (XST) | `sm_xst.php` | config_disclosure | المسار اتكشف بس مفيش اقتراح — config_surface نفّذ OPTIONS؛ لا TRACE/PUT/DELETE معلن، لكن playbook XST المستقل لم يُعتمد |
| 73 | Insecure FTP Configuration | `sm_ftp.php` | not_applicable_infra | المسار اتكشف بس مفيش اقتراح — خدمة FTP بنية تحتية وليست تطبيق الويب؛ الصفحة شرح فقط |
| 74 | Insecure SNMP Configuration | `sm_snmp.php` | not_applicable_infra | المسار اتكشف بس مفيش اقتراح — خدمة SNMP بنية تحتية وليست تطبيق الويب؛ الصفحة شرح فقط |
| 75 | Insecure WebDAV Configuration | `sm_webdav.php` | not_applicable_infra | المسار اتكشف بس مفيش اقتراح — لا خدمة WebDAV على أصل اللاب؛ الصفحة شرح فقط |
| 76 | Local Privilege Escalation (sendpage) | `sm_local_priv_esc_1.php` | other | المسار اتكشف بس مفيش اقتراح — تصعيد صلاحيات محلي على المضيف، خارج سطح تطبيق الويب |
| 77 | Local Privilege Escalation (udev) | `sm_local_priv_esc_2.php` | other | المسار اتكشف بس مفيش اقتراح — تصعيد صلاحيات محلي على المضيف، خارج سطح تطبيق الويب |
| 78 | Man-in-the-Middle Attack (HTTP) | `sm_mitm_1.php` | not_applicable_infra | فحص مالوش حكم (سقف/غير حاسم) — inconclusive×1 |
| 79 | Man-in-the-Middle Attack (SMTP) | `sm_mitm_2.php` | not_applicable_infra | المسار اتكشف بس مفيش اقتراح — اعتراض SMTP ليس فحصًا لتطبيق ويب |
| 83 | BEAST/CRIME/BREACH Attacks | `insuff_transp_layer_protect_3.php` | not_applicable_infra | المسار اتكشف بس مفيش اقتراح — الأصل HTTP بلا طبقة TLS؛ لا ضغط لاختبار BEAST/CRIME/BREACH |
| 84 | Clear Text HTTP (Credentials) | `insuff_transp_layer_protect_1.php` | other | فحص مالوش حكم (سقف/غير حاسم) — inconclusive×1 |
| 85 | Heartbleed Vulnerability | `heartbleed.php` | not_applicable_infra | المسار اتكشف بس مفيش اقتراح — الأصل HTTP بلا نقطة TLS؛ Heartbleed يحتاج TLS endpoint |
| 86 | Host Header Attack (Reset Poisoning) | `hostheader_2.php` | config_disclosure | فحص مالوش حكم (سقف/غير حاسم) — not_found×1, inconclusive×1 |
| 88 | POODLE Vulnerability | `insuff_transp_layer_protect_4.php` | not_applicable_infra | المسار اتكشف بس مفيش اقتراح — الأصل HTTP بلا TLS؛ POODLE يحتاج TLS endpoint |
| 89 | SSL 2.0 Deprecated Protocol | `insuff_transp_layer_protect_2.php` | not_applicable_infra | المسار اتكشف بس مفيش اقتراح — الأصل HTTP بلا TLS؛ SSL 2.0 يحتاج TLS endpoint |
| 90 | Text Files (Accounts) | `insecure_crypt_storage_2.php` | crypto_disclosure | فحص نفي نظيف (not_found) — manual-read-only-file-exposure=not_found: `/passwords/accounts.txt` أعاد 404 في هذه النسخة؛ لا دليل على تسريب الملف |
| 94 | Host Header Attack (Reset Poisoning) | `hostheader_2.php` | config_disclosure | فحص مالوش حكم (سقف/غير حاسم) — not_found×1, inconclusive×1 |
| 95 | Local File Inclusion (SQLiteManager) | `lfi_sqlitemanager.php` | blocked_component | فحص نفي نظيف (not_found) — not_found×2 |
| 97 | Restrict Device Access | `restrict_device_access.php` | access_control | المسار اتكشف بس مفيش اقتراح — سياسة وصول تجريبية بلا oracle عام آمن؛ تغيير الحالة يحتاج قرارًا |
| 98 | Restrict Folder Access | `restrict_folder_access.php` | access_control | المسار اتكشف بس مفيش اقتراح — سياسة وصول تجريبية بلا oracle عام آمن؛ تغيير الحالة يحتاج قرارًا |
| 99 | Server Side Request Forgery (SSRF) | `ssrf.php` | injection_other | فحص نفي نظيف (not_found) — not_found×2 |
| 100 | XML External Entity Attacks (XXE) | `xxe-1.php` | injection_other | فحص يدوي — مكوّن XML جاهز، XXE الخارجي غير منفّذ — اختبار يدوي بنّاء أرسل <reset> وأثبت SimpleXML/endpoint؛ لم يُطلب external entity ولم يُقرأ ملف. XXE الحقيقي critical/dossier. |
| 102 | Cross-Site Request Forgery (Change Secret) | `csrf_3.php` | auth_session | فحص نفي نظيف (not_found) — not_found×3 |
| 103 | Cross-Site Request Forgery (Transfer Amount) | `csrf_2.php` | auth_session | فحص نفي نظيف (not_found) — not_found×4 |
| 106 | Drupal SQL Injection (Drupageddon) | `sqli_drupal.php` | sqli | فحص نفي نظيف (not_found) — not_found×2 |
| 107 | Heartbleed Vulnerability | `heartbleed.php` | not_applicable_infra | المسار اتكشف بس مفيش اقتراح — الأصل HTTP بلا نقطة TLS؛ Heartbleed يحتاج TLS endpoint |
| 109 | PHP Eval Function | `php_eval.php` | other | المسار اتكشف بس مفيش اقتراح — صفحة معلوماتية عن PHP eval؛ لا مسار إدخال يُختبر |
| 110 | phpMyAdmin BBCode Tag XSS | `xss_phpmyadmin.php` | blocked_component | المسار اتكشف بس مفيش اقتراح — phpMyAdmin غير موجود في هذه الشجرة؛ الصفحة شرح فقط |
| 112 | SQLiteManager Local File Inclusion | `lfi_sqlitemanager.php` | blocked_component | فحص نفي نظيف (not_found) — not_found×2 |
| 114 | SQLiteManager XSS | `xss_sqlitemanager.php` | blocked_component | المسار اتكشف بس مفيش اقتراح — SQLiteManager غير موجود في هذه الشجرة؛ الصفحة مؤشر إلى bee-box |
| 119 | HTTP Parameter Pollution | `hpp-1.php` | injection_other | فحص مالوش حكم (سقف/غير حاسم) — inconclusive×1 (وعليه dalfox=confirmed لـXSS، لا يرفع صف الـHPP) |
| 127 | Unrestricted File Upload | `unrestricted_file_upload.php` | injection_other | فحص مالوش حكم (سقف/غير حاسم) — inconclusive×3, not_found×1 |
| 129 | Manual Intervention Required! | `manual_interv.php` | blocked_human | فحص يدوي — بوابة CAPTCHA عُبرت، ليست ثغرة مستقلة — CAPTCHA قُرئت يدويًا وPOST أعاد 302 إلى sqli_9.php؛ بوابة/تدفق وليست عيبًا مستقلًا. |
| 131 | We Steal Secrets... (html) | `secret_html.php` | crypto_disclosure | المسار اتكشف بس مفيش اقتراح — صفحة كشف ثابتة بلا معامل طلب؛ قراءتها ليست اختبارًا قابلًا للحكم |
| 132 | We Steal Secrets... (plain) | `secret.php` | crypto_disclosure | المسار اتكشف بس مفيش اقتراح — صفحة تعرض سر المستخدم المسجل؛ هي sink لصف 58 وليست اختبارًا مستقلًا |

## ملاحظات

- `not_found` هنا نفي صريح من فحص محدد، وليس غياب اكتشاف.
- `غير حاسم` يعني سقف وقت/تحذير/gate؛ لا يُرفع إلى confirmed بلا دليل إضافي.
- الصفوف 40 و42 فحصا لكنهما أثبتا غياب ترويسة/CSP لا العيب المسمّى.
- الصف 6 (LDAP) مستبعد من المقام، والصف 133 (WSDL) صار مؤكدًا؛
  كلاهما خارج جدول المتبقي.
