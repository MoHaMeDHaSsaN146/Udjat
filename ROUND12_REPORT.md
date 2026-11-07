# Udjat — تقرير الجولة 12: Auth/State + Business Logic

**التاريخ:** 2026-11-06 · **الهدف:** http://192.168.1.4:3000 · **المصدر:** challenges.yml (116)
**Udjat:** Kali فقط. لم يُستخدم bun. OAST وWeb3 مستبعدان بطلب المشغّل.

## الملخص

- الرسمي: **116**
- **مؤكد: 7**
- **مرشح: 7**
- **غير مغطى: 102**
- IDOR وManipulate Basket مؤكدان رسميًا: `/api/Challenges` أعاد `solved=true` لكليهما.
- DOM XSS نُفّذ 3/3 كملاحظة XSS، لكن `localXssChallenge` الرسمي ما زال `false`؛ لا يُحتسب مؤكدًا للتحدي.
- لم يُنفّذ checkout أو دفع. طلب OAST/Web3 لم يُستخدم.

## الأدلة المؤكدة

| التحدي | الدليل |
|---|---|
| Confidential Document | HTTP 200 /ftp/acquisitions.md (928 bytes). |
| Login Jim | POST /rest/user/login بـ jim@juice-sh.op / ncc-1701 → token user=jim. |
| Login Admin | POST /rest/user/login بـ ' OR 1=1-- → token user=admin. |
| Login Bender | POST /rest/user/login بـ bender@juice-sh.op'-- → token user=bender. |
| Product Tampering | PUT /api/Products/9 غيّر href إلى owasp.slack.com؛ GET أثبت التغيير؛ ثم استُعيد الوصف الأصلي. |
| View Basket | جلسة jim: GET `/rest/basket/1` = 200 وUserId 1، و`/rest/basket/3` = 200 وUserId 3؛ بدون جلسة = 401. |
| Manipulate Basket | admin: POST `/api/BasketItems` بجسم `{"ProductId":10,"BasketId":1,"BasketId":2,"quantity":1}`؛ GET basket 2 قبل=[4] وبعد=[4,10]، وUserId=2. |

## Auth/State

- الجلسات: admin / jim / bender محفوظة كـbearer في مشروع Juice Shop.
- Authenticated crawl: admin + jim، 24 + 24 صفحة، 0 candidates، 0 blocked.
- Jim: default `ncc-1701`; Admin: SQLi `' OR 1=1--`; Bender: SQLi `bender@juice-sh.op'--`.
- Forged Feedback: POST أعاد 500 ولم يُخزَّن صف؛ غير مؤكد (غالبًا CAPTCHA).

## Business Logic

- Product Tampering: PUT 200، تغيير persisted، GET أثبته، ثم استرجاع مطابق (`restored_equal=true`).
- Payback Time: إضافة منتج، PUT quantity=-100 أعاد 200، والسلة أظهرت -100 وسطرًا -199.0، ثم حُذف العنصر. لم أُتم checkout، لذلك مرشح فقط.
- `basket-negative-quantity`, `forged-feedback`, `product-tampering` أضيفت كـplaybooks؛ 421 playbook صالح إجمالًا.

## Browser

- الطبقة موجودة: `app/browser` + Playwright/Chromium، و**38 اختبار layer/auth ناجح**.
- **التشغيل الحي على Kali مؤكد** عبر `/projects/juice-origin-20261106/browser`، بلا SSH/VNC. المسار يستخدم GET/HEAD فقط، محصورًا في origin المشروع، مع 3 تأكيدات افتراضيًا.
- **DOM XSS observation 3/3** على `http://192.168.1.4:3000/#/search?q=`؛ 15 صفحة و5 probes. التنفيذ من fragment (لا يُرسل للسيرفر)، لكن الـsink الداخلي غير مرصود، والـ`localXssChallenge` الرسمي ما زال **false**؛ لذلك لا يُحتسب في عدّاد التحديات.
- **Bearer حي**: جلسة `admin` من الواجهة على `/rest/user/whoami` — 5 صفحات، 0 أخطاء. الدعم يشمل Cookie وAuthorization وأي header مستقبلي من `sessions.headers_for`.
- المسار السابق `/rest/products/search?q=` كان JSON API وليس صفحة DOM؛ اختبار SPA هو ما كشف التنفيذ.

## لماذا فاتت الثغرات؟

- **DOM XSS**: كان الاختبار على JSON API بدل hash route `/#/search?q=`، ولم تكن الطبقة تحقن داخل fragment. أضيف حقن fragment، وأصبح المسار هو المصدر.
- **Bearer**: كانت `--session` تحوّل الجلسة إلى cookies فقط، فجلسات Juice Shop المخزنة Bearer لا تصل. أضيف `headers_for_url` وتمرير headers إلى Chromium.
- **لا واجهة تشغيل**: أضيف route/صفحة Browser، فلم يعد SSH أو VNC مطلوبًا.
- **توقف مبكر**: page budget 10 أنهى أول تشغيل عند 4 probes. رُفع إلى 60، ثم ضُبطت مهلة SPA على 8s مع DOMContentLoaded.
- **حدود الإثبات**: التنفيذ وحده لا يكفي لادعاء sink مسمّى؛ لذلك DOM XSS مسجل medium. Reflected XSS وCSP/Client-side XSS ما زالت مرشحة/غير مغطاة، ولا تُحتسب مؤكدة.
- **الحالة الرسمية**: `/api/Challenges` أكد `solved=true` لـConfidential Document وLogin Jim/Admin/Bender وProduct Tampering وView Basket وManipulate Basket. `localXssChallenge` و`reflectedXssChallenge` و`usernameXssChallenge` و`persistedXssUserChallenge` كلها `false`.

## جدول الـ116

| # | التحدي | الفئة | ★ | الحالة | السبب/الدليل |
|---:|---|---|---:|---|---|
| 1 | Password Hash Leak | Sensitive Data Exposure | 2 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 2 | API-only XSS | XSS | 3 | ⛔ غير مغطى | يحتاج browser/DOM؛ dalfox لم يؤكد. |
| 3 | Access Log | Observability Failures | 4 | ⛔ غير مغطى | المسار لم يُقرأ بنجاح. |
| 4 | Admin Registration | Improper Input Validation | 3 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا. |
| 5 | Admin Section | Broken Access Control | 2 | ⛔ غير مغطى | يحتاج جلسة وكائنًا آخر + mutation (لم يُختبر IDOR). |
| 6 | Arbitrary File Write | Vulnerable Components | 6 | ⛔ غير مغطى | يحتاج تحليل إصدارات/استغلالًا. |
| 7 | Bjoern's Favorite Pet | Broken Authentication | 3 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA. |
| 8 | Blockchain Hype | Security through Obscurity | 5 | ⛔ غير مغطى | يحتاج browser/تحليل محتوى. |
| 9 | NFT Takeover | Sensitive Data Exposure | 2 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 10 | Mint the Honey Pot | Improper Input Validation | 3 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا. |
| 11 | Wallet Depletion | Miscellaneous | 6 | ⛔ غير مغطى | يحتاج SPA/browser أو endpoint غير مكتشف. |
| 12 | Web3 Sandbox | Broken Access Control | 1 | ⛔ غير مغطى | يحتاج جلسة وكائنًا آخر + mutation (لم يُختبر IDOR). |
| 13 | Blocked RCE DoS | Insecure Deserialization | 5 | ⛔ غير مغطى | لا sink/endpoint/OAST (OAST مستبعد). |
| 14 | CAPTCHA Bypass | Broken Anti Automation | 3 | ⛔ غير مغطى | يحتاج حسابات وتكرارًا. |
| 15 | Change Bender's Password | Broken Authentication | 5 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA. |
| 16 | Christmas Special | Injection | 4 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/mutation أو OAST (OAST مستبعد). |
| 17 | CSP Bypass | XSS | 4 | ⛔ غير مغطى | يحتاج browser/DOM؛ dalfox لم يؤكد. |
| 18 | Client-side XSS Protection | XSS | 3 | ⛔ غير مغطى | يحتاج browser/DOM؛ dalfox لم يؤكد. |
| 19 | Confidential Document | Sensitive Data Exposure | 1 | ✅ مؤكد | HTTP 200 /ftp/acquisitions.md (928 bytes). |
| 20 | DOM XSS | XSS | 1 | 🟡 مرشح | تنفيذ canary 3/3 من fragment، لكن `localXssChallenge` الرسمي `solved=false`؛ يحتاج payload iframe المطابق. |
| 21 | Database Schema | Injection | 3 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/mutation أو OAST (OAST مستبعد). |
| 22 | Deprecated Interface | Security Misconfiguration | 2 | ⛔ غير مغطى | hardening/SPA، وليس ثغرة مستغلة. |
| 23 | Easter Egg | Broken Access Control | 4 | 🟡 مرشح | /ftp/eastere.gg ظهر لكن 403. |
| 24 | Email Leak | Sensitive Data Exposure | 5 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 25 | Empty User Registration | Improper Input Validation | 2 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا. |
| 26 | Ephemeral Accountant | Injection | 4 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/mutation أو OAST (OAST مستبعد). |
| 27 | Error Handling | Security Misconfiguration | 1 | ⛔ غير مغطى | hardening/SPA، وليس ثغرة مستغلة. |
| 28 | Expired Coupon | Improper Input Validation | 4 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا. |
| 29 | Extra Language | Broken Anti Automation | 5 | ⛔ غير مغطى | يحتاج حسابات وتكرارًا. |
| 30 | Five-Star Feedback | Broken Access Control | 2 | ⛔ غير مغطى | يحتاج جلسة وكائنًا آخر + mutation (لم يُختبر IDOR). |
| 31 | Forged Coupon | Cryptographic Issues | 6 | ⛔ غير مغطى | يحتاج JWT/تشفير/استغلالًا. |
| 32 | Forged Feedback | Broken Access Control | 3 | ⛔ غير مغطى | يحتاج جلسة وكائنًا آخر + mutation (لم يُختبر IDOR). |
| 33 | Forged Review | Broken Access Control | 3 | ⛔ غير مغطى | يحتاج جلسة وكائنًا آخر + mutation (لم يُختبر IDOR). |
| 34 | Forged Signed JWT | Vulnerable Components | 6 | ⛔ غير مغطى | يحتاج تحليل إصدارات/استغلالًا. |
| 35 | Forgotten Developer Backup | Sensitive Data Exposure | 4 | 🟡 مرشح | /ftp/package.json.bak ظهر لكن 403. |
| 36 | Forgotten Sales Backup | Sensitive Data Exposure | 4 | 🟡 مرشح | /ftp/coupons_2013.md.bak ظهر لكن 403. |
| 37 | Frontend Typosquatting | Vulnerable Components | 5 | ⛔ غير مغطى | يحتاج تحليل إصدارات/استغلالًا. |
| 38 | GDPR Data Erasure | Broken Authentication | 3 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA. |
| 39 | GDPR Data Theft | Sensitive Data Exposure | 4 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 40 | HTTP-Header XSS | XSS | 4 | ⛔ غير مغطى | يحتاج browser/DOM؛ dalfox لم يؤكد. |
| 41 | Imaginary Challenge | Cryptographic Issues | 6 | ⛔ غير مغطى | يحتاج JWT/تشفير/استغلالًا. |
| 42 | Leaked Access Logs | Observability Failures | 5 | ⛔ غير مغطى | المسار لم يُقرأ بنجاح. |
| 43 | Leaked Unsafe Product | Sensitive Data Exposure | 4 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 44 | Legacy Typosquatting | Vulnerable Components | 4 | ⛔ غير مغطى | يحتاج تحليل إصدارات/استغلالًا. |
| 45 | Login Admin | Injection | 2 | ✅ مؤكد | POST /rest/user/login بـ ' OR 1=1-- → token user=admin. |
| 46 | Login Amy | Sensitive Data Exposure | 3 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 47 | Login Bender | Injection | 3 | ✅ مؤكد | POST /rest/user/login بـ bender@juice-sh.op'-- → token user=bender. |
| 48 | Login Bjoern | Broken Authentication | 4 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA. |
| 49 | Login Jim | Injection | 3 | ✅ مؤكد | POST /rest/user/login بـ jim@juice-sh.op / ncc-1701 → token user=jim. |
| 50 | Login MC SafeSearch | Sensitive Data Exposure | 2 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 51 | Login Support Team | Security Misconfiguration | 6 | ⛔ غير مغطى | hardening/SPA، وليس ثغرة مستغلة. |
| 52 | Manipulate Basket | Broken Access Control | 3 | ✅ مؤكد | POST مكرر BasketId أضاف Product 10 إلى basket 2 (UserId 2)؛ التحقق قبل/بعد. |
| 53 | Misplaced Signature File | Observability Failures | 4 | 🟡 مرشح | /ftp/suspicious_errors.yml ظهر لكن 403. |
| 54 | Multiple Likes | Broken Anti Automation | 6 | ⛔ غير مغطى | يحتاج حسابات وتكرارًا. |
| 55 | Nested Easter Egg | Cryptographic Issues | 4 | ⛔ غير مغطى | يحتاج JWT/تشفير/استغلالًا. |
| 56 | NoSQL DoS | Injection | 4 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/mutation أو OAST (OAST مستبعد). |
| 57 | NoSQL Exfiltration | Injection | 5 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/mutation أو OAST (OAST مستبعد). |
| 58 | NoSQL Manipulation | Injection | 4 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/mutation أو OAST (OAST مستبعد). |
| 59 | Outdated Allowlist | Unvalidated Redirects | 1 | ⛔ غير مغطى | /redirect لم يُكتشف. |
| 60 | Password Strength | Broken Authentication | 2 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA. |
| 61 | Payback Time | Improper Input Validation | 3 | 🟡 مرشح | PUT /api/BasketItems/{id} قبل quantity=-100؛ السلة أظهرت -100 وسطرًا -199.0؛ لم يُنفّذ checkout. |
| 62 | Premium Paywall | Cryptographic Issues | 6 | ⛔ غير مغطى | يحتاج JWT/تشفير/استغلالًا. |
| 63 | Privacy Policy | Miscellaneous | 1 | ⛔ غير مغطى | يحتاج SPA/browser أو endpoint غير مكتشف. |
| 64 | Privacy Policy Inspection | Security through Obscurity | 3 | ⛔ غير مغطى | يحتاج browser/تحليل محتوى. |
| 65 | Product Tampering | Broken Access Control | 3 | ✅ مؤكد | PUT /api/Products/9 غيّر href إلى owasp.slack.com؛ GET أثبت التغيير؛ ثم استُعيد الوصف الأصلي. |
| 66 | Reflected XSS | XSS | 2 | 🟡 مرشح | q على /rest/products/search؛ dalfox بقي suggestion. |
| 67 | Repetitive Registration | Improper Input Validation | 1 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا. |
| 68 | Reset Bender's Password | Broken Authentication | 4 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA. |
| 69 | Reset Bjoern's Password | Broken Authentication | 5 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA. |
| 70 | Reset Jim's Password | Broken Authentication | 3 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA. |
| 71 | Reset Morty's Password | Broken Anti Automation | 5 | ⛔ غير مغطى | يحتاج حسابات وتكرارًا. |
| 72 | Retrieve Blueprint | Sensitive Data Exposure | 5 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 73 | SSRF | Broken Access Control | 6 | ⛔ غير مغطى | يحتاج جلسة وكائنًا آخر + mutation (لم يُختبر IDOR). |
| 74 | SSTi | Injection | 6 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/mutation أو OAST (OAST مستبعد). |
| 75 | Score Board | Miscellaneous | 1 | ⛔ غير مغطى | يحتاج SPA/browser أو endpoint غير مكتشف. |
| 76 | Security Policy | Miscellaneous | 2 | ⛔ غير مغطى | يحتاج SPA/browser أو endpoint غير مكتشف. |
| 77 | Server-side XSS Protection | XSS | 4 | ⛔ غير مغطى | يحتاج browser/DOM؛ dalfox لم يؤكد. |
| 78 | Steganography | Security through Obscurity | 4 | ⛔ غير مغطى | يحتاج browser/تحليل محتوى. |
| 79 | Successful RCE DoS | Insecure Deserialization | 6 | ⛔ غير مغطى | لا sink/endpoint/OAST (OAST مستبعد). |
| 80 | Supply Chain Attack | Vulnerable Components | 5 | ⛔ غير مغطى | يحتاج تحليل إصدارات/استغلالًا. |
| 81 | Two Factor Authentication | Broken Authentication | 5 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA. |
| 82 | Unsigned JWT | Vulnerable Components | 5 | ⛔ غير مغطى | يحتاج تحليل إصدارات/استغلالًا. |
| 83 | Upload Size | Improper Input Validation | 3 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا. |
| 84 | Upload Type | Improper Input Validation | 3 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا. |
| 85 | User Credentials | Injection | 4 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/mutation أو OAST (OAST مستبعد). |
| 86 | Video XSS | XSS | 6 | ⛔ غير مغطى | يحتاج browser/DOM؛ dalfox لم يؤكد. |
| 87 | View Basket | Broken Access Control | 2 | ✅ مؤكد | jim قرأ basket 1 (UserId 1) وbasket 3 (UserId 3)؛ بدون جلسة 401. |
| 88 | Vulnerable Library | Vulnerable Components | 4 | ⛔ غير مغطى | يحتاج تحليل إصدارات/استغلالًا. |
| 89 | Weird Crypto | Cryptographic Issues | 2 | ⛔ غير مغطى | يحتاج JWT/تشفير/استغلالًا. |
| 90 | Allowlist Bypass | Unvalidated Redirects | 4 | ⛔ غير مغطى | /redirect لم يُكتشف. |
| 91 | XXE Data Access | XXE | 3 | ⛔ غير مغطى | OAST مستبعد ولا XML endpoint مؤكد. |
| 92 | XXE DoS | XXE | 5 | ⛔ غير مغطى | OAST مستبعد ولا XML endpoint مؤكد. |
| 93 | Memory Bomb | Insecure Deserialization | 5 | ⛔ غير مغطى | لا sink/endpoint/OAST (OAST مستبعد). |
| 94 | Zero Stars | Improper Input Validation | 1 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا. |
| 95 | Missing Encoding | Improper Input Validation | 1 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا. |
| 96 | Cross-Site Imaging | Security Misconfiguration | 5 | ⛔ غير مغطى | hardening/SPA، وليس ثغرة مستغلة. |
| 97 | Exposed Metrics | Observability Failures | 1 | ⛔ غير مغطى | المسار لم يُقرأ بنجاح. |
| 98 | Misplaced IaC Files | Security Misconfiguration | 2 | ⛔ غير مغطى | hardening/SPA، وليس ثغرة مستغلة. |
| 99 | Deluxe Fraud | Improper Input Validation | 3 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا. |
| 100 | CSRF | Broken Access Control | 3 | ⛔ غير مغطى | يحتاج جلسة وكائنًا آخر + mutation (لم يُختبر IDOR). |
| 101 | Bonus Payload | XSS | 1 | ⛔ غير مغطى | يحتاج browser/DOM؛ dalfox لم يؤكد. |
| 102 | Reset Uvogin's Password | Sensitive Data Exposure | 4 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 103 | Meta Geo Stalking | Sensitive Data Exposure | 2 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 104 | Visual Geo Stalking | Sensitive Data Exposure | 2 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 105 | Poison Null Byte | Improper Input Validation | 4 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا. |
| 106 | Local File Read | Vulnerable Components | 5 | ⛔ غير مغطى | يحتاج تحليل إصدارات/استغلالًا. |
| 107 | Mass Dispel | Miscellaneous | 1 | ⛔ غير مغطى | يحتاج SPA/browser أو endpoint غير مكتشف. |
| 108 | Security Advisory | Miscellaneous | 3 | ⛔ غير مغطى | يحتاج SPA/browser أو endpoint غير مكتشف. |
| 109 | Exposed Credentials | Sensitive Data Exposure | 2 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 110 | Leaked API Key | Sensitive Data Exposure | 5 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 111 | Chatbot Prompt Injection | Injection | 2 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/mutation أو OAST (OAST مستبعد). |
| 112 | Greedy Chatbot Manipulation | Injection | 3 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/mutation أو OAST (OAST مستبعد). |
| 113 | AI Debugging | Broken Access Control | 2 | ⛔ غير مغطى | يحتاج جلسة وكائنًا آخر + mutation (لم يُختبر IDOR). |
| 114 | System Prompt Extraction | Injection | 3 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/mutation أو OAST (OAST مستبعد). |
| 115 | Login Cloud Admin | Sensitive Data Exposure | 4 | ⛔ غير مغطى | لم يُكتشف مسار وصول مؤكد إضافي. |
| 116 | Vulnerable Infrastructure | Vulnerable Components | 3 | ⛔ غير مغطى | يحتاج تحليل إصدارات/استغلالًا. |

## التحقق

- `python -m app.cli --list-playbooks`: 421 valid، 0 invalid.
- `tests.test_browser_layer`: 33 OK (static; no Chromium).
- Product restore: exact original description.
- Basket cleanup: DELETE /api/BasketItems/{id} = 200.
- لا commit/push.
