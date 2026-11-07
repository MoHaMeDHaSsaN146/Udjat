# Udjat — تقرير الجولة 11 مقابل تحديات OWASP Juice Shop 20.3.0

**التاريخ:** 2026-11-06
**الهدف:** http://192.168.1.4:3000
**المصدر الرسمي:** juice-shop/data/static/challenges.yml — 116 تحديًا
**Udjat:** http://192.168.1.5:8000 — Kali فقط. لم يُستخدم bun؛ Juice Shop على Node 22.

## الملخص

- التحديات الرسمية: 116
- مؤكد بدليل فعلي: 1 (Confidential Document عبر HTTP 200).
- مرشح/دليل مسار فقط: 6.
- غير مغطى: 109.
- لا SQLi / لا XSS / لا IDOR / لا auth-bypass مؤكدين. dalfox على q بقي suggested.
- تم purge 1619 اقتراحًا قديمًا. المشروع النظيف scan 4: 57 endpoint، 274 finding، 13 suggestion.

## الإصلاحات البنيوية

1. origins.target_url/seed_urls: الـorigin الكامل (scheme+host+port) مركزيًا.
2. form_probe/post_probe/crawler تستخدم الدالة المركزية.
3. wayback_urls: فلترة exact-origin؛ أزالت تاريخ port 80 وتلوث IIS.
4. param_discovery: يتخطى advertised/legacy/static.
5. XSS: _input_candidates يضيف q لمسارات search؛ js_analysis يقرأ bundles حتى 2MB ويفك template literals.
6. force-list: drafts ممنوعة، وfile-upload-probe على مسار رفع حقيقي فقط.
7. purge API: POST /api/projects/{name}/suggestions/purge.

## نتائج السكان

| المشروع | Endpoints | Findings | Suggestions | ملاحظة |
|---|---:|---:|---:|---|
| الأصلي scan 10 | 188 | 1878 | 447 | ضجيج force-list |
| الأصلي scan 11 | 210 | 2168 | 63 | تلوث port 80 قبل إصلاح wayback |
| النظيف scan 1 | 38 | 62 | 16 | اختفاء port 80 |
| النظيف scan 4 | 57 | 274 | 13 | ظهور /rest/products/search?q= وdalfox/sqlmap |

## الأدلة

| الحالة | التحدي | الدليل |
|---|---|---|
| ✅ مؤكد | Confidential Document | /ftp/acquisitions.md → HTTP 200، text/markdown، 928 bytes. |
| 🟡 مرشح | Forgotten Developer Backup | /ftp/package.json.bak ظهر لكن 403. |
| 🟡 مرشح | Forgotten Sales Backup | /ftp/coupons_2013.md.bak ظهر لكن 403. |
| 🟡 مرشح | Misplaced Signature File | /ftp/suspicious_errors.yml ظهر لكن 403. |
| 🟡 مرشح | Easter Egg | /ftp/eastere.gg ظهر لكن 403. |
| 🟡 مرشح | Reflected XSS | q على /rest/products/search، dalfox suggestion فقط. |
| 🟡 مرشح | DOM XSS | js_sink (innerHTML/location) دون browser أو إثبات. |

## جدول الـ116 تحديًا

| # | التحدي | الفئة | ★ | الحالة | السبب/الدليل |
|---:|---|---|---:|---|---|
| 1 | Password Hash Leak | Sensitive Data Exposure | 2 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 2 | API-only XSS | XSS | 3 | ⛔ غير مغطى | يحتاج browser/DOM أو تنفيذ JS؛ dalfox لم يؤكد. |
| 3 | Access Log | Observability Failures | 4 | ⛔ غير مغطى | المسار (access log/metrics/signature) لم يُقرأ بنجاح. |
| 4 | Admin Registration | Improper Input Validation | 3 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا أو تجاوز فلتر. |
| 5 | Admin Section | Broken Access Control | 2 | ⛔ غير مغطى | يحتاج session/auth + كائنًا صالحًا + mutation. |
| 6 | Arbitrary File Write | Vulnerable Components | 6 | ⛔ غير مغطى | يحتاج تحليل إصدارات/مكتبات أو استغلالًا مؤكدًا. |
| 7 | Bjoern's Favorite Pet | Broken Authentication | 3 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA أو flow كامل. |
| 8 | Blockchain Hype | Security through Obscurity | 5 | ⛔ غير مغطى | يحتاج browser/تحليل محتوى أو إثباتًا يدويًا. |
| 9 | NFT Takeover | Sensitive Data Exposure | 2 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 10 | Mint the Honey Pot | Improper Input Validation | 3 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا أو تجاوز فلتر. |
| 11 | Wallet Depletion | Miscellaneous | 6 | ⛔ غير مغطى | يحتاج SPA/browser أو endpoint لم يُكتشف. |
| 12 | Web3 Sandbox | Broken Access Control | 1 | ⛔ غير مغطى | يحتاج session/auth + كائنًا صالحًا + mutation. |
| 13 | Blocked RCE DoS | Insecure Deserialization | 5 | ⛔ غير مغطى | لا sink/endpoint مؤكد؛ يحتاج استغلالًا وOAST. |
| 14 | CAPTCHA Bypass | Broken Anti Automation | 3 | ⛔ غير مغطى | يحتاج حسابات وتكرار طلبات مسموحًا به. |
| 15 | Change Bender's Password | Broken Authentication | 5 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA أو flow كامل. |
| 16 | Christmas Special | Injection | 4 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 17 | CSP Bypass | XSS | 4 | ⛔ غير مغطى | يحتاج browser/DOM أو تنفيذ JS؛ dalfox لم يؤكد. |
| 18 | Client-side XSS Protection | XSS | 3 | ⛔ غير مغطى | يحتاج browser/DOM أو تنفيذ JS؛ dalfox لم يؤكد. |
| 19 | Confidential Document | Sensitive Data Exposure | 1 | ✅ مؤكد | دليل وصول HTTP 200 إلى /ftp/acquisitions.md (928 bytes). |
| 20 | DOM XSS | XSS | 1 | 🟡 مرشح | js_sink فقط (innerHTML/location)؛ لا browser ولا إثبات. |
| 21 | Database Schema | Injection | 3 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 22 | Deprecated Interface | Security Misconfiguration | 2 | ⛔ غير مغطى | غالبًا SPA route/browser أو hardening فقط، وليس ثغرة مستغلة. |
| 23 | Easter Egg | Broken Access Control | 4 | 🟡 مرشح | المسار /ftp/eastere.gg ظهر لكنه أعاد 403. |
| 24 | Email Leak | Sensitive Data Exposure | 5 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 25 | Empty User Registration | Improper Input Validation | 2 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا أو تجاوز فلتر. |
| 26 | Ephemeral Accountant | Injection | 4 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 27 | Error Handling | Security Misconfiguration | 1 | ⛔ غير مغطى | غالبًا SPA route/browser أو hardening فقط، وليس ثغرة مستغلة. |
| 28 | Expired Coupon | Improper Input Validation | 4 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا أو تجاوز فلتر. |
| 29 | Extra Language | Broken Anti Automation | 5 | ⛔ غير مغطى | يحتاج حسابات وتكرار طلبات مسموحًا به. |
| 30 | Five-Star Feedback | Broken Access Control | 2 | ⛔ غير مغطى | يحتاج session/auth + كائنًا صالحًا + mutation. |
| 31 | Forged Coupon | Cryptographic Issues | 6 | ⛔ غير مغطى | يحتاج JWT/Web3/تحليل تشفير أو استغلالًا مؤكدًا. |
| 32 | Forged Feedback | Broken Access Control | 3 | ⛔ غير مغطى | يحتاج session/auth + كائنًا صالحًا + mutation. |
| 33 | Forged Review | Broken Access Control | 3 | ⛔ غير مغطى | يحتاج session/auth + كائنًا صالحًا + mutation. |
| 34 | Forged Signed JWT | Vulnerable Components | 6 | ⛔ غير مغطى | يحتاج تحليل إصدارات/مكتبات أو استغلالًا مؤكدًا. |
| 35 | Forgotten Developer Backup | Sensitive Data Exposure | 4 | 🟡 مرشح | المسار /ftp/package.json.bak ظهر لكنه أعاد 403. |
| 36 | Forgotten Sales Backup | Sensitive Data Exposure | 4 | 🟡 مرشح | المسار /ftp/coupons_2013.md.bak ظهر لكنه أعاد 403. |
| 37 | Frontend Typosquatting | Vulnerable Components | 5 | ⛔ غير مغطى | يحتاج تحليل إصدارات/مكتبات أو استغلالًا مؤكدًا. |
| 38 | GDPR Data Erasure | Broken Authentication | 3 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA أو flow كامل. |
| 39 | GDPR Data Theft | Sensitive Data Exposure | 4 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 40 | HTTP-Header XSS | XSS | 4 | ⛔ غير مغطى | يحتاج browser/DOM أو تنفيذ JS؛ dalfox لم يؤكد. |
| 41 | Imaginary Challenge | Cryptographic Issues | 6 | ⛔ غير مغطى | يحتاج JWT/Web3/تحليل تشفير أو استغلالًا مؤكدًا. |
| 42 | Leaked Access Logs | Observability Failures | 5 | ⛔ غير مغطى | المسار (access log/metrics/signature) لم يُقرأ بنجاح. |
| 43 | Leaked Unsafe Product | Sensitive Data Exposure | 4 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 44 | Legacy Typosquatting | Vulnerable Components | 4 | ⛔ غير مغطى | يحتاج تحليل إصدارات/مكتبات أو استغلالًا مؤكدًا. |
| 45 | Login Admin | Injection | 2 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 46 | Login Amy | Sensitive Data Exposure | 3 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 47 | Login Bender | Injection | 3 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 48 | Login Bjoern | Broken Authentication | 4 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA أو flow كامل. |
| 49 | Login Jim | Injection | 3 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 50 | Login MC SafeSearch | Sensitive Data Exposure | 2 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 51 | Login Support Team | Security Misconfiguration | 6 | ⛔ غير مغطى | غالبًا SPA route/browser أو hardening فقط، وليس ثغرة مستغلة. |
| 52 | Manipulate Basket | Broken Access Control | 3 | ⛔ غير مغطى | يحتاج session/auth + كائنًا صالحًا + mutation. |
| 53 | Misplaced Signature File | Observability Failures | 4 | 🟡 مرشح | المسار /ftp/suspicious_errors.yml ظهر لكنه أعاد 403. |
| 54 | Multiple Likes | Broken Anti Automation | 6 | ⛔ غير مغطى | يحتاج حسابات وتكرار طلبات مسموحًا به. |
| 55 | Nested Easter Egg | Cryptographic Issues | 4 | ⛔ غير مغطى | يحتاج JWT/Web3/تحليل تشفير أو استغلالًا مؤكدًا. |
| 56 | NoSQL DoS | Injection | 4 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 57 | NoSQL Exfiltration | Injection | 5 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 58 | NoSQL Manipulation | Injection | 4 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 59 | Outdated Allowlist | Unvalidated Redirects | 1 | ⛔ غير مغطى | المسار /redirect لم يُكتشف بعد. |
| 60 | Password Strength | Broken Authentication | 2 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA أو flow كامل. |
| 61 | Payback Time | Improper Input Validation | 3 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا أو تجاوز فلتر. |
| 62 | Premium Paywall | Cryptographic Issues | 6 | ⛔ غير مغطى | يحتاج JWT/Web3/تحليل تشفير أو استغلالًا مؤكدًا. |
| 63 | Privacy Policy | Miscellaneous | 1 | ⛔ غير مغطى | يحتاج SPA/browser أو endpoint لم يُكتشف. |
| 64 | Privacy Policy Inspection | Security through Obscurity | 3 | ⛔ غير مغطى | يحتاج browser/تحليل محتوى أو إثباتًا يدويًا. |
| 65 | Product Tampering | Broken Access Control | 3 | ⛔ غير مغطى | يحتاج session/auth + كائنًا صالحًا + mutation. |
| 66 | Reflected XSS | XSS | 2 | 🟡 مرشح | q على /rest/products/search دخل الـinventory، لكن dalfox بقي suggestion. |
| 67 | Repetitive Registration | Improper Input Validation | 1 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا أو تجاوز فلتر. |
| 68 | Reset Bender's Password | Broken Authentication | 4 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA أو flow كامل. |
| 69 | Reset Bjoern's Password | Broken Authentication | 5 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA أو flow كامل. |
| 70 | Reset Jim's Password | Broken Authentication | 3 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA أو flow كامل. |
| 71 | Reset Morty's Password | Broken Anti Automation | 5 | ⛔ غير مغطى | يحتاج حسابات وتكرار طلبات مسموحًا به. |
| 72 | Retrieve Blueprint | Sensitive Data Exposure | 5 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 73 | SSRF | Broken Access Control | 6 | ⛔ غير مغطى | يحتاج session/auth + كائنًا صالحًا + mutation. |
| 74 | SSTi | Injection | 6 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 75 | Score Board | Miscellaneous | 1 | ⛔ غير مغطى | يحتاج SPA/browser أو endpoint لم يُكتشف. |
| 76 | Security Policy | Miscellaneous | 2 | ⛔ غير مغطى | يحتاج SPA/browser أو endpoint لم يُكتشف. |
| 77 | Server-side XSS Protection | XSS | 4 | ⛔ غير مغطى | يحتاج browser/DOM أو تنفيذ JS؛ dalfox لم يؤكد. |
| 78 | Steganography | Security through Obscurity | 4 | ⛔ غير مغطى | يحتاج browser/تحليل محتوى أو إثباتًا يدويًا. |
| 79 | Successful RCE DoS | Insecure Deserialization | 6 | ⛔ غير مغطى | لا sink/endpoint مؤكد؛ يحتاج استغلالًا وOAST. |
| 80 | Supply Chain Attack | Vulnerable Components | 5 | ⛔ غير مغطى | يحتاج تحليل إصدارات/مكتبات أو استغلالًا مؤكدًا. |
| 81 | Two Factor Authentication | Broken Authentication | 5 | ⛔ غير مغطى | يحتاج حسابات/OTP/JWT/2FA أو flow كامل. |
| 82 | Unsigned JWT | Vulnerable Components | 5 | ⛔ غير مغطى | يحتاج تحليل إصدارات/مكتبات أو استغلالًا مؤكدًا. |
| 83 | Upload Size | Improper Input Validation | 3 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا أو تجاوز فلتر. |
| 84 | Upload Type | Improper Input Validation | 3 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا أو تجاوز فلتر. |
| 85 | User Credentials | Injection | 4 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 86 | Video XSS | XSS | 6 | ⛔ غير مغطى | يحتاج browser/DOM أو تنفيذ JS؛ dalfox لم يؤكد. |
| 87 | View Basket | Broken Access Control | 2 | ⛔ غير مغطى | يحتاج session/auth + كائنًا صالحًا + mutation. |
| 88 | Vulnerable Library | Vulnerable Components | 4 | ⛔ غير مغطى | يحتاج تحليل إصدارات/مكتبات أو استغلالًا مؤكدًا. |
| 89 | Weird Crypto | Cryptographic Issues | 2 | ⛔ غير مغطى | يحتاج JWT/Web3/تحليل تشفير أو استغلالًا مؤكدًا. |
| 90 | Allowlist Bypass | Unvalidated Redirects | 4 | ⛔ غير مغطى | المسار /redirect لم يُكتشف بعد. |
| 91 | XXE Data Access | XXE | 3 | ⛔ غير مغطى | لا XML endpoint/OAST متاح. |
| 92 | XXE DoS | XXE | 5 | ⛔ غير مغطى | لا XML endpoint/OAST متاح. |
| 93 | Memory Bomb | Insecure Deserialization | 5 | ⛔ غير مغطى | لا sink/endpoint مؤكد؛ يحتاج استغلالًا وOAST. |
| 94 | Zero Stars | Improper Input Validation | 1 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا أو تجاوز فلتر. |
| 95 | Missing Encoding | Improper Input Validation | 1 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا أو تجاوز فلتر. |
| 96 | Cross-Site Imaging | Security Misconfiguration | 5 | ⛔ غير مغطى | غالبًا SPA route/browser أو hardening فقط، وليس ثغرة مستغلة. |
| 97 | Exposed Metrics | Observability Failures | 1 | ⛔ غير مغطى | المسار (access log/metrics/signature) لم يُقرأ بنجاح. |
| 98 | Misplaced IaC Files | Security Misconfiguration | 2 | ⛔ غير مغطى | غالبًا SPA route/browser أو hardening فقط، وليس ثغرة مستغلة. |
| 99 | Deluxe Fraud | Improper Input Validation | 3 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا أو تجاوز فلتر. |
| 100 | CSRF | Broken Access Control | 3 | ⛔ غير مغطى | يحتاج session/auth + كائنًا صالحًا + mutation. |
| 101 | Bonus Payload | XSS | 1 | ⛔ غير مغطى | يحتاج browser/DOM أو تنفيذ JS؛ dalfox لم يؤكد. |
| 102 | Reset Uvogin's Password | Sensitive Data Exposure | 4 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 103 | Meta Geo Stalking | Sensitive Data Exposure | 2 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 104 | Visual Geo Stalking | Sensitive Data Exposure | 2 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 105 | Poison Null Byte | Improper Input Validation | 4 | ⛔ غير مغطى | يحتاج mutation/حسابًا صالحًا أو تجاوز فلتر. |
| 106 | Local File Read | Vulnerable Components | 5 | ⛔ غير مغطى | يحتاج تحليل إصدارات/مكتبات أو استغلالًا مؤكدًا. |
| 107 | Mass Dispel | Miscellaneous | 1 | ⛔ غير مغطى | يحتاج SPA/browser أو endpoint لم يُكتشف. |
| 108 | Security Advisory | Miscellaneous | 3 | ⛔ غير مغطى | يحتاج SPA/browser أو endpoint لم يُكتشف. |
| 109 | Exposed Credentials | Sensitive Data Exposure | 2 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 110 | Leaked API Key | Sensitive Data Exposure | 5 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 111 | Chatbot Prompt Injection | Injection | 2 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 112 | Greedy Chatbot Manipulation | Injection | 3 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 113 | AI Debugging | Broken Access Control | 2 | ⛔ غير مغطى | يحتاج session/auth + كائنًا صالحًا + mutation. |
| 114 | System Prompt Extraction | Injection | 3 | ⛔ غير مغطى | لا SQLi/NoSQL مؤكد؛ يحتاج auth/parameter/mutation أو OAST. |
| 115 | Login Cloud Admin | Sensitive Data Exposure | 4 | ⛔ غير مغطى | لم يُكتشف مسار يثبت الوصول؛ يحتاج بيانات اعتماد أو معرّفًا صالحًا. |
| 116 | Vulnerable Infrastructure | Vulnerable Components | 3 | ⛔ غير مغطى | يحتاج تحليل إصدارات/مكتبات أو استغلالًا مؤكدًا. |

## القيود

- Browser/DOM: لا headless browser؛ DOM XSS وSPA routes تحتاج قرارًا معماريًا.
- Auth/State: لا حسابات Juice Shop؛ IDOR/Basket/Feedback/Coupon تحتاج جلسات وmutation.
- OAST: XXE/SSRF/Deserialization تحتاج callback خارجي.
- Web3: NFT/Wallet/Blockchain تحتاج محفظة وبيئة خاصة.

## التحقق

- py_compile OK.
- 7 اختبارات: origins, force-gate, wayback-origin, jsparse-template — OK.
- 11 اختبار mutation gate — OK سابقًا.
- git diff --check OK. لا commit/push.
