# bWAPP 2.2 — حالة كل ثغرة في Udjat

المرجع: `bugs.txt` الخاص بالهدف نفسه (130 ثغرة بعد استبعاد عناوين الأقسام و`portal.php`).
الحالة مأخوذة من صفوف المشروع `bwapp-r4` فقط: حكم مؤكّد، أو فحص نُفِّذ ولم يؤكّد،
أو اقتراح لم يُنفَّذ، أو لا شيء. لا صفّ يُرفَع لأن اسمه يوحي بثغرة.

## الإجمالي

- **فايند مؤكّد: 0**
- فحص اتنفّذ وما أثبتش: 5
- اقتراح موجود ومش منفَّذ: 58
- المسار اتكشف بس مفيش اقتراح: 66
- أصلًا مجاش: 1
- **الإجمالي: 130** — فاضل بلا أي دليل: 67

## لكل قسم

| القسم | ثغرات | فايند | فحص بلا تأكيد | اقتراح | مسار فقط | مجاش |
|---|---|---|---|---|---|---|
| A1 - Injection | 31 | 0 | 1 | 24 | 5 | 1 |
| A2 - Broken Auth. & Session Mgmt. | 11 | 0 | 3 | 5 | 3 | 0 |
| A3 - Cross-Site Scripting (XSS) | 18 | 0 | 0 | 6 | 12 | 0 |
| A4 - Insecure Direct Object References | 3 | 0 | 0 | 2 | 1 | 0 |
| A5 - Security Misconfiguration | 17 | 0 | 0 | 1 | 16 | 0 |
| A6 - Sensitive Data Exposure | 9 | 0 | 0 | 2 | 7 | 0 |
| A7 - Missing Functional Level Access Control | 8 | 0 | 0 | 2 | 6 | 0 |
| A8 - Cross-Site Request Forgery (CSRF) | 3 | 0 | 0 | 3 | 0 | 0 |
| A9 - Using Known Vulnerable Components | 11 | 0 | 0 | 4 | 7 | 0 |
| A10 - Unvalidated Redirects & Forwards | 2 | 0 | 0 | 2 | 0 | 0 |
| Other bugs... | 17 | 0 | 1 | 7 | 9 | 0 |

## أحكام مؤكّدة خارج قائمة الثغرات

لا يوجد.

## الجدول الكامل

| # | الثغرة | المسار | الحالة | الدليل |
|---|---|---|---|---|
| | **A1 - Injection** | | | |
| 1 | HTML Injection - Reflected (GET) | `htmli_get.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 2 | HTML Injection - Reflected (POST) | `htmli_post.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 3 | HTML Injection - Reflected (Current URL) | `htmli_current_url.php` | المسار اتكشف بس مفيش اقتراح | params: bug, security_level |
| 4 | HTML Injection - Stored (Blog) | `htmli_stored.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, second-order-injection-candidate |
| 5 | iFrame Injection | `iframei.php` | فحص اتنفّذ وما أثبتش | not_found×1 |
| 6 | LDAP Injection (Search) | `ldapi.php` | أصلًا مجاش | - |
| 7 | Mail Header Injection (SMTP) | `maili.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 8 | OS Command Injection | `commandi.php` | اقتراح (مش اتنفّذ) | clickjacking-frame-protection-missing, command-injection-probe, second-order-injection-candidate |
| 9 | OS Command Injection - Blind | `commandi_blind.php` | اقتراح (مش اتنفّذ) | clickjacking-frame-protection-missing, command-injection-probe, second-order-injection-candidate |
| 10 | PHP Code Injection | `phpi.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 11 | Server-Side Includes (SSI) Injection | `ssii.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 12 | SQL Injection (GET/Search) | `sqli_1.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, sqlmap-injection-probe |
| 13 | SQL Injection (GET/Select) | `sqli_2.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 14 | SQL Injection (POST/Search) | `sqli_6.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, sqlmap-injection-probe |
| 15 | SQL Injection (POST/Select) | `sqli_13.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 16 | SQL Injection (AJAX/JSON/jQuery) | `sqli_10-1.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, sqlmap-injection-probe |
| 17 | SQL Injection (CAPTCHA) | `sqli_9.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 18 | SQL Injection (Login Form/Hero) | `sqli_3.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, login-throttle-probe, sqlmap-injection-probe |
| 19 | SQL Injection (Login Form/User) | `sqli_16.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, login-throttle-probe, sqlmap-injection-probe |
| 20 | SQL Injection (SQLite) | `sqli_11.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, sqlmap-injection-probe |
| 21 | SQL Injection (Drupal) | `sqli_drupal.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 22 | SQL Injection - Stored (Blog) | `sqli_7.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 23 | SQL Injection - Stored (SQLite) | `sqli_12.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 24 | SQL Injection - Stored (User-Agent) | `sqli_17.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 25 | SQL Injection - Stored (XML) | `sqli_8-1.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 26 | SQL Injection - Blind - Boolean-Based | `sqli_4.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, sqlmap-injection-probe |
| 27 | SQL Injection - Blind - Time-Based | `sqli_15.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, sqlmap-injection-probe |
| 28 | SQL Injection - Blind (SQLite) | `sqli_14.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, sqlmap-injection-probe |
| 29 | SQL Injection - Blind (Web Services/SOAP) | `sqli_5.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 30 | XML/XPath Injection (Login Form) | `xmli_1.php` | اقتراح (مش اتنفّذ) | login-throttle-probe, sqlmap-injection-probe |
| 31 | XML/XPath Injection (Search) | `xmli_2.php` | المسار اتكشف بس مفيش اقتراح | no input |
| | **A2 - Broken Auth. & Session Mgmt.** | | | |
| 32 | Broken Authentication - CAPTCHA Bypassing | `ba_captcha_bypass.php` | فحص اتنفّذ وما أثبتش | inconclusive×1 |
| 33 | Broken Authentication - Forgotten Function | `ba_forgotten.php` | اقتراح (مش اتنفّذ) | clickjacking-frame-protection-missing |
| 34 | Broken Authentication - Insecure Login Forms | `ba_insecure_login.php` | اقتراح (مش اتنفّذ) | clickjacking-frame-protection-missing |
| 35 | Broken Authentication - Logout Management | `ba_logout.php` | اقتراح (مش اتنفّذ) | clickjacking-frame-protection-missing |
| 36 | Broken Authentication - Password Attacks | `ba_pwd_attacks.php` | اقتراح (مش اتنفّذ) | clickjacking-frame-protection-missing |
| 37 | Broken Authentication - Weak Passwords | `ba_weak_pwd.php` | اقتراح (مش اتنفّذ) | clickjacking-frame-protection-missing, login-throttle-probe |
| 38 | Session Management - Administrative Portals | `smgmt_admin_portal.php` | فحص اتنفّذ وما أثبتش | not_found×1 |
| 39 | Session Management - Cookies (HTTPOnly) | `smgmt_cookies_httponly.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 40 | Session Management - Cookies (Secure) | `smgmt_cookies_secure.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 41 | Session Management - Session ID in URL | `smgmt_sessionid_url.php` | فحص اتنفّذ وما أثبتش | not_found×1 |
| 42 | Session Management - Strong Sessions | `smgmt_strong_sessions.php` | المسار اتكشف بس مفيش اقتراح | no input |
| | **A3 - Cross-Site Scripting (XSS)** | | | |
| 43 | Cross-Site Scripting - Reflected (GET) | `xss_get.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 44 | Cross-Site Scripting - Reflected (POST) | `xss_post.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 45 | Cross-Site Scripting - Reflected (JSON) | `xss_json.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 46 | Cross-Site Scripting - Reflected (AJAX/JSON) | `xss_ajax_2-1.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 47 | Cross-Site Scripting - Reflected (AJAX/XML) | `xss_ajax_1-1.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 48 | Cross-Site Scripting - Reflected (Back Button) | `xss_back_button.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 49 | Cross-Site Scripting - Reflected (Custom Header) | `xss_custom_header.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 50 | Cross-Site Scripting - Reflected (HREF) | `xss_href-1.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 51 | Cross-Site Scripting - Reflected (Login Form) | `xss_login.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 52 | Cross-Site Scripting - Reflected (phpMyAdmin) | `xss_phpmyadmin.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 53 | Cross-Site Scripting - Reflected (PHP_SELF) | `xss_php_self.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 54 | Cross-Site Scripting - Reflected (Referer) | `xss_referer.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 55 | Cross-Site Scripting - Reflected (User-Agent) | `xss_user_agent.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 56 | Cross-Site Scripting - Stored (Blog) | `xss_stored_1.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 57 | Cross-Site Scripting - Stored (Change Secret) | `xss_stored_3.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 58 | Cross-Site Scripting - Stored (Cookies) | `xss_stored_2.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 59 | Cross-Site Scripting - Stored (SQLiteManager) | `xss_sqlitemanager.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 60 | Cross-Site Scripting - Stored (User-Agent) | `xss_stored_4.php` | المسار اتكشف بس مفيش اقتراح | no input |
| | **A4 - Insecure Direct Object References** | | | |
| 61 | Insecure DOR (Change Secret) | `insecure_direct_object_ref_1.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, second-order-injection-candidate |
| 62 | Insecure DOR (Reset Secret) | `insecure_direct_object_ref_3.php` | المسار اتكشف بس مفيش اقتراح | params: bug, security_level |
| 63 | Insecure DOR (Order Tickets) | `insecure_direct_object_ref_2.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, second-order-injection-candidate |
| | **A5 - Security Misconfiguration** | | | |
| 64 | Arbitrary File Access (Samba) | `sm_samba.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 65 | Cross-Domain Policy File (Flash) | `sm_cross_domain_policy.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 66 | Cross-Origin Resource Sharing (AJAX) | `sm_cors.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 67 | Cross-Site Tracing (XST) | `sm_xst.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 68 | Denial-of-Service (Large Chunk Size) | `sm_dos_3.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 69 | Denial-of-Service (Slow HTTP DoS) | `sm_dos_1.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 70 | Denial-of-Service (SSL-Exhaustion) | `sm_dos_4.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 71 | Denial-of-Service (XML Bomb) | `sm_dos_2.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 72 | Insecure FTP Configuration | `sm_ftp.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 73 | Insecure SNMP Configuration | `sm_snmp.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 74 | Insecure WebDAV Configuration | `sm_webdav.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 75 | Local Privilege Escalation (sendpage) | `sm_local_priv_esc_1.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 76 | Local Privilege Escalation (udev) | `sm_local_priv_esc_2.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 77 | Man-in-the-Middle Attack (HTTP) | `sm_mitm_1.php` | اقتراح (مش اتنفّذ) | login-throttle-probe, sqlmap-injection-probe |
| 78 | Man-in-the-Middle Attack (SMTP) | `sm_mitm_2.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 79 | Old/Backup & Unreferenced Files | `sm_obu_files.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 80 | Robots File | `sm_robots.php` | المسار اتكشف بس مفيش اقتراح | no input |
| | **A6 - Sensitive Data Exposure** | | | |
| 81 | Base64 Encoding (Secret) | `insecure_crypt_storage_3.php` | المسار اتكشف بس مفيش اقتراح | params: bug, security_level |
| 82 | BEAST/CRIME/BREACH Attacks | `insuff_transp_layer_protect_3.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 83 | Clear Text HTTP (Credentials) | `insuff_transp_layer_protect_1.php` | اقتراح (مش اتنفّذ) | login-throttle-probe, sqlmap-injection-probe |
| 84 | Heartbleed Vulnerability | `heartbleed.php` | المسار اتكشف بس مفيش اقتراح | params: bug, security_level |
| 85 | Host Header Attack (Reset Poisoning) | `hostheader_2.php` | المسار اتكشف بس مفيش اقتراح | params: bug, email, security_level |
| 86 | HTML5 Web Storage (Secret) | `insecure_crypt_storage_1.php` | المسار اتكشف بس مفيش اقتراح | params: bug, security_level |
| 87 | POODLE Vulnerability | `insuff_transp_layer_protect_4.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 88 | SSL 2.0 Deprecated Protocol | `insuff_transp_layer_protect_2.php` | المسار اتكشف بس مفيش اقتراح | params: bug, security_level |
| 89 | Text Files (Accounts) | `insecure_crypt_storage_2.php` | اقتراح (مش اتنفّذ) | login-throttle-probe, sqlmap-injection-probe |
| | **A7 - Missing Functional Level Access Control** | | | |
| 90 | Host Header Attack (Cache Poisoning) | `hostheader_1.php` | المسار اتكشف بس مفيش اقتراح | params: bug, security_level |
| 91 | Host Header Attack (Reset Poisoning) | `hostheader_2.php` | المسار اتكشف بس مفيش اقتراح | params: bug, email, security_level |
| 92 | Local File Inclusion (SQLiteManager) | `lfi_sqlitemanager.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 93 | Remote & Local File Inclusion (RFI/LFI) | `rlfi.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 94 | Restrict Device Access | `restrict_device_access.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 95 | Restrict Folder Access | `restrict_folder_access.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 96 | Server Side Request Forgery (SSRF) | `ssrf.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 97 | XML External Entity Attacks (XXE) | `xxe-1.php` | المسار اتكشف بس مفيش اقتراح | no input |
| | **A8 - Cross-Site Request Forgery (CSRF)** | | | |
| 98 | Cross-Site Request Forgery (Change Password) | `csrf_1.php` | اقتراح (مش اتنفّذ) | csrf-detection-methodology-state-changing-endpoint-with-no-a, dalfox-xss-probe |
| 99 | Cross-Site Request Forgery (Change Secret) | `csrf_3.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe, second-order-injection-candidate |
| 100 | Cross-Site Request Forgery (Transfer Amount) | `csrf_2.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| | **A9 - Using Known Vulnerable Components** | | | |
| 101 | Buffer Overflow (Local) | `bof_1.php` | اقتراح (مش اتنفّذ) | clickjacking-frame-protection-missing, second-order-injection-candidate |
| 102 | Buffer Overflow (Remote) | `bof_2.php` | اقتراح (مش اتنفّذ) | clickjacking-frame-protection-missing |
| 103 | Drupal SQL Injection (Drupageddon) | `sqli_drupal.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 104 | Heartbleed Vulnerability | `heartbleed.php` | المسار اتكشف بس مفيش اقتراح | params: bug, security_level |
| 105 | PHP CGI Remote Code Execution | `php_cgi.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 106 | PHP Eval Function | `php_eval.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 107 | phpMyAdmin BBCode Tag XSS | `xss_phpmyadmin.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 108 | Shellshock Vulnerability (CGI) | `shellshock.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 109 | SQLiteManager Local File Inclusion | `lfi_sqlitemanager.php` | اقتراح (مش اتنفّذ) | dalfox-xss-probe |
| 110 | SQLiteManager PHP Code Injection | `phpi_sqlitemanager.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 111 | SQLiteManager XSS | `xss_sqlitemanager.php` | المسار اتكشف بس مفيش اقتراح | no input |
| | **A10 - Unvalidated Redirects & Forwards** | | | |
| 112 | Unvalidated Redirects & Forwards (1) | `unvalidated_redir_fwd_1.php` | اقتراح (مش اتنفّذ) | open-redirect-probe |
| 113 | Unvalidated Redirects & Forwards (2) | `unvalidated_redir_fwd_2.php` | اقتراح (مش اتنفّذ) | open-redirect-probe |
| | **Other bugs...** | | | |
| 114 | ClickJacking (Movie Tickets) | `clickjacking.php` | اقتراح (مش اتنفّذ) | clickjacking-frame-protection-missing, dalfox-xss-probe, second-order-injection-candidate |
| 115 | Client-Side Validation (Password) | `cs_validation.php` | اقتراح (مش اتنفّذ) | csrf-detection-methodology-state-changing-endpoint-with-no-a |
| 116 | HTTP Parameter Pollution | `hpp-1.php` | المسار اتكشف بس مفيش اقتراح | params: bug, name, security_level |
| 117 | HTTP Response Splitting | `http_response_splitting.php` | اقتراح (مش اتنفّذ) | open-redirect-probe |
| 118 | HTTP Verb Tampering | `http_verb_tampering.php` | اقتراح (مش اتنفّذ) | csrf-detection-methodology-state-changing-endpoint-with-no-a |
| 119 | Information Disclosure - Favicon | `information_disclosure_4.php` | المسار اتكشف بس مفيش اقتراح | params: bug, security_level |
| 120 | Information Disclosure - Headers | `information_disclosure_2.php` | المسار اتكشف بس مفيش اقتراح | params: bug, security_level |
| 121 | Information Disclosure - PHP version | `information_disclosure_1.php` | اقتراح (مش اتنفّذ) | opencode2-info-debug-page, php-info-page-exposure-check, phpinfo-page-exposed |
| 122 | Information Disclosure - Robots File | `information_disclosure_3.php` | المسار اتكشف بس مفيش اقتراح | params: bug, security_level |
| 123 | Insecure iFrame (Login Form) | `insecure_iframe.php` | المسار اتكشف بس مفيش اقتراح | params: bug, security_level |
| 124 | Unrestricted File Upload | `unrestricted_file_upload.php` | فحص اتنفّذ وما أثبتش | inconclusive×1 |
| 125 | A.I.M. - No-authentication Mode | `aim.php` | اقتراح (مش اتنفّذ) | clickjacking-frame-protection-missing |
| 126 | Manual Intervention Required! | `manual_interv.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 127 | Unprotected Admin Portal | `admin/index.php` | اقتراح (مش اتنفّذ) | clickjacking-frame-protection-missing |
| 128 | We Steal Secrets... (html) | `secret_html.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 129 | We Steal Secrets... (plain) | `secret.php` | المسار اتكشف بس مفيش اقتراح | no input |
| 130 | WSDL File (Web Services/SOAP) | `ws_soap.php` | المسار اتكشف بس مفيش اقتراح | no input |

## ملاحظات صادقة

- `فحص اتنفّذ وما أثبتش` ليس فشلًا للثغرة: معناه أن الفحص الذي نعرفه على هذا
  المسار (dalfox غالبًا) رجع سلبيًا، والمسار قد يحمل إدخالًا لا يعكسه الرد.
- `اقتراح` يعني أن المطابق رشّح الفحص ولم يُعتمد تنفيذه بعد.
- بعض الثغرات تشترك في نفس السكربت، فالحالة مشتركة بينها بالسجل الحالي
  وليست حكمًا مستقلًا لكل واحدة.

