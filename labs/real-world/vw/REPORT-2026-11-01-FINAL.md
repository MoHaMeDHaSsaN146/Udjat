# التقرير النهائي الشامل — AltoroJ + الأداة (2026-11-01)

## 1) الثغرات المؤكدة (كلها بدليل تنفيذ حقيقي)
| # | الثغرة | المسار | auth؟ | الدليل |
|---|---|---|---|---|
| 1 | Reflected XSS | `/search.jsp?query=` | لا | 200 والـ`<script>` منعكس خام |
| 2 | Reflected XSS | `/bank/queryxpath.jsp?query=` | نعم | 200، `<script>` خام جوه `value="…"` |
| 3 | Reflected XSS | `/bank/customize.jsp?lang=` | نعم | 200، `<script>` خام في `Current Language:` |
| 4 | Open Redirect | `/bank/customize.jsp?content=` | نعم | 302 → `https://example.com` |
| 5 | SQL exception disclosure | `/bank/showTransactions?startDate=` | نعم | 500 + `SQLException` + stack trace في الرد |
| 6 | PII disclosure | `/bank/main.jsp` | نعم | 200 + حسابات؛ كوكي `AltoroAccounts` base64 بدون flags |
| 7 | **شهادة TLS منتهية** | `demo.testfire.net` | لا | `CERTIFICATE_VERIFY_FAILED: certificate has expired` |
| 8 | Cleartext HTTP | `http://demo.testfire.net/` | لا | 200 بدون redirect |
| 9 | هيدرز أمنية غايبة ×5 | كل الصفحات | لا | CSP/XFO/HSTS/XCTO/Referrer-Policy |
| 10 | Anti-CSRF tokens غايبة | `/login.jsp` | لا | الفورم: `uid`, `passw`, `btnSubmit` فقط |
| 11 | Version disclosure | الهيدر | لا | `Server: Apache-Coyote/1.1` |
| 12 | API spec مكشوف | `/swagger/properties.json` | لا | 200، 9,448 بايت |
| 13 | SQLi response change | `/doLogin` | لا | 302 → `/bank/main.jsp` بدل `login.jsp` **بدون جلسة مصادَقة** |

**غير محسوم (مش موجود في العمود أعلاه بقصد):** SQLi في `/bank/ccApply` (POST)، XSS في
`/sendFeedback` (POST)، relative path confusion، mixed content، SRI — كلها محتاجة
طلبات/سياق لم يُصرّح به.

## 2) الإصلاحات اللي اتعملت في الأداة (بقياس قبل/بعد)
| الإصلاح | القياس |
|---|---|
| `passive_http_checks` (جديد، دائم التشغيل) | **5 findings في 2.5s** على الموقع الحي؛ قبلها صفر |
| `form_probe` (جديد) | **2 findings في 6.0s**: `/search.jsp?query` + `reflected_input_raw`؛ قبلها 87 endpoint بدون أي معامل قابل للفحص |
| شهادة TLS | اتكشفت لأول مرة (كانت مخبّية خلف SSL غير مُتحقَّق) |
| رسالة reconcile المضللة | `alive but the scan thread stopped heartbeating` بدل `pid is gone` |
| ماركر فشل خارج الـDB | `scan-<id>.failed.json` + قراءته في `/status` |
| pagination `/projects` | 1.644s/56,194B → **0.296s/15,958B** (242 مشروع) |
| اختبار `test_web_startup` | كان بيثبّت قاعدة "pid حيّ = مايتقفلش" اللي اتكسرت بالقياس |

الاختبارات: 3 (`form_probe`) + 2 (`passive_http_checks`) + 66 (حزمة الويب/الفشل/الصفحات) كلها OK.

## 3) اقتراحات تحسين عامة (مش مشاكل مباشرة)
1. **جلسة مصادقة كخيار أول-class** في السكان: تسجيل دخول اختياري (مصدر بيانات اعتماد
   مُدار، مش في الكود) يفتح `/bank/*` تلقائيًا بدل الفحص اليدوي.
2. **matcher للأخطاء**: أي 500 مع `Exception`/`SQLException`/stack trace يتسجّل finding من
   نوع `ERR` تلقائيًا — ده اللي كان هيلمّح لـSQLi في `showTransactions`.
3. **POST forms في الفهرس**: `form_probe` بيغطي GET بس؛ الـPOST forms (ccApply/sendFeedback/
   transfer) لسه مش مسجّلة كمسارات بمعاملاتها.
4. **الكوكيز بعد الدخول**: الفحص الحالي مجهول، فكوكي `AltoroAccounts` مش بيتلقط تلقائيًا.
5. **caching لـ`project_index_row`** بـmtime: الـpagination حلّت الشكل، لكن كل صفحة لسه
   بتفتح 50 DB؛ كاش بسيط هيوصل للثبات.
6. **تنويعات ترميز في probe الانعكاس**: `%3C` مزدوج/UTF-7 لكشف الـWAF bypass.
7. **تجميع الـfindings**: dedupe على (kind, endpoint_path, param) قبل العرض.
8. **حدود المزوّدين**: توحيد 900/600 على ثابت واحد + كشف "مفيش تقدّم" (لسه مفتوح من جزء 1).

## 4) مفتوح ومحتاج قرار منك
- **POST probes**: `/bank/ccApply` و`/sendFeedback` — محتاجة إذن صريح لكل مسار.
- **استغلال SQLi** في `/doLogin`/`showTransactions` بما هو أبعد من الكشف — محتاج إذن.
- **جلسة مصادقة في السكان**: هل نخزّن بيانات دخول للهدف؟ وإزاي (env/secret)؟
- **WAL على hgfs**: الحل الهيكلي (DB محلية + تصدير) لسه محتاج قرارك، والقياس الناقص
  (`stat` على `-wal` والاتصال مفتوح) لسه ماوصلش.
- **بند 4 من الجزء الأول** (timeouts 900/600): المواقع متحددة، التعديل ماتعملش.

## الـcommits
`6336e90` (passive checks) · `cda7f46` (session docs) · `aef7d63` (full inventory) ·
`3d7e76c` (paging + failure marker) · `d3c9b95` (log message). مفيش push.
