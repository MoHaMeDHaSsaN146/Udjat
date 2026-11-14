# التقرير النهائي — الجولة الثانية (2026-11-01)

## 1) ما اتنفّذ في الأداة (كله مع اختبارات)
| البند | الملف | الحالة |
|---|---|---|
| فحص GET forms + ماركر + جلسة + error signature | `app/collectors/form_probe.py` | 152 سطر، 3 اختبارات |
| POST probe مقيّد بـallowlist (`page=>action`) | `app/collectors/post_probe.py` | 144 سطر، 3 اختبارات |
| مخزن اعتماد موحّد لكل مشروع (0600) | `app/credentials.py` + `--login-save/--login-from-store` | 3 اختبارات |
| ثوابت timeouts مركزية | `app/config.py` (`HTTP_TIMEOUT=20`, `PROVIDER_TIMEOUT=900`, `CLOSE_WAIT_SECONDS=600`) | `endpoint_capture` اتوصل بيها |
| تشخيص فشل الدخول | `app/authlogin.py` بقى يطبع السبب (مثلاً `CERTIFICATE_VERIFY_FAILED`) | لا يوجد فشل صامت |
| تسجيل الكوليكتورين | `app/scan.py` (COLLECTORS/DEPS/SEED) | 11 اختبار OK |

`post_probe` **ما بيعملش أي POST** بدون allowlist صريح (اختبار مستقل يثبت ده).

## 2) الدليل إن الإصلاح عام: سكان من الصفر
مشروع جديد `projects/testfire-fresh` بدون أي بيانات من الجولات السابقة:

- **588 endpoint**، **633 finding**، الحالة `partial` (أدوات ناقصة على ويندوز: katana/dnsx/naabu/gowitness).
- الأنواع اللي لقاها **تلقائيًا**: `tls_certificate_invalid`, `cleartext_http`,
  `security_headers`, `server_banner`, `api_spec_exposed`, `form_endpoint`,
  `reflected_input_raw`, `discovered_param` (36), `discovered_cookie`.

يعني الـXSS والهيدرز والـswagger والشهادة بقوا جزء من أي سكان عادي، مش شغل يدوي على مشروع بعينه.
**قيد مسجّل:** السكان ده مجهول الهوية (anon) لأن الدخول الآلي فشل على شهادة منتهية، فمسارات `/bank` لم تتغطَّ تلقائيًا فيه.

## 3) POST probes (بعد إذنك)
| المسار | الطلب | النتيجة |
|---|---|---|
| `/bank/apply.jsp` → `/bank/ccApply` | POST بماركر `udjat7391` في `passwd` | 200، مفيش error signature، مفيش reflection |
| `/feedback.jsp` → `/sendFeedback` | POST بماركر في `name/email_addr/subject` | 302 → `index.jsp`، مفيش error/reflection |

**إفصاح:** الـ302 في `sendFeedback` بيوحي إن الرسالة اتقبلت — يحتمل وجود سجل feedback فيه الماركر.
مفيش أي استخراج بيانات أو تعديل متعمد غير كده.
`post_probe` الآلي طلّع 0 findings على المشروع الجديد لأن مفيش جلسة (سبب الشهادة أعلاه).

## 4) SQLi أعمق — **تصحيح مهم**
- `/doLogin` بـ`demo1234'` و`demo1234''` → **302 إلى `login.jsp`**، بدون SQL error.
  الحقن اللي رجّع `main.jsp` قبل كده **مش قابل للتكرار** ⇒ **مش دليل حقن**.
- `/bank/showTransactions`: بيرجع **500 مع SQL signature حتى بتاريخ صحيح** (`01/01/2025`)،
  و`AND '1'='1'` مقابل `AND '1'='2'` **نفس الحجم بالبايت** (12,561) ⇒ **تسريب أخطاء مؤكد، SQLi غير مُثبت**.

**تصحيح الجدول:** البند #5 ينزل من "مرشح SQLi" إلى **error disclosure فقط**، و#13 يفضل "تغيّر رد غير حاسم".

## 5) الـWAL على hgfs — القياس
```
while OPEN : wal 12,392B   shm 32,768B
after CLOSE: wal MISSING   shm MISSING
reopened   : wal 4,152B
```
دورة حياة WAL طبيعية. الفشل (`readonly database`) سببه `-wal` قديم عالق من كاتب ميت، مش وجود WAL نفسه.
**الحل الهيكلي (نقل الـDB لمكان محلي + export) لم يُنفّذ في الجولة دي** — قرار متعمد:
بدون بروتوكول مزامنة/استرجاع، نقل مسار الـDB ممكن يفقد بيانات سكان شغّال. التصميم المقترح
جاهز للتنفيذ كخطوة منفصلة باختبار فشل/استرجاع.

## 6) لسه مفتوح
1. **هدف بشهادة منتهية:** تسجيل الدخول الآلي محجوب؛ محتاج خيار صريح `--insecure-tls` (قرار أمني).
2. **WAL relocation** (بند 5).
3. **post_probe allowlist** محتاج مكان إعداد دائم (ميتا/ملف) بدل env.
4. **sendFeedback**: احتمال وجود سجل بالماركر — لو عايز نتحقق/ننضّف.
5. السكان `partial` بسبب غياب أدوات خارجية على الجهاز (مش خطأ في الكود).

## commits
`79594e5` (form/POST probes + credentials + timeouts) · `6f86e98` · `ae71511` · `6336e90` · `cda7f46`.
مفيش push.
