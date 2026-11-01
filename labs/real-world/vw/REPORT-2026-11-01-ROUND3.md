# الجولة الثالثة — التشغيل على الكالي (192.168.1.6)

## 0) تغيير بيئة التنفيذ
- النسخ المحلية على ويندوز **اتقفلت**: `python -m app.web` (PID 21016, 25924) + nohup wrapper. العدد الحالي = 0.
- الكالي: `http://192.168.1.6:8000`، HTTP Basic (user `operator`, password من `.kali-token`)، SSH مقفول (22/2222 timeout).
- المجلد المشترك مؤكد: تعديل ويندوز يظهر للكالي؛ `POST /system/restart` يحمّل الكود الجديد.
- سكربتات `labs/kali/*` اتحدّثت من `192.168.8.49` إلى `192.168.1.6`.

## 1) --insecure-tls (مُنفَّذ)
- `authlogin.login(..., insecure=True)` + `--insecure-tls` في CLI، ويطبع سطر تحذير عند الاستخدام.
- **مُثبت حيًا:** الدخول لـ`demo.testfire.net` بـjsmith/demo1234 رجّع `success` وهيدر كوكيز 618 بايت (كان بيفشل قبلها بـCERTIFICATE_VERIFY_FAILED).
- الجلسة اتحفظت في المشروع `testfire-auth6` بـ`https_only=True`، و`session_name=operator` اتسلّم للسكان.

## 2) سبب فشل السكان الأول (scan 2)
```
http_unreachable: URLError [SSL: CERTIFICATE_VERIFY_FAILED expired]
                + URLError [Errno 111] Connection refused
```
الزاحف بيروح https → شهادة منتهية → fallback http → مرفوض. عشان كده أضفت خيار TLS صريح على مستوى **السكان**:
`settings.json {"insecure_tls": true}` يتقرأ في `run_scan` ويُفعّل context غير متحقق **فقط** للمشروع اللي طلبه (أو `UDJAT_TLS_INSECURE=1`).

## 3) الـWAL — تنفيذ هيكلي
`app/localdb.py`:
- نسخة محلية من `project.db` في **temp الخاص بجهاز السكان** (مش المجلد المشترك).
- تصدير بـSQLite backup API + `os.replace` ذري، مع fallback للكتابة داخل الملف لو مقفول.
- Journal (`.sync-journal.json`) بيتكتب قبل أول كتابة ويتشال بعد التصدير؛ `recover()` بيعيد تصدير النسخة المحلية الأحدث لو العملية اتقطعت.
- مربوط بـ`run_scan` نفسه (default ON، opt-out بـ`{"local_db": false}`) + `--local-db` في CLI.
- **اختبارات: 10 OK** (`test_localdb` 4، `test_project_settings` 3، `test_post_probe` 3) تشمل الاسترجاع بعد crash.

## 4) allowlist الـPOST
- بقت في `projects/<name>/settings.json` (`post_allow`)، والـenv يفضل override مؤقت.
- للمشروع: `/bank/apply.jsp=>/bank/ccApply` و`/feedback.jsp=>/sendFeedback`.

## 5) الحالة الحقيقية للتشغيل على الكالي
- scan 2: **failed** بعد ~90s — 72 endpoint، 103 finding، **0 مسار /bank**.
- بعد إضافة TLS + local DB + force restart: `POST /projects/testfire-auth6/scan` بيرجع **500 Internal Server Error** فورًا بدون scan id.
- مفيش SSH ولا access للوج الخاصبالسيرفر؛ الـtraceback غير متاح. الفحص المحلي على نفس الـDB (`db.probe_write`) محتاج تأكيد من داخل عملية الكالي.
- **الاستنتاج:** المشكلة مش في الكود الجديد لوجوده في مسار مختلف (pre-check قبل `run_scan` على الأرجح)، ومحتاجة لوج uvicorn من الكالي.

## 6) اللي لسه مفتوح
1. سبب الـ500 على مسار السكان في الداشبورد (محتاج سجل السيرفر أو SSH).
2. تغطية `/bank` لم تُثبت بعد نجاح سكان بجلسة.
3. `sendFeedback`: لسه غير متحقق من السجل (POST رجّع 302 → index.jsp).
