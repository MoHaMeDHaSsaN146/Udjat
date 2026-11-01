# التقرير النهائي — 2026-11-01 (الجولات 1-3)

## التشغيل
- نسخ ويندوز اتقفلت بالكامل (0 عملية `app.web`/`app.cli`).
- الكالي `192.168.1.6:8000` هو بيئة التنفيذ؛ المجلد مشترك و`/system/restart` يحمّل الكود.
- مشروع السكان: `testfire-auth6` بجلسة `operator` محفوظة.

## ما اتنفّذ
1. `--insecure-tls` للدخول (مُثبت: verdict=success، كوكيز 618B) + خيار TLS على مستوى السكان من `settings.json`.
2. `app/localdb.py`: مرآة محلية في temp + تصدير ذري + journal واسترجاع بعد crash؛ مربوطة بـ`run_scan` افتراضيًا (opt-out).
3. allowlist الـPOST في `settings.json` (`post_allow`) مع بقاء env كـoverride.
4. إصلاح تعارض `_run_scan` المزدوج الذي كان بيسبب 500 على مسار السكان.
5. اختبارات: 10 OK (localdb 4، settings 3، post_probe 3).

## نتيجة السكان (scan 3 — failed)
- endpoints: 97 | /bank endpoints: 0
- form_endpoint findings: 0
- counts من الـAPI: {"hosts": 1, "endpoints": 97, "tech_stack": 2, "findings": 131}
- kinds: {"github_hit": 20, "dork_suggestion": 10, "tech": 2, "waf": 1, "live_host": 1, "http_unreachable": 1}
- bank sample: []

## تصحيح مهم
- scan 2 فشل بسبب شهادة منتهية + fallback http مرفوض (`http_unreachable`)، مش بسبب الجلسة.
- 500 على مسار السكان كان تعارض تسمية داخلي في `scan.py` واتصلح؛ الدليل: scan 3 بدأ (200) بعد الإصلاح.

## لسه مفتوح
- تغطية `/bank` لسه صفر في اللقطة الحالية؛ السكان كان لسه شغال وقت أخذ القياس.
- `sendFeedback` (302 → index.jsp) غير متحقق من إنشاء سجل.
- لا SSH على الكالي؛ أي traceback مستقبلي لازم يظهر في سجل السيرفر المشترك.
