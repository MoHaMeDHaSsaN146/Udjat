# جولة 4 — 2026-11-01

## نتايج السكان
- السكان الميت `tf-r2#1` (owner pid 294184، نبضة 12:19Z) فضل `running` لمدة **2218 ثانية**
  على Kali بعد ما العملية ماتت، والـ`liveness` بس هي اللي كانت بتقول `stalled: true`.
- نفس الحالة كانت بتمنع أي restart: `restart.active_jobs()` بيقرأ الصفوف،
  فسكان ميت = "شغل جاري" = الـrestart مرفوض (أو `force` وده اللي وقّع الخدمة).

## المشكلة بدليلها
`reconcile_interrupted_scans()` كان بينده مرة واحدة عند `create_app()` فقط.
الدليل الحيّ: الصف الميت محتاج **restart** عشان يتقفل، والـrestart هو نفسه
اللي السكان الميت بيمنعه. قياس مباشر: بعد إعادة تشغيل الخدمة، `tf-r2#2`
اتقفل فورًا في الـstartup (`owner pid 999999 is gone ... marked failed`)،
وبعدها صف ميت جديد (#3) فضل `running` **150 ثانية** والخدمة شغالة.

## الحل المنفذ
`df08900` — `web.ensure_reconcile_loop()`: daemon thread بينده
`reconcile_interrupted_scans()` كل `RECONCILE_INTERVAL = 60s`، مربوط في
`create_app()` تحت نفس `UDJAT_DISABLE_RECONCILE`، وأي استثناء في اللفة
بيتسجل WARNING ومش بيقتل الخيط.

## القياس
حقن صف سكان ميت (`owner_pid=999997`، `heartbeat_at=2020-01-01`) في مشروع حقيقي
(`tf-r2`) والخدمة شغالة، بدون أي restart:

| الوقت | حالة الصف |
|---|---|
| t+0s | `running` |
| t+50s | `running` |
| **t+55s** | **`failed`** |

\[
`reconcile: closed 1 interrupted scan(s)` في اللوج.
قبل الإصلاح: 150 ثانية بلا تغيير (وبلا نهاية). بعد: ≤60s مضمونة بالـinterval.

اختبارات: `tests/test_reconcile_loop.py` — 4 OK (نداء متكرر، نجاة من فشل،
قفل صف ميت فعليًا بدون restart، start مرة/عملية).

## مفتوح/مؤجل
- الـloop بيقفل الصف، لكنه مش بيصلّح السبب (readonly WAL/hgfs).
- الصفوف اللي اتقفلت في `tf-r2` كانت صفوف تشخيص أنا حقنتها (2، 3، 4) — تُمسح عند التنظيف.
