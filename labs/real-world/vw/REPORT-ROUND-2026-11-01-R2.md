# جولة 2 — 2026-11-01

## نتايج السكان
- السكان التاني (`tf-r2`) على نفس الهدف اتعاد من غير تدخل: بدأ 12:16:59Z.
- اتوقف عن الكتابة فعليًا عند 12:19:04Z (T+125s) وبعدين فضل `running`.
- اللي اتكتب قبل التوقف: 276 endpoint، 312 finding، tech=2.

## الثغرات/الـfindings
مفيش finding أمني. المشكلة الحقيقية اللي الدورة دي طلعت بيهs مش finding،
لكن **عمى تشغيلي**: السكان كان شغال ومش شغال في نفس الوقت، ومفيش أي حاجة
في الـAPI بتقول الفرق.

## المشاكل بدليلها
1. **`running` معناها لا شيء.** `/api/projects/{name}/scans/{id}/status`
   كان بيرجّع `scan/events/counts/…` ومفيهوش أي إشارة للـheartbeat.
   القياس قبل: `keys ['counts','done','error','eta','events','scan','suggestions','total']`
   و`liveness` غير موجود. الـheartbeat كان بيُقرأ في `reconcile_interrupted_scans`
   بس، ومش بيظهر للمشغّل.
2. **فشل الـheartbeat كان بيتسجل `debug`.** `_start_heartbeat` كان:
   `except …: log.debug(...)`. سكان 1 عاش >160s بـheartbeat ميت و`run.log`
   فيه **صفر** سطر عن الـheartbeat (العدّ: 0).
3. **`github_recon failed: database is locked`** اتسجل مرة في سكان 1، واتكرر
   نمط الكتابة الفاشلة في سكان 2 بصيغة تانية (دورة 3).

## الحل المنفذ + القياس
`2fad41f`:
- `web._scan_liveness()` بترجّع `owner_pid`, `heartbeat_at`, `heartbeat_age_s`,
  `stalled` (stale = أكثر من `RECONCILE_STALE_SECONDS` = 120s)، ومربوطة بـ`_scan_snapshot`.
- `_start_heartbeat`: WARNING مرة واحدة عند أول فشل، ERROR عند 3 فشلات متتالية،
  INFO عند الاسترجاع — بدل الصمت.

القياس بعد (تشغيل حقيقي على نفس الهدف، runner محلي بعد سقوط Kali):
```json
{"owner_pid": 9824, "heartbeat_at": "…12:37:19Z", "heartbeat_age_s": 4.7, "stalled": false}
{"owner_pid": 9824, "heartbeat_at": "…12:37:59Z", "heartbeat_age_s": 3.0, "stalled": false}
```
قبل: المفتاح مش موجود أصلًا. بعد: عمر نبضة حقيقي ورقم `stalled` صريح.

اختبارات: `tests/test_scan_liveness_status.py` — 4 OK (نبضة حديثة، نبضة قديمة
= stalled، منتهي ≠ stalled، وفشل متكرر = WARNING واحدة).

## مفتوح/مؤجل
- الـheartbeat نفسه لسه بيتوقف لما الكتابة بتفشل؛ الدورة 3 بتعالج الفشل نفسه.
- إصلاح جذري لأداء الـscan على مشاركة VMware لسه مفتوح.
