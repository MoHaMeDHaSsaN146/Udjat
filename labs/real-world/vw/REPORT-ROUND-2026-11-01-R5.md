# جولة 5 — 2026-11-01

## نتايج السكان
- سكان حيّ جديد `tf-r6#1` على نفس الهدف (demo.testfire.net)، وصل 43 endpoint في ~30 ثانية،
  وبعدها خليت `projects/tf-r6/project.db` → `-r--r--r--` وسط السكان (بدون إيقاف الخدمة).
- **قبل الإصلاح** (سكان Kali: `tf-r2#1`, `tf-r1`): 248 و95 سطر
  `attempt to write a readonly database`، كلها WARNING، والسكان فضل `running`
  للأبد ومحتسب أدلة فاضية كأنها سليمة.
- **بعد الإصلاح** (`0b9b7c5`) — نفس التجربة بالحرف، من `run.log`:
  ```
  15:08:55 WARNING capture failed for endpoint 5: attempt to write a readonly database
  15:08:55 ERROR   capture worker stopped: project DB writes are failing
                  (attempt to write a readonly database); 41 queued endpoint(s) have no evidence
  15:09:10 ERROR   scan crashed: attempt to write a readonly database
  ```
  أول فشل اتسجل، العامل وقف بعد 3 إخفاقات، و41 endpoint اتصُرّح إنهم بلا دليل.
  ده الإثبات الحيّ اللي الجولة 3 كان ناقصها.

## العيب اللي الدورة دي كشفته
السطر اللي بعد كده:
```
15:09:10 ERROR app.scan: could not mark scan failed: attempt to write a readonly database
```
السكان مات، بس الفشل نفسه مش قادر يتكتب في نفس الـDB المقفولة، فالصف فضل `running`.
وبعد `chmod 644` رجعت الكتابة — وبرضه فضل `running` **80 ثانية كاملة** والخدمة شغالة.
السبب: `reconcile_interrupted_scans()` كان بيحترم `_pid_alive(owner)` كدليل حياة،
والـpid بتاع الخدمة حيّ (هي نفسها اللي بترد على `/docs`) — فسكان thread بتاعه مات
جوه عملية حيّة كان **غير قابل للكشف**، لا بالـpid ولا بالـliveness (اللي بتقرأ النبضة صح).

## الحل المنفذ
`app/web.py` — الـheartbeat (بيتكتب من thread السكان نفسه كل 20s) بقى هو الدليل:
- نبضة قَديمة ≥ `RECONCILE_STALE_SECONDS` (120s) ⇒ الصف بيتقفل **حتى لو الـpid حيّ**.
- نبضة حديثة ⇒ الصف بيتساب.
- صفوف قديمة بلا `heartbeat_at` ⇒ لسه بتحترم الـpid (مفيش دليل بديل).

## القياس (بعد الإصلاح، حيّ على runner شغّال)
حقن صف `running` بـ`owner_pid` = **pid الخدمة الشغالة نفسها (873)** ونبضة `2020-01-01`
في مشروع حقيقي (`tf-r2`)، بدون restart:

| الوقت | الصف |
|---|---|
| t+0s … t+50s | `running` |
| **t+55s** | **`failed`** |

`scan tf-r2#5: owner pid 873 is gone and the last heartbeat is 215705869s old — marked failed (interrupted)`
+ `reconcile: closed 1 interrupted scan(s)`. والـpid 873 فضل حيّ وبيخدم `/docs` بعدها.
قبل الإصلاح: 80s بلا أي تغيير. بعد: ≤60s.

اختبارات: `tests/test_reconcile_loop.py` + `tests/test_scan_liveness_status.py` +
`tests/test_write_guard.py` = **12 OK (skipped=1)** (منهم: قفل صف thread مات جوه عملية
حيّة، وترك صف بنبضة حديثة في نفس العملية).

## مفتوح/مؤجل
- لوج القفل لسه بيقول "owner pid ... is gone" وهو حيّ — نص مضلّل، عايز تصحيح لاحق.
- ماركر خارج الـDB ليفشل السكان فورًا وهو الـDB مقفولة (المقترح في الجولة 5 الأصلي).
- السبب الجذري لتحوّل ملفات المشاريع لـreadonly على مشاركة hgfs.
