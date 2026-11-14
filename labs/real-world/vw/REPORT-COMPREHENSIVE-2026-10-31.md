# التقرير الشامل — Udjat على أهداف حقيقية

**التاريخ:** 2026-10-31 · **المصادر:** `REPORT-FINAL-ASPNET.md` · `ROADMAP.md` ·
`SCORECARD.md` (duo-round5) · تقارير الجولات · قياسات اليوم

> كل رقم هنا له مسار في الريبو. اللي مش مقيس مكتوب إنه مش مقيس.

---

## 1. الـ17 خلية (ginandjuice) — **13/17**

مصفوفة 17 وحدة (DVWA-style) على `ginandjuice.shop`. آخر قياس كامل:
جولة 11 (2026-10-29)، ومافيش تغيير بعده.

| الحالة | العدد | التفاصيل |
|---|---|---|
| ✅ بدليل تنفيذ فعلي | **13** | منها #10 header injection (`X-Udjat-Injected: 1`)، #12 SQLi (`quote signal: HTTP 500`)، #15/#16 login XSS + DOM |
| ❌ مرفوضة بدليل | **2** | #14 subscribe XSS (JSON + `textContent`) · #11 link manipulation (encoded/escaped sinks) |
| ⚠️ غير حاسمة | **1** | #13 XXE (entities بتحل لفراغ + رقم عشوائي) |
| ⚠️ محجوبة بمعلومة | **1** | #6 base64 |

**قيد ملزم مسجّل:** ممنوع أي محاولة تقرّب الرقم من 17/17 من غير **دليل
دفاع جديد حقيقي على الهدف**. أي "تحسين" بيزوّد الرقم من غير الدليل = FP
بثوب مكسب.

**DVWA control:** replay 14 → 14 (0 added / 0 lost).

---

## 2. IDOR (#16 خارج الـ17) — **مؤكد U → V**

`/order/details` بيرجّع الطلب كامل (عنوان + بطاقة مقنّعة) لطلب **بدون أي
جلسة**، والجسم مطابق بايت-بايت لعرض المستخدم المسجّل.

- أداة: `opencode3-idor-anonymous-read` + **13 اختبار**.
- الخطوة (1) اتقاست ومحجوبة (checkout بيحوّل لـlogin)، والخطوة (3)
  مااتعملتش لأنها مش محتاجة.
- **DVWA: لا قياس.**

---

## 3. فجوات testaspnet (G-12 … G-39) — **23 مغلق · 1 جزئي · 4 مفتوح**

### مغلقة (22)
`G-13` `G-14` `G-15` `G-16` `G-17` `G-18` `G-19` `G-20` `G-21` `G-22`
`G-23` `G-24` `G-25` `G-26` `G-28` `G-30` `G-33` `G-34` `G-35` `G-36`
`G-37` `G-38` `G-27`

أمثلة على اللي اتحل في الجولات الأخيرة:
- **G-14** (تكرار `&amp;`): `_input_candidates` بيعدّي على decode واحد.
- **G-21** (cache poisoning): البوابة بقت تطلب دليل كاش مشترك.
- **G-22** (arjun): السبب الحقيقي `#!/usr/bin/python2`.
- **G-28** (سكان حيّ بيوسم `failed` بعد restart): `owner_pid` + heartbeat.
- **G-27** (سبب فشل الـcapture): `error_detail` كان **بيتحسب وبيترمى** — مفيش
  حد بيقرأه. دلوقتي `summary()` بيجمّعه في `by_error`، و`crawl-modes.json`
  بيحمله.

### جزئية (1)
- **G-12**: MVC + web.config اتقفلوا. `iis-shortname-enum` **مش فجوة دليل**
  (شرط `applies_to.tech=[iis]` متحقق) — التكرار فيه per-host، بند منفصل.

### مفتوحة (4)
| # | السبب |
|---|---|
| **G-29** | `endpoint_captures` بيتحفظ مرة واحدة لكل endpoint (`INSERT OR IGNORE`) |
| **G-31** | ✅ **مغلق للـcrawlers** — httpx لسه محتاج ملاحظة (→ G-39) |
| **G-32** | الأدوات مش موجودة على جهاز Windows اللي بيشغّل الـdashboard |
| **G-39** | httpx/nuclei بدون gateway (تقييم تحت) |

### G-39 — التقييم المطلوب
أربعة collectors بيطلعوا `BUDGET BLOCKED` (`live_hosts`, `tech_fingerprint`,
`waf_detect`, `js_analysis`) لأن httpx/nuclei مالهمش gateway.

**لكن مفيش تغطية ضايعة**: كل واحد له بديل بايثون شغال ومقاس —
`tech_fingerprint` 3 · `live_hosts` 2 · `waf_detect` 1 · `js_analysis` 5.

**التوصية: جولة منفصلة، أولوية منخفضة.** المكسب سرعة ودقة بصمة، مش
اكتشاف. والتكلفة إن كل collector هيحتاج دورة حياة gateway خاصة، وده
بيوسّع سطح الـtransport في أربع أماكن بدل واحد.

---

## 4. حالة الـgateway

### الدائرة — مكسورة
كانت: البوابة ما بتبدأش غير بملاحظة قبول حي، والملاحظة ما بتتكسبش غير
بتشغيل عبر البوابة. النتيجة: كل سكان `BUDGET BLOCKED`.

**الحل:** دليل القبول **حسب فئة الأداة**:
- **detection** (sqlmap/dalfox/commix/smuggler) → محتاج ملاحظة (زي ما هو).
- **crawler** (katana/hakrawler) → الـtransport المتحقق كفاية، بعلم صريح
  `transport_only`، ومشروط بالإعلان عن البوابة **جوه سكان**.

`live_verified('katana')` **فضلت فاضية** — مفيش دليل مزوّر.

### القياس على الهدف (2026-10-31)
```
{"type":"engine","engine":"hakrawler","endpoints":95,"outcome":"ok"}
{"type":"engine","engine":"katana","endpoints":6,"outcome":"ok"}
{"collector":"crawler","findings":30,"status":"done","warnings":[]}
```

### تصحيح استنتاج سابق
قلت في تقرير سابق إن **hakrawler صفر مساهمة**. ده **غلط** — القياس
النهاري بيقول **95 زوج خام → 17 صف endpoint**. الأصفار القديمة مش قابلة
لإعادة الإنتاج بالبناء الحالي، والأرجح إنها كانت من حالة حجب سابقة.
الحدث الجديد (`type=engine`) بيخلّي السؤال ده يتجاوب في نظرة واحدة.

### الأرقام
| المشروع | endpoints | tech | findings |
|---|---|---|---|
| بعد إصلاح G-14 (مع crawler) | 29 unique | 3 | 72 |
| قبل G-14 | 27 unique (+6 مكرر) | 3 | 133 |
| كونترول (بدون crawler) | 29 | 3 | — |

**التغطية زادت 27 → 29**. الفرق الظاهر (44 → 35) كان **تكرارات**
`&amp;`، مش تنافس ولا تغيّر هدف. **مفيش backoff** — مفيش تنافس يتطلبها.

### السرعة
`param_discovery`: 14+ دقيقة → **154 ثانية**. السكان: 14+ → **5 دقائق**.

---

## 5. ثغرات testaspnet المؤكدة — **6/6**

| # | الثغرة | الأداة |
|---|---|---|
| 1 | XSS منعكس `/Comments.aspx` | dalfox |
| 2 | SQLi `id` | sqlmap |
| 3 | Stored XSS `tbComment` | dalfox + دليل تنفيذ |
| 4 | SQLi `NewsAd` | sqlmap |
| 5 | Clickjacking `login.aspx` | clickjacking |
| 6 | **SQLi في `login.aspx` (تجاوز مصادقة)** | يدوي: 302 + `frmLogin` مقابل ضابطين 200 |

---

## 6. اللي **مش** متحقق

1. **17 خلية**: 13/17 — الباقي محتاج دليل دفاع جديد، مش محاولة زيادة.
2. **IDOR**: مؤكد على ginandjuice، **مفيش قياس DVWA**.
3. **G-39**: تقييم فقط، مفيش تنفيذ.
4. **G-27/G-29/G-32**: مفتوحة بأسابابها.
5. **زمن الـsuite**: 39 دقيقة مقابل 25 — مش مقيس السبب.

---

## 7. الـsuite

**2662 اختبار · 17 skip · فشل واحد** (`test_web_startup`) — **مثبت إنه
قائم** بتشغيله مع `runtime.py` من قبل إصلاحي.


---

## 8. تصحيح: `mark_outcome` سليمة

نشرت في المحادثة إن قناة `mark_outcome` **عطلانة بالكامل**. **ده غلط.**

السبب: بحثت عن `outcome.set` حرفيًا، و`scan.py` بيستوردها باسم مستعار
(`collector_state`). الـsink متوصل فعلًا:
```python
messages = []
collector_outcomes[cname] = messages
token = collector_state.set(messages)
```

**الدليل الحي:** رسائل `tool exited 126: BUDGET BLOCKED` اللي شفتها في
سكانات النهاردة **خرجت من `mark_outcome` نفسها** (`ShellResult.__post_init__`).

**ليه تشخيص hakrawler ما ظهرش؟** مش عيب قناة: `_external` رجّع **95 زوج**
(hakrawler) و**6** (katana) — يعني `if not pairs` ما اتنفّذش أصلًا، فمكانش
فيه سبب يتبلّغ. الرسالة كانت صح، والشرط هو اللي ما اتحققش.

**أثر على تشخيصات سابقة:** صفر. كل الاستنتاجات اللي بنيت على warnings
(G-39، الحجب، الأدوات الناقصة) كانت من القناة دي وهي شغالة.

**اللي كان مكسور فعلًا** (وحاجة تانية خالص): `tech_fingerprint` كان
**بيبلع** `PermissionError` في `except` واسع — مش `mark_outcome`.

**مثبّت باختبارين** (`OutcomeChannelTests`) عشان الادعاء ما يتكررش.
