# demo.testfire.net — المحاولة 4 من 5 (إصلاح الـqueue + POST /doLogin)

**التاريخ:** 2026-10-29 · **الوضع:** read-only + POSTان معتمدان على `/doLogin`
· **pacing:** `rate=1/s`, `burst=1`, `inflight=1` · **صفر OAST · صفر 429.**

## 1. إصلاح الـqueue (false negative + تكرار)

| # | التغيير | ليه |
|---|---|---|
| 1 | `_bridge_probe_key(host, candidate, row, playbook)` — مفتاح الاقتراح بقى (host، **مسار الـaction**، الميثود، **اسم الـparam**، الفئة) | المفتاح القديم كان (host، مسار الصفحة، الفئة): 13 صفحة فيها نفس فورم البحث → 13 اقتراح متطابق، وفي نفس الوقت بارامترين على نفس الصفحة كانوا بيتلخبطوا في اقتراح واحد |
| 2 | `_input_playbooks()` بترجع كل الفئات اللي عليها دليل؛ `_input_playbook()` القديمة ما اتغيرتش | `query` = مرشح SQLi بالاسم **و**مرشح انعكاس بالنوع؛ الخريطة القديمة (فئة واحدة) ضيّعت الـXSS |
| 3 | إضافة `dalfox` فقط لما الفئة الأساسية sqlmap والنوع انعكاسي (text/search/url/email/tel/number/query) | الفئات sink (upload/command/traversal/redirect) تفضل فئة واحدة — مفيش دليل على انعكاس |

**الاختبارات:** `tests/test_bridge_queue.py` **10/10** · مجموعة الملفات المتأثرة
(`endpoint_inputs`, `quote_reject_gate`, `quote_error_signal`, `lfi_probe`,
`phase14`, `bridge_queue`, `port_target_scope`) **253 اختبار OK**.

### القياس على findings المحاولة 3 (نسخة، مش الأصل)

`labs/real-world/tf-r1/replay_bridge_r3.py`: ينسخ المشروع، يمسح
`playbook_matches` + `discovered_param`، ويعيد تشغيل الـbridge:

| قبل | بعد |
|---|---|
| 22 اقتراح · sqlmap **13** على `search.jsp?query` · **صفر** dalfox عليه | 13 اقتراح · sqlmap **1** · dalfox **1** على نفس الـparam |

## 2. المحاولة 4 (نفس الأمر، مشروع جديد)

```
[+] scan 1 partial — hosts=1 endpoints=87 tech=0 findings=101
[+] suggestions: 13
```

| المقياس | المحاولة 3 | المحاولة 4 |
|---|---|---|
| endpoints / captures | 87 / 87 | **87 / 87** |
| findings | 111 | 101 (أقل 12 تكرار `discovered_param` + 2) |
| suggestions | 22 | **13** |
| sqlmap | 13 (كلها تكرار) | **1** |
| dalfox | 6 | **9** |
| mدة | ~10 دقائق | ~12 دقيقة (param_discovery) |

**`/search.jsp?query` بقى عليه sqlmap + dalfox مع بعض** — ده اللي كان مطلوب.
وكمان `sendFeedback?subject` و`comments` ظهروا كاقتراحات XSS بعد ما المفتاح
بقى يشمل اسم الـparam (قبل كده كان واحد منهم بس بيتسجل).

## 3. POST /doLogin — مقارنة control ضد SQLi (POSTان فقط)

| الطلب | الرد |
|---|---|
| `uid=udjat_probe&passw=udjat_probe` (control) | **302 → login.jsp** |
| `uid=' OR '1'='1&passw=x` | **302 → login.jsp** (نفس الرد بالحرف) |

**لا إشارة.** الفرق بين رد الفشل ورد النجاح هو الـLocation، والاتنين متطابقين.
السبب المحتمل إن الـpayload ناقص تعليق يقطع شرط كلمة السر
(`' OR 1=1-- `)، وده **محاولة تالتة على نفس الـendpoint** — موقوفة لحد
موافقة منفصلة حسب طلبك. مسجّلة TF-1 في ROADMAP.

## 4. ROADMAP

- **TF-3** `param_discovery` بيتجاوز `RUN_DEADLINE` جوه الـminer (~10–12 دقيقة
  عند 1 req/s) — مفتوح.
- **TF-4** `live_hosts` لسه بيفلتر `is_in_scope(bare host)` — مفتوح.
- **TF-2** dedupe/XSS — ✅ اتصلح واتقاس.

## 5. الحالة

الأداة بتوصل الهدف وبتقترح 13 اقتراحًا منطقيًا، منهم **مطابق لثغرة موثقة**
(XSS على `search.jsp?query`). لسه مفيش finding أمني مؤكد من الأداة نفسها على
Altoro (كل الـfindings INFO؛ التأكيد كان بقياسي المستقل read-only).
