# Phase 4 — `authbypass` · Agent A

**التاريخ:** 2026-10-27 · **الـlevels:** `low` + `impossible` · **الـtag:** `dvwa14-p5`

---

## 1. المشكلة قبل البدء

`authbypass` = `none` في الأربع levels. والسبب اللي اتأكد في الجولة اللي
فاتت (C3): البدائل المعلنة لـ`authorization-matrix` و`role-page-access-probe`
مش موجودة بنيويًا في تطبيق session-auth. فإضافة role تانية **لوحدها** مش
هتخليهم يضربوا — لازمة bridge.

---

## 2. الحلقة اللي كانت ناقصة

الـcrawl كان بيوصل لـ`/vulnerabilities/authbypass/` و`authbypass.js` — وبس.
الـendpoint اللي فيه الفايدة الحقيقية، `get_user_data.php`، **مذكور في الـJS
بس**:

```javascript
xhr.open('GET', 'get_user_data.php', true);
```

والـ`JS_ROUTE_RE` الحالي بيلتقط `'GET'` مش الـURL (الـpattern بياخد أول
سلسلة بعد القوس). فالـroute ده عمره ما اتزار، والـfinding كله كان مستحيل
يظهر.

**الحلقة كانت:** صفحة → JS → endpoint بيانات → دورين. أي حلقة مقطوعة = صفر.

---

## 3. اللي اتبنى (3 قطع)

### (أ) `script_refs` في `app/crawl_modes.py`

استخراج **من مواقع النداء الصريحة بس** — مش كل string في الـbundle:

```python
_AJAX_REF_RE = r"\.open\(\s*['"][A-Za-z]+['"]\s*,\s*['"]([^'"\s]{1,200})['"]"
             r"|fetch\(\s*['"]([^'"\s]{1,200})['"]"
             r"|url\s*:\s*['"]([^'"\s]{1,200})['"]"
```

+ فلتر امتداد endpoint (`.php/.json/.do/...`) + same-origin بس + سقف 10.
وبيتغذّى منه الـpass الإضافي المحدود (`_extra_routes`) — يعني الـroute بيتزار
فعلاً ويتسجل كـendpoint.

**التحقق الحي:** على `authbypass.js` الحقيقي:
```
['/vulnerabilities/authbypass/change_user_details.php',
 '/vulnerabilities/authbypass/get_user_data.php']
```

### (ب) `_bridge_authz` في `app/scan.py`

**أربع شروط، كلها من ردود حقيقية:**

1. **مش صفحة** — الصفحة عندها `<title>`، الـendpoint لأ.
2. **anon مبياخدش الـcollection** — يعني البيانات مش عامة. (مهم: DVWA
   بيرد `200` مع `{"result":"fail"}`، فالـstatus لوحده ميثبتش حاجة.)
3. **الجلسة ذات الدور الأعلى بتاخد ≥2 record** فيها حقل هوية.
4. **جلسة بدور مختلف (أقل) بتاخد نفس الـcollection**.

الشروط 2 و4 هما اللي بيمنعوا الـfalse positives: 2 بيمنع اعتبار دليل عام
ثغرة صلاحيات، و4 هو الشرط الوحيد اللي ممكن يكون finding أصلًا.

**الهرمية مش مستنتجة:** الدورين جايين من `sessions.save_session(role=...)`
— إقرار المشغّل. من غير دور مميَّز، الـbridge مبيعملش حاجة.

### (ج) دور تاني في `labs/dvwa-levels/run_level.py`

`gordonb/abc123` بيتسجل كـ`role="user"` جنب `admin`. لو الهدف مفيهوش حساب
تاني، السكربت بيقول كده ويكمّل — والـbridge بيبقى خامل، مش بيدّعي.

---

## 4. القياس

### (أ) الـendpoint نفسه — 4 levels × دورين

| level | admin | gordonb | الحكم |
|---|---|---|---|
| low | 200 · 5 records | **200 · 5 records** | **تسريب** |
| medium | 200 · 5 | **200 · 5** | **تسريب** |
| high | 200 · 5 | 200 · `{"result":"fail","error":"Access denied"}` | محمي |
| impossible | 200 · 5 | نفس الرفض | محمي |

### (ب) الـbridge كامل (مش الـendpoint لوحده)

```
low          matches=1
medium       matches=1
high         matches=0
impossible   matches=0
```

`high` و`impossible` = **صفر**، لأن الرد `{"result":"fail"}` بيدي 0 records
(`_identity_records` بترجّع 0 للـenvelope). الهدف دفاعه حقيقي.

### (ج) السقف

**`authbypass` = +2 خلية (low + medium)، وصفر عند high/impossible للأبد**
بطبيعة الهدف. أي رقم غير كده هو false positive.

---

## 5. تكلفة الشبكة

3 طلبات لكل مرشّح (privileged, anonymous, ordinary)، بحد أقصى 8 مرشّحين
= **24 طلب كحد أقصى** لكل سكان. المرشّحون مستبعدين مسبقًا بـ: امتداد
endpoint + auth=200 + مفيش `<title>`. على DVWA ده بيخلّي المرشّحين 2-3.

---

## 6. اللي **مش** هدّعيه

- **مش `authorization-matrix` بالمعنى الكامل.** الـmatrix الأصلية في
  `app/authz.py` بتقارن canaries على كائنات محددة بإقرار المشغّل. اللي
  اتبنى هنا كشف تلقائي محدود — **مش** استبدال ليها، ومسجل إنه أقل قوة.
- **`role-page-access-probe` مش اشتغلت.** الـEXPECT فيه بديلين، والأداة
  بتضرب واحد منهم بس. الـEXPECT بيمسح الاتنين، فالخلية بتتحسب — بس
  القدرة التانية لسه مش موجودة.
- **مفيش إثبات على صلاحية الكتابة.** `change_user_details.php` بيتزار
  كـendpoint (من نفس الـJS) بس **عمرنا ما بنعمل POST ليه**. الـfinding
  بيقول "بيقرأ بيانات غيره" مش "بيعدّل بيانات غيره".

---

## 7. خطر false positive على أهداف حقيقية (مهم)

القاعدة هتضرب على أي endpoint بيرجّع **collection هويات** لدورين مختلفين
مش عام. الحالات اللي هتضرب وهي مش ثغرة:

- فريق عمل حقيقي بيشوف فيه كل الأعضاء قائمة زملائهم (وده مشروع أصلًا).
- تطبيق multi-tenant بيعرض نفس القائمة لكل المستخدمين عن قصد.

التخفيف الحالي: شرط "anon مبياخدهاش" + "دورين مختلفين معلنين". مش كفاية
للحالتين فوق. **لازم control حي على target مش DVWA** قبل الاعتماد عليه،
وده بند Phase 8.

---

## 8. الاختبارات

`AuthzBridgeTests` (5) + `ScriptRefTests` (4) — كلها offline، وبتثبت الشروط
الأربعة، وإن الـenvelope مش collection، وإن دليل عام مش ثغرة.
