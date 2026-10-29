# Phase 7 — توصية رسمية: `csp` في الـbenchmark

**من:** Agent A · **التاريخ:** 2026-10-27 · **الحالة:** مستنية قرار الـlead في `CONFLICTS.md`

> هذا الملف **توصية**، مش تغيير. لم يُعدَّل أي `EXPECT` ولا أي playbook.

---

## 1. الادعاء

الـ`EXPECT` الحالي لـ`csp` هو:

```python
"csp": ["opencode4-csp-report-only"],
```

و`opencode4-csp-report-only` يوصف حالة **`Content-Security-Policy-Report-Only`**
— أي سياسة في وضع المراقبة فقط. **الهدف لا يبعث هذا الهيدر إطلاقًا.**

## 2. الدليل — من الـcaptures المخزّنة، الأربع levels

فحصت كل الـsides المخزّنة (125 / 127 / 131 / 125):

| level | `content-security-policy` | `content-security-policy-report-only` |
|---|---|---|
| low | `script-src 'self' https://pastebin.com hastebin.com www.toptal.com exa…` | **0** |
| medium | `script-src 'self' 'unsafe-inline' 'nonce-TmV2ZXIgZ29pbmcgdG8gZ2l2ZSB5b…` | **0** |
| high | `script-src 'self';` | **0** |
| impossible | `script-src 'self';` | **0** |

**صفر occurrences** للـReport-Only في الأربع levels. يعني الـEXPECT الحالي
بيطلب من الأداة تطابق شيء غير موجود على الهدف — مش ضعف كشف، **عيب تعريف**.

## 3. تصحيح جوهري (2026-10-28 01:10) — توصيتي الأولى كانت **غلط**

النسخة الأولى من الملف ده قالت إن `csp-permissive-script-policy` "بيضرب عند
medium وده صح"، وعلّلت كده بجملة: *"وجود `'unsafe-inline'` مع `nonce` بيلغي
حماية الـnonce"*. **الجملة دي مقلوبة.** الصح في CSP Level 2/3:

> لو فيه `nonce` أو `hash` في `script-src`، المتصفح **بيتجاهل**
> `'unsafe-inline'` تمامًا. ده backwards-compat: المتصفحات القديمة اللي مش
> بتفهم الـnonce تستخدم `unsafe-inline`، والحديثة بتتجاهله.

يعني سياسة DVWA عند medium:

```
script-src 'self' 'unsafe-inline' 'nonce-TmV2ZXIgZ29pbmcgdG8gZ2l2ZSB5b3UgdXA='
```

فعليًا بتتصرّف في أي متصفح حديث كأنها:

```
script-src 'self' 'nonce-TmV2ZXIgZ29pbmcgdG8gZ2l2ZSB5b3UgdXA='
```

ودي سياسة **قوية**، مش permissive.

### الدليل التجريبي

`csp_relaxations()` (في `app/scan.py:1729`) هو اللي بيغذّي الـbridge. شغّلته
على الأربع سياسات:

| الحالة | الـrelaxations المرجّعة |
|---|---|
| DVWA low (allowlist واسعة) | `[]` |
| DVWA medium (`unsafe-inline` + nonce) | `["'unsafe-inline' (nonce/hash also present)"]` |
| DVWA high / impossible | `[]` |
| firingrange (`strict-dynamic` + nonce + unsafe-inline + unsafe-eval) | `["'unsafe-inline' (nonce/hash also present)", "'unsafe-eval'", "scheme-only source"]` |

وشغّلت الـbridge فعليًا على `dvwa14-medium` (نسخة، صفر مسح جديد):

```
header  1 suggestion(s)
- csp-permissive-script-policy   discovered_header  192.168.1.13/vulnerabilities/csp/
    ["'unsafe-inline' (nonce/hash also present)"]
```

**النتيجة:** الـplaybook بيضرب عند medium **بالسبب الغلط الوحيد**. الـ+1
اللي كنت باقترحه هو **false positive** — بالظبط نفس الخطأ اللي بقبض عليه في
`csrf` (REQUEST-003).

### تصحيح خيار `low` كمان

كنت فاكر إن allowlist الواسعة عند low هتتضرب. **لأ** — `csp_relaxations`
بيرجّع `[]` لسياسة low، فالـplaybook مش بيضرب هناك أصلًا. يعني التوصية
الأولى كانت غلط في الاتجاهين: بتدّي +1 عند medium (FP) وبتدّي صفر عند low
(صح، بس لسبب مختلف عن اللي كتبته).

## 4. التوصية المعدّلة

**البديل أ — `UNSCORED` (مفضّل الآن):**

```python
UNSCORED["csp"] = "target sends no CSP-Report-Only header; the substitute
                   playbook's only trigger is a relaxation browsers ignore"
```

`csp` يخرج من المقام زي `captcha`. المقام يبقى 15 module، وصفر FP.

**البديل ب — إصلاح الـdetector الأول، بعدين نقرر (أنضف تقنيًا):**

`csp_relaxations()` في `app/scan.py` (ملفي) لازم يتوقّف عن اعتبار
`'unsafe-inline'` relaxation لما يكون فيه nonce/hash. ده **مش** تعديل
benchmark — ده إصلاح دقة في الأداة.

**الأثر المتوقع لو اتعمل:** `csp-permissive-script-policy` هيبطل يضرب عند
DVWA medium → `csp` يفضل `--` → **صفر مكسب في الـbenchmark**. عند firingrange
هيفضل يضرب، لأن `'unsafe-eval'` **مش** بيتلغي بالـnonce وهو ضعف حقيقي.

**مش عملته دلوقتي** لأن Phase 7 قرارها للـlead، ولأنه تغيير في detector
مش في الـEXPECT. بس ده اللي أنصح بيه لو الـlead عايز الحل الصح بدل الـUNSCORED.

**البديل ج — `"csp": ["csp-permissive-script-policy"]`:** **سحبتُه.**
بيضيف خلية واحدة بـFP. مرفوض تحت قاعدة "85% حقيقي > 99% وهمي".

## 5. ما رفضته صراحة

**مش هحاول أخلّي `opencode4-csp-report-only` يضرب.** مفيش هيدر، ومفيش
`report-uri`، فأي match هيكون اختراع.

**وكمان رفضت توسيع الـdetector** عشان يضرب عند `low`. سياسة `low` بتسمح
بـ`pastebin.com` و`hastebin.com` — وده فعلًا permissive. لكن إضافة قاعدة
"أي host خارجي في `script-src` = relaxation" هتولّع على كل موقع بيستخدم CDN
شرعي (googleapis / cloudflare / jsdelivr)، وده false-positive machine على
أهداف حقيقية. الفايدة خلية واحدة، والتكلفة تلويث كل تقرير. مش صفقة عادلة.

## 6. الخلاصة الصادقة

- **مش مكسب للأداة.** الأداة كانت شايفة الـCSP الصح من الأول؛ الـbenchmark
  هو اللي بيسأل السؤال الغلط.
- **توصيتي الأولى كانت فيها FP، وسحبتها.** لو كنت قدّمتها للـlead زي ما هي،
  كان الرقم هيزيد خلية واحدة بالغلط — وده بالظبط اللي البرومبت منعني منه.
- **الرقم الصادق لـ`csp` هو صفر في الأربع levels**، وأقصى حاجة أخلاقية
  تتقال إنه **عيب benchmark** (زي `javascript` و`cryptography`).
- القرار للـlead، والـphase دي **مش مقفولة** لحد ما يتسجل في `CONFLICTS.md`.
