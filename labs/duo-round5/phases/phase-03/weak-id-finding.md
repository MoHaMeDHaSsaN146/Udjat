# weak_id — القياس الحقيقي، والسقف

**التاريخ:** 2026-10-27 · **Agent A** · `dvwa14-p0-low` / `dvwa14-p0-impossible`

## 1. الوضع الحالي في الـbenchmark

`weak_id` = `none` في الأربع levels. الـbridge (`_bridge_session_and_csrf`) بيكتب
`weak-session-id-probe` بس على مسار `/` مع `kind=discovered_cookie`، والـmodule
على `/vulnerabilities/weak_id` — فالـmatch مش بيتحسب.

## 2. ليه الـbridge مش كشف

`_bridge_session_and_csrf` بيدق على **اسم** الكوكي:

```python
SESSION_COOKIE_RE = re.compile(r"sess|^sid$|_sid|sid$|jsession|aspsession|asp\.net", re.I)
```

مفيش قراءة قيمة، ولا إنتروبي، ولا attribute. أي target حقيقي عنده `PHPSESSID`
أو `JSESSIONID` بياخد الاقتراح. ده false positive، **ومش كشف weak ID**.

## 3. هل القدرة موجودة؟

**أيوه.** `app/detection_probes.py:181 check_weak_session` بيعمل بالظبط الصح:
6 عينات، 3 تدريب + 3 تحقق، اختبار تسلسل حسابي، وبيسجل الأعداد فقط ومش القيم.
والـplaybook بيوصفه: `auto_try: false`, `requires_second_confirmation: true`.

**فالفجوة مش في المنطق — الفجوة في إنه محتاج موافقة قبل ما يشتغل، والـscan مش بينادي عليه.**

## 4. القياس الفعلي على الهدف

الصفحة فيها:

```html
<form method="post">
    <input type="submit" value="Generate" />
</form>
```

فورم POST من غير `action` ومن غير أي حقل مسمّى — عشان كده `inputs.parse_forms`
بيرجّع `[]`، والـcapture مابيسجلش الفورم، ومفيش أي إشارة إن الصفحة دي بتولّد كوكي.

6 طلبات POST متتالية، بالجلسة الحقيقية:

| level | القيم | الفرق | الحكم |
|---|---|---|---|
| **low** | `1, 2, 3, 4, 5, 6` | `[1,1,1,1,1]` | **تسلسل حسابي — confirmed** |
| **impossible** | `4083c0d5…`, `bf9e51e7…`, `785785b3…`, … | — | **40 hex عشوائي — inconclusive** |

## 5. السقف — وده أهم جزء

- **low:** الكشف حقيقي وممكن. الـdetector الموجود هيقول `confirmed`. المطلوب بس
  إذن بتشغيله أثناء الـscan. **+1 خلية.**
- **impossible:** مفيش تسلسل. والـplaybook نفسه بيقول:
  *"Random-looking values are inconclusive, not a pass."*
  يعني `weak_id` عند `impossible` **مش قابل للكسب بأمانة**. أي رقم بيقول غير كده
  هو false positive.

**فـ`weak_id` مش 4 خلايا. هي خلية واحدة عندي (low) — وواحدة عند B لو medium
طلع متسلسل، وصفر عند high/impossible إلا لو الهدف نفسه اتغير.**

## 6. القرار المطلوب (Hard Rule 8)

تشغيل `check_weak_session` جوّه الـscan معناه **6 طلبات POST فعلية** لكل مسار
مرشّح. ده نشاط نشط، والـplaybook بيقول `requires_second_confirmation: true`.
يعني ده قرار سياسة، مش قرار هندسي — ومش من حقي أقلبه في صمت.

**الاقتراح:** flag صريح `UDJAT_WEAK_ID_PROBE`، **مقفول افتراضيًا**. لما يتفتح،
الـscan بيعمل العينات ويكتب الـmatch **بس** لما التسلسل يتأكد. الرقم اللي
هيتحسب في الـbenchmark بيتكتب جنبه إنه اتقاس والـflag مفتوح.

**ومتحاولش** تكسب `impossible` بأي حيلة. الهدف دفاعه حقيقي.

## 7. الـfalse positive الحالي

الـbridge الحالي بيكتب اقتراح على أي host عنده session cookie — ده أسوأ FP في
الـpipeline. لازم يتصلّح في نفس المرحلة: إما يتوقف عن كتابة الـmatch ويبقى
شرطًا داخليًا، أو يتطلب تأكيد الإنتروبي.
