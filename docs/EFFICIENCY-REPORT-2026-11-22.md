# إزاي الأداة تبقى أكفأ في اكتشاف الثغرات من غير أي تدريب LLM

**الخلاصة:** المكسب مش من موديل أذكى. المكسب من تلات حاجات كلها قابلة للتنفيذ كبيانات أو قياس: packs ليها preconditions/oracle/control، وكارت كفاءة لكل technique، وpreconditions متطورة بدل قائمة كلمات.

## 1) أعلى 5 technique packs (بالأولوية)

| # | Pack | ليه بيرفع الاكتشاف | المصدر الحقيقي |
|---|---|---|---|
| 1 | `idor-numeric-neighbour` + tenant matrix | BOLA/عزل المستأجرين هو أكتر عيب API شيوعًا، والـmatrix adapter بقى بينفذه حي على لاب بمستأجرين. أعلى عائد فوري. | OWASP API1:2023 · WSTG 4.5.4 · CWE-639 · [PortSwigger access control](https://portswigger.net/web-security/access-control) |
| 2 | `mass-assignment-field-injection` | الحقول المخفية (`isAdmin`, `role`, `tenant_id`) بتتقبل وتتقرأ تاني؛ الاختبار read-only (إرسال حقل زائد ثم قراءة الكائن). | OWASP API6:2023 · CWE-915 · [PortSwigger API testing](https://portswigger.net/web-security/api-testing#mass-assignment-vulnerabilities) |
| 3 | `jwt-jwk-kid-injection` | `jwk`/`kid`/algorithm confusion بتتحول من "اقتراح" لـpack بعقد واضح؛ AUTHN بتفضل `requires_approval` مع dossier. | [PortSwigger JWT](https://portswigger.net/web-security/jwt) · CWE-347 · RFC 7515/7517 |
| 4 | `oauth-redirect-uri-bypass` | `redirect_uri`/account linking من أكتر أسباب account takeover في SSO؛ pack واحد يغطي العائلتين. | [PortSwigger OAuth](https://portswigger.net/web-security/oauth) · RFC 6749 §3.1.2 · CWE-601 |
| 5 | `graphql-field-authz` | BOLA/BFLA على مستوى الحقل داخل استعلام متداخل؛ كتير من السكانرات بتقف عند introspection. | [PortSwigger GraphQL](https://portswigger.net/web-security/graphql) · OWASP API5:2023 · CWE-863 |

**ملاحظة أولوية:** cache poisoning وHTTP desync أعلى تأثيرًا، لكن أقل شيوعًا وأكبر blast radius؛ مكانهم tier تالي (protocol packs) مش الخمسة الأولى لكفاءة الاكتشاف.

## 2) الـmetric: Technique Efficiency Card

لكل pack، وبيتسجل لكل run في `metrics/technique_runs.jsonl`:

| المقياس | المعادلة | ليه |
|---|---|---|
| `precision@confirmed` | `confirmed_true / (confirmed_true + false_positive)` | هل الـconfirmed بيستاهل؟ |
| `candidate_yield` | `candidates_on_vulnerable / runs_on_vulnerable` | كفاءة الوصول لإشارة أولية، قبل التأكيد. |
| `confirmed_survival` | `retests still confirmed / confirmed retested` | هل النتيجة بتعيش بعد retest مستقل؟ |
| `replay_rate` | `same verdict on stored sequence / replays` | هل الدليل قابل لإعادة الإنتاج؟ |
| `requests_per_finding` | `requests / confirmed_true` | تكلفة الاكتشاف. |
| `coverage_yield` | `evidence-backed cells / declared cells` | تغطية، مش عدد findings. |

**قاعدة ترقية:** pack ما يوصلش `trusted` غير لو `precision@confirmed ≥ 0.8` و`confirmed_survival ≥ 0.8` على 10 runs على الأقل؛ غير كده يفضل `tested`/`draft`.

**بدأنا التسجيل فعلًا:** الملف فيه 4 runs seed — IDOR وGraphQL وJWT من D1 fixture، وmatrix من D2 lab — بالحقول: `run_id`, `pack_id`, `target`, `ground_truth`, `verdict`, `evidence_id`, `requests`, `controls_passed/total`, `retest`, `operator_verified`, `recorded_at`.

## 3) الـhypothesis rules — إيه اللي محتاج يتوسع

الحالي: `TechniquePack.preconditions` قائمة tokens مسطحة (`identity_a_owns_object`, …)، و`prioritization.graph_hypotheses` مجرد تعداد مسارات؛ مفيش ليدجر فرضيات حقيقي. التوسعة المطلوبة (كلها YAML):

```yaml
preconditions:
  all_of:
    - fact: identity.owns_object
      identity: "$a"
      object: "$obj"
    - fact: tenant_differs
      left: "$b.tenant"
      right: "$obj.tenant"
controls:
  - probe: "GET {object} as $a"
    oracle: status_delta
    expect: 200
  - probe: "GET {random_object} as $a"
    oracle: status_delta
    expect: 404
min_evidence: E2          # confirmed مستحيل تحت المستوى ده
requires_approval: false
max_requests: 20
```

أربع توسعات:
1. **متغيرات وبوليان:** `$a`, `$b`, `$obj` مع `all_of`/`any_of`/`not` — عشان القاعدة تقول `tenant(b) != tenant(obj)` بدل token نصي.
2. **Controls/falsifiers كبيانات:** probe + oracle + expected، مش جملة prose؛ والـrunner يرفض خطة من غير control.
3. **`min_evidence` (E0–E4):** pack ميعلنش `confirmed` تحت المستوى اللي حدده؛ يمنع "similarity = confirmed".
4. **تسلسل وميزانية:** `after`/`token_from` للسلاسل، و`max_requests`/`stop_on_first_evidence`/`requires_approval` للسلامة.

**السطر الأخير:** الخمسة packs + الكارت بيحولوا "التغطية" من ادعاء إلى رقم، والـpreconditions المتطورة بتمنع الـpack إنه يبقى نصيحة عامة.
