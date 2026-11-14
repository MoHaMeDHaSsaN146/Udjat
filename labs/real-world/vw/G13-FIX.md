# G-13 — `id` على endpoint فيه أكتر من input

**التاريخ:** 2026-10-30 · **الهدف المرجعي:** `testaspnet.vulnweb.com`
**الحالة:** ✅ مغلق · **نوع التغيير:** إصلاح عام في `app/scan.py`، مش خاص بالهدف.
**Commits:** `a6dde04` (code+tests) · `67e1582` (docs) · evidence commit في نفس الجولة.

## المشكلة

`scan._input_candidates.add()` كان بيحسب `n_inputs` على مستوى الـendpoint
كله، و`lone_lookup` كان شرطًا لازمًا لقبول `id` رغم إن `_input_playbook`
بيحوّل `id`/`*Id` لـ`sqlmap-injection-probe`.

النتيجة على testaspnet:

- `/ReadNews.aspx?id=0&NewsAd=ads/def.html` — `n_inputs=2`، فـ`id` اترفض.
- `/Comments.aspx?id=0` — `id` + POST form فيه `tbComment`، فـ`n_inputs>1`،
  و`id` اترفض برضه رغم إن `id` هو الـquery selector الوحيد.

الـSQLi على الاتنين مؤكد بالـvariance اليدوي في تقرير الجولة:
`/ReadNews.aspx` 22,848 → 13,444 بايت، و`/Comments.aspx` 16,843 → 13,310
بايت عند `0 AND 2=2` مقابل `0 AND 2=3`. الأداة كانت بتطلع **صفر sqlmap**
على `id`.

## التغيير

- اتشال حساب `n_inputs`/`lone_lookup` من `_input_candidates`.
- اتضاف `_record_selector_name(name)`:
  - `id` و`ids` (case-insensitive)؛
  - `<stem>Id` / `<stem>ID` / `<stem>_id` (نفس `_ID_SHAPED_RE` القديم).
- الـgate بقى:
  `GENERIC_FORM_NAMES` + `not STRONG_FORM_PARAMS` + `not file` +
  `not declared` + `not _record_selector_name(name)`.
- الأسماء generic التانية (`name`, `message`, `title` …) لسه مقفولة.
- مسار الـquote-signal المستقل (5xx / SQL error / استجابة مختلفة) لسه
  بيضيف sqlmap لأي param حتى لو اسمه generic — يعني الدليل المستقل مش
  متجاهَل، لكنه مش شرط لقبول الـrecord selector.

## الاختبارات

`tests/test_endpoint_inputs.py` — **78/78 OK**:

- `test_lone_id_field_is_a_record_selector` — `id` لوحده.
- `test_id_on_a_multi_input_form_is_still_a_record_selector` — `id`+`q`،
  والاتنين candidates، و`id` بيوصل لـsqlmap.
- `test_query_id_survives_a_second_query_parameter` — `id`+`NewsAd`.
- `test_three_random_generic_inputs_stay_closed` — `name`+`message`+`title`
  → صفر candidates.
- `test_generic_names_stay_closed_while_the_record_selector_survives` —
  `name` لسه مقفول، `id` بيسيب.

`tests/test_bridge_queue.py` — **10/10 OK** (الـprobe key والـmulti-class
mapping متغيروش).

**الـsuite الكامل:** `python -m unittest discover -s tests -q` →
**2501 tests, 784.696s, OK (skipped=1)**, صفر failures.
`python scripts/update_docs.py --check` → **Documentation is current.**

**اختبار قديم كان بيثبّت السلوك القديم:** `test_id_on_a_multi_input_form_stays_a_label`
كان بيتوقع إن `id` يختفي لو فيه input تاني. اتعدّل بقصد لـ
`test_id_on_a_multi_input_form_is_still_a_record_selector`، وده موثّق هنا
بدل ما يتشال بصمت.

## إعادة القياس (replay)

السكربت: `labs/real-world/vw/replay_g13.py` — على **نسخة** من
`projects/vw-aspnet-kali-r1`، والـtech matches الأصلية اتسابت. الـpacing:
`1 req/s`, `burst=1`, `inflight=1`، budget store منفصل
(`labs/real-world/vw/budget-g13-replay.sqlite3`).

النتيجة: `_bridge_form_inputs()` أضاف **10 suggestions**:

| playbook | العدد | الملاحظة |
|---|---:|---|
| `sqlmap-injection-probe` | **2** | **`/Comments.aspx ? id` و`/ReadNews.aspx ? id`** |
| `dalfox-xss-probe` | 6 | منهم 2 على `id` من الـmulti-class rule، و4 تكرارات `amp;` لسه G-14 |
| `login-throttle-probe` | 2 | `login.aspx` و`Signup.aspx` (G-19 لسه مفتوح) |

الـquote probe على `id` رجع **HTTP 200** في الاتنين، من غير SQL error في
الـprobe نفسه؛ الـSQLi مؤكد من قياس الـvariance اليدوي مش من الـprobe.
**صفر 429/403، صفر mutation.**

الدليل الكامل: `labs/real-world/vw/g13-replay-result.json`.

## اللي لسه مفتوح

- **G-12** (Microsoft banner/product FPs) — في قائمة الانتظار، مش اتعمل.
- **G-14…G-19** — في قائمة الانتظار، مش اتعملوا.
- **G-14** لسه ظاهر في الـreplay: `amp;NewsAd` و`amp;amp;NewsAd` بيعملوا
  dalfox suggestions مكررة.
- **G-19** لسه ظاهر: `Signup.aspx` اتسجّل login-throttle.
- **الـmutations المعلّقة** (login/Signup SQLi وstored-XSS canary) لسه
  معلّقة وبدون إذن.
