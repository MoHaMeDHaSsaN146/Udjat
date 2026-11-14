# Contributing write-ups to the disambiguation corpus

This document is the **only** accepted shape for material that goes into
`data/writeups/corpus.jsonl`. It is written for two audiences that must follow
the same rules: a human operator, and an AI that is asked to summarise or
extract from a source document.

The corpus exists for one narrow job: given evidence Udjat already observed,
say **which class it looks like**, as a probability over the candidate classes
that the Tier engine could not separate. A dirty corpus does not degrade this
gracefully — it teaches the layer to prefer the wrong class with confidence.
That is worse than having no layer at all. Hence the strictness below.

---

## 1. What a corpus entry is, and is not

An entry is **one confirmed class assignment for one described piece of
evidence**. It is not a summary of a write-up, not a blog post, not a list of
techniques, and not a tutorial.

- One source document may yield **several** entries, but only if it describes
  several **distinct** evidence→class pairs. Each entry is judged alone.
- An entry whose class is uncertain is **rejected**, not added with a weaker
  label. There is no "probably", no "related to", no multi-label hedge. If the
  source says "this could be X or Y", it does not enter the corpus. Multi-label
  entries were considered and rejected: the layer's whole purpose is to pick
  one class out of a tie, so an entry that refuses to pick trains the ambiguity
  back in.
- An entry is never a place to store exploitation steps. Only the *observable
  evidence* is stored (§3).

---

## 2. Mandatory fields

Every line of `corpus.jsonl` is one JSON object with exactly these keys. The
loader (`app/disambiguation/schema.py`) rejects anything else — extra keys,
missing keys, wrong types.

| field | type | rule |
|---|---|---|
| `id` | string | stable kebab-case slug, unique in the file, `^[a-z0-9][a-z0-9-]{2,63}$` |
| `class` | string | **must** be an id that exists in the playbook library (`playbooks/` + `playbooks_drafts/`). Validated at load time against the loaded library. |
| `cwe` | string \| null | `CWE-<digits>` when the source states one, otherwise `null`. Never guessed. |
| `title` | string | 5–160 chars, the source's own title |
| `source_url` | string | absolute `http(s)` URL of the document the evidence came from |
| `source_kind` | enum | `disclosure` (a public write-up / report), `documentation` (vendor or project docs), `advisory` (CVE/advisory text), `standard` (WSTG, CWE, RFC) |
| `retrieved` | string | `YYYY-MM-DD` |
| `license` | string | short identifier or `unknown`. `unknown` is allowed for `disclosure` only, because those are quoted, not redistributed (§6). |
| `evidence` | string | 40–1200 chars. The observable evidence **only** (§3). |
| `negative_control` | string | 10–400 chars. What would look similar but is *not* this class. Required: an entry with no negative control is an entry whose author did not read the source closely. |
| `confirmed_by` | enum | `human` or `operator`. `ai-draft` is **not** a valid value — see §5. |
| `format` | enum | `html`, `markdown`, `pdf`, `text` — the serialization the parser actually consumed |
| `discriminators` | array of strings, **optional** (default `[]`) | Lowercase, 2–48 chars each, matched word-bounded against the observation. Only for a class with a **measured** collision — see §2a. |

`class` is the ground truth and the only label. There is deliberately no
`confidence` field: an entry is either confirmed or absent.

### 2a. `discriminators` — a named failure, not a wish list

A discriminator is a string that settles a tie between two specific classes,
added after that tie was measured wrong. It is not a keyword list, and it is
not a place to record everything the author noticed.

A term may be added only when all four hold:

1. **A measured collision names the pair.** The route, both classes and the
   probabilities are in a report under `labs/disambig/`. No collision, no
   discriminator.
2. **The term appears in this class's own artifact** (body, headers or path) —
   not in a neighbouring class's artifact.
3. **The term is absent from the partner class's `evidence`**, otherwise it
   cannot discriminate and the entry gains nothing.
4. **The term is not generic.** `status`, `error`, `response` and `json` are
   refused by rule 2 in practice: they appear on both sides of every collision
   recorded so far.

Matching is word-bounded, so `red` does not fire on `shared` and `wp-config`
does fire inside `wp-config-backup`. The bonus saturates at `gamma` (default
0.10) as more terms match, so a long list is not worth more than a short one and
one hit is worth half the maximum. Every decision records which terms fired
(`Decision.discriminator_hits`), so a reorder caused by a hand-written term is
always distinguishable from one caused by the embedding.

Adding a discriminator is a corpus change and is measured like any other: same
561 routes, `--no-regressions`, before and after, regressions named.

---

## 3. Separating evidence from everything else

Write-ups mix four kinds of text. The parser (`app/disambiguation/parse.py`)
must keep them apart, and the corpus stores only the first.

| section | what it is | goes into the corpus? |
|---|---|---|
| **description** | what the vulnerability class is, in the abstract | only the part that names the observable artifact |
| **evidence** | what the responder actually saw on the wire: status, header, body shape, file contents | **yes — this is `evidence`** |
| **steps** | the ordered actions that produced the observation | no (belongs to playbooks, not the corpus) |
| **payload** | the literal string sent (queries, headers, bodies) | no |
| **opinion** | the author's commentary, impact estimates, speculation, jokes | no |

Two failure modes are common enough to name:

1. **Opinion leaking into evidence.** "This is a critical finding that most
   programs undervalue" is not evidence. Neither is "I think this is basically
   the same as an open S3 bucket".
2. **Payload leaking into evidence.** `GET /..%2f..%2fetc/passwd` is the request;
   the evidence is what came back. An entry whose `evidence` field is a request
   line is rejected by review even though it validates.

The parser is rule-based and will get some of this wrong. That is measured, not
assumed: `labs/disambig/parser_review.py` runs it over a fixed set of real
documents and prints a per-document verdict that a human fills in.

---

## 4. Rejection criteria

Reject the entry (do not "fix" it by guessing) when any of these hold:

- the class is not stated or not derivable from the evidence **in the source**;
- the source itself hedges between two classes;
- the evidence describes a *behaviour* that Udjat never observes passively
  (e.g. "the SQL injection returned 5 rows") — the corpus is for evidence that
  appears in a captured response;
- the evidence is a request, a payload, or a tool command;
- the class id does not exist in the library — add the playbook first, or drop
  the entry;
- the source is a generated/aggregated page with no author and no testable
  claim (content farms, SEO listicles);
- the document is a duplicate of an entry already present (same class + same
  evidence text modulo whitespace).

---

## 5. AI-authored entries

An AI may be used to *extract* from a source, never to *decide* the class.
The protocol is fixed:

1. The source text is passed with the prompt below, unchanged except for
   removal of navigation/boilerplate.
2. The model returns **JSON only**, one object or a list of objects, matching
   §2. No prose, no YAML, no markdown fence.
3. The output is validated by `schema.py`. A validation failure means the
   entry is discarded and the raw output is shown to the operator — never
   silently repaired.
4. `confirmed_by` must be set to `human` by the operator after reading the
   source. An AI-written entry cannot claim `confirmed_by: human` on its own,
   and `ai-draft` is rejected at load time. This is the whole point: the class
   label is the training signal, so a human signs it.

Prompt (verbatim, do not soften):

```
You are extracting one evidence→class pair from a security write-up.
Return JSON only, matching this schema exactly:
{"id","class","cwe","title","source_url","source_kind","retrieved",
 "license","evidence","negative_control","confirmed_by","format"}

Rules:
- `evidence` must contain ONLY what an observer sees in an HTTP response or a
  served file: status code, headers, body structure, file contents.
- Do NOT include the request, the payload, the exploitation steps, or any
  sentence that expresses the author's opinion, impact, or uncertainty.
- If the write-up does not state a single confirmed class for this evidence,
  return {"reject": "<one-sentence reason>"} instead.
- Do not invent a CWE. If the source does not state one, use null.
- `negative_control` must describe a response that looks similar but is not
  this class.
```

---

## 6. Attribution and size

Entries quote at most 1200 characters of the source, and only the sentences
that carry the evidence. The corpus is not a redistribution of the write-ups.
`source_url` and `title` are mandatory so every claim is traceable to the
document it came from; an entry whose URL 404s at review time is dropped.

---

## 7. Review checklist (per entry)

- [ ] `class` exists in the library, and the playbook's `trigger.indicator`
      would plausibly fire on the evidence stored here.
- [ ] `evidence` contains no request line, no payload, no opinion.
- [ ] `negative_control` describes a *different* artifact, not a restatement.
- [ ] `cwe` is stated by the source, or `null`.
- [ ] `source_url` resolves and the quoted sentences appear in it.
- [ ] `confirmed_by: human` was set by a person who read the source.
- [ ] `discriminators`, if present, are traceable to a named collision in
      `labs/disambig/`, each term passes the four rules in §2a, and the change
      was measured on the same 561 routes as everything else.

Entries failing any line are removed from `corpus.jsonl`, and the removal is
recorded in the commit message. There is no quarantine file: a bad entry that
stays on disk is a bad entry the layer will use.

`discriminators` is deliberately absent from the extraction prompt in §5: it is
the one field that must come from a measurement plus a human decision, and a
model asked to fill it would produce exactly the plausible keyword list this
section exists to prevent.

---

## 8. Versioning

The corpus file carries a `schema` line as its first record:
`{"schema": 1}`. Any change to a mandatory field, or to the meaning of
`evidence`, bumps that number and requires every entry to be re-reviewed.
Adding entries does not bump the schema.
