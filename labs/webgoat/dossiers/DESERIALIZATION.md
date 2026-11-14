MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN

# Insecure deserialization — WebGoat `/InsecureDeserialization/task`

Classification: **critical** (Java deserialization can execute code). The agent
must not submit a serialized token. The read-only probe only decoded the
lesson's base64 marker and confirmed the Java serialization magic `aced`
(`java-deserialization-marker` in `labs/webgoat/probes-2026-11-14.json`).

## New read-only detector

`app/checks.py` now has `check_java_deserialization_surface` (playbook
`java-deserialization-surface`). It GETs one page, validates an `rO0AB...`
stream's `AC ED 00 05` magic, looks for a serialized-object content type or the
`ObjectInputStream` + `readObject` pair, and looks for a named field. It always
returns `inconclusive` for a surface marker and never submits an object. On the
lesson page it recorded `b64_markers=1; valid_streams=1; param=token/present=True;
object_submitted=no` (`checks-2026-11-14.json`).

`labs/webgoat/probe_readonly.py` contains `probe_java_deserialization()` and
`_decode_java_marker()`. It:

- GETs the lesson page;
- finds a bounded `rO0AB...` base64 candidate;
- decodes only the first two bytes and requires `AC ED` (Java serialization);
- never POSTs the token, never constructs a gadget, and never starts a process.

Regression tests are in `labs/webgoat/test_probe_readonly.py`
(`JavaMarkerTests`). This is a **surface detector**, not an exploit.

## Exact request for the operator

Do not run until the operator explicitly approves a local deserialization test.
The token in the lesson page is a benign teaching token; a real gadget is not
provided here.

```bash
# Read-only: locate and decode the marker.
python3 labs/webgoat/probe_readonly.py \
  --cookie-file /tmp/wg-session-cookies.txt \
  --out /tmp/webgoat-probe.json \
  --evidence-dir /tmp/webgoat-probe-evidence

# Manual-only POST, if approved:
curl -sS -i \
  -H "Cookie: $WG_COOKIE" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode 'token=rO0ABXQAVklmIHlvdSBkZXNlcmlhbGl6ZSBtZSBkb3duLCBJIHNoYWxsIGJlY29tZSBtb3JlIHBvd2VyZnVsIHRoYW4geW91IGNhbiBwb3NzaWJseSBpbWFnaW5l' \
  'http://127.0.0.1:8080/WebGoat/InsecureDeserialization/task'
```

Expected if weak: the lesson accepts the token and returns
`lessonCompleted:true`; that would prove the sink accepts caller-controlled
serialized data. It does **not** justify a gadget/RCE test.

False-positive distinction: a base64 string in the page, or a generic 200, is
not proof that deserialization occurred. The token must be accepted by the
endpoint and the lesson state must change.

## Limits and warnings

- Java deserialization can execute code even with a "benign" token. Treat this
  as RCE-class until proven otherwise.
- No gadget chain, no `Runtime.exec`, no process, no file write.
- One request only; use a disposable lab snapshot.
- Do not paste a real serialized object or production token.

## Human sign-off checklist

- [ ] I explicitly approve a local deserialization sink test.
- [ ] I verified the token is the lesson's benign marker, not a gadget.
- [ ] I captured the raw request and response.
- [ ] I have a lab snapshot/backup before the request.
- [ ] I did not attempt code execution or file access.
