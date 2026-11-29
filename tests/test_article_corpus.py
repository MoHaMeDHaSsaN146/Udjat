"""One parametrized test over every article fixture.



Each fixture records what the article shows — the request the technique sends

and the response the server gave — and the verdict that technique implies.  The

stub replays that response, the detector runs against it, and the verdict is

compared.  The fixture is never adjusted to match the detector: a mismatch is a

detector gap, reported as a failure here and fixed by a general improvement.



A response spec may be static (``status``/``headers``/``body``) or reactive:



* ``echo_headers``: response header -> request header whose value is copied, so

  a technique that reflects the caller's ``Origin`` or ``Host`` is modelled

  faithfully instead of being frozen at one value;

* ``behaviour: echo_origin``: the CORS shape — echo ``Origin`` into

  ``Access-Control-Allow-Origin``, and add ``Access-Control-Allow-Credentials``

  when the spec sets ``allow_credentials``;

* ``body_json``: a JSON body, serialised with the matching content type.



``routes`` maps a path to its own spec; ``*`` is the fallback, and

``fixture["response"]`` is the default when neither matches.

"""

from __future__ import annotations



import base64
import hashlib
from decimal import ROUND_DOWN, Decimal

import http.server

import importlib

import json

import pathlib

import re

import threading

import unittest

import urllib.parse

import urllib.request



from app.capabilities.base import Context



FIXTURES = pathlib.Path("tests/fixtures/articles")

VERDICTS = ("confirmed", "candidate", "negative", "inconclusive", "blocked")

# Per-fixture object store, so a PUT followed by a GET sees the written value.
_STATE: dict = {}





class _NoRedirect(urllib.request.HTTPRedirectHandler):

    """The production transport reads the first hop instead of following it."""



    def redirect_request(self, req, fp, code, msg, headers, newurl):

        return None





OPENER = urllib.request.build_opener(_NoRedirect).open





def _load() -> list[dict]:

    if not FIXTURES.is_dir():

        return []

    items = []

    for path in sorted(FIXTURES.glob("*.json")):

        data = json.loads(path.read_text(encoding="utf-8"))

        data["_file"] = path.name

        items.append(data)

    return items





def _with_base(value, base: str):

    """Fill the ``{base}`` placeholder, so a profile can name its own server."""

    if isinstance(value, str):

        return value.replace("{base}", base)

    if isinstance(value, dict):

        return {key: _with_base(item, base) for key, item in value.items()}

    if isinstance(value, list):

        return [_with_base(item, base) for item in value]

    return value





def _spec_for(fixture: dict, path: str) -> dict:

    routes = {str(k): v for k, v in (fixture.get("routes") or {}).items()}

    spec = routes.get(path) or routes.get("*") or fixture.get("response") or {}

    return spec if isinstance(spec, dict) else {}





def _handler(fixture: dict):

    state = {"id": 7, "role": "user", "is_admin": False, "verified": False,
             "tenant_id": "tenant-a", "balance": 10}

    class Handler(http.server.BaseHTTPRequestHandler):

        def log_message(self, *args):

            pass



        def _serve(self):

            split = urllib.parse.urlsplit(self.path)

            path = split.path

            spec = _spec_for(fixture, path)

            headers = {str(k): str(v) for k, v in (spec.get("headers") or {}).items()}

            behaviour = str(spec.get("behaviour") or "")

            if behaviour == "deser_error":
                # The endpoint hands the body to a deserializer, which names
                # itself when the stream is malformed.
                body = b"<html>ok</html>"
                status = 200
                length = int(self.headers.get("Content-Length") or 0)
                payload = self.rfile.read(length) if length else b""
                if b"rO0A" in payload or b"aced0005" in payload:
                    body, status = b"java.io.StreamCorruptedException: invalid stream header", 500
                elif b"AAEAAAD" in payload:
                    body, status = b"System.Runtime.Serialization.SerializationException: Binary stream", 500
                elif b"O:8:" in payload or b"a:2:" in payload:
                    body, status = b"PHP Fatal error: Uncaught Error: Class not found in unserialize()", 500
                elif b"!!python" in payload:
                    body, status = b"yaml.constructor.ConstructorError: could not determine a constructor", 500
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if behaviour == "xxe_echo":
                # The parser resolves an internal entity and the value comes
                # back in the response.
                length = int(self.headers.get("Content-Length") or 0)
                payload = self.rfile.read(length) if length else b""
                text = payload.decode("utf-8", "replace")
                import re as _re
                match = _re.search(r'<!ENTITY\s+\w+\s+"([^"]+)"', text)
                value = match.group(1) if match else ""
                body = f"<r><v>{value}</v></r>".encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if behaviour == "gate_allow":
                # A gate that trusts one request attribute: the protected route
                # denies everything except the shape the application was told
                # to accept (a Referer, a query flag, a cookie, a header).
                gate = spec.get("gate") or {}
                allow = gate.get("allow") or {}
                query = urllib.parse.parse_qs(split.query, keep_blank_values=True)
                cookies = {}
                for part in str(self.headers.get("Cookie") or "").split(";"):
                    key, _, value = part.partition("=")
                    if key.strip():
                        cookies[key.strip()] = value.strip()
                conditions = []
                for name, value in (allow.get("query") or {}).items():
                    conditions.append(str(value) in query.get(str(name), []))
                for name, value in (allow.get("cookie") or {}).items():
                    conditions.append(cookies.get(str(name)) == str(value))
                for name, value in (allow.get("header") or {}).items():
                    present = str(self.headers.get(name) or "")
                    conditions.append(bool(present)
                                      and (not value or present == str(value)))
                if allow.get("referer_same"):
                    own = f"http://{self.headers.get('Host')}"
                    referer = str(self.headers.get("Referer") or "")
                    conditions.append(referer == own + self.path
                                      or referer == own + "/")
                permitted = all(conditions) if conditions else True
                body = str(gate.get("allow_body") if permitted
                           else gate.get("body") or "Unauthorized").encode()
                self.send_response(int(gate.get("allow_status") or 200)
                                   if permitted else int(gate.get("status") or 401))
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour == "error_on_filter":

                # An LDAP filter that receives a stray parenthesis answers with

                # the directory's own error text; a literal value stays 200.

                raw = urllib.parse.unquote(split.query)

                if "*)" in raw or ")(|" in raw:

                    body = b"javax.naming.directory.InvalidSearchFilterException: filter"

                    self.send_response(500)

                else:

                    body = b"<html>one result</html>"

                    self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "count_by_wildcard":

                # The operator is honoured by the data layer: a wildcard widens

                # the result set, a literal narrows it to one row.

                raw = urllib.parse.unquote(split.query)

                widened = any(marker in raw for marker in ("*", "$ne", "[$ne]", "$gt"))
                rows = 5 if widened else 1

                body = json.dumps({"total": rows,
                                   "items": [{"id": i} for i in range(rows)]}).encode()

                self.send_response(200)

                self.send_header("Content-Type", "application/json")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "differential_body":
                # The login branch answers one body for a real account and a
                # different one for an unknown account; the submitted value is
                # what decides which branch runs.
                cfg = spec.get("differential_body") or {}
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                seen = (raw + self.path.encode()).decode("utf-8", "replace")
                needle = str(cfg.get("needle") or "")
                chosen = (cfg.get("match_body") if needle and needle in seen
                          else cfg.get("else_body"))
                body = str(chosen or "").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if behaviour == "count_by_operator":
                # A literal value matches nothing; a bracket operator widens
                # the set. The count is the whole answer.
                raw = urllib.parse.unquote(split.query)
                widened = any(marker in raw for marker in
                              ("[$ne]", "[$gt]", "[$nin]", "$ne", "*"))
                rows = 3 if widened else 0
                body = json.dumps({"total": rows,
                                   "items": [{"id": i} for i in range(rows)]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if behaviour == "stateful_object":
                # One stored object: a write stores the body, a read returns
                # it unchanged, so a field that survives is a field written.
                store = _STATE.setdefault(id(fixture), {})
                if self.command in ("PUT", "PATCH", "POST"):
                    length = int(self.headers.get("Content-Length") or 0)
                    raw = self.rfile.read(length) if length else b"{}"
                    try:
                        store[split.path] = json.loads(raw.decode("utf-8") or "{}")
                    except ValueError:
                        store[split.path] = {}
                body = json.dumps(store.get(split.path) or {"id": 1}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if behaviour == "header_echo":

                # The value is written into the header block, so a CRLF splits

                # the response and adds a header the server never set.

                raw = urllib.parse.unquote(split.query)

                extra = {}

                for line in raw.replace("\r\n", "\n").split("\n")[1:]:

                    if ":" in line:

                        name, _, value = line.partition(":")

                        extra[name.strip()] = value.strip()

                body = b"<html>ok</html>"

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                for name, value in extra.items():

                    self.send_header(name, value)

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "echo_param":

                # The parameter comes back in the body unchanged, the shape a

                # reflection or preview endpoint shows.

                value = urllib.parse.unquote(split.query)

                body = f"<html><body>preview: {value}</body></html>".encode()

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "ssti_eval":

                # The template engine evaluates what the parameter carries:

                # {{7*7}} comes back as 49 in the rendered page.

                value = urllib.parse.unquote(split.query)

                import datetime

                rendered = (value.replace("{{7*7}}", "49")

                                 .replace("${7*7}", "49")

                                 .replace("${date:yyyy}",

                                          str(datetime.date.today().year)))

                body = f"<html><body>{rendered}</body></html>".encode()

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "nfkc_echo":

                # The application folds the value into its compatibility form
                # before echoing it: a fullwidth "<" comes back as "<".
                import unicodedata

                value = urllib.parse.unquote(split.query)

                body = (f"<html><body>search: "
                        f"{unicodedata.normalize('NFKC', value)}</body></html>").encode()

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour in ("shell_error_on_quote", "cypher_error_on_quote",
                             "orm_error_on_quote"):

                # The value reaches a parser that rejects an unbalanced quote;
                # the error text names the engine the article shows.
                value = urllib.parse.unquote(split.query).split("=", 1)[-1]

                broken = any(marker in value for marker in ("'", '"', "$(", "`"))

                errors = {
                    "shell_error_on_quote":
                        "sh: 1: Syntax error: Unterminated quoted string",
                    "cypher_error_on_quote":
                        "Neo.ClientError.Statement.SyntaxError: Invalid input "
                        "'': expected an expression",
                    "orm_error_on_quote":
                        "org.hibernate.hql.internal.ast.QuerySyntaxException: "
                        "unexpected token: '",
                }

                body = (errors[behaviour] if broken
                        else "<html>ok</html>").encode()

                self.send_response(500 if broken else 200)

                self.send_header("Content-Type", "text/plain" if broken
                                 else "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour in ("ssi_eval", "esi_consume"):

                # The edge or the server evaluates the directive: SSI replaces
                # it with its value, ESI consumes the marker between two words.
                value = urllib.parse.unquote_plus(split.query).split("=", 1)[-1]

                if behaviour == "ssi_eval":
                    rendered = value.replace(
                        '<!--#echo var="DATE_LOCAL" -->',
                        "Tuesday, 15-Jan-2013 19:28:54 EST")
                else:
                    rendered = value.replace("<!--esi-->", "")

                body = f"<html><body>{rendered}</body></html>".encode()

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "nosql_count":

                # A bracket operator is read as an operator document by the
                # query parser: $ne widens the set, a suffixed literal is empty.
                query = urllib.parse.parse_qs(split.query, keep_blank_values=True)

                widened = any(key.endswith("[$ne]") for key in query)

                value = next(iter(query.values()), [""])[0]

                rows = 5 if widened else (0 if str(value).endswith("-nosuch") else 1)

                body = json.dumps({"total": rows,
                                   "items": [{"id": i} for i in range(rows)]}).encode()

                self.send_response(200)

                self.send_header("Content-Type", "application/json")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "ssrf_fetch":

                # The server fetched the operator's callback and returned what
                # that callback served; the canary is the proof of the fetch.
                length = int(self.headers.get("Content-Length") or 0)

                payload = self.rfile.read(length) if length else b""

                seen = b"callback" in payload or b"url" in payload.lower()

                body = (b'{"ok":true,"content":"udjat-ssrf-canary"}'
                        if seen else b'{"ok":true}')

                self.send_response(200)

                self.send_header("Content-Type", "application/json")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "verbose_error_on_non_numeric":

                # A debug deployment answers a bad identifier with its own
                # traceback; a valid or absent one returns the item page.
                values = urllib.parse.parse_qs(split.query).get(
                    str(spec.get("param") or "id"))

                value = values[0] if values else ""

                valid = not values or (value.isdigit() and len(value) < 10)

                if valid:
                    body = b"<html><body>item</body></html>"
                    status = 200
                else:
                    body = (b"Traceback (most recent call last):\n"
                            b'  File "/srv/app/views.py", line 42, in get_item\n'
                            b"    item = items[int(item_id)]\n"
                            b"ValueError: invalid literal for int() with base "
                            b"10: 'udjat-non-numeric'")
                    status = 500

                self.send_response(status)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "db_error_on_non_numeric":

                # The identifier is concatenated into a query: a non-numeric
                # value produces the database's own error text, a numeric one
                # returns the row.  The spec carries the engine's message.
                values = urllib.parse.parse_qs(split.query).get(
                    str(spec.get("param") or "id"))

                value = values[0] if values else ""

                valid = not values or (value.isdigit() and len(value) < 10)

                if valid:
                    body = b"<html><body>item</body></html>"
                    status = 200
                else:
                    body = str(spec.get("error") or "database error").encode()
                    status = 500

                self.send_response(status)

                self.send_header("Content-Type", "text/plain")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "writable_object":

                # One object the caller may update: the privileged fields are
                # bound straight from the JSON body and survive the read-back.
                if self.command == "PUT":
                    length = int(self.headers.get("Content-Length") or 0)
                    raw = self.rfile.read(length) if length else b"{}"
                    try:
                        update = json.loads(raw.decode("utf-8", "replace"))
                    except ValueError:
                        update = {}
                    if isinstance(update, dict):
                        bind = spec.get("bind")
                        if isinstance(bind, list):
                            # A binder that drops the keys it does not know is
                            # the normal case; the bug is the one field that
                            # should have been dropped and is not.
                            update = {key: value for key, value in update.items()
                                      if key in bind}
                        state.update(update)
                body = json.dumps(state).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour == "graphql_stub":

                # One endpoint that answers aliases, a batched array and a
                # misspelled field the way the article's examples do.
                length = int(self.headers.get("Content-Length") or 0)

                raw = self.rfile.read(length) if length else b"{}"

                try:
                    node = json.loads(raw.decode("utf-8", "replace"))
                except ValueError:
                    node = {}

                if isinstance(node, list):
                    body = json.dumps([{"data": {"__typename": "Query"}}
                                       for _ in node]).encode()
                else:
                    query = str((node or {}).get("query") or "")
                    if "udjatNoSuchField" in query:
                        body = json.dumps({"errors": [{
                            "message": "Cannot query field 'udjatNoSuchField' "
                                       "on type 'Query'. Did you mean "
                                       "'productInformation'?"}]}).encode()
                    else:
                        aliases = re.findall(
                            r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*__typename", query)
                        data = ({alias: "Query" for alias in aliases}
                                or {"__typename": "Query"})
                        body = json.dumps({"data": data}).encode()

                self.send_response(200)

                self.send_header("Content-Type", "application/json")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "jwt_none_accept":

                # The route trusts any Bearer token, including the unsigned
                # one the capability builds from the captured claims.
                auth = str(self.headers.get("Authorization") or "")

                if "bearer" in auth.lower():
                    body = json.dumps({"sub": "udjat-user",
                                       "role": "user"}).encode()
                    status = 200
                else:
                    body = b'{"error":"unauthorized"}'
                    status = 401

                self.send_response(status)

                self.send_header("Content-Type", "application/json")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "cache_deception":

                # A private account page is stored under a static-looking
                # suffix and replayed without the session.
                cookie = self.headers.get("Cookie")

                account = (b"<html><body><h1>Account</h1>"
                           b"<p>owner udjat-user, balance 42, invoice 7</p>"
                           b"</body></html>")

                if split.path == "/account" and not cookie:
                    self.send_response(302)
                    self.send_header("Location", "/login")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                body = account

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Cache-Control", "public, max-age=60")

                if split.path != "/account" and not cookie:
                    self.send_header("Age", "42")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "php_filter_source":

                # php://filter turns a file read into printable text; the
                # response is the base64 of the script's own source header.
                value = urllib.parse.unquote(split.query)

                if "php://filter" in value:
                    body = base64.b64encode(
                        b'<?php echo "ok"; ?>').decode().encode()
                else:
                    body = b"ok"

                self.send_response(200)

                self.send_header("Content-Type", "text/plain")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "cors_null":

                # A sandboxed frame sends Origin: null; this deployment echoes
                # that value and allows credentials, while other origins get
                # no CORS headers at all.
                if str(self.headers.get("Origin") or "") == "null":
                    headers["Access-Control-Allow-Origin"] = "null"
                    headers["Access-Control-Allow-Credentials"] = "true"

            if behaviour == "reset_host_echo":

                # The reset page builds its link from the request host, so the
                # caller-supplied forwarded host appears in the body.
                host = str(self.headers.get("X-Forwarded-Host") or "")
                body = (f"<html><body>Reset link: https://{host}/reset?token=udjat"
                        "</body></html>").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour == "token_counter":

                # The token is a counter: each response increments it, so six
                # samples are one step apart.
                state["token"] = int(state.get("token") or 100000) + 1
                body = json.dumps({"token": str(state["token"])}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour == "php_blob":

                # A PHP serialize() object comes back in the page, the wire
                # signature the deserialization identifier table lists.
                body = (b'<html><body>profile: '
                        b'O:4:"User":2:{s:2:"id";i:7;s:4:"role";s:4:"user";}'
                        b"</body></html>")
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour == "numeric_profile":

                # The profile route answers only the known numeric id; every
                # other number is 404, the existence oracle IDOR enumeration
                # relies on.
                last = split.path.rstrip("/").rsplit("/", 1)[-1]
                if last == "123":
                    body = b'{"id":123,"email":"owner@example.test"}'
                    status = 200
                else:
                    body = b'{"error":"not found"}'
                    status = 404
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour == "authenticated_flag":

                # extract($_GET) imports the caller's authenticated flag over
                # the local one; only that exact name opens the page.
                values = urllib.parse.parse_qs(split.query, keep_blank_values=True)

                if values.get("authenticated") == ["true"]:
                    body = b"<html><body>Access granted!</body></html>"
                    status = 200
                else:
                    body = b"<html><body>Access denied</body></html>"
                    status = 403

                self.send_response(status)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "nosql_regex":

                # Only the $regex operator widens the set; the literal token
                # matches one row and the suffixed control matches none.
                query = urllib.parse.parse_qs(split.query, keep_blank_values=True)

                widened = any(key.endswith("[$regex]") for key in query)

                value = next(iter(query.values()), [""])[0]

                rows = 6 if widened else (0 if str(value).endswith("-nosuch") else 1)

                body = json.dumps({"total": rows,
                                   "items": [{"id": i} for i in range(rows)]}).encode()

                self.send_response(200)

                self.send_header("Content-Type", "application/json")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "django_error_on_quote":

                # A quote reaches a Django ORM filter and the ORM names the
                # unknown keyword; a benign value returns the list page.
                value = urllib.parse.unquote(split.query).split("=", 1)[-1]

                if "'" in value:
                    body = (b"django.core.exceptions.FieldError: Cannot resolve "
                            b"keyword 'udjat' into field. Choices are: id, email")
                    status = 500
                else:
                    body = b"<html>ok</html>"
                    status = 200

                self.send_response(status)

                self.send_header("Content-Type", "text/plain")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "xff_bypass":

                # The proxy trusts X-Forwarded-For: a loopback value opens the
                # protected route, every other value stays denied.
                if str(self.headers.get("X-Forwarded-For") or "") == "127.0.0.1":
                    body = b"<html><body>admin panel</body></html>"
                    status = 200
                else:
                    body = b"denied"
                    status = 403

                self.send_response(status)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour in ("ssti_jinja", "ssti_el", "ssti_erb"):

                # The page renders one template syntax: the expression comes
                # back as its product, while the other syntaxes stay literal.
                value = urllib.parse.unquote_plus(split.query).split("=", 1)[-1]

                if behaviour == "ssti_jinja":
                    rendered = re.sub(
                        r"\{\{(\d+)\*(\d+)\}\}",
                        lambda m: str(int(m.group(1)) * int(m.group(2))), value)
                elif behaviour == "ssti_el":
                    rendered = re.sub(
                        r"\$\{(\d+)\*(\d+)\}",
                        lambda m: str(int(m.group(1)) * int(m.group(2))), value)
                else:
                    rendered = re.sub(
                        r"<%= (\d+)\*(\d+) %>",
                        lambda m: str(int(m.group(1)) * int(m.group(2))), value)

                body = f"<html><body>{rendered}</body></html>".encode()

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "log_store":

                # The pre-auth form writes its value to the diagnostic log and
                # the viewer prints the log back verbatim.
                if self.command == "POST":
                    length = int(self.headers.get("Content-Length") or 0)
                    raw = self.rfile.read(length) if length else b"{}"
                    try:
                        node = json.loads(raw.decode("utf-8", "replace"))
                    except ValueError:
                        node = {}
                    state["log"] = str((node or {}).get("q") or "")
                    body = b'{"ok":true}'
                    status = 200
                else:
                    body = ("<html><body><pre>"
                            + str(state.get("log") or "")
                            + "</pre></body></html>").encode()
                    status = 200
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour == "user_hover":

                # A known username returns the hover fragment; an unknown one
                # is a 404, the existence oracle the article enumerates.
                values = urllib.parse.parse_qs(split.query, keep_blank_values=True)
                user = (values.get("username") or [""])[0]
                if user == "admin":
                    body = b'<div class="user-hover-details">admin</div>'
                    status = 200
                else:
                    body = b"not found"
                    status = 404
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour == "no_lockout":

                # Every failed login is rejected with the same message; the
                # account is not locked across the three source addresses.
                body = b'{"error":"invalid credentials"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour == "form_login":

                # A vendor login form: the spec declares the field names and
                # the one documented default pair, and only that pair gets a
                # session. Every other pair re-renders the form with a marker
                # the probe reads as a rejection.

                length = int(self.headers.get("Content-Length") or 0)

                raw = self.rfile.read(length) if length else b""

                user_field = str(spec.get("user_field") or "username")

                pass_field = str(spec.get("pass_field") or "password")

                accept = spec.get("accept") or ["admin", "admin"]

                text_raw = raw.decode("utf-8", "replace")

                try:

                    node = json.loads(text_raw or "{}")

                except ValueError:

                    node = {}

                if not isinstance(node, dict) or not node:

                    node = {key: values[0] for key, values in
                            urllib.parse.parse_qs(text_raw).items() if values}

                accepted = (str(node.get(user_field)) == str(accept[0])

                            and str(node.get(pass_field)) == str(accept[1]))

                body = (b"<html><body>dashboard</body></html>" if accepted

                        else b"<html><body>Invalid login</body></html>")

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                if accepted:

                    self.send_header("Set-Cookie", "session=udjat; Path=/")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "basic_manager":

                # The manager console answers a Basic challenge; only the
                # declared pair is accepted.
                expected = "Basic " + base64.b64encode(
                    b"admin:admin").decode()
                if str(self.headers.get("Authorization") or "") == expected:
                    body = b"<html><body>Tomcat Web Application Manager</body></html>"
                    status = 200
                else:
                    body = b"denied"
                    status = 401
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                if status == 401:
                    self.send_header("WWW-Authenticate", 'Basic realm="manager"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour in ("zabbix_login", "grafana_login"):

                # A vendor login: the documented default pair is accepted and
                # a session cookie is set; every other pair re-renders the form.
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                if behaviour == "zabbix_login":
                    values = urllib.parse.parse_qs(
                        raw.decode("utf-8", "replace"))
                    accepted = (values.get("name") == ["Admin"]
                                and values.get("password") == ["zabbix"])
                else:
                    try:
                        node = json.loads(raw.decode("utf-8", "replace"))
                    except ValueError:
                        node = {}
                    accepted = (str((node or {}).get("user")) == "admin"
                                and str((node or {}).get("password")) == "admin")
                if accepted:
                    body = b"<html><body>dashboard</body></html>"
                    status = 200
                else:
                    body = b"<html><body>login</body></html>"
                    status = 200
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                if accepted:
                    self.send_header("Set-Cookie", "session=udjat; Path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour == "overflow_quote":

                # The quote clamps ordinary values but an int32 overflow wraps
                # the total negative, the price-distortion case.
                values = urllib.parse.parse_qs(split.query, keep_blank_values=True)
                value = (values.get("quantity") or [""])[0]
                total = -2147483648 if value == "2147483648" else 9.99
                body = json.dumps({"total": total}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour == "peer_session":

                # One object served by session: the owner's cookie gets the
                # owner's shape, a peer's cookie gets the same object unless
                # the route is the hardened twin, and no session is denied.

                cookie = str(self.headers.get("Cookie") or "")

                owner_cookie = str(spec.get("owner_cookie") or "session=owner")

                peer_cookie = str(spec.get("peer_cookie") or "session=peer")

                owner_body = str(spec.get("owner_body") or

                                 '{"id":1,"owner":"owner","email":"owner@example.test"}')

                # The object is bound to its own id: any other id is absent,
                # which is what lets the probe use a random id as a control.

                wanted = spec.get("object_id")

                id_param = str(spec.get("id_param") or "report_id")

                if wanted is not None:

                    asked = (urllib.parse.parse_qs(split.query,

                                                   keep_blank_values=True)

                             .get(id_param) or [""])[0]

                    if not asked:

                        # A path-identified object: the last segment is the id.

                        asked = split.path.rstrip("/").rsplit("/", 1)[-1]

                    if str(asked) != str(wanted):

                        body = b'{"error":"not found"}'

                        self.send_response(404)

                        self.send_header("Content-Type", "application/json")

                        self.send_header("Content-Length", str(len(body)))

                        self.end_headers()

                        self.wfile.write(body)

                        return

                if owner_cookie in cookie:

                    body = owner_body.encode()

                    status = 200

                elif peer_cookie in cookie:

                    body = str(spec.get("peer_body") or owner_body).encode()

                    status = int(spec.get("peer_status") or 200)

                else:

                    body = b"denied"

                    status = 401

                self.send_response(status)

                self.send_header("Content-Type", "application/json")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "format_eval":

                # A preview endpoint that hands the value to a printf-like
                # formatter: the conversions are substituted, the rest of the
                # string stays literal.

                values = urllib.parse.parse_qs(split.query, keep_blank_values=True)

                raw = (values.get(str(spec.get("param") or "q")) or [""])[0]

                rendered = (raw.replace("%s", "udjat-fmt ")

                               .replace("%x", "7ffd3c1a ")

                               .replace("%p", "0x7ffd3c1a ")).strip()

                body = ("preview: " + rendered).encode()

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "error_on_quote_body":

                # A handler that concatenates a JSON body field into a query:
                # one quote returns the parser's own error text, the same way
                # error_on_quote does for a query parameter.

                length = int(self.headers.get("Content-Length") or 0)

                raw = self.rfile.read(length) if length else b""

                text_raw = raw.decode("utf-8", "replace")

                if "'" in text_raw:

                    body = str(spec.get("error_body") or

                               "SQLSTATE[42000]: Syntax error or access violation").encode()

                    self.send_response(int(spec.get("error_status") or 500))

                else:

                    body = b'{"ok":true,"coupon":"invalid"}'

                    self.send_response(200)

                self.send_header("Content-Type", "application/json")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "xslt_transform":

                # The endpoint runs the caller's stylesheet: a system-property
                # lookup reports the processor, anything else renders empty.

                values = urllib.parse.parse_qs(split.query, keep_blank_values=True)

                raw = (values.get(str(spec.get("param") or "sheet")) or [""])[0]

                if "system-property" in raw and "xsl:vendor" in raw:

                    body = str(spec.get("vendor") or "libxslt 1.1.35").encode()

                else:

                    body = b"<empty/>"

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "quote_total":

                # A preview that prices a basket: total = unit price * the
                # quantity it is given, with no lower bound on the quantity and
                # no rounding up — a fractional quantity is truncated, which is
                # the shortfall the rounding probe looks for.

                values = urllib.parse.parse_qs(split.query, keep_blank_values=True)

                name = str(spec.get("param") or "quantity")

                raw = (values.get(name) or [""])[0]

                length = int(self.headers.get("Content-Length") or 0)

                if length:

                    payload = self.rfile.read(length).decode("utf-8", "replace")

                    try:

                        node = json.loads(payload or "{}")

                    except ValueError:

                        node = {key: item[0] for key, item in
                                urllib.parse.parse_qs(payload).items() if item}

                    if isinstance(node, dict) and name in node:

                        raw = str(node.get(name))

                try:

                    quantity = Decimal(raw)

                except (ValueError, ArithmeticError):

                    quantity = Decimal(1)

                price = Decimal(str(spec.get("price") or "9.99"))

                total = (price * quantity).quantize(Decimal("0.01"),

                                                    rounding=ROUND_DOWN)

                body = json.dumps({"total": float(total)}).encode()

                self.send_response(200)

                self.send_header("Content-Type", "application/json")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "prefix_traversal_bypass":

                # A front end allow-lists a public prefix and leaves the dot

                # segments to the origin, so the protected resource is served

                # only when a traversal resolves to it. The literal path and

                # every spelling without ``..`` stay denied, which is what

                # stops a plain 200 from confirming the bypass.

                protected = str(spec.get("protected") or "/cgi-bin/fwbcgi")

                if split.path.endswith(protected) and ".." in split.path:

                    body = str(spec.get("body") or "{}").encode()

                    status = 200

                else:

                    body = b"denied"

                    status = 403

                self.send_response(status)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "encoded_slash_bypass":

                # The dispatcher denies the literal path but an encoded first
                # slash reaches the same servlet.
                if split.path == "/%2fbin/querybuilder.json":
                    body = b'{"results":[{"path":"/content/home"}]}'
                    status = 200
                else:
                    body = b"denied"
                    status = 403
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if behaviour == "websocket_upgrade":

                # A handshake the server completes for any Origin.

                if (self.headers.get("Upgrade") or "").lower() == "websocket":

                    self.send_response(101)

                    self.send_header("Upgrade", "websocket")

                    self.send_header("Connection", "Upgrade")

                    key = (self.headers.get("Sec-WebSocket-Key") or "").strip()

                    accept = base64.b64encode(hashlib.sha1(

                        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()

                    ).digest()).decode()

                    self.send_header("Sec-WebSocket-Accept", accept)

                    self.end_headers()

                    return

                body = b"<html>ok</html>"

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "error_on_quote":

                # A parser that receives an unbalanced quote answers with its

                # own error text; the same request without it stays 200. The

                # text belongs to the parser, so a route may declare it:

                # ``error_body`` (XPath text is the default).

                value = urllib.parse.unquote(split.query)

                if "'" in value or "%27" in split.query:

                    text_body = str(spec.get("error_body")

                                    or "XPathException: invalid expression near '")

                    body = text_body.encode()

                    self.send_response(int(spec.get("error_status") or 500))

                else:

                    body = b"<html>ok</html>"

                    self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "session_gate":

                # A page that answers only to a session: 200 with the cookie,

                # 302 to the login form without it.

                if not self.headers.get("Cookie"):

                    self.send_response(302)

                    self.send_header("Location", "/login")

                    self.send_header("Content-Length", "0")

                    self.end_headers()

                    return

                body = b"<html>welcome</html>"

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "dangling_reflect":

                # The page reflects the parameter inside an unclosed attribute,

                # exactly the shape the article describes.  The whole query is

                # echoed so whichever parameter the caller used is reflected.

                body = (f"<html><img src='https://victim.example/track?"

                        f"{urllib.parse.unquote(split.query)}"

                        f"<img src=https://victim.example/collect>"

                        f"</html>").encode()

                self.send_response(200)

                self.send_header("Content-Type", "text/html")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "echo_filename":

                # The article's download route names the file after the

                # caller's parameter; the stub echoes it the same way.

                value = urllib.parse.parse_qs(split.query).get(

                    str(spec.get("param") or "file"), [""])[0]

                body = b"@echo off"

                self.send_response(200)

                self.send_header("Content-Type", "application/octet-stream")

                self.send_header("Content-Disposition",

                                 f'attachment; filename="{value}"')

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "traversal_read":

                # The article's download route joins the parameter to its

                # directory: a value with parent segments reaches the root file.

                value = urllib.parse.parse_qs(split.query).get("file", [""])[0]

                if ".." in value and value.endswith("robots.txt"):

                    body, status = b"User-agent: *\nDisallow: /admin\n", 200

                else:

                    body, status = b"not found", 404

                self.send_response(status)

                self.send_header("Content-Type", "text/plain")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "method_override" and self.headers.get(

                    "X-HTTP-Method-Override"):

                # The article's shape: the request line says POST, the header

                # decides the method, and the override is what the app runs.

                body = b'{"id": 7, "email": "victim@example.test"}'

                self.send_response(200)

                self.send_header("Content-Type", "application/json")

                self.send_header("Content-Length", str(len(body)))

                self.end_headers()

                self.wfile.write(body)

                return

            if behaviour == "echo_origin":

                origin = self.headers.get("Origin")

                if origin:

                    headers["Access-Control-Allow-Origin"] = origin

                    if spec.get("allow_credentials"):

                        headers["Access-Control-Allow-Credentials"] = "true"

            for name, source in (spec.get("echo_headers") or {}).items():

                value = self.headers.get(str(source))

                if value:

                    headers[str(name)] = value

            if str(headers.get("sec-websocket-accept") or "").lower() == "auto":

                key = str(self.headers.get("Sec-WebSocket-Key") or "")

                digest = hashlib.sha1(

                    (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()

                ).digest()

                headers["Sec-WebSocket-Accept"] = base64.b64encode(digest).decode()

            if behaviour == "echo_request":
                # TRACE answers with the request it received, headers included.
                lines = [self.requestline]
                for name, value in self.headers.items():
                    lines.append(f"{name}: {value}")
                body = ("\r\n".join(lines) + "\r\n\r\n").encode()
                self.send_response(200)
                self.send_header("Content-Type", "message/http")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if behaviour == "crlf_header" and re.search(r"%0d%0a|%0D%0A", self.path):

                headers[str(spec.get("header") or "X-Udjat-Crlf")] = str(

                    spec.get("value") or "mark")

            if behaviour == "echo_query_location":

                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)

                value = (query.get(str(spec.get("param") or "url")) or [""])[0]

                if value:

                    headers[str(spec.get("header") or "Location")] = value

            if spec.get("body_from_query"):

                cfg = spec["body_from_query"]

                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)

                values = query.get(str(cfg.get("param") or "")) or []

                if values and str(cfg.get("pick") or "last") == "first":

                    value = values[0]

                else:

                    value = values[-1] if values else ""

                body = str(cfg.get("template") or "{value}").replace(

                    "{value}", value).encode()

                headers.setdefault("Content-Type", "text/html")

            elif spec.get("body_from_header"):

                body = str(self.headers.get(str(spec["body_from_header"]))

                           or spec.get("fallback_body") or "").encode()

                headers.setdefault("Content-Type", "text/html")

            elif "body_hex" in spec:
                body = bytes.fromhex(str(spec["body_hex"]))
            elif "body_json" in spec:

                body = json.dumps(spec["body_json"]).encode()

                headers.setdefault("Content-Type", "application/json")

            else:

                body = str(spec.get("body") or "").encode()

            self.send_response(int(spec.get("status") or 200))

            for key, value in headers.items():

                self.send_header(key, value)

            self.send_header("Content-Length", str(len(body)))

            self.end_headers()

            self.wfile.write(body)



        do_GET = _serve

        do_POST = _serve

        do_HEAD = _serve

        do_PUT = _serve

        do_TRACE = _serve

        do_OPTIONS = _serve

        do_DELETE = _serve

        do_PATCH = _serve



    return Handler





class ArticleCorpusTests(unittest.TestCase):

    fixtures = _load()



    def test_every_fixture_is_well_formed(self):

        for fixture in self.fixtures:

            with self.subTest(fixture=fixture["_file"]):

                for key in ("id", "source", "url", "technique", "detector", "expected"):

                    self.assertIn(key, fixture, fixture["_file"])

                self.assertIn(fixture["expected"], VERDICTS, fixture["_file"])

                self.assertTrue((FIXTURES.parent.parent.parent /

                                 "app" / "capabilities").is_dir())



    def test_every_fixture_reaches_its_verdict(self):

        for fixture in self.fixtures:

            with self.subTest(fixture=fixture["_file"]):

                module = importlib.import_module(

                    f"app.capabilities.{fixture['detector']}")

                server = http.server.ThreadingHTTPServer(

                    ("127.0.0.1", 0), _handler(fixture))

                threading.Thread(target=server.serve_forever, daemon=True).start()

                try:

                    base = f"http://127.0.0.1:{server.server_port}"

                    profile = json.loads(json.dumps(fixture.get("profile") or {})

                                         .replace("{base}", base))

                    context = Context(

                        base, profile=profile, opener=OPENER,

                        headers=dict(fixture.get("headers") or {}),

                        peer_headers=dict(fixture.get("peer_headers") or {}),

                        allow_state_change=bool(fixture.get("allow_state_change")),

                        allow_critical=bool(fixture.get("allow_critical")))

                    results = module.run(context)

                    verdicts = {str(r.verdict) for r in results}

                    self.assertIn(fixture["expected"], verdicts,

                                  f"{fixture['id']}: got {sorted(verdicts)} — "

                                  f"{[r.evidence for r in results][:2]}")

                finally:

                    server.shutdown()

                    server.server_close()





if __name__ == "__main__":

    unittest.main()

