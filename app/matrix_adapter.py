"""Scope/session bridge for the authorization matrix runner (Track D2).

WHY THIS MODULE EXISTS
----------------------
`app.matrix_runner` is deliberately transport-free: it takes a ``fetch``
callable so it can be tested without a network.  This module is the only place
that turns a ``MatrixCell`` into a real request, and it does so through
**``scope.urlopen``** — the same gate every capability uses.  There is no
direct target ``urllib`` call here; a request that bypasses the gate would be a
bug, not an optimization.

WHAT IT BINDS
-------------
* an ``Identity`` to its stored session by ``Identity.session_name``;
* the session to its host through ``sessions.headers_for`` (cookie and/or
  bearer, host-bound, ``https_only`` respected);
* a missing or host-mismatched session is an **error**, never a silent
  anonymous request — a silent downgrade would turn a session problem into a
  false authorization finding.

BUDGET
------
The runner already counts an attempt before calling ``fetch``.  The adapter
keeps its own counter as a second, independent cap and increments it **before**
the opener, so a fetch that raises still consumes budget.  That is the same
failure the matrix runner fixed in Track C (F1); it must not reappear one layer
down.

EVIDENCE
--------
``Exchange`` records method, URL, status, a bounded body excerpt, a body hash
and safe headers.  Cookie and Authorization **values** are never stored; the
request side keeps cookie *names* and the auth scheme only.  ``evidence()``
returns a JSON-safe payload for a report.
"""

from __future__ import annotations

import hashlib
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone

from app import db, runtime, scope, sessions
from app.coverage import CoverageCell, CoverageMatrix
from app.differential import Response
from app.identity import Identity, MatrixCell, MatrixPlan
from app.matrix_runner import MatrixReport


class AdapterError(RuntimeError):
    """A real request cannot be built safely."""


class BudgetExhausted(AdapterError):
    """The adapter's own request cap was reached."""


_READ_METHODS = ("GET", "HEAD")
_SAFE_REQUEST_HEADERS = ("accept", "accept-language", "user-agent",
                         "content-type")
_SAFE_RESPONSE_HEADERS = ("content-type", "content-length", "location",
                          "cache-control", "vary", "x-cache", "age")
_BODY_EXCERPT = 500


def _origin(base_url: str) -> tuple[str, str, str]:
    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise AdapterError("base_url must be an absolute http(s) URL")
    return parsed.scheme, parsed.netloc, f"{parsed.scheme}://{parsed.netloc}"


def _project_base_url(project) -> str:
    base = db.get_meta(project.db_path, "base_url") or project.root_target
    if "://" not in base:
        base = "http://" + base
    return base.rstrip("/")


def _safe_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, "", ""))


def _header_items(headers) -> list[tuple[str, str]]:
    if headers is None:
        return []
    try:
        items = list(headers.items())
    except AttributeError:
        try:
            items = list(headers)
        except TypeError:
            return []
    return [(str(key), str(value)) for key, value in items]


def _cookie_names(cookie_header: str) -> str:
    names = []
    for part in (cookie_header or "").split(";"):
        name = part.split("=", 1)[0].strip()
        if name:
            names.append(name)
    return ",".join(sorted(set(names)))[:200]


def _request_headers(headers: dict[str, str]) -> dict[str, str]:
    """Safe request-side shape: no Cookie/Authorization values."""

    out: dict[str, str] = {}
    for key, value in headers.items():
        low = key.lower()
        if low in _SAFE_REQUEST_HEADERS:
            out[low] = value[:200]
        elif low == "cookie":
            out["cookie_names"] = _cookie_names(value)
        elif low == "authorization":
            out["authorization_scheme"] = value.split(" ", 1)[0][:20]
    return out


def _response_headers(headers) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in _header_items(headers):
        low = key.lower()
        if low in ("set-cookie", "cookie", "authorization",
                   "proxy-authorization"):
            continue
        if low in _SAFE_RESPONSE_HEADERS:
            out[low] = (_safe_url(value) if low == "location"
                        else value[:200])
    return out


def _body_text(body: bytes | str) -> str:
    if isinstance(body, bytes):
        return body.decode("utf-8", "replace")
    return str(body)


def _digest(body: bytes | str) -> str:
    data = body if isinstance(body, bytes) else str(body).encode()
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Exchange:
    """One real request/response pair, safe to store as evidence."""

    identity: str
    method: str
    url: str
    status: int | None
    request_headers: dict[str, str]
    response_headers: dict[str, str]
    body_excerpt: str
    body_sha256: str
    elapsed_ms: int
    error: str | None = None

    def to_dict(self) -> dict:
        return {
            "identity": self.identity,
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "request_headers": dict(self.request_headers),
            "response_headers": dict(self.response_headers),
            "body_excerpt": self.body_excerpt,
            "body_sha256": self.body_sha256,
            "elapsed_ms": self.elapsed_ms,
            "error": self.error,
        }


class MatrixFetcher:
    """A ``fetch(cell)`` implementation over ``scope.urlopen``.

    ``project`` supplies the scope and the session store; ``base_url`` defaults
    to the project's ``base_url`` meta (or ``root_target``).  ``max_requests``
    defaults to one per cell; pass a higher value when the runner also uses a
    baseline fetch.

    The active ``runtime.current`` context must carry ``project``, ``scope``
    and ``scan_id``; the budget transport reads ``scan_id`` before the request.
    A missing context is an error, never a direct request.

    ``opener`` is a **test seam only**; production must leave it ``None`` so
    every request goes through ``scope.urlopen``.
    """

    def __init__(self, project, plan: MatrixPlan, *,
                 base_url: str | None = None,
                 max_requests: int | None = None,
                 timeout: int = 15,
                 opener=None) -> None:
        self.project = project
        self.plan = plan
        self.base_url = (base_url or _project_base_url(project)).rstrip("/")
        self.scheme, self.netloc, self.origin = _origin(self.base_url)
        self.timeout = int(timeout)
        self.opener = opener or scope.urlopen
        self.max_requests = (len(plan.cells) if max_requests is None
                             else int(max_requests))
        if self.max_requests < 0:
            raise ValueError("max_requests must be >= 0")
        self.attempts = 0
        self.exchanges: list[Exchange] = []
        self._identities: dict[str, Identity] = {
            identity.label: identity for identity in plan.identities}

    def _identity(self, label: str) -> Identity:
        try:
            return self._identities[label]
        except KeyError as exc:
            raise AdapterError(f"unknown identity: {label!r}") from exc

    def _headers(self, cell: MatrixCell) -> dict[str, str]:
        identity = self._identity(cell.identity)
        if identity.is_anonymous or not identity.session_name:
            return {}
        try:
            headers = sessions.headers_for(
                self.project, identity.session_name, self.netloc, self.scheme)
        except sessions.SessionError as exc:
            raise AdapterError(str(exc)) from exc
        if not headers:
            raise AdapterError(
                f"session {identity.session_name!r} is not bound to "
                f"{self.netloc} (or has no credentials); refusing to send "
                "an anonymous request for a non-anonymous identity")
        return headers

    def _record(self, cell: MatrixCell, url: str, request_headers: dict,
                status: int | None, response_headers, body: bytes | str,
                elapsed_ms: int, error: str | None = None) -> Exchange:
        exchange = Exchange(
            identity=cell.identity, method=cell.method, url=_safe_url(url),
            status=status,
            request_headers=_request_headers(request_headers),
            response_headers=_response_headers(response_headers),
            body_excerpt=sessions.redact_text(
                _body_text(body)[:_BODY_EXCERPT]),
            body_sha256=_digest(body),
            elapsed_ms=elapsed_ms, error=error)
        self.exchanges.append(exchange)
        return exchange

    def __call__(self, cell: MatrixCell) -> Response | None:
        if runtime.current.get() is None:
            raise AdapterError(
                "matrix adapter requires an active run context "
                "(runtime.current); a direct request is refused")
        if cell.method not in _READ_METHODS:
            raise AdapterError(
                "matrix adapter is GET/HEAD only; a state-changing method "
                "must use the checks path")
        if self.attempts >= self.max_requests:
            raise BudgetExhausted(
                f"adapter budget {self.max_requests} exhausted")
        # Count the attempt BEFORE the opener: a fetch that raises may still
        # have sent bytes, and the cap must cover it (Track C F1).
        self.attempts += 1

        url = urllib.parse.urljoin(self.origin + "/",
                                   cell.endpoint.lstrip("/"))
        headers = self._headers(cell)
        request = urllib.request.Request(url, headers=headers,
                                         method=cell.method)
        started = time.monotonic()
        try:
            with self.opener(request, timeout=self.timeout,
                             follow_redirects=False) as response:
                body = response.read()
                status = int(getattr(response, "status", 0)
                             or getattr(response, "getcode", lambda: 0)())
                response_headers = getattr(response, "headers", {})
                final_url = (response.geturl()
                             if hasattr(response, "geturl") else url)
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read()
                status = int(exc.code)
                response_headers = exc.headers or {}
                final_url = url
            finally:
                # HTTPError is an addinfourl; leaving it open leaks a socket
                # and trips ResourceWarning under -W error.
                exc.close()
        except Exception as exc:
            elapsed = int((time.monotonic() - started) * 1000)
            self._record(cell, url, headers, None, {}, b"", elapsed,
                         error=type(exc).__name__)
            raise

        elapsed = int((time.monotonic() - started) * 1000)
        self._record(cell, final_url, headers, status, response_headers,
                     body, elapsed)
        return Response(status=status, headers=dict(response_headers),
                        body=body, url=final_url, elapsed_ms=elapsed)


def _evidence_id(result) -> str:
    seed = "|".join((result.cell_id, result.verdict,
                     str(result.observed_status), result.reason))
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


def _aggregate_report(report: MatrixReport) -> tuple[str, str, str | None]:
    """Collapse one report into one service x technique coverage claim.

    Coverage is per service x technique, not per identity.  The strongest
    outcome wins: a finding is an automated finding even if another cell was
    blocked; an invalid cell means a human must look; a clean pass is a
    bounded probe (with a note when some cells were blocked).
    """

    if report.findings:
        finding = report.findings[0]
        return ("automated_finding",
                f"{len(report.findings)} finding(s); first: "
                f"{finding.cell_id}", _evidence_id(finding))
    if report.invalid:
        return ("manual",
                f"{len(report.invalid)} invalid cell(s); first: "
                f"{report.invalid[0].reason}", None)
    if report.blocked and not report.passed:
        return ("blocked_gate",
                f"{len(report.blocked)} blocked cell(s); first: "
                f"{report.blocked[0].reason}", None)
    if report.passed:
        note = ("" if not report.blocked
                else f"{len(report.blocked)} cell(s) blocked")
        return ("bounded_probe", note, _evidence_id(report.passed[0]))
    return ("blocked_gate", "no cell produced a result", None)


def coverage_cells(report: MatrixReport, *, service_id: str,
                   technique_id: str, last_run: str | None = None,
                   tool_version: str = "udjat") -> tuple[CoverageCell, ...]:
    """Map one matrix report to **one** coverage cell.

    ``pass`` is a bounded probe, ``fail`` is an automated finding, ``invalid``
    needs a human, and ``blocked`` is a named gate.  Evidence-backed statuses
    get a deterministic evidence id; the caller still owns the evidence store.
    """

    stamp = last_run or datetime.now(timezone.utc).isoformat()
    status, reason, evidence_id = _aggregate_report(report)
    return (CoverageCell(
        service_id=service_id, technique_id=technique_id,
        status=status, reason=reason, evidence_id=evidence_id,
        last_run=stamp, tool_version=tool_version),)


def record_coverage(matrix: CoverageMatrix, report: MatrixReport, *,
                    service_id: str, technique_id: str,
                    last_run: str | None = None,
                    tool_version: str = "udjat") -> tuple[CoverageCell, ...]:
    """Record a report into an existing matrix; returns the cells written."""

    cells = coverage_cells(report, service_id=service_id,
                           technique_id=technique_id, last_run=last_run,
                           tool_version=tool_version)
    matrix.record_many(cells, replace=True)
    return cells


def evidence(report: MatrixReport, fetcher: MatrixFetcher) -> dict:
    """A JSON-safe evidence payload: findings + redacted exchanges."""

    return {
        "summary": report.summary(),
        "findings": [result.to_dict() for result in report.findings],
        "invalid": [result.to_dict() for result in report.invalid],
        "blocked": [result.to_dict() for result in report.blocked],
        "exchanges": [exchange.to_dict() for exchange in fetcher.exchanges],
    }


__all__ = [
    "AdapterError",
    "BudgetExhausted",
    "Exchange",
    "MatrixFetcher",
    "coverage_cells",
    "evidence",
    "record_coverage",
]
