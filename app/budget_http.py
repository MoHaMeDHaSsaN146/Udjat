"""Enforce the shared budget on every urllib HTTP exchange including redirects."""
import io
from contextvars import ContextVar

reserved_request = ContextVar("udjat_reserved_request", default=None)
#: Per-request ceiling on waiting for a host permit. ``None`` keeps the
#: transport default (125 s). A bounded crawl sets it so one host in a WAF
#: cooldown costs a page, not two minutes per request.
acquire_max_wait = ContextVar("udjat_acquire_max_wait", default=None)
import urllib.error
import urllib.request
import urllib.response

from app.budget import Budget, identity

MAX_RESPONSE = 8 * 1024 * 1024


def _open_preserving_case(connection, req, **kwargs):
    """urllib's HTTPHandler.do_open, minus ``headers.title()``.

    CPython title-cases every outgoing header name (``PracticeB`` -> ``PracticeB``),
    which makes a case-sensitive legacy check untestable.  The wire format is
    case-insensitive by RFC, so preserving the caller's spelling is safe and
    is the only way to exercise such a target.  Budgeting and scope checks live
    in ``BudgetTransport.do_open`` around this call.
    """
    host = req.host
    if not host:
        raise urllib.error.URLError('no host given')
    h = connection(host, timeout=getattr(req, 'timeout', None), **kwargs)
    headers = dict(req.unredirected_hdrs)
    headers.update(req.headers)
    headers["Connection"] = "close"
    if getattr(req, '_tunnel_host', None):
        tunnel_headers = {}
        proxy_auth_hdr = "Proxy-Authorization"
        if proxy_auth_hdr in headers:
            tunnel_headers[proxy_auth_hdr] = headers[proxy_auth_hdr]
            del headers[proxy_auth_hdr]
        h.set_tunnel(req._tunnel_host, headers=tunnel_headers)
    try:
        try:
            h.request(req.get_method(), req.selector, req.data, headers,
                      encode_chunked=req.has_header('Transfer-encoding'))
        except OSError as err:
            raise urllib.error.URLError(err)
        response = h.getresponse()
    except Exception:
        h.close()
        raise
    if h.sock:
        h.sock.close()
        h.sock = None
    response.url = req.get_full_url()
    response.msg = response.reason
    return response


class BudgetTransport:
    provider_host = None
    def do_open(self, connection, req, **kwargs):
        from app.runtime import current
        from app import scope
        ctx = current.get()
        if self.provider_host is None:
            if ctx is None:
                raise PermissionError('budgeted target HTTP requires a run context')
            scope.check_or_raise(req.full_url, ctx['project'].project_dir)
        host, source = identity(req.full_url, dict(req.header_items()))
        if self.provider_host is not None:
            if host != self.provider_host:
                raise PermissionError('passive provider redirect changed host; refused')
            host = 'provider:' + host
        if ctx and self.provider_host is None:
            from app.services import identity as service_identity
            ctx.setdefault('observed_services',set()).add(service_identity(req.full_url))
        if ctx and self.provider_host is None and 'request_cap' in ctx:
            import threading
            lock = ctx.setdefault('request_count_lock', threading.Lock())
            with lock:
                if ctx.get('request_count', 0) >= ctx['request_cap']:
                    raise PermissionError('per-job request cap exhausted before sending')
                ctx['request_count'] = ctx.get('request_count', 0) + 1
        budget = Budget()
        reservation = reserved_request.get() if self.provider_host is None else None
        if reservation:
            token, barrier = reservation
            budget.claim_reserved(token,host,source)
        else:
            context = ({'project': ctx['project'].name, 'scan_id': ctx['scan_id']}
                       if ctx else {'provider': True})
            wait_cap = acquire_max_wait.get() if self.provider_host is None else None
            if wait_cap:
                token = budget.acquire(host, source, context, max_wait=wait_cap)
            else:
                token = budget.acquire(host, source, context)
        status, headers, body = None, {}, b''
        failed = True
        try:
            if reservation:
                barrier.wait(timeout=5)
            with _open_preserving_case(connection, req, **kwargs) as response:
                status, headers = response.status, response.headers
                body = response.read(MAX_RESPONSE + 1)
                if len(body) > MAX_RESPONSE:
                    raise OSError('budget transport response exceeds 8 MiB cap; coverage incomplete')
                if ctx and self.provider_host is None:
                    from app.evidence_store import capture
                    capture_headers={key:'; '.join(headers.get_all(key)) if hasattr(headers,'get_all') else value for key,value in headers.items()}
                    capture(ctx,req.full_url,dict(req.header_items()),capture_headers,body)
                result = urllib.response.addinfourl(io.BytesIO(body), headers, response.url, status)
                result.msg = response.reason
                failed = False
                return result
        finally:
            budget.finish(token, status, headers, body, error=failed)


class HTTPHandler(BudgetTransport, urllib.request.HTTPHandler):
    pass


class HTTPSHandler(BudgetTransport, urllib.request.HTTPSHandler):
    pass


def handlers(context=None):
    return [HTTPHandler(), HTTPSHandler(context=context)]

def provider_urlopen(url, *args, **kwargs):
    """Separate per-provider quota; redirects cannot escape the named provider."""
    from app.scope import target_host
    address = url.full_url if isinstance(url, urllib.request.Request) else url
    host = target_host(address)
    context = kwargs.pop('context', None)
    http, https = HTTPHandler(), HTTPSHandler(context=context)
    http.provider_host = https.provider_host = host
    return urllib.request.build_opener(http, https).open(url, *args, **kwargs)
