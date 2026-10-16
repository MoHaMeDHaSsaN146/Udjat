"""Conservative raw transport boundary until per-message adapters exist."""
from contextlib import contextmanager
import hashlib
import socket

from app.budget import Budget


def unsupported(label):
    from app.runtime import mark_outcome
    reason = f'BUDGET BLOCKED: {label} lacks per-message enforcement; coverage incomplete'
    mark_outcome('partial', reason)
    raise PermissionError(reason)


def dns_call(function, *args, resolver=None, **kwargs):
    """Resolve through nameserver transports that charge every UDP/TCP query."""
    import copy
    import dns.resolver
    import dns.nameserver
    name = getattr(function, '__name__', '')
    if name == 'xfr':
        return unsupported('AXFR streaming adapter')
    class Nameserver(dns.nameserver.Do53Nameserver):
        def query(self, *query_args, **query_kwargs):
            budget = Budget()
            key = 'dns:' + self.address
            token = budget.acquire(key, 'dns-query')
            failed = True
            try:
                answer = super().query(*query_args, **query_kwargs)
                failed = False
                return answer
            finally:
                budget.finish(token, error=failed)
    selected = copy.copy(resolver) if resolver is not None else dns.resolver.Resolver()
    servers = []
    for server in selected.nameservers:
        if isinstance(server, str):
            servers.append(Nameserver(server, selected.nameserver_ports.get(server, selected.port)))
        elif isinstance(server, dns.nameserver.Do53Nameserver):
            servers.append(Nameserver(server.address, server.port))
        else:
            return unsupported('non-Do53 DNS transport')
    selected.nameservers = servers
    if name in ('gethostbyname', 'gethostbyname_ex'):
        try:
            values = [str(r) for r in selected.resolve(args[0], 'A')]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as exc:
            raise socket.gaierror(socket.EAI_NONAME, 'DNS name unavailable') from exc
        except dns.exception.DNSException as exc:
            raise socket.gaierror(socket.EAI_AGAIN, 'DNS lookup temporarily unavailable') from exc
        return values[0] if name == 'gethostbyname' else (args[0], [], values)
    if name in ('gethostbyaddr', 'getfqdn'):
        import dns.reversename
        try:
            answer = selected.resolve(dns.reversename.from_address(args[0]), 'PTR')
            value = str(answer[0]).rstrip('.')
        except (ValueError, dns.exception.DNSException):
            if name == 'getfqdn':
                return args[0]
            raise socket.herror('reverse lookup unavailable')
        return value if name == 'getfqdn' else (value, [], [args[0]])
    return selected.resolve(*args, **kwargs)


@contextmanager
def tcp_connection(address, timeout):
    """One TCP/TLS probe connection, held for its whole lifetime (not HTTP)."""
    from app.runtime import current
    from app.scope import check_or_raise
    ctx = current.get()
    if ctx is None:
        raise PermissionError('TCP probe requires explicit run context')
    host,port = address
    check_or_raise(host,ctx['project'].project_dir)
    budget = Budget()
    source = hashlib.sha256(f'tcp:{host}:{port}'.encode()).hexdigest()
    token=budget.acquire(host,source,{'project':ctx['project'].name,'scan_id':ctx['scan_id']})
    failed=True
    try:
        with socket.create_connection(address,timeout=timeout) as connection:
            yield connection
            failed=False
    finally:
        budget.finish(token,error=failed)
