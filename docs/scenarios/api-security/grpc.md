# gRPC-specific issues

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. gRPC over HTTP/2؛
> الأدوات التقليدية بتفشل لأنها مش بتفكّ الـprotobuf.

1. **Reflection enabled.** `grpcurl list` returns every service. Signal: a service list. Expected: the full surface, including admin services.
2. **Reflection in production.** Same, on a public port. Signal: reachable without auth. Expected: discovery for anyone.
3. **No auth on a service.** A method that should be internal answers anonymously. Signal: a valid response. Expected: unauthenticated access.
4. **Auth only on some methods.** The interceptor is per-method. Signal: one method bypasses. Expected: privilege escalation.
5. **Metadata-based auth spoofing.** `authorization` in metadata is trusted without verification. Signal: a forged value works. Expected: auth bypass.
6. **Message size limit absent.** A huge message is accepted. Signal: memory grows. Expected: DoS.
7. **Recursive message.** A self-referential message depth-bombs the parser. Signal: CPU spike. Expected: DoS.
8. **Unbounded repeated field.** A repeated field with millions of entries. Signal: memory exhaustion. Expected: DoS.
9. **Streaming without limits.** A client-streaming method accepts endless messages. Signal: the server keeps reading. Expected: resource exhaustion.
10. **Server-streaming leak.** A stream returns events for all users. Signal: other users' events. Expected: real-time data leak.
11. **Deadline not enforced.** A long-running call blocks a worker. Signal: the call never returns. Expected: worker exhaustion.
12. **Deadline propagation missing.** A downstream call outlives the client. Signal: orphaned work. Expected: resource exhaustion.
13. **Error details leak internals.** the RPC status-detail message includes stack traces. Signal: a detailed status. Expected: internals.
14. **Reflection of internal types.** Messages include admin-only fields. Signal: field names in the descriptor. Expected: schema exposure.
15. **gRPC-Web proxy open.** The web proxy allows any origin. Signal: `Access-Control-Allow-Origin: *`. Expected: cross-origin calls with cookies.
16. **gRPC-Web without CSRF protection.** Signal: a simple POST with `application/grpc-web-text` is accepted. Expected: CSRF.
17. **HTTP/2 cleartext (h2c) exposed.** Signal: prior-knowledge h2c works. Expected: unencrypted traffic and smuggling surface.
18. **h2c upgrade smuggling.** An `Upgrade: h2c` request confuses the front proxy. Signal: the backend sees a different request. Expected: desync.
19. **Trailing metadata leak.** Server trailers include internal headers. Signal: `grpc-status-details-bin` with data. Expected: internals.
20. **Negative control.** Reflection off, auth enforced by interceptor, size and deadline limits set, errors generic. Signal: probes return `PermissionDenied` without data. Expected: no finding.
