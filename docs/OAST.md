# Opt-in OAST

Open the project's OAST page. Configure an interactsh HTTPS origin and callback domain, explicitly approve outbound traffic/metadata exposure, then register a session. Prefer a server you operate; no public provider is selected automatically. Registration and polling use the separate provider request budget. Target scope is not widened by this consent.

Create a correlation for an existing run and exact service, with non-secret check/payload labels and an in-scope target URL. The returned callback hostname contains only a random correlation and nonce. Token creation sends no target request; insert it only into a separately authorized probe. Poll explicitly; no autonomous polling thread is started. A poll timeout, empty result or expiry remains inconclusive. DNS alone proves an interaction, not data access or code execution.

The control protocol sends a public RSA key, random secret and correlation ID for registration; id/secret for polling; correlation/secret for deregistration. The Python client decrypts RSA-OAEP/SHA-256 plus AES-CTR callbacks. No upload endpoint is used. Redirects are refused, HTTPS verifies certificates and never falls back to HTTP (literal loopback HTTP is permitted solely for fixtures).

Callbacks must exactly match a project-local session/token and valid time interval. Replayed, duplicated, expired, unmatched and scope-revoked callbacks return explicit statuses. Only correlation, protocol, normalized timestamp, check/payload labels and a limited interpretation are stored. Raw request/response, remote IP, arbitrary fields and provider secrets are discarded. The OAST server itself can still observe incoming network metadata and request content; operate/configure it accordingly.

Revoke consent stops token issuance/polling and attempts deregistration. Cleanup failure is preserved in session status. Registration keys/secrets live only in this server process: after restart register a new session. A different worker cannot resume a session; multiple-worker sharing is not implemented. No claim of successful remote cleanup is made when keys are unavailable. Existing provider-side session expiry is controlled by that server. Per-process serialization makes revocation wait for an already-in-flight control call (10s timeout); it prevents later sends after revocation returns.

Dependency: cryptography from requirements.txt. Local tests use a fake interactsh wire server with actual cryptography, not an external provider. Real-server interoperability remains a separate opt-in acceptance check and has not been run.

Protocol references reviewed during implementation: [official client](https://github.com/projectdiscovery/interactsh/blob/main/pkg/client/client.go), [official HTTP server](https://github.com/projectdiscovery/interactsh/blob/main/pkg/server/http_server.go). No upstream source was copied into this implementation.
