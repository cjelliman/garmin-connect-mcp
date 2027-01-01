# Security Model & Hardening Guide

`garmin-connect-mcp` handles personal biometric, sleep, heart-rate, location (GPS activities), and OAuth credential data. It is designed with defense-in-depth and fail-closed defaults.

## Implemented Controls

### 1. Authentication & Transport Security
- **Fail-closed HTTP auth**: `streamable-http` refuses to start without `MCP_AUTH_TOKENS` (or `MCP_AUTH_TOKENS_FILE`) unless `MCP_ALLOW_UNAUTHENTICATED=true` is explicitly set for local development.
- **Constant-time verification**: Bearer tokens are compared as SHA-256 digests using `hmac.compare_digest` inside raw ASGI middleware (preserving full Streamable HTTP / SSE compatibility without `BaseHTTPMiddleware` buffering issues).
- **DNS rebinding & Origin protection**: `TransportSecuritySettings` enforces `MCP_ALLOWED_HOSTS` and `MCP_ALLOWED_ORIGINS`. CORS is disabled by default and only enabled for explicitly allowlisted origins (no wildcard `*`).
- **Rate limiting & payload caps**: Sliding-window per-client rate limiter (`MCP_RATE_LIMIT_RPM`, default 60 req/min) and hard request body size limit (`MCP_MAX_BODY_BYTES`, default 1 MiB) protect against abuse and memory exhaustion.
- **HTTP security headers**: Injects `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'`, `Permissions-Policy`, and HSTS over HTTPS.

### 2. Upstream Garmin API & SSRF Protections
- **Official-only HTTPS allowlist**: Upstream URLs are strictly restricted to official Garmin domains (`personal.connectapi.garmin.com`, `apis.garmin.com`, `diauth.garmin.com`, `connect.garmin.com`) over HTTPS port 443 with TLS certificate verification enabled.
- **No automatic redirects**: `httpx.AsyncClient(follow_redirects=False)` ensures `Authorization: Bearer` and `Authorization: ApiKey` headers can never leak to redirected hosts.
- **Path & parameter validation**: Generic Personal API queries (`personal_query_endpoint`) enforce an allowlist of official microservice prefixes and block `..`, `%2e`, `//`, control characters, and query smuggling. Date ranges and Unix timestamp windows enforce Garmin's API bounds (24h, 28d, 31d, 90d).
- **OAuth 2.0 PKCE (S256)**: Uses RFC 7636 `code_verifier` (kept strictly server-side, never returned to MCP clients) and single-use, 10-minute TTL CSRF `state` tokens.

### 3. Least-Privilege Tool Access
- **Read-only by default**: Mutating Partner API tools (`partner_create_workout`, `partner_delete_workout`, `partner_schedule_workout`, `partner_unschedule_workout`, `partner_import_course`, `partner_deregister_user`) are disabled unless `GARMIN_ALLOW_WRITE_TOOLS=true`.
- **Confirmation gates**: Destructive actions (`delete_workout`, `unschedule_workout`, `deregister_user`) additionally require `confirm=True`.
- **Signed webhooks**: `POST /webhooks/garmin` is disabled by default; when enabled, it requires either HMAC-SHA256 (`X-Garmin-Signature-256: sha256=...`) or constant-time `X-Webhook-Secret` validation.

### 4. Secret Hygiene & Encryption at Rest
- **Docker Secrets**: Supports `*_FILE` environment variables (`/run/secrets/*`) so secrets do not need to appear in container env vars or `docker inspect`.
- **Encrypted token store**: Persisted Personal API Bearer tokens and Partner OAuth 2.0 refresh/access tokens are encrypted with Fernet (AES-128-CBC + HMAC-SHA256, HKDF-SHA256 derived key from `TOKEN_ENCRYPTION_KEY`) and atomically written with `0600` permissions.
- **Redacted structured logging**: All logs are emitted as JSON to `stderr` (keeping `stdout` clean for `stdio` MCP) with automatic regex scrubbing of `Bearer`, `ApiKey`, `access_token`, `refresh_token`, `client_secret`, and `code_verifier`.

### 5. Container Hardening
- Multi-stage `python:3.12-slim` image with `pip`/`setuptools`/`wheel` removed from runtime.
- Runs as unprivileged non-root UID/GID `10001:10001` (`mcpuser`).
- Compatible with `--read-only` root filesystem, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `pids_limit`, and memory/CPU caps.
- Loopback-only host binding (`127.0.0.1:8080:8080`) in `docker-compose.yml`.

## Production Deployment Checklist
1. Terminate TLS in front of the container (e.g., Caddy, nginx, or cloud load balancer) — never send Bearer tokens over plaintext HTTP across untrusted networks.
2. Mount credentials via Docker Secrets (`*_FILE`) instead of `.env` files wherever supported.
3. Keep `GARMIN_ALLOW_WRITE_TOOLS=false` unless you explicitly need Training/Courses write access.
4. Rotate `MCP_AUTH_TOKENS` and `GARMIN_PERSONAL_API_KEY` periodically.
5. Set `MCP_ALLOWED_HOSTS` to the exact hostname(s) your MCP clients connect to.
