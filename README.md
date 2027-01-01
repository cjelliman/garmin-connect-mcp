# Garmin Connect Official API MCP Server

A security-hardened, Dockerized Model Context Protocol (MCP) server wrapping the **official Garmin Connect APIs** (no screen-scraping or unofficial password logins):

1. **Garmin Connect Personal API** (`https://personal.connectapi.garmin.com`) — Official self-service, read-only pull API using a Personal API Key (automatically exchanged for 24h Bearer tokens).
2. **Garmin Connect Developer Program (Partner) APIs** (`https://apis.garmin.com`) — Official OAuth 2.0 PKCE (`S256`) APIs covering Wellness/Health, Activities, Backfill, Training (Workouts & Calendar), Courses, User Lifecycle, and optional signed Webhook ingestion.

Supports both **Streamable HTTP** (default in Docker, secured with Bearer auth, DNS rebinding protection, rate limiting, and security headers) and **`stdio`** transport (for local MCP desktop clients via `docker run -i`).

---

## Quick Start (Docker Compose — Streamable HTTP)

1. Create `.env` from `.env.example`:
   ```bash
   cp .env.example .env
   ```
2. Generate strong random secrets for MCP auth and token encryption:
   ```bash
   openssl rand -hex 32  # -> MCP_AUTH_TOKENS
   openssl rand -hex 32  # -> TOKEN_ENCRYPTION_KEY
   ```
3. Add your official Garmin credentials to `.env`:
   - **Personal API**: Generate a key in Garmin Connect Web → Account Settings → Personal API Key and set `GARMIN_PERSONAL_API_KEY`.
   - **Partner API** (optional): Set `GARMIN_CLIENT_ID`, `GARMIN_CLIENT_SECRET`, and `GARMIN_OAUTH_REDIRECT_URI` from your Garmin Connect Developer Portal app.
4. Build and start the hardened container:
   ```bash
   docker compose up -d --build
   ```
5. Verify health:
   ```bash
   curl http://127.0.0.1:8080/healthz
   ```

The MCP Streamable HTTP endpoint is now available at `http://127.0.0.1:8080/mcp` with header:
```http
Authorization: Bearer <your-MCP_AUTH_TOKENS-value>
```

---

## Running in `stdio` Mode (Local Desktop MCP Clients)

Build the image:
```bash
docker build -t garmin-connect-mcp:1.0.0 .
```

Example MCP client configuration (Claude Desktop / Antigravity / Cursor):
```json
{
  "mcpServers": {
    "garmin-connect": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "-e", "MCP_TRANSPORT=stdio",
        "-e", "GARMIN_PERSONAL_API_KEY",
        "garmin-connect-mcp:1.0.0"
      ],
      "env": {
        "GARMIN_PERSONAL_API_KEY": "your-official-personal-api-key"
      }
    }
  }
}
```

---

## Available MCP Tools

### Status
- `garmin_server_status` — Inspect configured API modes, token readiness, and security settings (never exposes secrets).

### Official Personal API (Read-Only)
- `personal_get_user_profile`
- `personal_get_daily_summaries(start_date, end_date)`
- `personal_get_daily_sleep(date)` / `personal_get_sleep_summaries(start_date, end_date)`
- `personal_get_daily_stress(start_date, end_date)`
- `personal_get_daily_steps(start_date, end_date)`
- `personal_get_body_battery(start_date, end_date)`
- `personal_get_heart_rate(date)`
- `personal_get_hrv(start_date, end_date)`
- `personal_get_weight(start_date, end_date)`
- `personal_get_hydration(date)`
- `personal_list_activities(start, limit, activity_type, start_date, end_date)`
- `personal_get_activity(activity_id)` / `personal_get_activity_workouts(activity_id)` / `personal_get_activity_types(force_refresh)`
- `personal_query_endpoint(path, params)` — Safe read-only GET against allowlisted official Personal API service prefixes.

### Official Partner / Developer Program API (OAuth 2.0 PKCE)
- `partner_oauth_start(redirect_uri)` & `partner_oauth_exchange(code, state, redirect_uri)`
- `partner_get_user_id` & `partner_get_user_permissions`
- `partner_get_wellness_summary(summary_type, upload_start_time_in_seconds, upload_end_time_in_seconds)`
- `partner_request_backfill(summary_type, summary_start_time_in_seconds, summary_end_time_in_seconds)`
- `partner_get_workout(workout_id)`
- `partner_list_webhook_events(event_type, limit)`
- **Write tools** *(disabled unless `GARMIN_ALLOW_WRITE_TOOLS=true`)*:
  - `partner_create_workout(workout)`
  - `partner_delete_workout(workout_id, confirm=True)`
  - `partner_schedule_workout(workout_id, calendar_date)`
  - `partner_unschedule_workout(schedule_id, confirm=True)`
  - `partner_import_course(course)`
  - `partner_deregister_user(confirm=True)`

---

## Running Tests in Docker

The `Dockerfile` includes a dedicated `test` stage:
```bash
docker build --target test .
```

See [SECURITY.md](SECURITY.md) for the full threat model, Docker Secrets setup, and production TLS checklist.
