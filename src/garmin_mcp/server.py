"""MCP Server wrapping official Garmin Connect Personal API and Developer Program Partner APIs."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import inspect
import json
import logging
from typing import Any

from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.types import ASGIApp

from garmin_mcp.config import Settings
from garmin_mcp.garmin_partner import (
    BACKFILL_SUMMARY_TYPES,
    WELLNESS_SUMMARY_TYPES,
    GarminPartnerClient,
)
from garmin_mcp.garmin_personal import GarminApiError, GarminPersonalClient
from garmin_mcp.security import (
    BearerAuthMiddleware,
    EncryptedTokenStore,
    MaxBodySizeMiddleware,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
    redact_secrets,
)
from garmin_mcp.webhook_store import WebhookEventStore

# Support both official MCP Python SDK v2 (MCPServer) and v1 (FastMCP)
try:
    from mcp.server import MCPServer as _MCPServerClass
except ImportError:  # pragma: no cover - v1 SDK fallback
    from mcp.server.fastmcp import FastMCP as _MCPServerClass  # type: ignore[no-redef]

try:
    from mcp.server.transport_security import TransportSecuritySettings
except ImportError:  # pragma: no cover
    TransportSecuritySettings = None  # type: ignore[assignment,misc]

logger = logging.getLogger(__name__)


class GarminMcpRuntime:
    """Holds initialized Garmin API clients, webhook store, and MCP server instance."""

    def __init__(
        self,
        settings: Settings,
        *,
        personal_client: GarminPersonalClient | None = None,
        partner_client: GarminPartnerClient | None = None,
    ) -> None:
        self.settings = settings
        self.webhook_store = WebhookEventStore(max_events=settings.garmin_webhook_max_events)

        token_store: EncryptedTokenStore | None = None
        token_path = settings.resolved_token_store_path()
        if token_path is not None and settings.token_encryption_key is not None:
            token_store = EncryptedTokenStore(
                path=token_path,
                master_secret=settings.token_encryption_key.get_secret_value(),
            )
        self.token_store = token_store

        if personal_client is not None:
            self.personal_client: GarminPersonalClient | None = personal_client
        elif settings.garmin_personal_api_key is not None:
            self.personal_client = GarminPersonalClient(
                api_key=settings.garmin_personal_api_key.get_secret_value(),
                base_url=settings.garmin_personal_base_url,
                timeout_seconds=settings.http_timeout_seconds,
                token_store=token_store,
            )
        else:
            self.personal_client = None

        if partner_client is not None:
            self.partner_client: GarminPartnerClient | None = partner_client
        elif settings.partner_api_configured:
            self.partner_client = GarminPartnerClient(
                client_id=settings.garmin_client_id,
                client_secret=(
                    settings.garmin_client_secret.get_secret_value()
                    if settings.garmin_client_secret
                    else None
                ),
                redirect_uri=settings.garmin_oauth_redirect_uri,
                access_token=(
                    settings.garmin_partner_access_token.get_secret_value()
                    if settings.garmin_partner_access_token
                    else None
                ),
                refresh_token=(
                    settings.garmin_partner_refresh_token.get_secret_value()
                    if settings.garmin_partner_refresh_token
                    else None
                ),
                base_url=settings.garmin_partner_base_url,
                authorize_url=settings.garmin_oauth_authorize_url,
                token_url=settings.garmin_oauth_token_url,
                timeout_seconds=settings.http_timeout_seconds,
                token_store=token_store,
            )
        else:
            self.partner_client = None

        self.mcp = self._build_mcp_server()

    async def aclose(self) -> None:
        if self.personal_client is not None:
            await self.personal_client.aclose()
        if self.partner_client is not None:
            await self.partner_client.aclose()

    def _build_transport_security(self) -> Any:
        if TransportSecuritySettings is None:
            return None
        kwargs: dict[str, Any] = {
            "enable_dns_rebinding_protection": True,
            "allowed_hosts": self.settings.parsed_allowed_hosts,
            "allowed_origins": self.settings.parsed_allowed_origins,
        }
        sig = inspect.signature(TransportSecuritySettings)
        filtered = {k: v for k, v in kwargs.items() if k in sig.parameters}
        return TransportSecuritySettings(**filtered)

    def _build_mcp_server(self) -> Any:
        init_sig = inspect.signature(_MCPServerClass.__init__)
        init_kwargs: dict[str, Any] = {}
        if "instructions" in init_sig.parameters:
            init_kwargs["instructions"] = (
                "Official Garmin Connect MCP Server supporting the read-only Garmin Connect "
                "Personal API (personal.connectapi.garmin.com) and Garmin Connect Developer "
                "Program Partner APIs (apis.garmin.com with OAuth 2.0 PKCE)."
            )
        mount_path = self.settings.mcp_path.rstrip("/") or "/mcp"
        if "streamable_http_path" in init_sig.parameters:
            init_kwargs["streamable_http_path"] = mount_path
        if "transport_security" in init_sig.parameters:
            ts = self._build_transport_security()
            if ts is not None:
                init_kwargs["transport_security"] = ts

        mcp = _MCPServerClass("garmin-connect-mcp", **init_kwargs)
        self._register_tools(mcp)
        return mcp

    def _require_personal(self) -> GarminPersonalClient:
        if self.personal_client is None:
            raise ValueError(
                "Garmin Personal API is not configured. Set GARMIN_PERSONAL_API_KEY "
                "(or GARMIN_PERSONAL_API_KEY_FILE)."
            )
        return self.personal_client

    def _require_partner(self) -> GarminPartnerClient:
        if self.partner_client is None:
            raise ValueError(
                "Garmin Partner API is not configured. Set GARMIN_CLIENT_ID and GARMIN_CLIENT_SECRET "
                "(or GARMIN_PARTNER_ACCESS_TOKEN)."
            )
        return self.partner_client

    def _require_write_enabled(self, tool_name: str) -> None:
        if not self.settings.garmin_allow_write_tools:
            raise PermissionError(
                f"Tool '{tool_name}' is disabled because the server is in read-only mode "
                "(GARMIN_ALLOW_WRITE_TOOLS=false)."
            )

    @staticmethod
    def _format_result(data: Any) -> str:
        return json.dumps(data, ensure_ascii=True, default=str)

    @staticmethod
    def _safe_error(exc: Exception) -> str:
        if isinstance(exc, (ValueError, PermissionError, GarminApiError)):
            return json.dumps({"error": redact_secrets(str(exc))}, ensure_ascii=True)
        logger.exception("Unhandled error during MCP tool invocation")
        return json.dumps({"error": "Internal server error while querying Garmin API."})

    def _register_tools(self, mcp: Any) -> None:
        # =====================================================================
        # Status & Capability Discovery
        # =====================================================================

        @mcp.tool()
        async def garmin_server_status() -> str:
            """Return configured Garmin API modes, auth readiness, and security posture (no secrets)."""
            return self._format_result(
                {
                    "server": "garmin-connect-mcp",
                    "transport": self.settings.mcp_transport,
                    "personal_api": {
                        "configured": self.personal_client is not None,
                        "token_cached": bool(
                            self.personal_client and self.personal_client.has_valid_token
                        ),
                        "access_mode": "read-only",
                    },
                    "partner_api": {
                        "configured": self.partner_client is not None,
                        "authenticated": bool(
                            self.partner_client and self.partner_client.has_access_token
                        ),
                        "refresh_available": bool(
                            self.partner_client and self.partner_client.has_refresh_token
                        ),
                        "write_tools_enabled": self.settings.garmin_allow_write_tools,
                        "webhooks_enabled": self.settings.garmin_enable_webhooks,
                        "buffered_webhook_events": self.webhook_store.count,
                    },
                    "encrypted_token_store_enabled": self.token_store is not None,
                }
            )

        # =====================================================================
        # Official Garmin Connect Personal API Tools (Read-Only)
        # =====================================================================

        @mcp.tool()
        async def personal_get_user_profile() -> str:
            """Fetch user profile settings from the official Garmin Connect Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_user_profile())
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_daily_summaries(start_date: str, end_date: str) -> str:
            """Fetch daily wellness summaries (YYYY-MM-DD, max 28 days) via Garmin Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_daily_summaries(start_date, end_date))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_daily_sleep(date: str) -> str:
            """Fetch detailed sleep data for a calendar date (YYYY-MM-DD) via Garmin Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_daily_sleep(date))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_sleep_summaries(start_date: str, end_date: str) -> str:
            """Fetch sleep summaries over a date range (YYYY-MM-DD, max 31 days) via Garmin Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(
                    await client.get_daily_sleep_summaries(start_date, end_date)
                )
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_daily_stress(start_date: str, end_date: str) -> str:
            """Fetch daily stress stats (YYYY-MM-DD, max 28 days) via Garmin Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_daily_stress(start_date, end_date))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_daily_steps(start_date: str, end_date: str) -> str:
            """Fetch daily step counts (YYYY-MM-DD, max 28 days) via Garmin Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_daily_steps(start_date, end_date))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_body_battery(start_date: str, end_date: str) -> str:
            """Fetch daily Body Battery reports (YYYY-MM-DD, max 28 days) via Garmin Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_body_battery(start_date, end_date))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_heart_rate(date: str) -> str:
            """Fetch daily heart rate timeline for a date (YYYY-MM-DD) via Garmin Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_daily_heart_rate(date))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_hrv(start_date: str, end_date: str) -> str:
            """Fetch daily Heart Rate Variability (HRV) data (YYYY-MM-DD, max 28 days) via Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_daily_hrv(start_date, end_date))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_weight(start_date: str, end_date: str) -> str:
            """Fetch weight and body composition logs (YYYY-MM-DD, max 90 days) via Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_weight(start_date, end_date))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_hydration(date: str) -> str:
            """Fetch daily hydration intake for a calendar date (YYYY-MM-DD) via Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_hydration(date))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_list_activities(
            start: int = 0,
            limit: int = 20,
            activity_type: str | None = None,
            start_date: str | None = None,
            end_date: str | None = None,
        ) -> str:
            """List activities from the official Garmin Personal API (limit 1-100)."""
            try:
                client = self._require_personal()
                return self._format_result(
                    await client.list_activities(
                        start=start,
                        limit=limit,
                        activity_type=activity_type,
                        start_date=start_date,
                        end_date=end_date,
                    )
                )
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_activity(activity_id: int) -> str:
            """Fetch detailed metadata for a single activity ID via Garmin Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_activity(activity_id))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_activity_workouts(activity_id: int) -> str:
            """Fetch workout breakdowns associated with an activity ID via Garmin Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_activity_workouts(activity_id))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_get_activity_types(force_refresh: bool = False) -> str:
            """Fetch reference activity type definitions (cached up to 48h) via Garmin Personal API."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get_activity_types(force_refresh=force_refresh))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def personal_query_endpoint(
            path: str,
            params: dict[str, str | int | float | bool] | None = None,
        ) -> str:
            """Execute a read-only GET on an allowlisted official Garmin Personal API Swagger path."""
            try:
                client = self._require_personal()
                return self._format_result(await client.get(path, params=params))
            except Exception as exc:
                return self._safe_error(exc)

        # =====================================================================
        # Official Garmin Connect Developer Program (Partner) API Tools
        # =====================================================================

        @mcp.tool()
        async def partner_oauth_start(redirect_uri: str | None = None) -> str:
            """Start OAuth 2.0 PKCE (S256) authorization flow; returns Garmin consent URL and state."""
            try:
                client = self._require_partner()
                return self._format_result(client.create_authorization_url(redirect_uri=redirect_uri))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def partner_oauth_exchange(
            code: str,
            state: str,
            redirect_uri: str | None = None,
        ) -> str:
            """Complete OAuth 2.0 PKCE flow by exchanging authorization code and state for tokens."""
            try:
                client = self._require_partner()
                return self._format_result(
                    await client.exchange_authorization_code(
                        code=code, state=state, redirect_uri=redirect_uri
                    )
                )
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def partner_get_user_id() -> str:
            """Fetch the authenticated user's stable Garmin User ID via Partner Wellness API."""
            try:
                client = self._require_partner()
                return self._format_result(await client.get_user_id())
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def partner_get_user_permissions() -> str:
            """Fetch granted user export/import permissions via Partner Wellness API."""
            try:
                client = self._require_partner()
                return self._format_result(await client.get_user_permissions())
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def partner_get_wellness_summary(
            summary_type: str,
            upload_start_time_in_seconds: int,
            upload_end_time_in_seconds: int,
        ) -> str:
            """Pull Garmin Partner Wellness/Activity summaries by upload timestamp (max 24h window).

            Allowed summary_type values: dailies, epochs, sleeps, bodyComps, stressDetails,
            userMetrics, pulseOx, respiration, hrv, bloodPressures, skinTemp, healthSnapshot,
            activities, activityDetails, manuallyUpdatedActivities, moveiq.
            """
            try:
                client = self._require_partner()
                if summary_type not in WELLNESS_SUMMARY_TYPES:
                    raise ValueError(f"Unsupported summary_type '{summary_type}'.")
                return self._format_result(
                    await client.get_wellness_summary(
                        summary_type=summary_type,
                        upload_start_time_in_seconds=upload_start_time_in_seconds,
                        upload_end_time_in_seconds=upload_end_time_in_seconds,
                    )
                )
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def partner_request_backfill(
            summary_type: str,
            summary_start_time_in_seconds: int,
            summary_end_time_in_seconds: int,
        ) -> str:
            """Request asynchronous historical backfill via Partner API (max 90-day window)."""
            try:
                client = self._require_partner()
                if summary_type not in BACKFILL_SUMMARY_TYPES:
                    raise ValueError(f"Unsupported backfill summary_type '{summary_type}'.")
                return self._format_result(
                    await client.request_backfill(
                        summary_type=summary_type,
                        summary_start_time_in_seconds=summary_start_time_in_seconds,
                        summary_end_time_in_seconds=summary_end_time_in_seconds,
                    )
                )
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def partner_get_workout(workout_id: int) -> str:
            """Retrieve a structured workout by ID from the official Garmin Training API."""
            try:
                client = self._require_partner()
                return self._format_result(await client.get_workout(workout_id))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def partner_list_webhook_events(
            event_type: str | None = None,
            limit: int = 20,
        ) -> str:
            """List recently received Partner API webhook push/ping events buffered by this server."""
            try:
                return self._format_result(
                    {
                        "webhooks_enabled": self.settings.garmin_enable_webhooks,
                        "events": self.webhook_store.list_events(
                            event_type=event_type, limit=limit
                        ),
                    }
                )
            except Exception as exc:
                return self._safe_error(exc)

        # --- Write / Mutating Partner API Tools (Disabled by Default) ---

        @mcp.tool()
        async def partner_create_workout(workout: dict[str, Any]) -> str:
            """Create a structured workout via Garmin Training API (requires GARMIN_ALLOW_WRITE_TOOLS=true)."""
            try:
                self._require_write_enabled("partner_create_workout")
                client = self._require_partner()
                return self._format_result(await client.create_workout(workout))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def partner_delete_workout(workout_id: int, confirm: bool = False) -> str:
            """Delete a workout via Garmin Training API (requires write mode and confirm=True)."""
            try:
                self._require_write_enabled("partner_delete_workout")
                if not confirm:
                    raise ValueError("Destructive action requires confirm=True.")
                client = self._require_partner()
                return self._format_result(await client.delete_workout(workout_id))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def partner_schedule_workout(workout_id: int, calendar_date: str) -> str:
            """Schedule a workout onto a calendar date (YYYY-MM-DD) via Garmin Training API."""
            try:
                self._require_write_enabled("partner_schedule_workout")
                client = self._require_partner()
                return self._format_result(await client.schedule_workout(workout_id, calendar_date))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def partner_unschedule_workout(schedule_id: int, confirm: bool = False) -> str:
            """Remove a scheduled workout from the calendar (requires write mode and confirm=True)."""
            try:
                self._require_write_enabled("partner_unschedule_workout")
                if not confirm:
                    raise ValueError("Destructive action requires confirm=True.")
                client = self._require_partner()
                return self._format_result(await client.unschedule_workout(schedule_id))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def partner_import_course(course: dict[str, Any]) -> str:
            """Import a GPS route/course via Garmin Courses API (requires GARMIN_ALLOW_WRITE_TOOLS=true)."""
            try:
                self._require_write_enabled("partner_import_course")
                client = self._require_partner()
                return self._format_result(await client.import_course(course))
            except Exception as exc:
                return self._safe_error(exc)

        @mcp.tool()
        async def partner_deregister_user(confirm: bool = False) -> str:
            """Revoke Partner API registration for the user (requires write mode and confirm=True)."""
            try:
                self._require_write_enabled("partner_deregister_user")
                if not confirm:
                    raise ValueError("Destructive action requires confirm=True.")
                client = self._require_partner()
                return self._format_result(await client.deregister_user())
            except Exception as exc:
                return self._safe_error(exc)

    def create_asgi_app(self) -> ASGIApp:
        """Build hardened Starlette ASGI app wrapping Streamable HTTP MCP + health/webhook routes."""
        mount_path = self.settings.mcp_path.rstrip("/") or "/mcp"
        streamable_sig = inspect.signature(self.mcp.streamable_http_app)
        streamable_kwargs: dict[str, Any] = {}
        if "streamable_http_path" in streamable_sig.parameters:
            streamable_kwargs["streamable_http_path"] = mount_path
        if "max_request_body_size" in streamable_sig.parameters:
            streamable_kwargs["max_request_body_size"] = self.settings.mcp_max_body_bytes
        if "transport_security" in streamable_sig.parameters:
            ts = self._build_transport_security()
            if ts is not None:
                streamable_kwargs["transport_security"] = ts
        mcp_http_app = self.mcp.streamable_http_app(**streamable_kwargs)

        @contextlib.asynccontextmanager
        async def lifespan(_app: Starlette):
            session_mgr = getattr(self.mcp, "session_manager", None)
            if session_mgr is not None:
                async with session_mgr.run():
                    try:
                        yield
                    finally:
                        await self.aclose()
            else:
                try:
                    yield
                finally:
                    await self.aclose()

        async def healthz(_request: Request) -> JSONResponse:
            return JSONResponse({"status": "ok"})

        routes: list[Any] = [Route("/healthz", healthz, methods=["GET"])]
        auth_exempt: set[str] = {"/healthz"}

        # Optional signed Partner webhook receiver
        if self.settings.garmin_enable_webhooks and self.settings.garmin_webhook_secret:
            webhook_secret = self.settings.garmin_webhook_secret.get_secret_value()
            auth_exempt.add("/webhooks/garmin")

            async def garmin_webhook(request: Request) -> JSONResponse:
                body = await request.body()
                if not _verify_webhook_auth(request, body, webhook_secret):
                    return JSONResponse({"error": "invalid_webhook_signature"}, status_code=401)
                try:
                    payload = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return JSONResponse({"error": "invalid_json"}, status_code=400)
                if not isinstance(payload, dict):
                    return JSONResponse({"error": "payload_must_be_object"}, status_code=400)

                event, duplicate = self.webhook_store.record(payload)
                return JSONResponse(
                    {
                        "status": "accepted",
                        "event_id": event.event_id,
                        "duplicate": duplicate,
                    },
                    status_code=200,
                )

            routes.append(Route("/webhooks/garmin", garmin_webhook, methods=["POST"]))

        # Optional OAuth 2.0 PKCE callback endpoint
        if self.settings.garmin_oauth_enable_callback:
            auth_exempt.add("/oauth/callback")

            async def oauth_callback(request: Request) -> JSONResponse:
                code = request.query_params.get("code")
                state = request.query_params.get("state")
                if not code or not state:
                    return JSONResponse({"error": "missing_code_or_state"}, status_code=400)
                try:
                    client = self._require_partner()
                    result = await client.exchange_authorization_code(code=code, state=state)
                    return JSONResponse(result, status_code=200)
                except Exception as exc:
                    return JSONResponse({"error": redact_secrets(str(exc))}, status_code=400)

            routes.append(Route("/oauth/callback", oauth_callback, methods=["GET"]))

        # Mount at '/' because mcp_http_app already registers Route(mount_path)
        routes.append(Mount("/", app=mcp_http_app))

        app: ASGIApp = Starlette(routes=routes, lifespan=lifespan)

        # Optional strict CORS (only enabled when explicit origins are allowlisted)
        allowed_origins = self.settings.parsed_allowed_origins
        if allowed_origins:
            app = CORSMiddleware(
                app,
                allow_origins=allowed_origins,
                allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
                allow_headers=[
                    "Authorization",
                    "Content-Type",
                    "Last-Event-ID",
                    "Mcp-Protocol-Version",
                    "Mcp-Session-Id",
                ],
                expose_headers=["Mcp-Session-Id"],
            )

        # Raw ASGI security middleware stack (inner -> outer)
        app = BearerAuthMiddleware(
            app,
            allowed_tokens=self.settings.parsed_mcp_auth_tokens,
            allow_unauthenticated=self.settings.mcp_allow_unauthenticated,
            exempt_paths=frozenset(auth_exempt),
        )
        app = RateLimitMiddleware(
            app,
            requests_per_minute=self.settings.mcp_rate_limit_rpm,
            trust_proxy_headers=self.settings.trust_proxy_headers,
            exempt_paths=frozenset({"/healthz"}),
        )
        app = MaxBodySizeMiddleware(app, max_body_bytes=self.settings.mcp_max_body_bytes)
        app = SecurityHeadersMiddleware(app, trust_proxy_headers=self.settings.trust_proxy_headers)
        return app


def _verify_webhook_auth(request: Request, raw_body: bytes, secret: str) -> bool:
    """Verify Garmin webhook authenticity via HMAC-SHA256 signature or shared secret header."""
    sig_header = request.headers.get("x-garmin-signature-256") or request.headers.get(
        "x-hub-signature-256"
    )
    if sig_header:
        provided = sig_header.removeprefix("sha256=").strip()
        expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(provided, expected)

    secret_header = request.headers.get("x-webhook-secret", "").strip()
    if secret_header:
        return hmac.compare_digest(
            hashlib.sha256(secret_header.encode("utf-8")).digest(),
            hashlib.sha256(secret.encode("utf-8")).digest(),
        )

    return False
