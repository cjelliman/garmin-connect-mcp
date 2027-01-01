"""Async client for official Garmin Connect Developer Program (Partner) APIs using OAuth 2.0 PKCE."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx

from garmin_mcp.garmin_personal import GarminApiError
from garmin_mcp.security import (
    EncryptedTokenStore,
    validate_iso_date,
    validate_official_garmin_url,
    validate_unix_range,
)

logger = logging.getLogger(__name__)

_PKCE_STATE_TTL_SECONDS = 600  # 10 minutes
_TOKEN_REFRESH_MARGIN_SECONDS = 120
_MAX_PULL_WINDOW_SECONDS = 24 * 3600  # Garmin Wellness API pull limit: 24 hours
_MAX_BACKFILL_WINDOW_SECONDS = 90 * 24 * 3600  # Garmin Backfill API limit: 90 days

WELLNESS_SUMMARY_TYPES: frozenset[str] = frozenset(
    {
        "dailies",
        "epochs",
        "sleeps",
        "bodyComps",
        "stressDetails",
        "userMetrics",
        "pulseOx",
        "respiration",
        "hrv",
        "bloodPressures",
        "skinTemp",
        "healthSnapshot",
        "activities",
        "activityDetails",
        "manuallyUpdatedActivities",
        "moveiq",
    }
)

BACKFILL_SUMMARY_TYPES: frozenset[str] = frozenset(
    {
        "dailies",
        "epochs",
        "sleeps",
        "bodyComps",
        "stressDetails",
        "userMetrics",
        "pulseOx",
        "respiration",
        "hrv",
        "bloodPressures",
        "skinTemp",
        "healthSnapshot",
        "activities",
        "activityDetails",
        "moveiq",
    }
)


@dataclass
class _PendingPkce:
    code_verifier: str
    redirect_uri: str
    created_at: float


class GarminPartnerClient:
    """Client for official Garmin Developer Program APIs (OAuth 2.0 PKCE + apis.garmin.com)."""

    def __init__(
        self,
        client_id: str | None = None,
        client_secret: str | None = None,
        redirect_uri: str | None = None,
        access_token: str | None = None,
        refresh_token: str | None = None,
        base_url: str = "https://apis.garmin.com",
        authorize_url: str = "https://connect.garmin.com/oauth2Confirm",
        token_url: str = "https://diauth.garmin.com/di-oauth2-service/oauth/token",
        timeout_seconds: float = 20.0,
        token_store: EncryptedTokenStore | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._client_id = client_id
        self._client_secret = client_secret
        self._default_redirect_uri = redirect_uri
        self._base_url = validate_official_garmin_url(base_url)
        self._authorize_url = validate_official_garmin_url(authorize_url)
        self._token_url = validate_official_garmin_url(token_url)
        self._token_store = token_store
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds),
            follow_redirects=False,
            verify=True,
            headers={"Accept": "application/json", "User-Agent": "garmin-connect-mcp/1.0"},
        )
        self._token_lock = asyncio.Lock()
        self._access_token: str | None = access_token
        self._refresh_token: str | None = refresh_token
        self._token_expires_at: float = time.time() + 3600 if access_token else 0.0
        self._pending_pkce: dict[str, _PendingPkce] = {}
        self._load_tokens()

    def _load_tokens(self) -> None:
        if not self._token_store:
            return
        try:
            data = self._token_store.load().get("partner_oauth2")
            if isinstance(data, dict):
                if not self._access_token and isinstance(data.get("access_token"), str):
                    self._access_token = data["access_token"]
                    self._token_expires_at = float(data.get("expires_at", 0.0))
                if not self._refresh_token and isinstance(data.get("refresh_token"), str):
                    self._refresh_token = data["refresh_token"]
        except Exception as exc:
            logger.warning("Could not restore persisted Partner OAuth tokens: %s", exc)

    def _persist_tokens(self) -> None:
        if not self._token_store:
            return
        try:
            existing = self._token_store.load()
        except Exception:
            existing = {}
        existing["partner_oauth2"] = {
            "access_token": self._access_token,
            "refresh_token": self._refresh_token,
            "expires_at": self._token_expires_at,
        }
        self._token_store.save(existing)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    @property
    def has_access_token(self) -> bool:
        return bool(self._access_token)

    @property
    def has_refresh_token(self) -> bool:
        return bool(self._refresh_token)

    def _prune_pkce(self) -> None:
        cutoff = time.time() - _PKCE_STATE_TTL_SECONDS
        expired = [k for k, v in self._pending_pkce.items() if v.created_at < cutoff]
        for k in expired:
            del self._pending_pkce[k]

    def create_authorization_url(self, redirect_uri: str | None = None) -> dict[str, str]:
        """Generate an OAuth 2.0 PKCE (S256) authorization URL and server-side state."""
        if not self._client_id:
            raise ValueError("GARMIN_CLIENT_ID must be configured for OAuth 2.0 PKCE.")
        resolved_redirect = redirect_uri or self._default_redirect_uri
        if not resolved_redirect:
            raise ValueError("redirect_uri is required (or set GARMIN_OAUTH_REDIRECT_URI).")

        self._prune_pkce()
        # RFC 7636: 43-128 unreserved chars; 64 random bytes -> 86 base64url chars
        code_verifier = secrets.token_urlsafe(64)
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        state = secrets.token_urlsafe(32)

        self._pending_pkce[state] = _PendingPkce(
            code_verifier=code_verifier,
            redirect_uri=resolved_redirect,
            created_at=time.time(),
        )

        params = {
            "client_id": self._client_id,
            "response_type": "code",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "redirect_uri": resolved_redirect,
            "state": state,
        }
        return {
            "authorization_url": f"{self._authorize_url}?{urlencode(params)}",
            "state": state,
            "expires_in_seconds": str(_PKCE_STATE_TTL_SECONDS),
        }

    async def exchange_authorization_code(
        self,
        code: str,
        state: str,
        redirect_uri: str | None = None,
    ) -> dict[str, Any]:
        """Exchange OAuth 2.0 authorization code + verified PKCE state for tokens."""
        if not self._client_id or not self._client_secret:
            raise ValueError("GARMIN_CLIENT_ID and GARMIN_CLIENT_SECRET are required.")

        self._prune_pkce()
        pending = self._pending_pkce.pop(state, None)
        if pending is None:
            raise ValueError("Invalid or expired OAuth state parameter.")

        resolved_redirect = redirect_uri or pending.redirect_uri
        if resolved_redirect != pending.redirect_uri:
            raise ValueError("redirect_uri does not match the original authorization request.")

        form = {
            "grant_type": "authorization_code",
            "client_id": self._client_id,
            "client_secret": self._client_secret,
            "code": code,
            "code_verifier": pending.code_verifier,
            "redirect_uri": resolved_redirect,
        }
        response = await self._client.post(
            self._token_url,
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if response.status_code >= 400:
            raise GarminApiError(
                response.status_code,
                f"Garmin OAuth 2.0 token exchange failed with HTTP {response.status_code}.",
            )

        payload = response.json()
        self._apply_token_payload(payload)
        return {
            "authenticated": True,
            "token_type": payload.get("token_type", "Bearer"),
            "expires_in": payload.get("expires_in"),
            "scope": payload.get("scope"),
        }

    def _apply_token_payload(self, payload: dict[str, Any]) -> None:
        access = payload.get("access_token")
        if not isinstance(access, str) or not access:
            raise GarminApiError(502, "Garmin OAuth 2.0 token response missing access_token.")
        self._access_token = access
        if isinstance(payload.get("refresh_token"), str) and payload["refresh_token"]:
            self._refresh_token = payload["refresh_token"]
        expires_in = float(payload.get("expires_in", 3600))
        self._token_expires_at = time.time() + expires_in
        self._persist_tokens()

    async def refresh_access_token(self) -> str:
        """Refresh the Partner OAuth 2.0 access token using the stored refresh token."""
        async with self._token_lock:
            if not self._refresh_token:
                raise GarminApiError(
                    401,
                    "No Partner OAuth 2.0 refresh token available. Complete OAuth PKCE authorization first.",
                )
            if not self._client_id or not self._client_secret:
                raise GarminApiError(
                    401,
                    "GARMIN_CLIENT_ID and GARMIN_CLIENT_SECRET are required to refresh tokens.",
                )

            response = await self._client.post(
                self._token_url,
                data={
                    "grant_type": "refresh_token",
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                    "refresh_token": self._refresh_token,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if response.status_code >= 400:
                raise GarminApiError(
                    response.status_code,
                    f"Garmin OAuth 2.0 token refresh failed with HTTP {response.status_code}.",
                )
            self._apply_token_payload(response.json())
            assert self._access_token is not None
            return self._access_token

    async def _get_bearer_token(self, force_refresh: bool = False) -> str:
        if (
            not force_refresh
            and self._access_token
            and time.time() < self._token_expires_at - _TOKEN_REFRESH_MARGIN_SECONDS
        ):
            return self._access_token
        if self._refresh_token and self._client_id and self._client_secret:
            return await self.refresh_access_token()
        if self._access_token and not force_refresh:
            return self._access_token
        raise GarminApiError(
            401,
            "Garmin Partner API is not authenticated. Run partner_oauth_start / partner_oauth_exchange "
            "or provide GARMIN_PARTNER_ACCESS_TOKEN.",
        )

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self._base_url}{path}"
        for attempt in range(2):
            token = await self._get_bearer_token(force_refresh=(attempt == 1))
            response = await self._client.request(
                method,
                url,
                params=params,
                json=json_body,
                headers={"Authorization": f"Bearer {token}"},
            )
            if response.status_code == 401 and attempt == 0 and self._refresh_token:
                logger.info("Partner API returned 401; attempting OAuth 2.0 token refresh.")
                continue
            if response.status_code >= 400:
                raise GarminApiError(
                    response.status_code,
                    f"Garmin Partner API {method} {path} failed with HTTP {response.status_code}.",
                )
            if response.status_code == 204 or not response.content:
                return {"status": "ok", "http_status": response.status_code}
            content_type = response.headers.get("content-type", "")
            if "json" in content_type:
                return response.json()
            return {"status": "ok", "http_status": response.status_code, "body": response.text[:1000]}

        raise GarminApiError(401, "Garmin Partner API request failed authentication after refresh.")

    # --- User Lifecycle & Permissions ---

    async def get_user_id(self) -> Any:
        return await self._request("GET", "/wellness-api/rest/user/id")

    async def get_user_permissions(self) -> Any:
        return await self._request("GET", "/wellness-api/rest/user/permissions")

    async def deregister_user(self) -> Any:
        return await self._request("DELETE", "/wellness-api/rest/user/registration")

    # --- Wellness / Health / Activity Pull & Backfill APIs ---

    async def get_wellness_summary(
        self,
        summary_type: str,
        upload_start_time_in_seconds: int,
        upload_end_time_in_seconds: int,
    ) -> Any:
        if summary_type not in WELLNESS_SUMMARY_TYPES:
            raise ValueError(
                f"Unsupported summary_type '{summary_type}'. Allowed: {sorted(WELLNESS_SUMMARY_TYPES)}"
            )
        start_ts, end_ts = validate_unix_range(
            upload_start_time_in_seconds,
            upload_end_time_in_seconds,
            max_seconds=_MAX_PULL_WINDOW_SECONDS,
        )
        return await self._request(
            "GET",
            f"/wellness-api/rest/{summary_type}",
            params={
                "uploadStartTimeInSeconds": start_ts,
                "uploadEndTimeInSeconds": end_ts,
            },
        )

    async def request_backfill(
        self,
        summary_type: str,
        summary_start_time_in_seconds: int,
        summary_end_time_in_seconds: int,
    ) -> Any:
        if summary_type not in BACKFILL_SUMMARY_TYPES:
            raise ValueError(
                f"Unsupported backfill summary_type '{summary_type}'. "
                f"Allowed: {sorted(BACKFILL_SUMMARY_TYPES)}"
            )
        start_ts, end_ts = validate_unix_range(
            summary_start_time_in_seconds,
            summary_end_time_in_seconds,
            max_seconds=_MAX_BACKFILL_WINDOW_SECONDS,
        )
        return await self._request(
            "GET",
            f"/wellness-api/rest/backfill/{summary_type}",
            params={
                "summaryStartTimeInSeconds": start_ts,
                "summaryEndTimeInSeconds": end_ts,
            },
        )

    # --- Training API (Workouts & Scheduling) ---

    async def get_workout(self, workout_id: int) -> Any:
        if workout_id <= 0:
            raise ValueError("workout_id must be a positive integer.")
        return await self._request("GET", f"/training-api/workout/v2/{workout_id}")

    async def create_workout(self, workout: dict[str, Any]) -> Any:
        if not isinstance(workout, dict) or not workout:
            raise ValueError("workout payload must be a non-empty JSON object.")
        return await self._request("POST", "/training-api/workout/v2", json_body=workout)

    async def delete_workout(self, workout_id: int) -> Any:
        if workout_id <= 0:
            raise ValueError("workout_id must be a positive integer.")
        return await self._request("DELETE", f"/training-api/workout/v2/{workout_id}")

    async def schedule_workout(self, workout_id: int, calendar_date: str) -> Any:
        if workout_id <= 0:
            raise ValueError("workout_id must be a positive integer.")
        day = validate_iso_date(calendar_date, "calendar_date").isoformat()
        return await self._request(
            "POST",
            "/training-api/schedule",
            json_body={"workoutId": workout_id, "date": day},
        )

    async def unschedule_workout(self, schedule_id: int) -> Any:
        if schedule_id <= 0:
            raise ValueError("schedule_id must be a positive integer.")
        return await self._request("DELETE", f"/training-api/schedule/{schedule_id}")

    # --- Courses API ---

    async def import_course(self, course: dict[str, Any]) -> Any:
        if not isinstance(course, dict) or not course:
            raise ValueError("course payload must be a non-empty JSON object.")
        return await self._request("POST", "/course-api/course", json_body=course)
