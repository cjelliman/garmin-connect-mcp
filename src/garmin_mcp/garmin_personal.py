"""Async client for the official Garmin Connect Personal API (read-only)."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import time
from typing import Any

import httpx

from garmin_mcp.security import (
    EncryptedTokenStore,
    redact_secrets,
    validate_date_range,
    validate_iso_date,
    validate_official_garmin_url,
    validate_personal_api_path,
)

logger = logging.getLogger(__name__)

_TOKEN_EXCHANGE_PATH = "/personalapitoken-service/personal-api/personal-api-key/token"
_TOKEN_REFRESH_MARGIN_SECONDS = 300  # Proactively refresh 5 minutes before expiry
_DEFAULT_TOKEN_TTL_SECONDS = 24 * 3600
_ACTIVITY_TYPES_TTL_SECONDS = 48 * 3600


class GarminApiError(RuntimeError):
    """Sanitized error raised when an official Garmin API request fails."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        super().__init__(redact_secrets(message))


class GarminPersonalClient:
    """Client for https://personal.connectapi.garmin.com using official Personal API Keys."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://personal.connectapi.garmin.com",
        timeout_seconds: float = 20.0,
        token_store: EncryptedTokenStore | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._api_key = api_key.strip().strip('"').strip("'")
        self._base_url = validate_official_garmin_url(base_url)
        self._token_store = token_store
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(
            base_url=self._base_url,
            timeout=httpx.Timeout(timeout_seconds),
            follow_redirects=False,  # Prevent Authorization header leakage on redirects
            verify=True,
            headers={"Accept": "application/json, text/plain;q=0.9, */*;q=0.8", "User-Agent": "garmin-connect-mcp/1.0"},
        )
        self._token_lock = asyncio.Lock()
        self._access_token: str | None = None
        self._token_expires_at: float = 0.0
        self._activity_types_cache: tuple[float, Any] | None = None
        self._load_cached_token()

    def _load_cached_token(self) -> None:
        if not self._token_store:
            return
        try:
            data = self._token_store.load().get("personal_api")
            if isinstance(data, dict):
                tok = data.get("access_token")
                exp = float(data.get("expires_at", 0.0))
                if isinstance(tok, str) and tok and exp > time.time() + _TOKEN_REFRESH_MARGIN_SECONDS:
                    self._access_token = tok
                    self._token_expires_at = exp
        except Exception as exc:
            logger.warning("Could not restore cached Personal API token: %s", exc)

    def _persist_token(self) -> None:
        if not self._token_store or not self._access_token:
            return
        try:
            existing = self._token_store.load()
        except Exception:
            existing = {}
        existing["personal_api"] = {
            "access_token": self._access_token,
            "expires_at": self._token_expires_at,
        }
        self._token_store.save(existing)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    @property
    def has_valid_token(self) -> bool:
        return bool(self._access_token and time.time() < self._token_expires_at - _TOKEN_REFRESH_MARGIN_SECONDS)

    @staticmethod
    def _extract_jwt_expiry(token: str) -> float | None:
        """Best-effort extraction of 'exp' claim from a JWT payload without mutating verification trust."""
        parts = token.split(".")
        if len(parts) != 3:
            return None
        try:
            padded = parts[1] + "=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            exp = claims.get("exp")
            if isinstance(exp, (int, float)) and exp > time.time():
                return float(exp)
        except Exception:
            return None
        return None

    @classmethod
    def _parse_token_response(cls, response: httpx.Response) -> tuple[str, float]:
        """Parse Garmin Personal API token response (text/plain raw JWT or JSON object)."""
        content_type = response.headers.get("content-type", "").lower()
        raw_text = response.text.strip()
        if not raw_text:
            raise GarminApiError(502, "Garmin Personal API returned an empty token response.")

        token: str | None = None
        expires_at: float | None = None

        if "json" in content_type or raw_text.startswith("{"):
            try:
                payload = json.loads(raw_text)
                if isinstance(payload, dict):
                    val = (
                        payload.get("access_token")
                        or payload.get("accessToken")
                        or payload.get("token")
                    )
                    if isinstance(val, str) and val.strip():
                        token = val.strip()
                    expires_in = payload.get("expires_in") or payload.get("expiresIn")
                    if isinstance(expires_in, (int, float)) and expires_in > 0:
                        expires_at = time.time() + float(expires_in)
            except json.JSONDecodeError:
                pass

        # Official Garmin Personal API returns the raw JWT string as text/plain
        if token is None:
            candidate = raw_text.strip('"').strip("'").strip()
            if candidate and not candidate.startswith("{"):
                token = candidate

        if not token:
            raise GarminApiError(502, "Garmin Personal API returned an unexpected token payload.")

        if expires_at is None:
            expires_at = cls._extract_jwt_expiry(token) or (time.time() + _DEFAULT_TOKEN_TTL_SECONDS)

        return token, expires_at

    async def _ensure_token(self, force_refresh: bool = False) -> str:
        """Exchange Personal API key for a 24h Bearer token using single-flight locking."""
        if not force_refresh and self.has_valid_token and self._access_token:
            return self._access_token

        async with self._token_lock:
            if not force_refresh and self.has_valid_token and self._access_token:
                return self._access_token

            response = await self._client.post(
                _TOKEN_EXCHANGE_PATH,
                headers={
                    "Authorization": f"ApiKey {self._api_key}",
                    "Accept": "text/plain, application/json;q=0.9, */*;q=0.8",
                },
            )
            if response.status_code >= 400:
                raise GarminApiError(
                    response.status_code,
                    f"Garmin Personal API token exchange failed with HTTP {response.status_code}. "
                    "Verify your GARMIN_PERSONAL_API_KEY is active and valid.",
                )

            token, expires_at = self._parse_token_response(response)
            self._access_token = token
            self._token_expires_at = expires_at
            self._persist_token()
            ttl = max(0, int(expires_at - time.time()))
            logger.info("Obtained fresh Garmin Personal API bearer token (ttl=%ss).", ttl)
            return token

    async def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """Execute an authenticated read-only GET against an allowlisted Personal API path."""
        safe_path = validate_personal_api_path(path)
        clean_params = {k: v for k, v in (params or {}).items() if v is not None}

        for attempt in range(2):
            token = await self._ensure_token(force_refresh=(attempt == 1))
            response = await self._client.get(
                safe_path,
                params=clean_params,
                headers={"Authorization": f"Bearer {token}"},
            )
            if response.status_code == 401 and attempt == 0:
                logger.info("Personal API returned 401; refreshing bearer token and retrying once.")
                continue
            if response.status_code >= 400:
                raise GarminApiError(
                    response.status_code,
                    f"Garmin Personal API request to {safe_path} failed with HTTP {response.status_code}.",
                )
            if not response.content:
                return {}
            return response.json()

        raise GarminApiError(401, "Garmin Personal API authentication failed after token refresh.")

    # --- High-level Official Personal API Wrappers ---

    async def get_user_profile(self) -> Any:
        return await self.get("/userprofile-service/userprofile/personal-information")

    async def get_daily_summaries(self, start_date: str, end_date: str) -> Any:
        start, end = validate_date_range(start_date, end_date, max_days=28)
        return await self.get(
            "/usersummary-service/v2/dailies",
            params={"startDate": start, "endDate": end},
        )

    async def get_daily_sleep(self, calendar_date: str) -> Any:
        day = validate_iso_date(calendar_date, "date").isoformat()
        return await self.get("/sleep-service/sleep/dailySleep", params={"date": day})

    async def get_daily_sleep_summaries(self, start_date: str, end_date: str) -> Any:
        start, end = validate_date_range(start_date, end_date, max_days=31)
        return await self.get(
            "/sleep-service/sleep/dailySleepSummariesByDate",
            params={"startDate": start, "endDate": end},
        )

    async def get_daily_stress(self, start_date: str, end_date: str) -> Any:
        start, end = validate_date_range(start_date, end_date, max_days=28)
        return await self.get(f"/usersummary-service/stats/stress/daily/{start}/{end}")

    async def get_daily_steps(self, start_date: str, end_date: str) -> Any:
        start, end = validate_date_range(start_date, end_date, max_days=28)
        return await self.get(f"/usersummary-service/stats/steps/daily/{start}/{end}")

    async def get_body_battery(self, start_date: str, end_date: str) -> Any:
        start, end = validate_date_range(start_date, end_date, max_days=28)
        return await self.get(
            "/wellness-service/wellness/bodyBattery/reports/daily",
            params={"startDate": start, "endDate": end},
        )

    async def get_daily_heart_rate(self, calendar_date: str) -> Any:
        day = validate_iso_date(calendar_date, "date").isoformat()
        return await self.get("/wellness-service/wellness/dailyHeartRate", params={"date": day})

    async def get_daily_hrv(self, start_date: str, end_date: str) -> Any:
        start, end = validate_date_range(start_date, end_date, max_days=28)
        return await self.get(f"/hrv-service/hrv/daily/{start}/{end}")

    async def get_weight(self, start_date: str, end_date: str) -> Any:
        start, end = validate_date_range(start_date, end_date, max_days=90)
        return await self.get(
            "/weight-service/weight/dateRange",
            params={"startDate": start, "endDate": end},
        )

    async def get_hydration(self, calendar_date: str) -> Any:
        day = validate_iso_date(calendar_date, "date").isoformat()
        return await self.get(f"/usersummary-service/users/hydration/daily/{day}")

    async def list_activities(
        self,
        start: int = 0,
        limit: int = 20,
        activity_type: str | None = None,
        start_date: str | None = None,
        end_date: str | None = None,
    ) -> Any:
        if start < 0:
            raise ValueError("start must be >= 0.")
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100.")
        params: dict[str, Any] = {"start": start, "limit": limit}
        if activity_type:
            params["activityType"] = activity_type
        if start_date:
            params["startDate"] = validate_iso_date(start_date, "start_date").isoformat()
        if end_date:
            params["endDate"] = validate_iso_date(end_date, "end_date").isoformat()
        return await self.get("/activitylist-service/activities/search/activities", params=params)

    async def get_activity(self, activity_id: int) -> Any:
        if activity_id <= 0:
            raise ValueError("activity_id must be a positive integer.")
        return await self.get(f"/activity-service/activity/{activity_id}")

    async def get_activity_workouts(self, activity_id: int) -> Any:
        if activity_id <= 0:
            raise ValueError("activity_id must be a positive integer.")
        return await self.get(f"/activity-service/activity/{activity_id}/workouts")

    async def get_activity_types(self, force_refresh: bool = False) -> Any:
        now = time.time()
        if (
            not force_refresh
            and self._activity_types_cache is not None
            and (now - self._activity_types_cache[0]) < _ACTIVITY_TYPES_TTL_SECONDS
        ):
            return self._activity_types_cache[1]
        data = await self.get("/activity-service/activity/activityTypes/simple")
        self._activity_types_cache = (now, data)
        return data
