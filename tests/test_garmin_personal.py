"""Tests for the official Garmin Connect Personal API async client."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import httpx
import pytest
import respx

from garmin_mcp.garmin_personal import GarminApiError, GarminPersonalClient
from garmin_mcp.security import EncryptedTokenStore


def _make_fake_jwt(exp_offset_seconds: int = 86400) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode("ascii")
    payload_bytes = json.dumps({"sub": "user-1", "exp": int(time.time()) + exp_offset_seconds}).encode("utf-8")
    body = base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode("ascii")
    return f"{hdr}.{body}.fakesig"


@respx.mock
async def test_personal_client_exchanges_api_key_text_plain_jwt_and_caches(tmp_path: Path) -> None:
    fake_jwt = _make_fake_jwt(86400)
    token_route = respx.post(
        "https://personal.connectapi.garmin.com/personalapitoken-service/personal-api/personal-api-key/token"
    ).mock(
        return_value=httpx.Response(
            200,
            text=fake_jwt,
            headers={"content-type": "text/plain;charset=UTF-8"},
        )
    )
    sleep_route = respx.get(
        "https://personal.connectapi.garmin.com/sleep-service/sleep/dailySleep",
        params={"date": "2026-11-01"},
    ).mock(return_value=httpx.Response(200, json={"sleepScore": 84, "calendarDate": "2026-11-01"}))

    store = EncryptedTokenStore(tmp_path / "tokens.enc", "master-encryption-secret-for-tests")
    client = GarminPersonalClient(api_key="my-official-personal-key", token_store=store)
    try:
        res1 = await client.get_daily_sleep("2026-11-01")
        res2 = await client.get_daily_sleep("2026-11-01")
        assert res1["sleepScore"] == 84
        assert res2["sleepScore"] == 84
        assert token_route.call_count == 1
        req_headers = token_route.calls[0].request.headers
        assert req_headers["authorization"] == "ApiKey my-official-personal-key"
        assert "text/plain" in req_headers["accept"]
        assert sleep_route.calls[0].request.headers["authorization"] == f"Bearer {fake_jwt}"
    finally:
        await client.aclose()

    # Second client instance restores cached encrypted token without calling token endpoint
    client2 = GarminPersonalClient(api_key="my-official-personal-key", token_store=store)
    try:
        assert client2.has_valid_token is True
        res3 = await client2.get_daily_sleep("2026-11-01")
        assert res3["sleepScore"] == 84
        assert token_route.call_count == 1
    finally:
        await client2.aclose()


@respx.mock
async def test_personal_client_refreshes_once_on_401() -> None:
    token_route = respx.post(
        "https://personal.connectapi.garmin.com/personalapitoken-service/personal-api/personal-api-key/token"
    ).mock(
        side_effect=[
            httpx.Response(200, json={"access_token": "expired-jwt", "expires_in": 86400}),
            httpx.Response(200, json={"access_token": "fresh-jwt", "expires_in": 86400}),
        ]
    )
    hr_route = respx.get(
        "https://personal.connectapi.garmin.com/wellness-service/wellness/dailyHeartRate",
        params={"date": "2026-11-02"},
    ).mock(
        side_effect=[
            httpx.Response(401, json={"message": "expired"}),
            httpx.Response(200, json={"restingHeartRate": 51}),
        ]
    )

    client = GarminPersonalClient(api_key="personal-key-123")
    try:
        result = await client.get_daily_heart_rate("2026-11-02")
        assert result["restingHeartRate"] == 51
        assert token_route.call_count == 2
        assert hr_route.call_count == 2
        assert hr_route.calls[1].request.headers["authorization"] == "Bearer fresh-jwt"
    finally:
        await client.aclose()


@respx.mock
async def test_personal_client_enforces_limits_and_sanitizes_errors() -> None:
    respx.post(
        "https://personal.connectapi.garmin.com/personalapitoken-service/personal-api/personal-api-key/token"
    ).mock(return_value=httpx.Response(403, text="Bearer leaked_secret_token_value"))

    client = GarminPersonalClient(api_key="bad-key")
    try:
        with pytest.raises(ValueError, match="maximum window"):
            await client.get_daily_stress("2026-01-01", "2026-02-15")

        with pytest.raises(GarminApiError) as exc_info:
            await client.get_daily_sleep("2026-11-01")
        assert "leaked_secret_token_value" not in str(exc_info.value)
        assert exc_info.value.status_code == 403
    finally:
        await client.aclose()
