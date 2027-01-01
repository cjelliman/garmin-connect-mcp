"""Tests for official Garmin Developer Program Partner API client (OAuth 2.0 PKCE)."""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import respx

from garmin_mcp.garmin_partner import GarminPartnerClient


@respx.mock
async def test_partner_oauth2_pkce_flow_and_api_call() -> None:
    token_route = respx.post("https://diauth.garmin.com/di-oauth2-service/oauth/token").mock(
        return_value=httpx.Response(
            200,
            json={
                "access_token": "partner-access-1",
                "refresh_token": "partner-refresh-1",
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "HEALTH_EXPORT ACTIVITY_EXPORT",
            },
        )
    )
    user_id_route = respx.get("https://apis.garmin.com/wellness-api/rest/user/id").mock(
        return_value=httpx.Response(200, json={"userId": "garmin-stable-user-42"})
    )

    client = GarminPartnerClient(
        client_id="partner-client-id",
        client_secret="partner-client-secret",
        redirect_uri="https://example.com/oauth/callback",
    )
    try:
        auth = client.create_authorization_url()
        assert "code_verifier" not in auth
        parsed = urlparse(auth["authorization_url"])
        qs = parse_qs(parsed.query)
        assert parsed.hostname == "connect.garmin.com"
        assert qs["code_challenge_method"] == ["S256"]
        assert qs["response_type"] == ["code"]
        assert qs["state"] == [auth["state"]]

        exchange = await client.exchange_authorization_code(code="auth-code-xyz", state=auth["state"])
        assert exchange["authenticated"] is True
        assert token_route.call_count == 1

        # Replay of the same state must be rejected (single-use CSRF protection)
        with pytest.raises(ValueError, match="Invalid or expired OAuth state"):
            await client.exchange_authorization_code(code="auth-code-xyz", state=auth["state"])

        user = await client.get_user_id()
        assert user["userId"] == "garmin-stable-user-42"
        assert user_id_route.calls[0].request.headers["authorization"] == "Bearer partner-access-1"
    finally:
        await client.aclose()


@respx.mock
async def test_partner_auto_refresh_and_window_validation() -> None:
    refresh_route = respx.post("https://diauth.garmin.com/di-oauth2-service/oauth/token").mock(
        return_value=httpx.Response(
            200,
            json={
                "access_token": "partner-access-refreshed",
                "refresh_token": "partner-refresh-2",
                "expires_in": 3600,
            },
        )
    )
    dailies_route = respx.get("https://apis.garmin.com/wellness-api/rest/dailies").mock(
        side_effect=[
            httpx.Response(401, json={"error": "expired"}),
            httpx.Response(200, json=[{"steps": 10240}]),
        ]
    )

    client = GarminPartnerClient(
        client_id="cid",
        client_secret="csec",
        access_token="stale-access",
        refresh_token="valid-refresh",
    )
    try:
        # Exceeds Garmin's 24h pull window
        with pytest.raises(ValueError, match="exceeds maximum allowed"):
            await client.get_wellness_summary("dailies", 1700000000, 1700000000 + 86401)

        data = await client.get_wellness_summary("dailies", 1700000000, 1700000000 + 3600)
        assert data == [{"steps": 10240}]
        assert refresh_route.call_count == 1
        assert dailies_route.calls[1].request.headers["authorization"] == "Bearer partner-access-refreshed"
    finally:
        await client.aclose()
