"""End-to-end ASGI tests for HTTP auth, rate limiting, body limits, security headers, webhooks, and write gates."""

from __future__ import annotations

import hashlib
import hmac
import json

import httpx
import pytest

from garmin_mcp.config import Settings
from garmin_mcp.server import GarminMcpRuntime


def _make_runtime(**overrides) -> GarminMcpRuntime:
    defaults = dict(
        _env_file=None,
        mcp_transport="streamable-http",
        mcp_auth_tokens="valid-mcp-token-abcdef123456",
        mcp_allowed_hosts="localhost,testserver,127.0.0.1",
        mcp_rate_limit_rpm=5,
        mcp_max_body_bytes=2048,
        garmin_enable_webhooks=True,
        garmin_webhook_secret="webhook-shared-secret-999",
    )
    defaults.update(overrides)
    return GarminMcpRuntime(Settings(**defaults))


async def test_healthz_public_and_has_security_headers() -> None:
    runtime = _make_runtime()
    app = runtime.create_asgi_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost"
    ) as client:
        resp = await client.get("/healthz")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok"}
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["x-frame-options"] == "DENY"
        assert resp.headers["cache-control"] == "no-store"
        assert "default-src 'none'" in resp.headers["content-security-policy"]
    await runtime.aclose()


async def test_mcp_endpoint_requires_valid_bearer_token() -> None:
    runtime = _make_runtime()
    app = runtime.create_asgi_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost"
    ) as client:
        r_no_auth = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert r_no_auth.status_code == 401
        assert "Bearer" in r_no_auth.headers["www-authenticate"]

        r_bad_auth = await client.post(
            "/mcp",
            headers={"Authorization": "Bearer wrong-token"},
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        assert r_bad_auth.status_code == 401
    await runtime.aclose()


async def test_rate_limit_and_max_body_size_enforced() -> None:
    runtime = _make_runtime(mcp_rate_limit_rpm=2, mcp_max_body_bytes=1024)
    app = runtime.create_asgi_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost"
    ) as client:
        # Oversized body rejected with 413
        big_resp = await client.post(
            "/mcp",
            headers={"Authorization": "Bearer valid-mcp-token-abcdef123456"},
            content=b"x" * 2048,
        )
        assert big_resp.status_code == 413

        # Trigger rate limit (limit=2 per minute)
        headers = {"Authorization": "Bearer bad-token-1"}
        r1 = await client.post("/mcp", headers=headers, json={})
        r2 = await client.post("/mcp", headers=headers, json={})
        r3 = await client.post("/mcp", headers=headers, json={})
        assert r1.status_code == 401
        assert r2.status_code == 401
        assert r3.status_code == 429
        assert "retry-after" in r3.headers
    await runtime.aclose()


async def test_signed_webhook_ingestion_and_deduplication() -> None:
    runtime = _make_runtime()
    app = runtime.create_asgi_app()
    payload = json.dumps({"dailies": [{"summaryId": "abc", "steps": 9000}]}).encode("utf-8")
    sig = hmac.new(b"webhook-shared-secret-999", payload, hashlib.sha256).hexdigest()

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost"
    ) as client:
        # Missing signature -> 401
        r_bad = await client.post("/webhooks/garmin", content=payload)
        assert r_bad.status_code == 401

        # Valid HMAC signature -> 200 accepted
        r_ok = await client.post(
            "/webhooks/garmin",
            content=payload,
            headers={"X-Garmin-Signature-256": f"sha256={sig}", "Content-Type": "application/json"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["duplicate"] is False

        # Replaying identical payload -> deduplicated
        r_dup = await client.post(
            "/webhooks/garmin",
            content=payload,
            headers={"X-Garmin-Signature-256": f"sha256={sig}", "Content-Type": "application/json"},
        )
        assert r_dup.status_code == 200
        assert r_dup.json()["duplicate"] is True
        assert runtime.webhook_store.count == 1
    await runtime.aclose()


async def test_write_tools_blocked_in_readonly_mode() -> None:
    runtime = _make_runtime(
        garmin_allow_write_tools=False,
        garmin_partner_access_token="dummy-partner-token",
    )
    with pytest.raises(PermissionError, match="read-only mode"):
        runtime._require_write_enabled("partner_create_workout")
    await runtime.aclose()


async def test_authenticated_mcp_initialize_and_tool_call() -> None:
    runtime = _make_runtime(mcp_rate_limit_rpm=30)
    app = runtime.create_asgi_app()
    headers = {
        "Authorization": "Bearer valid-mcp-token-abcdef123456",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }

    async with runtime.mcp.session_manager.run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost"
        ) as client:
            init_resp = await client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest", "version": "1.0"},
                    },
                },
            )
            assert init_resp.status_code == 200
            assert "garmin-connect-mcp" in init_resp.text

            session_id = init_resp.headers.get("mcp-session-id")
            if session_id:
                headers["Mcp-Session-Id"] = session_id
                await client.post(
                    "/mcp",
                    headers=headers,
                    json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                )

            tools_resp = await client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            assert tools_resp.status_code == 200
            assert "personal_get_daily_sleep" in tools_resp.text
            assert "partner_oauth_start" in tools_resp.text
            assert "garmin_server_status" in tools_resp.text

            call_resp = await client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "garmin_server_status", "arguments": {}},
                },
            )
            assert call_resp.status_code == 200
            assert "write_tools_enabled" in call_resp.text
            assert "valid-mcp-token-abcdef123456" not in call_resp.text
    await runtime.aclose()
