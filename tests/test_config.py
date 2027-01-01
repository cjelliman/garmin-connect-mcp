"""Tests for fail-closed configuration and Docker secrets loading."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from garmin_mcp.config import Settings


def test_http_transport_fails_closed_without_auth() -> None:
    with pytest.raises(ValidationError, match="without authentication"):
        Settings(_env_file=None, mcp_transport="streamable-http")


def test_stdio_transport_allows_no_http_tokens() -> None:
    cfg = Settings(_env_file=None, mcp_transport="stdio")
    assert cfg.mcp_transport == "stdio"
    assert cfg.parsed_mcp_auth_tokens == []


def test_docker_secret_files_loaded(tmp_path: Path) -> None:
    auth_file = tmp_path / "mcp_auth_tokens"
    auth_file.write_text("tok-alpha,tok-beta\n", encoding="utf-8")
    key_file = tmp_path / "personal_key"
    key_file.write_text("garmin-personal-secret-123\n", encoding="utf-8")
    enc_file = tmp_path / "enc_key"
    enc_file.write_text("0123456789abcdef0123456789abcdef\n", encoding="utf-8")

    cfg = Settings(
        _env_file=None,
        mcp_transport="streamable-http",
        mcp_auth_tokens_file=str(auth_file),
        garmin_personal_api_key_file=str(key_file),
        token_encryption_key_file=str(enc_file),
    )
    assert cfg.parsed_mcp_auth_tokens == ["tok-alpha", "tok-beta"]
    assert cfg.garmin_personal_api_key is not None
    assert cfg.garmin_personal_api_key.get_secret_value() == "garmin-personal-secret-123"
    assert cfg.personal_api_configured is True


def test_ssrf_untrusted_garmin_url_rejected() -> None:
    with pytest.raises(ValidationError, match="Untrusted Garmin host"):
        Settings(
            _env_file=None,
            mcp_transport="stdio",
            garmin_personal_base_url="https://evil.example.com",
        )

    with pytest.raises(ValidationError, match="Only HTTPS"):
        Settings(
            _env_file=None,
            mcp_transport="stdio",
            garmin_partner_base_url="http://apis.garmin.com",
        )


def test_webhooks_require_secret() -> None:
    with pytest.raises(ValidationError, match="GARMIN_WEBHOOK_SECRET"):
        Settings(
            _env_file=None,
            mcp_transport="stdio",
            garmin_enable_webhooks=True,
        )


def test_weak_encryption_key_rejected() -> None:
    with pytest.raises(ValidationError, match="at least 16 characters"):
        Settings(
            _env_file=None,
            mcp_transport="stdio",
            token_encryption_key="too-short",
        )
