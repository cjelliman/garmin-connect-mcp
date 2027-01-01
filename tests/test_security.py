"""Tests for SSRF guards, path allowlisting, secret redaction, and Fernet token storage."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from garmin_mcp.security import (
    EncryptedTokenStore,
    redact_secrets,
    validate_date_range,
    validate_official_garmin_url,
    validate_personal_api_path,
)


def test_redact_secrets_scrubs_sensitive_values() -> None:
    raw = (
        'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload '
        'ApiKey grm_live_9876543210 '
        '{"access_token":"abc123456789","refresh_token":"xyz987654321","client_secret":"s3cr3tvalue"} '
        "code_verifier=verysecretverifier123"
    )
    redacted = redact_secrets(raw)
    assert "eyJhbGciOiJIUzI1NiJ9.secretpayload" not in redacted
    assert "grm_live_9876543210" not in redacted
    assert "abc123456789" not in redacted
    assert "xyz987654321" not in redacted
    assert "s3cr3tvalue" not in redacted
    assert "verysecretverifier123" not in redacted
    assert redacted.count("[REDACTED]") >= 6


def test_validate_official_garmin_url() -> None:
    assert (
        validate_official_garmin_url("https://personal.connectapi.garmin.com/")
        == "https://personal.connectapi.garmin.com"
    )
    assert validate_official_garmin_url("https://apis.garmin.com") == "https://apis.garmin.com"

    for bad in (
        "http://apis.garmin.com",
        "https://user:pass@apis.garmin.com",
        "https://apis.garmin.com:8443",
        "https://apis.garmin.com.evil.com",
        "https://169.254.169.254/latest/meta-data",
    ):
        with pytest.raises(ValueError):
            validate_official_garmin_url(bad)


def test_validate_personal_api_path_blocks_traversal_and_unknown_services() -> None:
    assert (
        validate_personal_api_path("/sleep-service/sleep/dailySleep")
        == "/sleep-service/sleep/dailySleep"
    )
    for bad in (
        "/sleep-service/../personalapitoken-service/token",
        "/sleep-service/%2e%2e/secret",
        "//evil.com/sleep-service/x",
        "/sleep-service/sleep?inject=1",
        "/personalapitoken-service/personal-api/personal-api-key/token",
        "/unknown-service/data",
    ):
        with pytest.raises(ValueError):
            validate_personal_api_path(bad)


def test_validate_date_range() -> None:
    assert validate_date_range("2026-10-01", "2026-10-28", max_days=28) == (
        "2026-10-01",
        "2026-10-28",
    )
    with pytest.raises(ValueError, match="maximum window"):
        validate_date_range("2026-10-01", "2026-10-29", max_days=28)
    with pytest.raises(ValueError, match="greater than or equal"):
        validate_date_range("2026-10-10", "2026-10-01", max_days=28)
    with pytest.raises(ValueError, match="YYYY-MM-DD"):
        validate_date_range("10/01/2026", "2026-10-02", max_days=28)


def test_encrypted_token_store_roundtrip_and_permissions(tmp_path: Path) -> None:
    token_file = tmp_path / "tokens.enc"
    store = EncryptedTokenStore(token_file, master_secret="super-strong-master-secret-key-2026")
    payload = {"partner_oauth2": {"access_token": "tok-secret-123", "refresh_token": "ref-456"}}
    store.save(payload)

    raw_bytes = token_file.read_bytes()
    assert b"tok-secret-123" not in raw_bytes
    assert b"ref-456" not in raw_bytes

    mode = stat.S_IMODE(os.stat(token_file).st_mode)
    assert mode == 0o600

    assert store.load() == payload

    wrong_store = EncryptedTokenStore(token_file, master_secret="different-wrong-master-secret-2026")
    with pytest.raises(ValueError, match="Failed to decrypt"):
        wrong_store.load()
