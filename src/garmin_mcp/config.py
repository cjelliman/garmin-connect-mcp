"""Application configuration with Docker secrets support and fail-closed security defaults."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _read_secret_file(file_path: str | None) -> str | None:
    """Read a secret value from a file (e.g., Docker /run/secrets/*)."""
    if not file_path:
        return None
    path = Path(file_path)
    if not path.is_file():
        raise ValueError(f"Secret file not found: {file_path}")
    return path.read_text(encoding="utf-8").strip()


class Settings(BaseSettings):
    """Runtime settings for the Garmin Connect MCP Server."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Transport & Network ---
    mcp_transport: Literal["streamable-http", "stdio"] = Field(
        default="streamable-http",
        description="MCP transport mode: 'streamable-http' (default in Docker) or 'stdio'.",
    )
    mcp_host: str = Field(default="0.0.0.0", description="Bind host for HTTP transport.")
    mcp_port: int = Field(default=8080, ge=1, le=65535, description="Bind port for HTTP transport.")
    mcp_path: str = Field(default="/mcp", description="HTTP mount path for Streamable HTTP MCP.")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = Field(default="INFO")

    # --- MCP Transport Security ---
    mcp_auth_tokens: SecretStr | None = Field(
        default=None,
        description="Comma-separated list of allowed Bearer tokens for HTTP MCP requests.",
    )
    mcp_auth_tokens_file: str | None = Field(
        default=None,
        description="Path to file containing comma- or newline-separated Bearer tokens.",
    )
    mcp_allow_unauthenticated: bool = Field(
        default=False,
        description="Explicitly allow unauthenticated HTTP access (NOT recommended; local dev only).",
    )
    mcp_allowed_hosts: str = Field(
        default="localhost,localhost:8080,127.0.0.1,127.0.0.1:8080",
        description="Comma-separated allowed Host headers (DNS rebinding protection).",
    )
    mcp_allowed_origins: str = Field(
        default="",
        description="Comma-separated allowed Origin headers for CORS / DNS rebinding.",
    )
    mcp_rate_limit_rpm: int = Field(
        default=60,
        ge=1,
        le=10000,
        description="Maximum HTTP requests per minute per client key/IP.",
    )
    mcp_max_body_bytes: int = Field(
        default=1_048_576,
        ge=1024,
        le=10_485_760,
        description="Maximum allowed HTTP request body size in bytes (default 1 MiB).",
    )
    trust_proxy_headers: bool = Field(
        default=False,
        description="Trust X-Forwarded-For / X-Forwarded-Proto when behind a trusted reverse proxy.",
    )

    # --- Garmin Connect Personal API (Official Read-Only Tier) ---
    garmin_personal_api_key: SecretStr | None = Field(
        default=None,
        description="Official Garmin Connect Personal API Key.",
    )
    garmin_personal_api_key_file: str | None = Field(
        default=None,
        description="Path to file containing Garmin Personal API Key.",
    )
    garmin_personal_base_url: str = Field(
        default="https://personal.connectapi.garmin.com",
        description="Official Garmin Connect Personal API base URL.",
    )

    # --- Garmin Connect Developer Program (Official Partner OAuth 2.0 PKCE Tier) ---
    garmin_client_id: str | None = Field(
        default=None,
        description="Garmin Connect Developer Program OAuth 2.0 Client ID (Consumer Key).",
    )
    garmin_client_secret: SecretStr | None = Field(
        default=None,
        description="Garmin Connect Developer Program OAuth 2.0 Client Secret (Consumer Secret).",
    )
    garmin_client_secret_file: str | None = Field(
        default=None,
        description="Path to file containing Garmin OAuth 2.0 Client Secret.",
    )
    garmin_oauth_redirect_uri: str | None = Field(
        default=None,
        description="Registered OAuth 2.0 redirect URI for PKCE flows.",
    )
    garmin_oauth_enable_callback: bool = Field(
        default=False,
        description="Enable HTTP /oauth/callback endpoint for browser PKCE callback completion.",
    )
    garmin_partner_access_token: SecretStr | None = Field(
        default=None,
        description="Optional pre-provisioned Partner OAuth 2.0 access token.",
    )
    garmin_partner_refresh_token: SecretStr | None = Field(
        default=None,
        description="Optional pre-provisioned Partner OAuth 2.0 refresh token.",
    )
    garmin_partner_base_url: str = Field(
        default="https://apis.garmin.com",
        description="Official Garmin Partner API base URL.",
    )
    garmin_oauth_authorize_url: str = Field(
        default="https://connect.garmin.com/oauth2Confirm",
        description="Official Garmin OAuth 2.0 PKCE authorization endpoint.",
    )
    garmin_oauth_token_url: str = Field(
        default="https://diauth.garmin.com/di-oauth2-service/oauth/token",
        description="Official Garmin OAuth 2.0 token & refresh endpoint.",
    )

    # --- Write / Webhook / Token Persistence Controls ---
    garmin_allow_write_tools: bool = Field(
        default=False,
        description="Enable mutating Partner API tools (Training/Courses/Deregister). Read-only by default.",
    )
    garmin_enable_webhooks: bool = Field(
        default=False,
        description="Enable POST /webhooks/garmin endpoint for Partner API push/ping notifications.",
    )
    garmin_webhook_secret: SecretStr | None = Field(
        default=None,
        description="Shared secret (HMAC-SHA256 or Bearer) required on POST /webhooks/garmin.",
    )
    garmin_webhook_secret_file: str | None = Field(
        default=None,
        description="Path to file containing webhook shared secret.",
    )
    garmin_webhook_max_events: int = Field(
        default=500,
        ge=10,
        le=10000,
        description="Maximum number of recent webhook events retained in memory.",
    )
    token_store_dir: str = Field(
        default="/var/lib/garmin-mcp",
        description="Directory for encrypted OAuth/bearer token persistence.",
    )
    token_encryption_key: SecretStr | None = Field(
        default=None,
        description="Master secret used to encrypt persisted tokens at rest (min 32 chars recommended).",
    )
    token_encryption_key_file: str | None = Field(
        default=None,
        description="Path to file containing token encryption master secret.",
    )
    http_timeout_seconds: float = Field(
        default=20.0,
        ge=2.0,
        le=120.0,
        description="Upstream HTTP timeout in seconds for Garmin API requests.",
    )

    @field_validator(
        "garmin_personal_base_url",
        "garmin_partner_base_url",
        "garmin_oauth_authorize_url",
        "garmin_oauth_token_url",
    )
    @classmethod
    def _validate_garmin_https_url(cls, value: str) -> str:
        from garmin_mcp.security import validate_official_garmin_url

        return validate_official_garmin_url(value)

    @model_validator(mode="after")
    def _load_secret_files_and_validate(self) -> "Settings":
        # Load Docker secret files if provided (env value takes precedence only if explicitly set)
        if self.mcp_auth_tokens is None and self.mcp_auth_tokens_file:
            raw = _read_secret_file(self.mcp_auth_tokens_file)
            if raw:
                self.mcp_auth_tokens = SecretStr(raw)

        if self.garmin_personal_api_key is None and self.garmin_personal_api_key_file:
            raw = _read_secret_file(self.garmin_personal_api_key_file)
            if raw:
                self.garmin_personal_api_key = SecretStr(raw)

        if self.garmin_client_secret is None and self.garmin_client_secret_file:
            raw = _read_secret_file(self.garmin_client_secret_file)
            if raw:
                self.garmin_client_secret = SecretStr(raw)

        if self.garmin_webhook_secret is None and self.garmin_webhook_secret_file:
            raw = _read_secret_file(self.garmin_webhook_secret_file)
            if raw:
                self.garmin_webhook_secret = SecretStr(raw)

        if self.token_encryption_key is None and self.token_encryption_key_file:
            raw = _read_secret_file(self.token_encryption_key_file)
            if raw:
                self.token_encryption_key = SecretStr(raw)

        # Fail closed: Streamable HTTP requires bearer tokens unless explicitly disabled
        if self.mcp_transport == "streamable-http":
            if not self.parsed_mcp_auth_tokens and not self.mcp_allow_unauthenticated:
                raise ValueError(
                    "Refusing to start streamable-http transport without authentication. "
                    "Set MCP_AUTH_TOKENS (or MCP_AUTH_TOKENS_FILE), or explicitly set "
                    "MCP_ALLOW_UNAUTHENTICATED=true for local development only."
                )

        # Fail closed: Webhooks require a webhook secret
        if self.garmin_enable_webhooks and not self.garmin_webhook_secret:
            raise ValueError(
                "GARMIN_ENABLE_WEBHOOKS=true requires GARMIN_WEBHOOK_SECRET "
                "(or GARMIN_WEBHOOK_SECRET_FILE)."
            )

        # Validate minimum strength of encryption key if supplied
        if self.token_encryption_key is not None:
            if len(self.token_encryption_key.get_secret_value()) < 16:
                raise ValueError("TOKEN_ENCRYPTION_KEY must be at least 16 characters long.")

        return self

    @property
    def parsed_mcp_auth_tokens(self) -> list[str]:
        """Return list of non-empty configured MCP bearer tokens."""
        if not self.mcp_auth_tokens:
            return []
        raw = self.mcp_auth_tokens.get_secret_value()
        tokens = [
            tok.strip()
            for part in raw.splitlines()
            for tok in part.split(",")
            if tok.strip()
        ]
        return tokens

    @property
    def parsed_allowed_hosts(self) -> list[str]:
        return [h.strip() for h in self.mcp_allowed_hosts.split(",") if h.strip()]

    @property
    def parsed_allowed_origins(self) -> list[str]:
        return [o.strip() for o in self.mcp_allowed_origins.split(",") if o.strip()]

    @property
    def personal_api_configured(self) -> bool:
        return self.garmin_personal_api_key is not None

    @property
    def partner_api_configured(self) -> bool:
        return bool(
            (self.garmin_client_id and self.garmin_client_secret)
            or self.garmin_partner_access_token
        )

    def resolved_token_store_path(self) -> Path | None:
        """Return writable path for encrypted token store if encryption key is configured."""
        if self.token_encryption_key is None:
            return None
        store_dir = Path(self.token_store_dir)
        if not store_dir.exists():
            try:
                store_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            except OSError:
                # Fallback to /tmp if container has read-only root and no mounted volume
                fallback = Path(os.environ.get("TMPDIR", "/tmp")) / "garmin-mcp-tokens"
                fallback.mkdir(parents=True, exist_ok=True, mode=0o700)
                return fallback / "tokens.enc"
        return store_dir / "tokens.enc"
