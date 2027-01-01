"""Security primitives: SSRF/path guards, encrypted token storage, secret redaction, and raw ASGI middleware."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import re
import sys
import tempfile
import time
from collections import deque
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# Strict allowlist of official Garmin hostnames (SSRF protection)
OFFICIAL_GARMIN_HOSTS: frozenset[str] = frozenset(
    {
        "personal.connectapi.garmin.com",
        "apis.garmin.com",
        "diauth.garmin.com",
        "connect.garmin.com",
    }
)

# Strict allowlist of official Garmin Personal API microservice prefixes
ALLOWED_PERSONAL_API_PREFIXES: tuple[str, ...] = (
    "/activity-service/",
    "/activitylist-service/",
    "/sleep-service/",
    "/wellness-service/",
    "/usersummary-service/",
    "/hrv-service/",
    "/weight-service/",
    "/userprofile-service/",
    "/biometric-service/",
    "/metrics-service/",
    "/fitnessstats-service/",
    "/hydration-service/",
    "/personal-record-service/",
    "/device-service/",
)

# Regex patterns for redacting sensitive values in logs and error messages
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/=]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(ApiKey\s+)[A-Za-z0-9\-._~+/=]{8,}"), r"\1[REDACTED]"),
    (
        re.compile(
            r'(?i)("(?:access_token|refresh_token|client_secret|api_key|code_verifier|authorization|token|password|secret)"\s*:\s*")([^"]+)(")'
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(
            r"(?i)((?:access_token|refresh_token|client_secret|api_key|code_verifier|token)=)([^\s&;,\"']+)"
        ),
        r"\1[REDACTED]",
    ),
)

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SAFE_PATH_CHARS_RE = re.compile(r"^/[A-Za-z0-9/_.\-]+$")


def redact_secrets(text: str) -> str:
    """Scrub bearer tokens, API keys, and OAuth secrets from arbitrary strings."""
    cleaned = text
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


class StructuredJsonFormatter(logging.Formatter):
    """Structured JSON log formatter with automatic secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": redact_secrets(record.getMessage()),
        }
        if record.exc_info:
            payload["exc"] = redact_secrets(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=True)


def configure_logging(level: str = "INFO") -> None:
    """Configure structured JSON logging strictly to stderr (safe for stdio MCP)."""
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(StructuredJsonFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    # Suppress noisy/leaky HTTP library debug dumps
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def validate_official_garmin_url(url: str) -> str:
    """Enforce HTTPS and official Garmin hostname allowlist to prevent SSRF."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"Only HTTPS URLs are permitted for Garmin endpoints: {url}")
    if parsed.username or parsed.password:
        raise ValueError("Credentials must not be embedded in Garmin endpoint URLs.")
    host = (parsed.hostname or "").lower()
    if host not in OFFICIAL_GARMIN_HOSTS:
        raise ValueError(
            f"Untrusted Garmin host '{host}'. Allowed official hosts: {sorted(OFFICIAL_GARMIN_HOSTS)}"
        )
    if parsed.port not in (None, 443):
        raise ValueError(f"Non-standard port '{parsed.port}' is not permitted for Garmin endpoints.")
    return url.rstrip("/")


def validate_personal_api_path(path: str) -> str:
    """Validate a Garmin Personal API path against traversal, smuggling, and prefix allowlist."""
    if not path or not isinstance(path, str):
        raise ValueError("Endpoint path must be a non-empty string.")
    if len(path) > 256:
        raise ValueError("Endpoint path exceeds maximum allowed length (256).")

    decoded = unquote(path)
    if any(bad in decoded for bad in ("..", "//", "\\", "\r", "\n", "\x00", "?", "#", "@")):
        raise ValueError("Invalid characters or path traversal detected in endpoint path.")
    if not _SAFE_PATH_CHARS_RE.match(path):
        raise ValueError("Endpoint path contains disallowed characters.")
    if not path.startswith(ALLOWED_PERSONAL_API_PREFIXES):
        raise ValueError(
            f"Endpoint path must start with an allowlisted official Personal API service prefix: "
            f"{ALLOWED_PERSONAL_API_PREFIXES}"
        )
    return path


def validate_iso_date(value: str, field_name: str = "date") -> dt.date:
    """Validate strict YYYY-MM-DD format and calendar validity."""
    if not _ISO_DATE_RE.match(value):
        raise ValueError(f"'{field_name}' must be formatted as YYYY-MM-DD.")
    try:
        return dt.date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"'{field_name}' is not a valid calendar date: {value}") from exc


def validate_date_range(start_date: str, end_date: str, max_days: int) -> tuple[str, str]:
    """Validate inclusive date range and enforce Garmin's window limits."""
    start = validate_iso_date(start_date, "start_date")
    end = validate_iso_date(end_date, "end_date")
    if end < start:
        raise ValueError("end_date must be greater than or equal to start_date.")
    span_days = (end - start).days + 1
    if span_days > max_days:
        raise ValueError(
            f"Requested range ({span_days} days) exceeds Garmin's maximum window of {max_days} days."
        )
    return start.isoformat(), end.isoformat()


def validate_unix_range(start_ts: int, end_ts: int, max_seconds: int) -> tuple[int, int]:
    """Validate Unix timestamp range in seconds."""
    if start_ts <= 0 or end_ts <= 0:
        raise ValueError("Timestamps must be positive Unix epoch seconds.")
    if end_ts <= start_ts:
        raise ValueError("End timestamp must be strictly greater than start timestamp.")
    if (end_ts - start_ts) > max_seconds:
        raise ValueError(
            f"Requested window ({end_ts - start_ts}s) exceeds maximum allowed ({max_seconds}s)."
        )
    return start_ts, end_ts


class EncryptedTokenStore:
    """Fernet (AES-128-CBC + HMAC-SHA256) encrypted file store with atomic 0600 writes."""

    _HKDF_SALT = b"garmin-connect-mcp-token-store-v1"
    _HKDF_INFO = b"fernet-key-derivation"

    def __init__(self, path: Path, master_secret: str) -> None:
        self._path = path
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self._HKDF_SALT,
            info=self._HKDF_INFO,
        )
        derived = hkdf.derive(master_secret.encode("utf-8"))
        self._fernet = Fernet(base64.urlsafe_b64encode(derived))

    def load(self) -> dict[str, Any]:
        """Decrypt and load JSON payload; returns empty dict if file does not exist."""
        if not self._path.exists():
            return {}
        ciphertext = self._path.read_bytes()
        if not ciphertext:
            return {}
        try:
            plaintext = self._fernet.decrypt(ciphertext)
        except InvalidToken as exc:
            raise ValueError(
                "Failed to decrypt token store — verify TOKEN_ENCRYPTION_KEY matches existing store."
            ) from exc
        data = json.loads(plaintext.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Corrupted token store payload.")
        return data

    def save(self, payload: dict[str, Any]) -> None:
        """Encrypt and atomically persist JSON payload with owner-only 0600 permissions."""
        self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ciphertext = self._fernet.encrypt(plaintext)

        fd, tmp_name = tempfile.mkstemp(prefix=".tokens.", dir=str(self._path.parent))
        try:
            os.chmod(tmp_name, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(ciphertext)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self._path)
            os.chmod(self._path, 0o600)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


# --- Raw ASGI Middleware (100% compatible with MCP Streamable HTTP / SSE) ---


async def _send_json_response(
    send: Send,
    status: int,
    body: dict[str, Any],
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    raw = json.dumps(body, ensure_ascii=True).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(raw)).encode("ascii")),
        (b"cache-control", b"no-store"),
        (b"x-content-type-options", b"nosniff"),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": raw, "more_body": False})


class SecurityHeadersMiddleware:
    """Raw ASGI middleware injecting strict HTTP security headers on all responses."""

    _HEADERS: tuple[tuple[bytes, bytes], ...] = (
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"referrer-policy", b"no-referrer"),
        (b"cache-control", b"no-store"),
        (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
        (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
    )

    def __init__(self, app: ASGIApp, trust_proxy_headers: bool = False) -> None:
        self.app = app
        self._trust_proxy = trust_proxy_headers

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        is_https = scope.get("scheme") == "https"
        if not is_https and self._trust_proxy:
            for k, v in scope.get("headers", []):
                if k.lower() == b"x-forwarded-proto" and v.lower() == b"https":
                    is_https = True
                    break

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                existing = list(message.get("headers", []))
                existing_names = {k.lower() for k, _ in existing}
                for name, value in self._HEADERS:
                    if name not in existing_names:
                        existing.append((name, value))
                if is_https and b"strict-transport-security" not in existing_names:
                    existing.append(
                        (b"strict-transport-security", b"max-age=63072000; includeSubDomains")
                    )
                message = {**message, "headers": existing}
            await send(message)

        await self.app(scope, receive, send_with_headers)


class MaxBodySizeMiddleware:
    """Raw ASGI middleware enforcing an upper bound on HTTP request body size."""

    def __init__(self, app: ASGIApp, max_body_bytes: int = 1_048_576) -> None:
        self.app = app
        self._max_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        for k, v in scope.get("headers", []):
            if k.lower() == b"content-length":
                try:
                    if int(v.decode("ascii")) > self._max_bytes:
                        await _send_json_response(
                            send,
                            413,
                            {"error": "payload_too_large", "max_bytes": self._max_bytes},
                        )
                        return
                except ValueError:
                    await _send_json_response(send, 400, {"error": "invalid_content_length"})
                    return

        bytes_seen = 0
        exceeded = False

        async def limited_receive() -> Message:
            nonlocal bytes_seen, exceeded
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                bytes_seen += len(chunk)
                if bytes_seen > self._max_bytes:
                    exceeded = True
                    raise _PayloadTooLargeError()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _PayloadTooLargeError:
            if exceeded:
                await _send_json_response(
                    send,
                    413,
                    {"error": "payload_too_large", "max_bytes": self._max_bytes},
                )


class _PayloadTooLargeError(Exception):
    pass


class RateLimitMiddleware:
    """Raw ASGI sliding-window rate limiter with bounded key table."""

    def __init__(
        self,
        app: ASGIApp,
        requests_per_minute: int = 60,
        trust_proxy_headers: bool = False,
        exempt_paths: frozenset[str] = frozenset({"/healthz"}),
        max_tracked_clients: int = 4096,
    ) -> None:
        self.app = app
        self._limit = requests_per_minute
        self._window = 60.0
        self._trust_proxy = trust_proxy_headers
        self._exempt = exempt_paths
        self._max_clients = max_tracked_clients
        self._buckets: dict[str, deque[float]] = {}

    def _client_key(self, scope: Scope) -> str:
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        # Prefer hashed auth token if present so distinct authenticated clients don't share NAT IP bucket
        auth = headers.get(b"authorization", b"")
        if auth:
            return "tok:" + hashlib.sha256(auth).hexdigest()[:16]
        if self._trust_proxy and b"x-forwarded-for" in headers:
            xff = headers[b"x-forwarded-for"].decode("latin-1").split(",")[0].strip()
            if xff:
                return f"ip:{xff}"
        client = scope.get("client")
        return f"ip:{client[0] if client else 'unknown'}"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path") in self._exempt:
            await self.app(scope, receive, send)
            return

        now = time.monotonic()
        cutoff = now - self._window
        key = self._client_key(scope)

        # Evict stale entries if table grows beyond bound
        if len(self._buckets) >= self._max_clients and key not in self._buckets:
            stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] < cutoff]
            for k in stale:
                del self._buckets[k]
            if len(self._buckets) >= self._max_clients:
                oldest_key = next(iter(self._buckets))
                del self._buckets[oldest_key]

        bucket = self._buckets.setdefault(key, deque())
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

        if len(bucket) >= self._limit:
            retry_after = max(1, int(self._window - (now - bucket[0])) + 1)
            await _send_json_response(
                send,
                429,
                {"error": "rate_limit_exceeded", "retry_after_seconds": retry_after},
                extra_headers=[(b"retry-after", str(retry_after).encode("ascii"))],
            )
            return

        bucket.append(now)
        await self.app(scope, receive, send)


class BearerAuthMiddleware:
    """Raw ASGI Bearer token validator using SHA-256 + constant-time comparison."""

    def __init__(
        self,
        app: ASGIApp,
        allowed_tokens: list[str],
        allow_unauthenticated: bool = False,
        exempt_paths: frozenset[str] = frozenset({"/healthz"}),
    ) -> None:
        self.app = app
        self._allow_unauthenticated = allow_unauthenticated
        self._exempt = exempt_paths
        # Store SHA-256 digests so raw tokens are never held in comparison loops
        self._token_digests: tuple[bytes, ...] = tuple(
            hashlib.sha256(t.encode("utf-8")).digest() for t in allowed_tokens if t
        )

    def _is_valid_token(self, token: str) -> bool:
        candidate = hashlib.sha256(token.encode("utf-8")).digest()
        matched = False
        for digest in self._token_digests:
            if hmac.compare_digest(candidate, digest):
                matched = True
        return matched

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path in self._exempt or scope.get("method") == "OPTIONS":
            await self.app(scope, receive, send)
            return

        if self._allow_unauthenticated and not self._token_digests:
            await self.app(scope, receive, send)
            return

        auth_header = ""
        for k, v in scope.get("headers", []):
            if k.lower() == b"authorization":
                auth_header = v.decode("latin-1").strip()
                break

        scheme, _, token = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not token or not self._is_valid_token(token):
            await _send_json_response(
                send,
                401,
                {"error": "unauthorized", "message": "Valid Bearer token required."},
                extra_headers=[(b"www-authenticate", b'Bearer realm="garmin-connect-mcp"')],
            )
            return

        await self.app(scope, receive, send)
