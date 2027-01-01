"""CLI entrypoint for Garmin Connect Official API MCP Server."""

from __future__ import annotations

import logging
import sys

import uvicorn

from garmin_mcp.config import Settings
from garmin_mcp.security import configure_logging
from garmin_mcp.server import GarminMcpRuntime

logger = logging.getLogger(__name__)


def main() -> None:
    try:
        settings = Settings()
    except Exception as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        sys.exit(2)

    configure_logging(settings.log_level)
    runtime = GarminMcpRuntime(settings)

    logger.info(
        "Starting garmin-connect-mcp (transport=%s, personal_api=%s, partner_api=%s, write_tools=%s)",
        settings.mcp_transport,
        settings.personal_api_configured,
        settings.partner_api_configured,
        settings.garmin_allow_write_tools,
    )

    if settings.mcp_transport == "stdio":
        runtime.mcp.run(transport="stdio")
        return

    app = runtime.create_asgi_app()
    uvicorn.run(
        app,
        host=settings.mcp_host,
        port=settings.mcp_port,
        log_config=None,  # Keep our secret-redacting JSON logger
        server_header=False,  # Do not leak server implementation header
        date_header=False,
        proxy_headers=settings.trust_proxy_headers,
    )


if __name__ == "__main__":
    main()
