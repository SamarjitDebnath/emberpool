"""MCP server for emberpool (the `mcp` extra).

`emberpool mcp --policy FILE` serves two tools to MCP clients:
`execute_python` and `sandbox_status`. MCP adds no isolation: every call goes
through emberpool.service.Executor, on one pool per process configured by the
policy file. See docs/25-mcp.md.

This module holds only constants, so the CLI can read them without the MCP
SDK installed; the server itself is in emberpool.mcp.server, which needs
`pip install 'emberpool[mcp]'`. `import emberpool` never imports either.
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "HTTP_PATH",
    "TOKEN_ENV",
    "TRANSPORTS",
]

# Transports `emberpool mcp` serves. stdio is the default.
TRANSPORTS: Final = ("stdio", "http")
# Streamable HTTP binds loopback unless told otherwise.
DEFAULT_HOST: Final = "127.0.0.1"
DEFAULT_PORT: Final = 8765
# Where the streamable HTTP endpoint is mounted.
HTTP_PATH: Final = "/mcp"
# The bearer token for the HTTP transport, when no --token-file is given.
TOKEN_ENV: Final = "EMBERPOOL_MCP_TOKEN"
