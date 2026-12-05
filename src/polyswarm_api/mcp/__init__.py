"""Connection settings for PolySwarm's hosted MCP endpoint.

Pure: importing this package never imports the ``mcp`` library.
See ``specs/06-mcp-client.md``.
"""

from polyswarm_api.mcp.config import MCPConfig, build_mcp_config, resolve_mcp_uri

__all__ = [
    "MCPConfig",
    "build_mcp_config",
    "resolve_mcp_uri",
]
