"""PolySwarm's hosted MCP endpoint: connection settings and clients.

The settings are pure and import without the ``mcp`` library. The client classes are
resolved on first use and needs the optional extra: ``pip install "polyswarm-api[mcp]"``.
See ``specs/06-mcp-client.md``.
"""

import importlib

from polyswarm_api import exceptions
from polyswarm_api.mcp.config import MCPConfig, build_mcp_config, resolve_mcp_uri

__all__ = [
    "MCPConfig",
    "build_mcp_config",
    "resolve_mcp_uri",
]

# Client name -> submodule; resolved lazily because the submodules import ``mcp``.
_LAZY = {
    "AsyncPolyswarmMCPClient": "_async",
    "PolyswarmMCPClient": "_sync",
}


def __getattr__(name):
    submodule = _LAZY.get(name)
    if submodule is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    try:
        module = importlib.import_module(f"{__name__}.{submodule}")
    except ImportError as exc:
        if exc.name == "mcp" or (exc.name or "").startswith("mcp."):
            raise exceptions.MCPNotInstalledException(
                'the MCP client needs the optional extra: pip install "polyswarm-api[mcp]"',
                name=exc.name,
            ) from exc
        raise
    return getattr(module, name)


def __dir__():
    return sorted([*globals(), *_LAZY])
