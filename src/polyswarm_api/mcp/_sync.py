"""Blocking client for PolySwarm's hosted MCP endpoint. Imports the ``mcp`` library.

Hand-written, not generated: it drives ``AsyncPolyswarmMCPClient`` on a private event
loop. See ``specs/06-mcp-client.md``.
"""

import contextlib
import functools
from typing import Any

import anyio.from_thread
import mcp

from polyswarm_api import exceptions
from polyswarm_api.mcp._async import AsyncPolyswarmMCPClient
from polyswarm_api.mcp.config import MCPConfig


class PolyswarmMCPClient:
    """Blocking twin of ``AsyncPolyswarmMCPClient``; same arguments, same results.

    Use as ``with PolyswarmMCPClient(key) as client``. Safe to call from inside a
    running event loop, since the work runs on its own thread.
    """

    def __init__(
        self,
        key: str | None = None,
        *,
        token: str | None = None,
        uri: str | None = None,
        headers=None,
        timeout: float | None = None,
        sse_read_timeout: float | None = None,
        verify=True,
        config: MCPConfig | None = None,
        **httpx_kwargs,
    ) -> None:
        self._async = AsyncPolyswarmMCPClient(
            key, token=token, uri=uri, headers=headers, timeout=timeout,
            sse_read_timeout=sse_read_timeout, verify=verify, config=config, **httpx_kwargs,
        )
        self._stack = None
        self._portal = None

    def __repr__(self):
        return f'<{type(self).__name__}({self._async._config!r})>'

    def __enter__(self):
        if self._stack is not None:
            raise exceptions.MCPException('this client is already open')
        # One portal thread/loop per open; the async client enters and exits in one task.
        with contextlib.ExitStack() as stack:
            portal = stack.enter_context(anyio.from_thread.start_blocking_portal())
            stack.enter_context(portal.wrap_async_context_manager(self._async))
            self._portal = portal
            self._stack = stack.pop_all()
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self) -> None:
        """Close the session and stop the portal thread. Safe to call twice."""
        stack, self._stack, self._portal = self._stack, None, None
        if stack is not None:
            stack.close()

    def _call(self, func, *args, **kwargs):
        portal = self._portal
        if portal is None:
            raise exceptions.MCPException('the client is not open; use `with`')
        return portal.call(functools.partial(func, *args, **kwargs))

    @property
    def server_info(self) -> 'mcp.types.Implementation':
        """The server's name and version, from the ``initialize`` handshake."""
        return self._async.server_info

    def list_tools(self) -> list['mcp.types.Tool']:
        """Every tool the endpoint offers right now, following pagination."""
        return self._call(self._async.list_tools)

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        read_timeout: float | None = None,
    ) -> 'mcp.types.CallToolResult':
        """Call ``name`` and return the result as the server sent it."""
        return self._call(self._async.call_tool, name, arguments, read_timeout=read_timeout)
