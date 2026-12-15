"""Async client for PolySwarm's hosted MCP endpoint. Imports the ``mcp`` library.

Used only as a context manager. See ``specs/06-mcp-client.md``.
"""

import contextlib
import sys
from datetime import timedelta
from typing import Any

import anyio
import httpx
import mcp
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import McpError
from mcp.types import Implementation

import polyswarm_api
from polyswarm_api import exceptions
from polyswarm_api.mcp.config import MCPConfig, build_mcp_config

_AUTH_STATUSES = (401, 403)


def _leaf(exc):
    # Unwrap (Base)ExceptionGroup, incl. anyio's backport on 3.10, by duck-typing.
    while isinstance(getattr(exc, 'exceptions', None), tuple) and exc.exceptions:
        exc = exc.exceptions[0]
    return exc


class AsyncPolyswarmMCPClient:
    """Session with the hosted MCP endpoint: discover tools, call tools.

    Results are the installed ``mcp`` library's types, passed through. A tool that
    fails comes back as ``CallToolResult.isError``; protocol and transport failures
    raise ``MCPException`` (``MCPAuthenticationException`` for a 401/403).
    """

    # Bounds list_tools pagination, like the API client's page guard.
    _MAX_PAGES = 10_000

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
        if config is not None:
            given = (key, token, uri, headers, timeout, sse_read_timeout)
            if any(v is not None for v in given) or verify is not True:
                raise exceptions.InvalidValueException(
                    'config= and the connection arguments (key, token, uri, headers, '
                    'timeout, sse_read_timeout, verify) are mutually exclusive.',
                )
        else:
            config = build_mcp_config(
                key, token=token, uri=uri, headers=headers, timeout=timeout,
                sse_read_timeout=sse_read_timeout, verify=verify,
            )
        self._config = config
        self._httpx_kwargs = httpx_kwargs
        self._auth_status = None
        self._stack = None
        self._session = None
        self._init_result = None

    def __repr__(self):
        return f'<{type(self).__name__}({self._config!r})>'

    async def _record_status(self, response):
        if response.status_code in _AUTH_STATUSES:
            self._auth_status = response.status_code

    def _http_client(self):
        cfg = self._config
        kwargs = dict(self._httpx_kwargs)
        hooks = dict(kwargs.pop('event_hooks', None) or {})
        hooks['response'] = [*hooks.get('response', []), self._record_status]
        return httpx.AsyncClient(
            headers=dict(cfg.headers),
            timeout=httpx.Timeout(cfg.timeout, read=cfg.sse_read_timeout),
            verify=cfg.verify,
            follow_redirects=True,
            event_hooks=hooks,
            **kwargs,
        )

    def _wrap(self, exc):
        leaf = _leaf(exc)
        if isinstance(leaf, exceptions.PolyswarmException):
            return leaf
        if self._auth_status:
            return exceptions.MCPAuthenticationException(
                f'the MCP endpoint refused the credential (HTTP {self._auth_status}): the '
                'key or token may be invalid, or the account may not be enabled for '
                'the hosted MCP service.',
            )
        if isinstance(leaf, McpError):
            return exceptions.MCPException(
                f'MCP error {leaf.error.code}: {leaf.error.message}', error=leaf.error,
            )
        if isinstance(leaf, TimeoutError):
            return exceptions.MCPException('timed out waiting for the MCP endpoint')
        if isinstance(leaf, httpx.HTTPStatusError):
            return exceptions.MCPException(
                f'the MCP endpoint answered HTTP {leaf.response.status_code}',
            )
        if isinstance(leaf, httpx.HTTPError):
            return exceptions.MCPException(f'could not reach the MCP endpoint: {type(leaf).__name__}')
        return exceptions.MCPException(f'MCP request failed: {type(leaf).__name__}: {leaf}')

    @contextlib.contextmanager
    def _translated(self):
        self._auth_status = None
        try:
            yield
        except Exception as exc:
            raise self._wrap(exc) from exc

    async def __aenter__(self):
        if self._stack is not None:
            raise exceptions.MCPException('this client is already open')
        cfg = self._config
        self._auth_status = None
        stack = contextlib.AsyncExitStack()
        try:
            http = await stack.enter_async_context(self._http_client())
            read, write, _ = await stack.enter_async_context(
                streamable_http_client(cfg.url, http_client=http),
            )
            client_info = Implementation(name='polyswarm-api', version=polyswarm_api.__version__)
            session = await stack.enter_async_context(
                mcp.ClientSession(read, write, client_info=client_info),
            )
            with anyio.fail_after(cfg.timeout):
                init_result = await session.initialize()
        except BaseException as exc:
            # Unwind inside the failing context so the transport's task group
            # surfaces its own error instead of a bare cancellation.
            try:
                await stack.__aexit__(*sys.exc_info())
            except BaseException as unwound:
                exc = unwound
            if isinstance(exc, Exception) or self._auth_status:
                raise self._wrap(exc) from exc
            raise
        self._stack, self._session, self._init_result = stack, session, init_result
        return self

    async def __aexit__(self, *exc):
        stack, self._stack = self._stack, None
        self._session = self._init_result = None
        if stack is not None:
            # Teardown noise must not mask the caller's exception or fail a clean exit.
            with contextlib.suppress(Exception):
                await stack.__aexit__(*exc)

    @property
    def session(self) -> 'mcp.ClientSession':
        """The underlying ``mcp.ClientSession``; valid only inside ``async with``."""
        if self._session is None:
            raise exceptions.MCPException('the client is not open; use `async with`')
        return self._session

    @property
    def server_info(self) -> 'mcp.types.Implementation':
        """The server's name and version, from the ``initialize`` handshake."""
        if self._init_result is None:
            raise exceptions.MCPException('the client is not open; use `async with`')
        return self._init_result.serverInfo

    async def list_tools(self) -> list['mcp.types.Tool']:
        """Every tool the endpoint offers right now, following pagination."""
        session = self.session
        tools, seen, cursor = [], set(), None
        for _page in range(self._MAX_PAGES):
            with self._translated():
                page = await session.list_tools(cursor=cursor)
            tools.extend(page.tools)
            cursor = page.nextCursor
            if not cursor or cursor in seen:
                break
            seen.add(cursor)
        return tools

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        read_timeout: float | None = None,
    ) -> 'mcp.types.CallToolResult':
        """Call ``name`` and return the result as the server sent it."""
        session = self.session
        timeout = None if read_timeout is None else timedelta(seconds=read_timeout)
        with self._translated():
            return await session.call_tool(name, arguments, read_timeout_seconds=timeout)
