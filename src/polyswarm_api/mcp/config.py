"""Pure connection settings for the hosted MCP endpoint (no I/O, no ``mcp`` import).

The credential travels only in ``Authorization: Bearer <credential>``, never in the URL.
See ``specs/06-mcp-client.md``.
"""

import os
import ssl
from collections.abc import Mapping
from dataclasses import dataclass

from polyswarm_api import exceptions, settings


def resolve_mcp_uri(uri: str | None = None) -> str:
    """Return ``uri``, else ``$POLYSWARM_MCP_URI``, else ``settings.DEFAULT_MCP_URI``.

    Read at call time, so the environment can change after import. A blank value
    counts as unset. The MCP URL is never derived from the REST API's ``uri``.
    """
    if uri and uri.strip():
        return uri.strip()
    env = os.environ.get(settings.MCP_URI_ENV, '').strip()
    return env or settings.DEFAULT_MCP_URI


def _mask(headers: Mapping[str, str]) -> dict[str, str]:
    masked = dict(headers)
    for name, value in headers.items():
        if name.lower() == 'authorization':
            cred = value.split(' ', 1)[-1]
            masked[name] = 'Bearer ******' + (cred[-4:] if len(cred) > 16 else '')
    return masked


@dataclass(frozen=True)
class MCPConfig:
    """Everything needed to open a session against the hosted MCP endpoint."""

    url: str
    headers: Mapping[str, str]
    timeout: float
    sse_read_timeout: float
    verify: bool | str | ssl.SSLContext = True

    def __repr__(self) -> str:
        return (
            f'MCPConfig(url={self.url!r}, headers={_mask(self.headers)!r}, '
            f'timeout={self.timeout!r}, sse_read_timeout={self.sse_read_timeout!r})'
        )

    def as_dict(self) -> dict:
        """``{"url", "headers"}`` for wiring another MCP client by hand.

        ``headers`` carries the real credential; do not log it.
        """
        return {'url': self.url, 'headers': dict(self.headers)}


def build_mcp_config(
    key: str | None = None,
    *,
    token: str | None = None,
    uri: str | None = None,
    headers: Mapping[str, str] | None = None,
    timeout: float | None = None,
    sse_read_timeout: float | None = None,
    verify: bool | str | ssl.SSLContext = True,
    user_agent: str | None = settings.DEFAULT_USER_AGENT,
) -> MCPConfig:
    """Build an :class:`MCPConfig` from an API key or a pre-issued token.

    ``token`` wins over ``key``. Raises ``InvalidValueException`` when neither is
    given, or when ``headers`` names ``Authorization`` (any case).
    """
    credential = token or key
    if not credential:
        raise exceptions.InvalidValueException(
            'an API key or a token is required to connect to the MCP endpoint',
        )
    extra = dict(headers or {})
    if any(name.lower() == 'authorization' for name in extra):
        raise exceptions.InvalidValueException(
            'headers= must not set Authorization; pass key= or token= instead',
        )
    merged = {'Authorization': f'Bearer {credential}'}
    merged.update(extra)
    if user_agent and not any(name.lower() == 'user-agent' for name in extra):
        merged['User-Agent'] = user_agent
    return MCPConfig(
        url=resolve_mcp_uri(uri),
        headers=merged,
        timeout=settings.DEFAULT_HTTP_TIMEOUT if timeout is None else timeout,
        sse_read_timeout=(
            settings.DEFAULT_MCP_SSE_READ_TIMEOUT if sse_read_timeout is None else sse_read_timeout
        ),
        verify=verify,
    )
