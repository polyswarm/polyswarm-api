"""In-process fake MCP servers for ``mcp_client_test.py``.

Real sockets on ``127.0.0.1`` (uvicorn in a daemon thread), so the client's own
streamable-HTTP transport runs unmodified and nothing leaves the machine. Not
collected by pytest (leading ``_``). See specs/04-testing.md.
"""
import contextlib
import threading
import time
from dataclasses import dataclass, field

import anyio
import uvicorn
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.types import ListToolsRequest, ListToolsResult, Tool
from starlette.applications import Starlette
from starlette.routing import Mount

VALID_KEY = '0' * 32
PATH = '/mcp'
PAGE_TOOL_NAMES = [f'tool_{i}' for i in range(5)]


@dataclass
class Recorder:
    """ASGI wrapper that records each HTTP request's wire shape."""

    app: object
    requests: list = field(default_factory=list)

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'http':
            self.requests.append({
                'method': scope['method'],
                'path': scope['path'],
                'query': scope['query_string'].decode(),
                'headers': {k.decode().lower(): v.decode() for k, v in scope['headers']},
            })
        await self.app(scope, receive, send)


class StaticVerifier:
    async def verify_token(self, token):
        if token == VALID_KEY:
            return AccessToken(token=token, client_id='fake', scopes=[], expires_at=None)
        return None


def build_fastmcp_app():
    mcp = FastMCP(
        'fake',
        token_verifier=StaticVerifier(),
        auth=AuthSettings(issuer_url='http://127.0.0.1', resource_server_url=None),
        json_response=True,
        stateless_http=True,
    )

    @mcp.tool()
    def echo(text: str) -> str:
        """Return the text."""
        return text

    @mcp.tool()
    def structured(n: int) -> dict[str, int]:
        """Return structured content."""
        return {'n': n, 'double': n * 2}

    @mcp.tool()
    def boom() -> str:
        """Always fails."""
        raise RuntimeError('boom')

    @mcp.tool()
    async def slow(seconds: float) -> str:
        """Sleep, then answer."""
        await anyio.sleep(seconds)
        return 'done'

    return mcp.streamable_http_app()


def build_paged_app(page_size=2, repeat_cursor=False):
    """Lowlevel server whose ``tools/list`` pages with ``nextCursor``.

    With ``repeat_cursor`` it answers the same page and cursor forever.
    """
    server = Server('paged')
    tools = [
        Tool(name=n, description=f'tool {n}', inputSchema={'type': 'object'})
        for n in PAGE_TOOL_NAMES
    ]

    @server.list_tools()
    async def list_tools(req: ListToolsRequest) -> ListToolsResult:
        if repeat_cursor:
            return ListToolsResult(tools=tools[:1], nextCursor='same')
        start = int(req.params.cursor) if req.params and req.params.cursor else 0
        end = start + page_size
        return ListToolsResult(
            tools=tools[start:end], nextCursor=str(end) if end < len(tools) else None,
        )

    manager = StreamableHTTPSessionManager(app=server, json_response=True, stateless=True)

    async def handle(scope, receive, send):
        await manager.handle_request(scope, receive, send)

    @contextlib.asynccontextmanager
    async def lifespan(_app):
        async with manager.run():
            yield

    return Starlette(routes=[Mount(PATH, app=handle)], lifespan=lifespan)


async def hanging_app(scope, receive, send):
    """Accepts the request and never answers until the client goes away."""
    if scope['type'] != 'http':
        return
    while (await receive())['type'] != 'http.disconnect':
        pass


@contextlib.contextmanager
def serve(app, lifespan='on', path=PATH):
    """Serve ``app`` on an ephemeral localhost port; yield ``(url, recorder)``."""
    recorder = Recorder(app)
    config = uvicorn.Config(
        recorder, host='127.0.0.1', port=0, log_level='warning', lifespan=lifespan,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            raise RuntimeError('fake MCP server did not start')
        time.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield f'http://127.0.0.1:{port}{path}', recorder
    finally:
        server.should_exit = True
        thread.join(10)
