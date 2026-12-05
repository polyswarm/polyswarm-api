"""Async MCP client against in-process fake servers (real localhost sockets, no live host).

Justified under specs/04-testing.md invariant 1: the hosted endpoint is an external
system the e2e stack does not run. Skipped where the ``mcp`` extra is absent.
"""
import pytest

pytest.importorskip('mcp')

import mcp  # noqa: E402

from polyswarm_api import exceptions, settings  # noqa: E402
from polyswarm_api.aio import PolySwarmAsyncAPI  # noqa: E402
from polyswarm_api.api import PolyswarmAPI  # noqa: E402
from polyswarm_api.mcp import AsyncPolyswarmMCPClient, PolyswarmMCPClient, build_mcp_config  # noqa: E402

from test import _mcp_fake_server as fake  # noqa: E402

KEY = fake.VALID_KEY


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv(settings.MCP_URI_ENV, raising=False)


@pytest.fixture(scope='module')
def server():
    with fake.serve(fake.build_fastmcp_app()) as (url, recorder):
        yield url, recorder


@pytest.fixture
def url(server):
    server[1].requests.clear()
    return server[0]


@pytest.fixture
def requests_seen(server):
    return server[1].requests


@pytest.fixture(scope='module')
def paged_server():
    with fake.serve(fake.build_paged_app(), path='/mcp/') as (url, _):
        yield url


@pytest.fixture(scope='module')
def looping_server():
    with fake.serve(fake.build_paged_app(repeat_cursor=True), path='/mcp/') as (url, _):
        yield url


@pytest.fixture(scope='module')
def hanging_server():
    with fake.serve(fake.hanging_app, lifespan='off') as (url, _):
        yield url


def _text(result):
    return [c.text for c in result.content if c.type == 'text']


class TestWire:
    async def test_bearer_header_and_no_key_in_url(self, url, requests_seen):
        async with AsyncPolyswarmMCPClient(KEY, uri=url) as client:
            await client.list_tools()
        assert requests_seen
        for req in requests_seen:
            assert req['headers']['authorization'] == f'Bearer {KEY}'
            assert KEY not in req['path'] + req['query']
            assert req['query'] == ''

    async def test_user_agent_and_extra_headers_forwarded(self, url, requests_seen):
        async with AsyncPolyswarmMCPClient(KEY, uri=url, headers={'X-Gateway': 'g1'}) as client:
            await client.list_tools()
        for req in requests_seen:
            assert req['headers']['x-gateway'] == 'g1'
            assert req['headers']['user-agent'] == settings.DEFAULT_USER_AGENT

    async def test_env_var_is_honoured(self, url, monkeypatch):
        monkeypatch.setenv(settings.MCP_URI_ENV, url)
        async with AsyncPolyswarmMCPClient(KEY) as client:
            assert await client.list_tools()

    async def test_explicit_uri_beats_env(self, url, monkeypatch):
        monkeypatch.setenv(settings.MCP_URI_ENV, 'http://127.0.0.1:9/mcp')
        async with AsyncPolyswarmMCPClient(KEY, uri=url) as client:
            assert await client.list_tools()

    async def test_token_is_the_credential(self, url, requests_seen):
        async with AsyncPolyswarmMCPClient(token=KEY, uri=url) as client:
            await client.list_tools()
        assert requests_seen[0]['headers']['authorization'] == f'Bearer {KEY}'

    async def test_config_object(self, url):
        cfg = build_mcp_config(KEY, uri=url)
        async with AsyncPolyswarmMCPClient(config=cfg) as client:
            assert await client.list_tools()

    async def test_httpx_kwargs_reach_the_client(self, url):
        seen = []

        async def hook(request):
            seen.append(request.url.path)

        async with AsyncPolyswarmMCPClient(
            KEY, uri=url, event_hooks={'request': [hook]},
        ) as client:
            await client.list_tools()
        assert seen


class TestDiscovery:
    async def test_list_tools_discovers_what_the_server_has(self, url):
        async with AsyncPolyswarmMCPClient(KEY, uri=url) as client:
            tools = await client.list_tools()
        by_name = {t.name: t for t in tools}
        assert {'echo', 'structured', 'boom', 'slow'} <= set(by_name)
        assert by_name['echo'].description == 'Return the text.'
        assert by_name['echo'].inputSchema['properties']['text']['type'] == 'string'

    async def test_pagination_is_fully_walked(self, paged_server):
        async with AsyncPolyswarmMCPClient(KEY, uri=paged_server) as client:
            tools = await client.list_tools()
        assert [t.name for t in tools] == fake.PAGE_TOOL_NAMES

    async def test_non_advancing_cursor_stops(self, looping_server):
        async with AsyncPolyswarmMCPClient(KEY, uri=looping_server) as client:
            tools = await client.list_tools()
        assert [t.name for t in tools] == ['tool_0', 'tool_0']

    async def test_server_info(self, url):
        async with AsyncPolyswarmMCPClient(KEY, uri=url) as client:
            assert client.server_info.name == 'fake'


class TestCallTool:
    async def test_text_and_structured_round_trip(self, url):
        async with AsyncPolyswarmMCPClient(KEY, uri=url) as client:
            echoed = await client.call_tool('echo', {'text': 'hi'})
            structured = await client.call_tool('structured', {'n': 4})
        assert not echoed.isError
        assert _text(echoed) == ['hi']
        assert structured.structuredContent == {'n': 4, 'double': 8}

    async def test_tool_error_is_returned_not_raised(self, url):
        async with AsyncPolyswarmMCPClient(KEY, uri=url) as client:
            result = await client.call_tool('boom')
        assert result.isError
        assert 'boom' in ''.join(_text(result))

    async def test_unknown_tool_is_a_tool_level_error(self, url):
        async with AsyncPolyswarmMCPClient(KEY, uri=url) as client:
            result = await client.call_tool('does_not_exist')
        assert result.isError

    async def test_read_timeout_raises_mcp_exception(self, url):
        async with AsyncPolyswarmMCPClient(KEY, uri=url) as client:
            with pytest.raises(exceptions.MCPException) as caught:
                await client.call_tool('slow', {'seconds': 3}, read_timeout=0.3)
        assert caught.value.error is not None
        assert KEY not in str(caught.value)


class TestFailures:
    async def test_wrong_key_is_an_authentication_error(self, url):
        with pytest.raises(exceptions.MCPAuthenticationException) as caught:
            async with AsyncPolyswarmMCPClient('f' * 32, uri=url):
                pass
        assert isinstance(caught.value, exceptions.MCPException)
        assert 'f' * 32 not in str(caught.value)

    async def test_unanswered_initialize_times_out(self, hanging_server):
        with pytest.raises(exceptions.MCPException) as caught:
            async with AsyncPolyswarmMCPClient(KEY, uri=hanging_server, timeout=1):
                pass
        assert not isinstance(caught.value, exceptions.MCPAuthenticationException)

    async def test_unreachable_endpoint_is_an_mcp_exception(self):
        with pytest.raises(exceptions.MCPException):
            async with AsyncPolyswarmMCPClient(KEY, uri='http://127.0.0.1:9/mcp', timeout=2):
                pass

    async def test_session_outside_context_raises(self, url):
        client = AsyncPolyswarmMCPClient(KEY, uri=url)
        with pytest.raises(exceptions.MCPException):
            client.session
        with pytest.raises(exceptions.MCPException):
            await client.list_tools()
        async with client:
            assert isinstance(client.session, mcp.ClientSession)
        with pytest.raises(exceptions.MCPException):
            client.session

    async def test_reentering_an_open_client_raises(self, url):
        async with AsyncPolyswarmMCPClient(KEY, uri=url) as client:
            with pytest.raises(exceptions.MCPException):
                await client.__aenter__()

    async def test_caller_exception_propagates_unchanged(self, url):
        with pytest.raises(ZeroDivisionError):
            async with AsyncPolyswarmMCPClient(KEY, uri=url):
                1 / 0

    async def test_client_is_reusable_after_close(self, url):
        client = AsyncPolyswarmMCPClient(KEY, uri=url)
        for _ in range(2):
            async with client:
                assert await client.list_tools()


class TestConstruction:
    @pytest.mark.parametrize('kwargs', [
        {'key': KEY}, {'token': 't'}, {'uri': 'http://x'}, {'headers': {'A': 'b'}},
        {'timeout': 1}, {'sse_read_timeout': 1}, {'verify': False},
    ])
    def test_config_conflicts_with_connection_kwargs(self, kwargs):
        with pytest.raises(exceptions.InvalidValueException):
            AsyncPolyswarmMCPClient(config=build_mcp_config(KEY), **kwargs)

    def test_no_credential_raises(self):
        with pytest.raises(exceptions.InvalidValueException):
            AsyncPolyswarmMCPClient()

    def test_repr_masks_the_credential(self):
        key = 'ab' * 16
        assert key not in repr(AsyncPolyswarmMCPClient(key))


class TestSyncClient:
    def test_bearer_header_discovery_and_call(self, url, requests_seen):
        with PolyswarmMCPClient(KEY, uri=url) as client:
            tools = client.list_tools()
            echoed = client.call_tool('echo', {'text': 'hi'})
            assert client.server_info.name == 'fake'
        assert {'echo', 'structured'} <= {t.name for t in tools}
        assert _text(echoed) == ['hi']
        assert requests_seen
        for req in requests_seen:
            assert req['headers']['authorization'] == f'Bearer {KEY}'
            assert KEY not in req['path'] + req['query']

    def test_results_are_the_mcp_library_types(self, url):
        with PolyswarmMCPClient(KEY, uri=url) as client:
            assert isinstance(client.call_tool('structured', {'n': 2}), mcp.types.CallToolResult)
            assert all(isinstance(t, mcp.types.Tool) for t in client.list_tools())

    def test_pagination_is_fully_walked(self, paged_server):
        with PolyswarmMCPClient(KEY, uri=paged_server) as client:
            assert [t.name for t in client.list_tools()] == fake.PAGE_TOOL_NAMES

    def test_tool_error_is_returned_not_raised(self, url):
        with PolyswarmMCPClient(KEY, uri=url) as client:
            assert client.call_tool('boom').isError

    def test_read_timeout_raises_mcp_exception(self, url):
        with PolyswarmMCPClient(KEY, uri=url) as client:
            with pytest.raises(exceptions.MCPException):
                client.call_tool('slow', {'seconds': 3}, read_timeout=0.3)

    def test_wrong_key_is_an_authentication_error(self, url):
        with pytest.raises(exceptions.MCPAuthenticationException) as caught:
            with PolyswarmMCPClient('f' * 32, uri=url):
                pass
        assert 'f' * 32 not in str(caught.value)

    def test_unanswered_initialize_times_out(self, hanging_server):
        with pytest.raises(exceptions.MCPException):
            with PolyswarmMCPClient(KEY, uri=hanging_server, timeout=1):
                pass

    def test_methods_outside_context_raise(self, url):
        client = PolyswarmMCPClient(KEY, uri=url)
        with pytest.raises(exceptions.MCPException):
            client.list_tools()
        with pytest.raises(exceptions.MCPException):
            client.server_info
        with client:
            assert client.list_tools()
        with pytest.raises(exceptions.MCPException):
            client.call_tool('echo', {'text': 'x'})

    def test_close_is_idempotent_and_client_is_reusable(self, url):
        client = PolyswarmMCPClient(KEY, uri=url)
        client.close()
        for _ in range(2):
            with client:
                assert client.list_tools()
            client.close()
            client.close()

    def test_explicit_close_after_enter(self, url):
        client = PolyswarmMCPClient(KEY, uri=url).__enter__()
        assert client.list_tools()
        client.close()
        with pytest.raises(exceptions.MCPException):
            client.list_tools()

    def test_reentering_an_open_client_raises(self, url):
        with PolyswarmMCPClient(KEY, uri=url) as client:
            with pytest.raises(exceptions.MCPException):
                client.__enter__()

    def test_caller_exception_propagates_unchanged(self, url):
        with pytest.raises(ZeroDivisionError):
            with PolyswarmMCPClient(KEY, uri=url):
                1 / 0

    def test_used_from_several_threads(self, url):
        from concurrent.futures import ThreadPoolExecutor

        with PolyswarmMCPClient(KEY, uri=url) as client:
            with ThreadPoolExecutor(4) as pool:
                results = list(pool.map(lambda i: client.call_tool('echo', {'text': str(i)}), range(8)))
        assert sorted(_text(r)[0] for r in results) == [str(i) for i in range(8)]

    async def test_works_inside_a_running_event_loop(self, url):
        with PolyswarmMCPClient(KEY, uri=url) as client:
            assert _text(client.call_tool('echo', {'text': 'loop'})) == ['loop']

    def test_construction_rules_match_the_async_client(self):
        with pytest.raises(exceptions.InvalidValueException):
            PolyswarmMCPClient()
        with pytest.raises(exceptions.InvalidValueException):
            PolyswarmMCPClient(config=build_mcp_config(KEY), uri='http://x')
        key = 'ab' * 16
        assert key not in repr(PolyswarmMCPClient(key))


class TestApiFactory:
    def test_sync_api_builds_a_working_sync_client(self, url, requests_seen):
        api = PolyswarmAPI(KEY)
        client = api.mcp_client(uri=url)
        assert isinstance(client, PolyswarmMCPClient)
        with client:
            assert client.list_tools()
        assert requests_seen[0]['headers']['authorization'] == f'Bearer {KEY}'

    async def test_async_api_builds_a_working_async_client(self, url, requests_seen):
        api = PolySwarmAsyncAPI(KEY)
        client = api.mcp_client(uri=url, headers={'X-Gateway': 'g1'})
        assert isinstance(client, AsyncPolyswarmMCPClient)
        async with client:
            assert await client.list_tools()
        assert requests_seen[0]['headers']['x-gateway'] == 'g1'

    def test_token_overrides_the_api_key(self, url, requests_seen):
        api = PolyswarmAPI('f' * 32)
        with api.mcp_client(uri=url, token=KEY) as client:
            assert client.list_tools()
        assert requests_seen[0]['headers']['authorization'] == f'Bearer {KEY}'

    def test_httpx_kwargs_reach_the_http_client(self, url):
        seen = []

        async def hook(request):
            seen.append(request.url.path)

        api = PolyswarmAPI(KEY)
        with api.mcp_client(uri=url, event_hooks={'request': [hook]}) as client:
            client.list_tools()
        assert seen
