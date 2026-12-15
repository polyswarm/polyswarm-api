"""Pure-unit tests for the hosted-MCP connection settings and the lazy client hook.

No HTTP and no ``mcp`` import, so every CI job runs them with or without the extra.
"""
import subprocess
import sys
import warnings

import pytest

from polyswarm_api import exceptions, settings
from polyswarm_api.aio import PolySwarmAsyncAPI
from polyswarm_api.api import PolyswarmAPI
from polyswarm_api.mcp import MCPConfig, build_mcp_config, resolve_mcp_uri

KEY = 'ab' * 16
OTHER_URL = 'https://mcp.example.test/v3/mcp/'


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv(settings.MCP_URI_ENV, raising=False)


class TestResolveUri:
    def test_default(self):
        assert resolve_mcp_uri() == settings.DEFAULT_MCP_URI

    def test_env_beats_default(self, monkeypatch):
        monkeypatch.setenv(settings.MCP_URI_ENV, OTHER_URL)
        assert resolve_mcp_uri() == OTHER_URL

    def test_explicit_beats_env(self, monkeypatch):
        monkeypatch.setenv(settings.MCP_URI_ENV, OTHER_URL)
        assert resolve_mcp_uri('https://explicit.example.test/mcp') == 'https://explicit.example.test/mcp'

    @pytest.mark.parametrize('blank', ['', '   '])
    def test_blank_env_is_unset(self, monkeypatch, blank):
        monkeypatch.setenv(settings.MCP_URI_ENV, blank)
        assert resolve_mcp_uri() == settings.DEFAULT_MCP_URI

    def test_read_at_call_time(self, monkeypatch):
        first = resolve_mcp_uri()
        monkeypatch.setenv(settings.MCP_URI_ENV, OTHER_URL)
        assert (first, resolve_mcp_uri()) == (settings.DEFAULT_MCP_URI, OTHER_URL)


class TestBuildConfig:
    def test_bearer_header_and_defaults(self):
        cfg = build_mcp_config(KEY)
        assert cfg.headers['Authorization'] == f'Bearer {KEY}'
        assert cfg.headers['User-Agent'] == settings.DEFAULT_USER_AGENT
        assert cfg.url == settings.DEFAULT_MCP_URI
        assert cfg.timeout == settings.DEFAULT_HTTP_TIMEOUT
        assert cfg.sse_read_timeout == settings.DEFAULT_MCP_SSE_READ_TIMEOUT
        assert cfg.verify is True

    def test_credential_is_never_in_the_url(self):
        assert KEY not in build_mcp_config(KEY).url

    def test_token_wins_over_key(self):
        cfg = build_mcp_config(KEY, token='tok-123')
        assert cfg.headers['Authorization'] == 'Bearer tok-123'

    def test_token_alone(self):
        assert build_mcp_config(token='tok-123').headers['Authorization'] == 'Bearer tok-123'

    @pytest.mark.parametrize('kwargs', [{}, {'key': ''}, {'key': None, 'token': ''}])
    def test_no_credential_raises(self, kwargs):
        with pytest.raises(exceptions.InvalidValueException):
            build_mcp_config(**kwargs)

    @pytest.mark.parametrize('name', ['Authorization', 'authorization', 'AUTHORIZATION'])
    def test_caller_authorization_header_rejected(self, name):
        with pytest.raises(exceptions.InvalidValueException):
            build_mcp_config(KEY, headers={name: 'x'})

    def test_extra_headers_and_user_agent_kept(self):
        cfg = build_mcp_config(KEY, headers={'X-Gateway': 'g'}, user_agent='ua/1')
        assert cfg.headers['X-Gateway'] == 'g'
        assert cfg.headers['User-Agent'] == 'ua/1'

    def test_caller_user_agent_header_wins(self):
        cfg = build_mcp_config(KEY, headers={'user-agent': 'mine'})
        assert cfg.headers['user-agent'] == 'mine'
        assert 'User-Agent' not in cfg.headers

    def test_no_user_agent(self):
        assert 'User-Agent' not in build_mcp_config(KEY, user_agent=None).headers

    def test_overrides(self):
        cfg = build_mcp_config(KEY, uri=OTHER_URL, timeout=3, sse_read_timeout=7, verify=False)
        assert (cfg.url, cfg.timeout, cfg.sse_read_timeout, cfg.verify) == (OTHER_URL, 3, 7, False)

    def test_caller_headers_not_mutated(self):
        extra = {'X-Gateway': 'g'}
        build_mcp_config(KEY, headers=extra)
        assert extra == {'X-Gateway': 'g'}

    def test_repr_masks_the_credential(self):
        for cfg in (build_mcp_config(KEY), build_mcp_config(token='t' * 40)):
            text = repr(cfg)
            assert 'Bearer ******' in text
            assert KEY not in text and 't' * 40 not in text

    def test_as_dict(self):
        cfg = build_mcp_config(KEY, uri=OTHER_URL)
        assert cfg.as_dict() == {'url': OTHER_URL, 'headers': dict(cfg.headers)}
        assert isinstance(cfg, MCPConfig)


@pytest.fixture(params=[PolyswarmAPI, PolySwarmAsyncAPI], ids=['sync', 'async'])
def api_cls(request):
    return request.param


class TestApiMcpConfig:
    def test_picks_up_key_verify_timeout(self, api_cls):
        cfg = api_cls(KEY, timeout=11, verify=False).mcp_config()
        assert cfg.headers['Authorization'] == f'Bearer {KEY}'
        assert (cfg.verify, cfg.timeout) == (False, 11)
        assert cfg.url == settings.DEFAULT_MCP_URI

    def test_overrides(self, api_cls):
        cfg = api_cls(KEY).mcp_config(
            token='tok', uri=OTHER_URL, headers={'X-A': '1'}, timeout=2, sse_read_timeout=9,
        )
        assert cfg.headers['Authorization'] == 'Bearer tok'
        assert (cfg.url, cfg.timeout, cfg.sse_read_timeout) == (OTHER_URL, 2, 9)
        assert cfg.headers['X-A'] == '1'

    def test_keyless_client_raises(self, api_cls):
        with pytest.raises(exceptions.InvalidValueException):
            api_cls().mcp_config()

    def test_custom_session_without_key_raises(self, api_cls):
        class Bare:
            pass

        with pytest.raises(exceptions.InvalidValueException):
            api_cls(session=Bare()).mcp_config()

    def test_warns_on_non_default_api_with_default_mcp_url(self, api_cls):
        api = api_cls(KEY, uri='http://localhost:9696/v3')
        with pytest.warns(exceptions.APIWarning):
            api.mcp_config()

    def test_no_warning_when_mcp_url_is_explicit(self, api_cls, monkeypatch):
        api = api_cls(KEY, uri='http://localhost:9696/v3')
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            api.mcp_config(uri=OTHER_URL)
            monkeypatch.setenv(settings.MCP_URI_ENV, OTHER_URL)
            api.mcp_config()

    def test_no_warning_on_default_api(self, api_cls):
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            api_cls(KEY).mcp_config()


def test_import_without_mcp_library():
    """``mcp`` blocked in sys.modules: the SDK and its mcp package still import."""
    code = (
        "import sys; sys.modules['mcp'] = None\n"
        "import polyswarm_api, polyswarm_api.mcp\n"
        "from polyswarm_api.mcp import build_mcp_config\n"
    )
    result = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('name', ['AsyncPolyswarmMCPClient', 'PolyswarmMCPClient'])
def test_client_without_mcp_library_raises_not_installed(name):
    """Touching a client class with ``mcp`` blocked raises the typed ImportError."""
    code = (
        "import sys; sys.modules['mcp'] = None\n"
        "from polyswarm_api import exceptions\n"
        "try:\n"
        f"    from polyswarm_api.mcp import {name}\n"
        "except exceptions.MCPNotInstalledException as exc:\n"
        "    assert isinstance(exc, ImportError)\n"
        "    assert isinstance(exc, exceptions.PolyswarmException)\n"
        "    assert 'polyswarm-api[mcp]' in str(exc)\n"
        "else:\n"
        "    raise SystemExit('no exception')\n"
    )
    result = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_unknown_attribute_is_an_attribute_error():
    import polyswarm_api.mcp as pkg

    with pytest.raises(AttributeError):
        pkg.NoSuchThing
