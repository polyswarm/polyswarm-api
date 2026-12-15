"""Opt-in smoke test against the real hosted MCP endpoint; skipped unless a key is given.

Set TESTS_MCP_LIVE_KEY to run it. The URL is ``resolve_mcp_uri()``, so
POLYSWARM_MCP_URI points it elsewhere. Read-only: it only lists tools.
"""
import os

import pytest

pytest.importorskip('mcp')

from polyswarm_api.mcp import PolyswarmMCPClient, resolve_mcp_uri  # noqa: E402

KEY = os.environ.get('TESTS_MCP_LIVE_KEY')

pytestmark = pytest.mark.skipif(not KEY, reason='TESTS_MCP_LIVE_KEY is not set')


def test_live_list_tools():
    with PolyswarmMCPClient(KEY, uri=resolve_mcp_uri()) as client:
        tools = client.list_tools()
    assert tools
    assert all(t.name for t in tools)
