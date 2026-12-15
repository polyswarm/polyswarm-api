# polyswarm_api

An interface to the PolySwarm Customer APIs.
For an easy-to-use CLI tool, or as an example of how to use these APIs, please see [polyswarm-cli](https://github.com/polyswarm/polyswarm-cli)

Supports Python 3.7 and greater.

## Installation

From PyPI:

    pip install polyswarm_api

From source:

    python3 setup.py install

> If you get an error about a missing package named `wheel`, that means your version of pip or setuptools is too old.
> You need pip >= 19.0 and setuptools >= 40.8.0. 
> To update pip, run `pip install -U pip`.
> To update setuptools, run `pip install -U setuptools`

## Usage

See the [polyswarm_api documentation](https://docs.polyswarm.io/docs/polyswarm-customer-api) for usage guidance.

## MCP client (optional)

An optional client for PolySwarm's hosted MCP endpoint. It needs the `mcp` extra:

    pip install "polyswarm-api[mcp]"

Your account must be enabled for the hosted MCP service. The client authenticates with your API key,
discovers the available tools at runtime and passes the [`mcp`](https://pypi.org/project/mcp/) library's own result types through.

```python
from polyswarm_api.api import PolyswarmAPI

api = PolyswarmAPI('<your api key>')
with api.mcp_client() as client:
    for tool in client.list_tools():
        print(tool.name, '-', tool.description)
    result = client.call_tool('<tool name>', {'<argument>': '<value>'})
```

The async API works the same way:

```python
from polyswarm_api.aio import PolySwarmAsyncAPI

async with PolySwarmAsyncAPI('<your api key>').mcp_client() as client:
    tools = await client.list_tools()
```

To wire another MCP client by hand, `api.mcp_config().as_dict()` returns the `url` and `headers`.
The endpoint URL can be overridden with `uri=` or the `POLYSWARM_MCP_URI` environment variable.

## API Reference

See the [polyswarm_api reference](https://polyswarm-api.readthedocs.io/en/latest/autoapi/index.html) for API References.

## Questions? Problems?

File a ticket or email us at `info@polyswarm.io`.
