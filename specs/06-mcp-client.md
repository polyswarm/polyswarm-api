# MCP connection — hosted endpoint settings

## Scope

How the SDK connects to PolySwarm's hosted MCP endpoint. This spec covers the connection settings only: the endpoint URL, the credential header, and the `mcp_config()` helper that builds both from a client's API key. Nothing here talks to the network.

## Invariants

1. **The SDK owns the connection only.** It never registers, names, validates or caches tool definitions; what the endpoint offers is whatever the endpoint says at runtime.
2. **The credential travels only in `Authorization: Bearer <credential>`.** Never in the URL or query string. `repr`, logs and exception messages mask it. A caller-supplied `Authorization` header (any case) is refused rather than allowed to replace the credential.
3. **`polyswarm_api` and `polyswarm_api.mcp` import without the `mcp` library installed.** The configuration code is pure and never imports `mcp`.
4. **The URL is resolved as explicit `uri=` > `POLYSWARM_MCP_URI` > `settings.DEFAULT_MCP_URI`, at call time.** It is never derived from the REST client's `uri` or `community`.

## Files

| Path | Notes |
|---|---|
| `src/polyswarm_api/settings.py` | `DEFAULT_MCP_URI`, `MCP_URI_ENV`, `DEFAULT_MCP_SSE_READ_TIMEOUT`. |
| `src/polyswarm_api/mcp/__init__.py` | Exports `MCPConfig`, `build_mcp_config`, `resolve_mcp_uri`. |
| `src/polyswarm_api/mcp/config.py` | The pure resolver, the frozen `MCPConfig` dataclass and the builder. |
| `src/polyswarm_api/aio/api.py` | `PolySwarmAsyncAPI.mcp_config()` (canonical; a plain method, no I/O). |
| `src/polyswarm_api/api.py` | Generated mirror: `PolyswarmAPI.mcp_config()`. |
| `src/polyswarm_api/aio/session.py` | Keeps the key as the private `_key` so `mcp_config()` can reuse it. |
| `test/mcp_config_test.py` | Pure-unit tests for all of the above, including the no-`mcp` import guard. |

## Configuration

`build_mcp_config(key=None, *, token=None, uri=None, headers=None, timeout=None, sse_read_timeout=None, verify=True, user_agent=<SDK default>)` returns an `MCPConfig(url, headers, timeout, sse_read_timeout, verify)`:

- **Credential.** `token` wins over `key`. Both are sent as the bearer value. Giving neither raises `InvalidValueException`. The SDK sends the API key as `Bearer` and never exchanges it for a token itself: that exchange happens at the MCP edge. `token=` is how a caller passes an already-minted token. The account must be enabled for the service; a refusal looks like a plain 401 from the endpoint.
- **Headers.** `Authorization` plus the SDK `User-Agent` (omitted when `user_agent` is falsy, or when the caller's `headers` already names `User-Agent`), then the caller's extra headers (for example a gateway's own). The caller's mapping is copied, never mutated.
- **Timeouts.** `timeout` defaults to `settings.DEFAULT_HTTP_TIMEOUT` and covers connect, write and pool. `sse_read_timeout` defaults to `settings.DEFAULT_MCP_SSE_READ_TIMEOUT` and covers the long-lived read of the response stream.
- **`MCPConfig.as_dict()`** returns `{"url", "headers"}` for wiring any other MCP client by hand. It carries the real credential, unlike `repr`, which masks it the way the API client masks its key.

`api.mcp_config(*, token=None, uri=None, headers=None, timeout=None, sse_read_timeout=None)` is the same on both clients. It takes the key from the session, `verify` from the client, and `timeout` from the client unless overridden. A client with no key (keyless, or an injected session that does not expose one) and no `token=` raises `InvalidValueException`.

## The URL

`settings.DEFAULT_MCP_URI` is the one place the default endpoint is named: one public MCP host, `https://mcp.polyswarm.network/v3/mcp/`, which routes to the backing service. Callers re-point it without a release through `POLYSWARM_MCP_URI` or `uri=`. The constant holds a full URL, not a host, so a future endpoint may differ in path. A blank environment value counts as unset. The environment is read when the URL is resolved, never at import (unlike `DEFAULT_PERMALINK_BASE`), so it can change after import.

**Why the URL is not derived from the REST client.** The REST base and the MCP endpoint are different services. The MCP endpoint validates a key against its own configured API base, whatever `uri` the SDK client was built with, and `community` is not a connection-level concept there (individual tools may take one as an argument). A client built for a non-default REST deployment that uses the default MCP URL will most likely be refused, so `mcp_config()` emits an `APIWarning` in that case. Passing `uri=` or setting `POLYSWARM_MCP_URI` silences it.
