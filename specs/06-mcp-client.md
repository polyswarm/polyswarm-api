# MCP client — the hosted endpoint

## Scope

How the SDK connects to PolySwarm's hosted MCP endpoint: the connection settings (the endpoint URL, the credential header, and the `mcp_config()` helper that builds both from a client's API key) and the async and blocking clients that open a session with them. The settings are pure; only the client talks to the network.

## Invariants

1. **The SDK owns the connection only.** It never registers, names, validates or caches tool definitions; what the endpoint offers is whatever the endpoint says at runtime.
2. **The credential travels only in `Authorization: Bearer <credential>`.** Never in the URL or query string. `repr`, logs and exception messages mask it. A caller-supplied `Authorization` header (any case) is refused rather than allowed to replace the credential.
3. **`polyswarm_api` and `polyswarm_api.mcp` import without the `mcp` library installed.** The configuration code is pure and never imports `mcp`. Touching a client class without it raises `MCPNotInstalledException`, catchable as `ImportError` and as `PolyswarmException`.
4. **The MCP code lives outside `aio/`, so the unasync codegen never sees it.** The `mcp` library is async-only, so the blocking client is not a mirror: it is hand-written and drives the async one. Moving this package under `aio/` would make `scripts/regenerate_sync.py` rewrite it into nonsense.
5. **The client is used only as a context manager.** The `mcp` transport opens an anyio task group, and a task group must be exited by the task that entered it. There is no public `connect()` / `aclose()` pair to misuse. The blocking client keeps the rule by owning a private event loop whose one task enters and exits the async client.
6. **Results are the installed `mcp` library's types, passed through.** A tool-level error (`CallToolResult.isError`) is returned, not raised. Protocol and transport errors are raised as `MCPException`.
7. **The URL is resolved as explicit `uri=` > `POLYSWARM_MCP_URI` > `settings.DEFAULT_MCP_URI`, at call time.** It is never derived from the REST client's `uri` or `community`.

## Files

| Path | Notes |
|---|---|
| `src/polyswarm_api/settings.py` | `DEFAULT_MCP_URI`, `MCP_URI_ENV`, `DEFAULT_MCP_SSE_READ_TIMEOUT`. |
| `src/polyswarm_api/mcp/__init__.py` | Exports `MCPConfig`, `build_mcp_config`, `resolve_mcp_uri`; resolves `AsyncPolyswarmMCPClient` and `PolyswarmMCPClient` lazily (module `__getattr__`). |
| `src/polyswarm_api/mcp/config.py` | The pure resolver, the frozen `MCPConfig` dataclass and the builder. |
| `src/polyswarm_api/mcp/_async.py` | `AsyncPolyswarmMCPClient`. |
| `src/polyswarm_api/mcp/_sync.py` | `PolyswarmMCPClient`, the blocking client. With `_async.py`, the only modules that import `mcp`. |
| `src/polyswarm_api/exceptions.py` | `MCPException`, `MCPAuthenticationException`, `MCPNotInstalledException`. |
| `pyproject.toml` | The `mcp` extra: `mcp>=1.24,<2`. |
| `src/polyswarm_api/aio/api.py` | `PolySwarmAsyncAPI.mcp_config()` (canonical; a plain method, no I/O) and `mcp_client()`. |
| `src/polyswarm_api/api.py` | Generated mirror: `PolyswarmAPI.mcp_config()` and `mcp_client()`, which returns the blocking client (`scripts/regenerate_sync.py` maps `AsyncPolyswarmMCPClient` to `PolyswarmMCPClient`). |
| `src/polyswarm_api/aio/session.py` | Keeps the key as the private `_key` so `mcp_config()` can reuse it. |
| `test/mcp_config_test.py` | Pure-unit tests for the settings and the lazy hook, including the no-`mcp` import guards. Runs with or without the extra. |
| `test/mcp_client_test.py` | Both clients and `api.mcp_client()` against in-process fake servers. Skipped when `mcp` is absent. |
| `test/mcp_live_smoke_test.py` | Opt-in `list_tools()` against the real endpoint; skipped unless `TESTS_MCP_LIVE_KEY` is set. |
| `test/_mcp_fake_server.py` | The fake servers (not collected). |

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

## The async client

```python
async with AsyncPolyswarmMCPClient(key, token=None, uri=None, headers=None, timeout=None,
                                   sse_read_timeout=None, verify=True, config=None,
                                   **httpx_kwargs) as client:
    tools = await client.list_tools()
    result = await client.call_tool(name, arguments, read_timeout=None)
```

- **Construction.** The connection arguments are those of `build_mcp_config`. `config=` takes a ready `MCPConfig` instead, and is mutually exclusive with them (`InvalidValueException`), the same rule as `session=` and `**httpx_kwargs` on the API client. `**httpx_kwargs` go to the `httpx.AsyncClient` the client builds, and are the customisation and test seam (`transport=`, `proxy=`, `limits=`, a `response` hook, ...).
- **Lifecycle.** `__aenter__` opens one `httpx.AsyncClient` (the config's headers, `Timeout(timeout, read=sse_read_timeout)`, `verify`, redirects followed), hands it to the library's streamable-HTTP transport, opens a `ClientSession` named `polyswarm-api` plus the SDK version, and runs `initialize()` under `timeout`. All of it sits on one `AsyncExitStack`, entered and exited in the caller's task. A client object can be entered again after it has been closed, but not while it is open.
- **Discovery.** `list_tools()` calls `tools/list` and follows `nextCursor` until it is empty. It is bounded by `_MAX_PAGES` (the API client's pagination guard) and stops on a cursor it has already seen. Nothing is cached: every call asks the endpoint.
- **Calls.** `call_tool(name, arguments=None, *, read_timeout=None)` is a plain `tools/call` passthrough. `read_timeout` is seconds; the library wants a `timedelta`, so it is converted here. An unknown tool name comes back as an `isError` result on the endpoint's own terms, not as an exception.
- **Escape hatch.** `client.session` is the underlying `mcp.ClientSession` and `client.server_info` the server's `Implementation` from the handshake. Both raise `MCPException` outside `async with`.

### Error mapping

| Situation | Raised |
|---|---|
| The endpoint answers 401/403 (recorded by a response hook, since the library surfaces it differently across versions: an exception group or a bare cancellation) | `MCPAuthenticationException` with a generic message: the key or token may be invalid, or the account may not be enabled for the hosted MCP service |
| A JSON-RPC error (`McpError`), including a `call_tool` read timeout | `MCPException`, with `.error` set to the error payload |
| `initialize` not answered within `timeout`; a refused connection; any other HTTP or transport failure | `MCPException`, chained from the original |
| A tool that ran and failed | Nothing: the result has `isError=True` |
| The caller's own exception inside `async with`, or an outer cancellation | Propagates unchanged |

Exception groups (anyio's backport on Python 3.10, the builtin from 3.11) are unwrapped to their first leaf before mapping. Teardown failures (the transport's closing `DELETE`, a dropped stream) are swallowed on exit so they never mask the caller's exception. No message or `repr` contains the credential.

### The `mcp` version pin

The extra is `mcp>=1.24,<2`. 1.24 is the first release with `streamable_http_client(url, http_client=...)`, which lets the SDK hand the library an `httpx.AsyncClient` it built itself, with its own headers, verify, timeouts and `transport=`. The older header-taking function is deprecated from that release. The cap is there because 2.x changes the HTTP library (`httpx2`), the transport's return shape and the timeout types, so it needs its own transport adapter; supporting it is a follow-up. An integrator already on `mcp>=2` cannot install the extra, but can still pass `api.mcp_config()` to their own client. The extra pulls in the library's server-side dependencies as well (starlette, uvicorn, pydantic, ...); that weight is confined to the extra. It also needs `jsonschema>=4.20`, so the `tests` extra leaves `jsonschema` unpinned (nothing in the suite imports it) to stay installable together with `mcp`.

## The blocking client

```python
with PolyswarmMCPClient(key, ...) as client:      # same arguments as the async client
    tools = client.list_tools()
    result = client.call_tool(name, arguments, read_timeout=None)
```

- **How.** `__enter__` starts an anyio blocking portal (a thread running its own event loop) and enters the async client through `portal.wrap_async_context_manager`, so the async client's task group is entered and exited by one task, as invariant 5 needs. Each method is `portal.call` of the async method.
- **Event loops.** Because the loop is private, it works from plain scripts, from threads (their calls run concurrently on the loop) and from inside a running event loop (the call blocks that loop, as any blocking call would).
- **Close.** `close()` and `__exit__` are the same and idempotent. After a close every method raises `MCPException`, and the object can be entered again.
- **Not exposed.** `session` is not offered: an `mcp.ClientSession` is bound to the private loop and unusable from the caller's. `server_info` is.
- **`httpx_kwargs`.** They reach the `httpx.AsyncClient` the async client builds, so an event hook passed to the blocking client must be an `async def`.
- **Errors** are those of the async client, unchanged.

## `api.mcp_client()`

`api.mcp_client(*, token=None, uri=None, headers=None, timeout=None, sse_read_timeout=None, **httpx_kwargs)` builds `mcp_config(...)` from the client (so the key, `verify`, `timeout` and the non-default-REST warning all apply) and returns the matching client: `AsyncPolyswarmMCPClient` from `PolySwarmAsyncAPI`, `PolyswarmMCPClient` from `PolyswarmAPI`. The client class is imported inside the method, so a missing extra fails there with `MCPNotInstalledException` and `import polyswarm_api` stays free of the `mcp` library. The returned client opens its own connection; closing the API client does not close it.

## Testing

The hosted endpoint is an external system that is not part of the e2e stack, so the client is tested against in-process fake servers (`specs/04-testing.md`, invariant 1). The servers run under uvicorn on `127.0.0.1` ports chosen by the OS, in daemon threads, so the library's real transport is exercised and nothing leaves the machine. `httpx.ASGITransport` would avoid the thread, but it buffers whole responses and does not run the lifespan the session manager needs. The suite runs the same cases through both clients and covers the wire shape (header, no credential in the URL or query), discovery and pagination, call passthrough, the error mapping above, and construction rules. CI runs it on every supported Python with the extra, once on the base install (where it skips), and once on the declared floor. `test/mcp_live_smoke_test.py` is the only test that can reach the real endpoint: it needs `TESTS_MCP_LIVE_KEY`, uses `resolve_mcp_uri()` (so `POLYSWARM_MCP_URI` redirects it) and only lists tools; CI does not set the key.
