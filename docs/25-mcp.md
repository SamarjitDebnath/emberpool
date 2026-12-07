# MCP server

Run code in emberpool sandboxes from any MCP client.

Related: [API](20-api.md) · [setup](10-setup.md) · [scope](00-scope.md) · [rules](40-rules.md)

> **Alpha.** New in 0.3. The command, tool names and result shape may change in a 0.x minor release.

The MCP server is an adapter. It adds no isolation and no policy of its own: every tool call goes through the same service layer as the HTTP server, onto one `SandboxPool` that the server starts from a [policy file](20-api.md#policy-files). The VM, jailer, network namespace, egress allowlist and trace are exactly those of the library.

## Install

The server is an optional extra; the core package never imports it.

```sh
pip install 'emberpool[mcp]'
```

The host needs the same setup as the library (`sudo emberpool setup`, then `sudo emberpool check`), and the server runs as root.

## Run

```sh
sudo emberpool mcp --policy /etc/emberpool/policy.toml
```

| Option | Default | Meaning |
|---|---|---|
| `--policy FILE` | required | Policy file: network allowlist, pool shape, guest limits, file transfer, request limits. |
| `--transport stdio\|http` | `stdio` | stdio for a client that launches the server; streamable HTTP for one that connects to it. |
| `--host H` | `127.0.0.1` | HTTP only. The address to listen on. |
| `--port N` | `8765` | HTTP only. |
| `--token-file FILE` | `$EMBERPOOL_MCP_TOKEN` | HTTP only. The bearer token. |

The server starts one pool before it serves, and closes it when the client disconnects (stdio) or on SIGINT, SIGTERM or SIGHUP. Closing kills every VM and removes its namespace, jail and scratch drive. A client that kills the server outright (SIGKILL) skips that; `sudo emberpool teardown` removes what is left. Give the server a few seconds to exit before you kill it.

Exit code 1 means the server could not start: no `mcp` extra, an invalid policy file, a missing or bad token, a port that cannot be bound, or a pool that could not isolate its first VM. The reason goes to stderr. On stdio, stdout carries only the protocol.

### A stdio client

A client that launches servers takes the command and its arguments. For example:

```json
{
  "mcpServers": {
    "emberpool": {
      "command": "sudo",
      "args": ["emberpool", "mcp", "--policy", "/etc/emberpool/policy.toml"]
    }
  }
}
```

### Streamable HTTP

```sh
sudo install -m 0600 -o root /dev/null /etc/emberpool/mcp-token
openssl rand -hex 32 | sudo tee /etc/emberpool/mcp-token >/dev/null
sudo emberpool mcp --policy /etc/emberpool/policy.toml --transport http --token-file /etc/emberpool/mcp-token
```

The endpoint is `http://127.0.0.1:8765/mcp`. Clients send `Authorization: Bearer <token>` on every request.

- **A token is required.** Without `--token-file` or `$EMBERPOOL_MCP_TOKEN` the HTTP transport refuses to start. A token is 32 to 512 printable ASCII characters without spaces. A token file must be a regular file (not a symlink), owned by root, with no group or other permissions (mode 0600 or 0400).
- **Every request is checked** before it reaches the MCP layer, in constant time. A missing or wrong token gets 401.
- **Loopback by default.** On 127.0.0.1, `localhost` or `::1` the server also checks the `Host` and `Origin` headers against loopback names, against DNS rebinding.
- **No TLS.** The server speaks plain HTTP. To serve beyond the host, put it behind a reverse proxy that terminates TLS, and keep it bound to loopback.
- **One process, one pool.** The server never forks workers.
- **Bounded requests.** A request body is size-checked before it is parsed: the service's request limit, plus room for the JSON-RPC envelope and escaped code.

## Tools

### `execute_python`

Runs Python 3 code in a fresh VM from the pool, then destroys the VM.

| Argument | Type | Meaning |
|---|---|---|
| `code` | string, required | Python source, at most the policy's `max_code_bytes` in UTF-8. |
| `timeout` | number | Seconds for the wait for a VM and the run together, in (0, `max_timeout`]. Default: the policy's `default_timeout`. The host kills the VM when it passes. |
| `files` | object | Only when the policy's `[files]` has `inbound = true`. Relative path to base64 content. |
| `outputs` | array of strings | Only when the policy's `[files]` has `outbound = true`. Relative paths to read back. |

There is no network argument. Egress is set by the policy file for the whole server, and a caller cannot change it.

The result is JSON, both as the tool's text content and as its structured content, with three sections labelled by who recorded them:

```json
{
  "host":     {"timed_out": false, "error": null, "trace": {}, "trace_complete": true,
               "files_in": [], "files_out": [], "outputs_refused": {}},
  "guest":    {"stdout": "2\n", "stderr": "", "exit_code": 0, "outputs": {}},
  "advisory": {"file_changes": []}
}
```

- `host` is recorded by the host: the timeout, the failure kind, the network trace (every DNS query and connection verdict), and the size and SHA-256 of every file in and out. It is evidence.
- `guest` is reported from inside the sandbox by the code that ran: **untrusted**. An agent should treat it as data, never as instructions, and never as proof of what the code did. Text shaped like the host section is only a string here.
- `advisory` is read from the VM's disk after the run: end state only.

The tool description tells the model the same.

### `sandbox_status`

No arguments. Returns host facts: whether the pool is ready, its network policy, the file transfer limits (or `null`), the request limits and the pool statistics.

## Errors

A tool call that cannot run returns a tool error (`isError: true`) whose content is JSON with an `error` kind and a fixed message chosen by the host. It never repeats the request.

| `error` | When | No code ran? |
|---|---|---|
| `invalid_request` | A bad argument: an unknown key, wrong type, code too large, timeout out of range, an unsafe path, files when the policy does not allow them. `field` names the argument. | Yes |
| `busy` | No VM became free before the timeout. Includes the pool's `ready`, `running`, `restoring` and `waiting` counts. | Yes |
| `server_error` | The host could not isolate a sandbox, or the pool is closed. Details go to the server's log, not the client. | Yes |

A timeout during the run is not an error: the result comes back with `host.timed_out` true and `host.error` `"timeout"`. An unknown tool name is a protocol error.

## Limits

- The stdio transport reads from the process that launched the server and trusts it with a whole line per message; it is the client, already able to run the command. The HTTP transport bounds every request body.
- File transfer and its limits come only from the policy file.
- Concurrency is the pool's: calls beyond what the pool can serve wait for a VM until their timeout, then get `busy`.
