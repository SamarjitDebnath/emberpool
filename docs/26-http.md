# HTTP server

A small JSON API for applications that are not MCP clients: one warm pool behind `POST /execute`.

Related: [API](20-api.md) · [scope](00-scope.md) · [rules](40-rules.md)

> **Alpha.** Endpoints and fields may change in a 0.x minor release.

The server adds no isolation of its own. Every request goes through the same execution layer as the other adapters, which checks it against the server's limits and file policy before a VM is taken, then runs it on a fresh VM with `SandboxPool.run`. The network allowlist, pool shape, limits and file transfer come from the [policy file](20-api.md#policy-files); a request can never change them.

## Run it

```
pip install 'emberpool[server]'
sudo EMBERPOOL_API_TOKEN="$(cat token)" emberpool serve --policy policy.toml
# or
sudo emberpool serve --policy policy.toml --token-file /etc/emberpool/token --port 8080
```

| Option | Default | |
|---|---|---|
| `--policy FILE` | required | The policy file the pool is built from |
| `--host ADDR` | `127.0.0.1` | Address to bind |
| `--port N` | `8080` | Port to bind |
| `--token-file FILE` | `$EMBERPOOL_API_TOKEN` | The bearer token, in a file |
| `--workers N` | `1` | Must be 1; anything else is refused |

- **A token is required.** `serve` refuses to start without one. Give it in `EMBERPOOL_API_TOKEN` or in a file named by `--token-file`, not both. A token file must be a regular file (not a symlink) owned by root with mode `0600`. A token is 32 to 1024 printable ASCII characters without spaces; generate one with, for example, `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`. `serve` removes `EMBERPOOL_API_TOKEN` from its environment once read, so no child process inherits it.
- **One process, one pool.** The server runs exactly one worker. A pool's network resources are host-wide, so a second worker would be a second pool fighting over them. `--workers` other than 1, or `WEB_CONCURRENCY` set to anything but 1, is refused.
- **Loopback by default.** The server binds `127.0.0.1`. It speaks plain HTTP: if clients reach it over a network, put a reverse proxy that terminates TLS in front of it. The bearer token travels in every request and must not cross a network unencrypted.
- **Lifecycle.** The pool starts before the port opens. If it cannot start (an isolation step failed), the server does not start and `serve` exits with code 1. On SIGINT or SIGTERM the server stops accepting connections, waits for requests in flight (bounded by the policy's `max_timeout` plus a grace period), then closes the pool and removes every VM.

Exit codes: 0 after a clean stop, 1 when it could not start (no token, a bad policy, the pool or the port failed, the extra is not installed), 2 for a usage error.

`emberpool.server.create_app(policy, token)` returns the ASGI app for a server of your own; run it with exactly one worker process.

## Authentication

Every request to `/execute` carries `Authorization: Bearer <token>`. The token is checked in constant time before the body is read. A missing or wrong token gets 401 with `WWW-Authenticate: Bearer`.

## POST /execute

Request body (JSON):

```json
{"code": "print(1 + 1)", "timeout": 30, "files": {"in.txt": "aGVsbG8="}, "outputs": ["out.txt"]}
```

| Key | | |
|---|---|---|
| `code` | required | Python source, at most the policy's `max_code_bytes` UTF-8 bytes |
| `timeout` | optional | Seconds, in (0, `max_timeout`]; default `default_timeout`. One deadline for the wait for a VM and the run |
| `files` | optional | Relative path to canonical base64 content. Only when the policy enables inbound files |
| `outputs` | optional | Relative paths to read back. Only when the policy enables outbound files |

The body is limited to 16 MiB. The limit is enforced while the body is read, before it is decoded: a larger `Content-Length` is refused at once, and a chunked body is cut off as soon as it passes the limit. The JSON is strict: no `NaN` or `Infinity`, no duplicate keys, no unknown keys.

Responses:

| Status | When | Body |
|---|---|---|
| 200 | The code ran (whatever its outcome) | The result, below |
| 400 | The request was rejected | `{"error": "bad_request", "field": ..., "message": ...}` |
| 401 | Missing or wrong token | `{"error": "unauthorized", "message": ...}` |
| 408 | The body did not arrive within 60 s | `{"error": "request_timeout", "message": ...}` |
| 503 | No VM became free before the deadline; no code ran. `Retry-After: 1` | `{"error": "busy", "message": ...}` |
| 500 | The host could not run it (an isolation step failed, or the pool is closed) | `{"error": "server_error", "message": ...}` |

A 400's `field` is `code`, `timeout`, `files`, `outputs`, or `request` for the request as a whole. Its message is a fixed text chosen by the host; it never repeats any part of the request. A 500 never carries details; they go to the server's log.

A 200 body labels every field by who recorded it:

```json
{
  "host": {
    "timed_out": false,
    "error": null,
    "trace": {"schema_version": 1, "events": []},
    "trace_complete": true,
    "files_in": [{"path": "in.txt", "size": 5, "sha256": "..."}],
    "files_out": [],
    "outputs_refused": {"out.txt": "missing"}
  },
  "guest": {"stdout": "2\n", "stderr": "", "exit_code": 0, "outputs": {}},
  "advisory": {"file_changes": ["/tmp/x"]}
}
```

- `host` is evidence: the host recorded it, and code in the sandbox cannot change it. `error` is `null`, `"timeout"` (the host killed the VM at the deadline) or `"agent"` (the exec channel failed).
- `guest` is whatever the sandboxed code reported, and is untrusted. Output that looks like a `host` section is still only a string under `guest`.
- `advisory` is the end state of the VM's scratch drive, read on the host without mounting it. It misses files created and then deleted.

Do not merge `guest` fields into `host`, or show them with the host's authority.

## GET /health

| Request | Response |
|---|---|
| No `Authorization` header | `{"status": "ok"}` (200) or `{"status": "unavailable"}` (503) |
| A valid bearer token | The same status, plus `"report"`: readiness, network policy, file policy, limits and pool counts |
| A wrong token | 401 |

An anonymous health check reveals only whether the pool is ready, so a load balancer can probe it without the token. Everything else needs the token. Because the pool starts before the port opens, there is no "starting" state over HTTP: a server that is still starting refuses connections. `unavailable` means the pool has closed or broken.

## Limits

- At most 128 connections at once; uvicorn answers 503 beyond that.
- No API documentation endpoints: `/docs`, `/redoc` and `/openapi.json` are disabled.
- The server does not trust proxy headers. Client addresses in its access log are the proxy's when there is one.
