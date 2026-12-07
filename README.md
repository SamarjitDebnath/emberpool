# emberpool

[![CI](https://github.com/SamarjitDebnath/emberpool/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/SamarjitDebnath/emberpool/actions/workflows/ci.yml) [![PyPI](https://img.shields.io/pypi/v/emberpool)](https://pypi.org/project/emberpool/)

Firecracker microVM sandboxes for AI agent code, with deny-by-default egress and a host-side audit trail that the sandboxed code cannot alter.

emberpool is a Python library that gives an AI agent a disposable Linux microVM for each piece of code it runs, and a host-recorded log of what that code tried to do over the network.

![emberpool demo: a sandboxed run reaches pypi.org, a call to example.com and a direct connection to 1.1.1.1 are blocked, and all of it shows up in the host-recorded trace](https://raw.githubusercontent.com/SamarjitDebnath/emberpool/main/docs/assets/demo.gif)

*Recorded with [`examples/demo.py`](https://github.com/SamarjitDebnath/emberpool/blob/main/examples/demo.py) in a development VM. The pool's startup is cut from the recording.*

```python
from emberpool import SandboxPool

async with SandboxPool(size=4, network="allow:pypi.org,files.pythonhosted.org") as pool:
    result = await pool.run(
        "import socket; socket.create_connection(('pypi.org', 443)); print('reached pypi')",
        timeout=60,  # one deadline: waiting for a free VM plus the run itself
    )
    print(result.exit_code, result.stdout)
    for event in result.trace:          # DNS queries and connection verdicts, seen by the host
        print(event)
```

> **Status: alpha (0.3.0).** v0.3 is implemented, and the full test suite passes on aarch64 and x86_64 under nested virtualization. Expect bugs: it has not been run on bare metal, and the API may change in any 0.x minor release (see the [changelog](https://github.com/SamarjitDebnath/emberpool/blob/main/CHANGELOG.md)). Performance targets are unmeasured; timings from the nested-virtualization development VM are not benchmarks.

## Why

Agents run code they wrote a moment ago, and sometimes code someone tricked them into writing. emberpool is built around three ideas:

- **A real VM boundary.** Each run gets its own Firecracker microVM under KVM with its own guest kernel, launched through Firecracker's jailer. Untrusted code never shares the host kernel.
- **Speed from snapshots.** A template VM is booted once, with the in-guest agent running, and snapshotted. Sandboxes are restored from it and kept warm, so a run does not pay for a kernel boot. Each run starts a fresh `python3` process inside its VM, and every VM is destroyed after one run.
- **Evidence, not self-reporting.** Network policy and the trace live on the host. The sandbox cannot hide a DNS lookup or a connection attempt, because the guest is never asked.

## How it works

```
  your agent ── await pool.run(code) ──▶ emberpool (host, Python, root)
                                            │ restore from snapshot
                                            ▼
                                     Firecracker microVM, jailed
                                       own kernel · 1 vCPU · 512 MiB
                                       agent on vsock · own netns
```

1. **Build once.** Boot a template VM, wait for the in-guest agent, snapshot memory and state.
2. **Restore many.** Each sandbox gets a fresh jail, a fresh scratch drive over a shared read-only root filesystem, and its own network namespace, then loads the snapshot.
3. **Run.** Code goes to the guest over vsock. A replacement VM is restored in the background.
4. **Tear down.** The VM is killed, its namespace deleted, and the host's trace returned with the result.

Networking is deny-by-default. When you allowlist domain names, emberpool's own DNS resolver answers only those names, and nftables on the host admits connections only to the addresses it returned. Every query and every verdict is logged.

## Features

- **One microVM per run**, jailed, with its own kernel and network namespace, destroyed afterwards.
- **Warm pool**: a fixed `size`, or elastic between `min_size` and `max_size`, restored from a snapshot. The template is saved on disk and reused across restarts.
- **Default-deny egress** with a domain-name allowlist, enforced by nftables on the host.
- **Host-recorded trace** of every DNS query and connection verdict, with a hash-chained, optionally keyed export (`export_jsonl`, `verify_jsonl`) for audit storage.
- **File transfer**, off by default: inputs pushed by the host, named outputs pulled by the host after the VM is killed, with size and SHA-256 recorded for each.
- **Policy files**: allowlist, pool shape, limits and file transfer in one reviewed TOML file.
- **Async and blocking APIs**: `SandboxPool` for asyncio, `SyncSandboxPool` for threads and scripts.
- **MCP server and HTTP server** (optional extras) that put one pool behind `execute_python` or `POST /execute`.

## What you can trust in a `Result`

| Field | Source | Trust |
|---|---|---|
| `trace` | Host resolver and nftables | Complete; the guest cannot alter it |
| `timed_out` | Host | The host killed the VM |
| `error` | Host | `None` if the guest returned a result; `"timeout"` or `"agent"` otherwise |
| `file_changes` | Host reads the scratch drive (never mounts it) | Advisory; end state only |
| `files_in`, `files_out`, `outputs_refused` | Host: what it sent, and what it read from the scratch drive after the kill | Recorded on the host |
| `outputs` | Output files, read by the host only when asked (needs a `FilePolicy`) | Content written by sandboxed code; untrusted |
| `stdout`, `stderr`, `exit_code` | Guest agent | Convenience; code in the sandbox can forge them |

## Requirements

Check these before installing:

- **Root.** v0.1 must run as root: the jailer and per-sandbox networking need it. Each Firecracker process still drops privileges inside its jail.
- **Linux with KVM** (`/dev/kvm`).
- **aarch64 or x86_64.** Both pass the full test suite under nested virtualization; neither has run on bare metal yet.

The host also needs:

- Firecracker v1.18.0 and its jailer.
- A 6.1 guest kernel with device-tree VMGenID support, so restored clones get fresh randomness. See [setup](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/10-setup.md) for how to check.
- Python 3.12 or newer; [uv](https://docs.astral.sh/uv/) for working from a checkout.
- `iproute2`, `nftables`, `e2fsprogs` and `tar`. No Docker: `emberpool setup` builds the guest image itself.

On a Mac, develop inside a Linux VM with nested virtualization (Apple M3 or newer, macOS 15 or newer). It works, but it is slow, and its timings mean nothing. To run `make` targets from the Mac, set `DEV_VM` in a `Makefile.local` file (git ignores it) to the command that runs its arguments inside that VM; targets that need Linux then re-run there automatically. See the top of the `Makefile`.

## Install

```bash
pip install emberpool
# or, in a uv project:
uv add emberpool
```

Then prepare the host once, as root. `setup` downloads Firecracker, the guest kernel and Alpine Linux, checks each against a pinned SHA256, builds the guest image and writes a config file under `/var/lib/emberpool/`. `check` says, one line per problem, what is still missing:

```bash
sudo .venv/bin/emberpool setup
sudo .venv/bin/emberpool check
```

After that, `SandboxPool()` needs no configuration. `sudo emberpool teardown` removes everything `setup` created; `pip uninstall` does not.

## Tested on

Only the configurations below have been tested. Anything not listed, including bare metal, is untested.

| Host | Virtualization | Host kernel | Firecracker | Guest kernel | Python | Tests run |
|---|---|---|---|---|---|---|
| Ubuntu 24.04 LTS, aarch64 | Linux VM with nested KVM on Apple Silicon | 6.8 | v1.18.0 | 6.1 (Firecracker CI build, VMGenID) | 3.12 | Unit and VM tests, as root |
| Same host | Same | 6.8 | n/a | n/a | 3.12, 3.13, 3.14, 3.15 | Unit tests only |
| GitHub-hosted runner `ubuntu-latest`, x86_64 (AMD EPYC) | Azure VM with nested KVM | 7.0 | v1.18.0 (from `emberpool setup`) | 6.1 (from `emberpool setup`, VMGenID through ACPI) | 3.12 | Unit and VM tests, as root (`vm-tests.yml`) |
| Fresh Ubuntu 24.04 LTS, aarch64, no Docker | Linux VM with nested KVM on Apple Silicon | 6.8 | v1.18.0 (from `emberpool setup`) | 6.1 (from `emberpool setup`) | 3.12 | Clean install from the wheel: `emberpool setup`, `sudo emberpool check`, a sandbox run with egress blocked |

## Supported platforms

emberpool runs sandboxes only on Linux with KVM. On other systems it installs, and `SandboxPool` and `emberpool check` stop with "emberpool needs Linux with KVM" instead of a crash.

| Platform | Install | Unit tests | Sandboxes (VM tests) | Checked in CI |
|---|---|---|---|---|
| Linux aarch64 with KVM | Yes | Yes | Yes, verified on a nested-virtualization development host, not yet on bare metal (see Tested on, above) | Unit tests, Python 3.12 to 3.15 (no KVM on hosted runners) |
| Linux x86_64 with KVM | Yes | Yes | Yes, verified on a nested-virtualization GitHub-hosted runner, not yet on bare metal | Unit tests, Python 3.12 to 3.15; full suite with VM tests in `vm-tests.yml` (manual) |
| macOS | Yes | Not run | No: fails with the "needs Linux" error | Install check, Python 3.12 |
| Windows | Yes | Not run | No: fails with the "needs Linux" error | Install check, Python 3.12 |
| Windows 11 through WSL2 | Yes, inside WSL2 | Not run | Untested: should work with nested virtualization turned on; see [setup](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/10-setup.md#running-on-windows-wsl2-untested) | No (hosted Windows runners have no WSL2) |

On a Mac, run emberpool inside a Linux VM with nested virtualization (Apple M3 or newer, macOS 15 or newer), for development only; see Requirements, above. On Windows 11, run it inside WSL2 with nested virtualization; the steps are in [setup](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/10-setup.md#running-on-windows-wsl2-untested), and this path is untested.

## Using it as an agent tool

emberpool runs code; it does not call a model. Any agent, framework or script that has Python code to run can use `SandboxPool.run()`.

[`examples/agent_tool.py`](https://github.com/SamarjitDebnath/emberpool/blob/main/examples/agent_tool.py) gives an agent a `run_python` tool backed by it: every call runs in a fresh, network-less microVM, and the host-recorded trace comes back with the output. It talks to the model through the OpenAI-compatible Chat Completions API, so the same file works with OpenAI, Gemini, Claude, local models through Ollama, and other compatible servers; the table at the top of the file shows the settings for each. It needs the `openai` package and runs as root like everything else.

[`examples/code_loop.py`](https://github.com/SamarjitDebnath/emberpool/blob/main/examples/code_loop.py) is an LLM that writes, runs and fixes its own code: it asks a model for a script, runs it in a fresh sandbox, and feeds failures back until a run succeeds or a limit is hit. With `--server` it runs on a laptop (macOS or Windows included) against `emberpool serve` on the Linux host.

### From synchronous code

`SyncSandboxPool` takes the same arguments and returns the same `Result`, for scripts, notebooks and frameworks that call tools from worker threads. It runs the async pool on a private event loop thread; isolation is unchanged.

```python
from emberpool import SyncSandboxPool

with SyncSandboxPool(size=2) as pool:
    result = pool.run("print(1 + 1)", timeout=30)
    print(result.stdout, result.trace.complete)
```

### Policy files

A policy file keeps a deployment's allowlist, pool shape, guest limits, file transfer and request limits in one TOML file, so changes to them are reviewed like code. Parsing is strict: an unknown key or a value out of range is an error naming the key and line. The servers below are started from one; the library takes one too.

```toml
schema = 1

[network]
allow = ["pypi.org", "files.pythonhosted.org"]   # absent or empty: deny

[pool]
max_size = 8            # or a fixed `size = 4`
min_size = 1

[files]                 # absent: no file transfer
inbound = true
outbound = false

[service]
default_timeout = 30
max_timeout = 300
```

```python
from emberpool import Policy, SandboxPool

policy = Policy.load("/etc/emberpool/policy.toml")
async with SandboxPool(**policy.pool_kwargs(), settings=policy.settings()) as pool:
    ...
```

Every key is listed in the [API reference](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/20-api.md#policy-files).

### MCP server and HTTP server

Two optional servers put one pool behind a network interface, for agents and applications outside your Python process. Both are adapters: they add no isolation of their own, run one process with one pool, and take egress, files and limits only from the policy file, so a request can never widen them. Results label every field by who recorded it: `host` (evidence), `guest` (untrusted output) and `advisory`.

```bash
pip install 'emberpool[mcp]'      # MCP: tools execute_python and sandbox_status
sudo emberpool mcp --policy /etc/emberpool/policy.toml                       # stdio
sudo emberpool mcp --policy /etc/emberpool/policy.toml --transport http --token-file /etc/emberpool/mcp-token

pip install 'emberpool[server]'   # HTTP: POST /execute, GET /health
sudo emberpool serve --policy /etc/emberpool/policy.toml --token-file /etc/emberpool/token
```

Over HTTP both require a bearer token, bind `127.0.0.1` by default and speak plain HTTP: put a TLS-terminating proxy in front before exposing them. See [MCP server](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/25-mcp.md) and [HTTP server](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/26-http.md).

## Quick start from a checkout

From the repository root on the Linux host:

```bash
make setup        # install the venv, then run `emberpool setup` and `emberpool check`
make run CODE='print(1 + 1)'
make run CODE='import socket; socket.create_connection(("pypi.org", 443))' NETWORK=allow:pypi.org
```

`make run` prints the guest's stdout, then the exit code, file changes and network trace on stderr.

**Docker hosts:** Docker's firewall drops forwarded traffic, and emberpool refuses to start rather than run with networking it cannot vouch for. `make firewall-allow` adds the two accept rules it needs for the default `ep` prefix. This changes the host firewall; read [setup](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/10-setup.md) first. The rules do not survive a reboot.

### Configuration

The library finds its files through `Settings`, or `EMBERPOOL_*` environment variables for any field left unset:

```python
from pathlib import Path
from emberpool import SandboxPool, Settings

settings = Settings(rootfs=Path("/srv/emberpool/rootfs.ext4"))  # the rest from EMBERPOOL_*
async with SandboxPool(size=2, settings=settings) as pool:
    ...
```

Required: `EMBERPOOL_FIRECRACKER`, `EMBERPOOL_JAILER`, `EMBERPOOL_KERNEL`, `EMBERPOOL_ROOTFS`. Full table in the [API reference](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/20-api.md).

## Make targets

| Target | What it does |
|---|---|
| `make setup` | Install dependencies, fetch Firecracker, check the host |
| `make check` | Read-only check that the host has everything |
| `make rootfs` | Build the guest image with the agent |
| `make test` | Unit tests, no root; VM tests skip |
| `make vm-test` | Only the tests that boot real VMs, as root |
| `make test-all` | Every test, as root, then a leftover check |
| `make run CODE=... NETWORK=... TIMEOUT=...` | Run code in a fresh sandbox |
| `make leftovers` | List sockets, namespaces, links, tables or processes a run left behind |
| `make firewall-show` / `firewall-allow` | Inspect or open Docker's `DOCKER-USER` chain for sandbox uplinks |
| `make clean` / `distclean` | Remove caches; also the venv |

Override paths on the command line, for example `make vm-test FC_DIR=/opt/fc`. `make` alone lists everything.

## Project layout

```
src/emberpool/
  __init__.py        public API: SandboxPool, SyncSandboxPool, Sandbox, Result, Settings, Policy, ...
  pool.py            warm pool, checkout, replacement, timeouts
  sync.py            SyncSandboxPool, the blocking wrapper
  policy.py          policy files
  service.py         request checks and result shape shared by the servers
  mcp/               MCP server (`emberpool mcp`, optional extra)
  server/            HTTP server (`emberpool serve`, optional extra)
  trace_export.py    hash-chained trace export and verification
  engine.py          Engine / NetPolicy / ExecClient protocols
  _firecracker.py    Firecracker engine (the only module that knows Firecracker)
  _jailer.py         jail setup
  netpolicy.py       per-VM namespaces, taps, host nftables table
  _resolver.py       allowlisting DNS resolver
  trace.py           host trace from nftables logs and DNS events
  exec_client.py     host side of the vsock protocol
  guest/agent.py     runs inside the VM (standard library only)
scripts/
  build-rootfs.sh    guest image builder
  run.py             one-shot runner used by `make run`
docs/                scope, setup, API, decisions, engineering rules
```

## Documentation

- [Comparison](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/comparison.md): emberpool next to microsandbox, CubeSandbox and E2B, from their own docs
- [Threat model](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/decisions/0001-threat-model.md): what emberpool defends against, what it does not, and why
- [Scope](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/00-scope.md): what emberpool does and does not do, trust model, limitations
- [Setup](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/10-setup.md): host, kernel, guest image, networking, firewall, and a [production checklist](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/10-setup.md#production-checklist)
- [API](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/20-api.md): `SandboxPool`, `SyncSandboxPool`, `Sandbox`, `Result`, `Settings`, policy files, trace format and export
- [MCP server](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/25-mcp.md): `emberpool mcp`, its tools, errors and limits
- [HTTP server](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/26-http.md): `emberpool serve`, `POST /execute`, `GET /health`
- [Decisions](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/30-decisions.md): design choices and what was rejected
- [Engineering rules](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/40-rules.md): the safety rules every change follows

## Known limitations

- Single host, one pool per host: a second pool on the same host refuses to start. This includes web servers that fork workers (`uvicorn --workers 4`, `gunicorn -w 4`): each worker starts its own pool and every worker after the first fails, so run a single worker; the pool is async and one process serves concurrent requests. No clustering or persistence between runs.
- `SyncSandboxPool` must not be called from a thread that is running an event loop; in async code use `SandboxPool`.
- The MCP and HTTP servers are alpha: their commands, tool names and result shape may change in a 0.x minor release.
- The file-change list shows end state only and misses files created and then deleted. It relies on the guest flushing its disk before replying, so code in the sandbox can hide changes from it.
- Verified on aarch64 and x86_64, both only under nested virtualization; not yet on bare metal.

## Contributing

Read [docs/40-rules.md](https://github.com/SamarjitDebnath/emberpool/blob/main/docs/40-rules.md) before changing code. The guest is treated as hostile, isolation fails closed, host commands never go through a shell, and every resource has a teardown. A change that breaks a rule is wrong even if its tests pass. Run `make test-all` and `make leftovers` before sending a change.

## Security

Report vulnerabilities privately; see the [security policy](https://github.com/SamarjitDebnath/emberpool/blob/main/SECURITY.md).

## License

[MIT](https://github.com/SamarjitDebnath/emberpool/blob/main/LICENSE)
