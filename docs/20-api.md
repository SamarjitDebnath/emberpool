# API

The public Python API.

Related: [scope](00-scope.md) · [setup](10-setup.md) · [decisions](30-decisions.md)

> **Pre-release.** This page describes the v0.1 API as implemented. Names and signatures may still change before the first release.

## Public surface

Only these names, exported from `emberpool`, are public and stable once released:

| Name | What it is |
|---|---|
| `SandboxPool` | Owns the warm pool of restored VMs |
| `Sandbox` | One checked-out VM, used for a single run |
| `Result` | What a run returns: output, exit code and network trace |
| `Settings` | Where the backend files are and how sandboxes are named |
| `IsolationError` | Raised when the host cannot set up or verify a sandbox's isolation |

Everything else, including modules whose names start with `_`, is internal.

## Examples

emberpool is on PyPI as a pre-release, so the installer needs to allow pre-releases:

```
pip install --pre emberpool
# or, in a uv project:
uv add --prerelease=allow emberpool
```

The host needs Linux with KVM, the Firecracker and jailer binaries, a guest kernel and the guest image, and the program must run as root. `sudo emberpool setup` installs all of them and writes a config file that emberpool reads (see [setup](10-setup.md)). To use files of your own instead, tell emberpool where they are with environment variables or a [`Settings`](#settings) object:

```
export EMBERPOOL_FIRECRACKER=/opt/fc/firecracker
export EMBERPOOL_JAILER=/opt/fc/jailer
export EMBERPOOL_KERNEL=/opt/fc/Image
export EMBERPOOL_ROOTFS=/opt/fc/rootfs.ext4
```

### Run code

```python
import asyncio
from emberpool import SandboxPool

async def main() -> None:
    # Boots a template VM once, then keeps 4 restored VMs warm.
    async with SandboxPool(size=4) as pool:
        result = await pool.run("print(1 + 1)", timeout=60)
        print(result.stdout)       # "2\n"   reported by the guest
        print(result.exit_code)    # 0       reported by the guest
        print(result.timed_out)    # False   recorded by the host
        print(result.error)        # None    recorded by the host

asyncio.run(main())
```

Every `run` gets a fresh VM that is destroyed afterwards. Many `run` calls can be awaited at once; when no VM is idle, `run` waits, and `timeout` covers both the wait and the run.

### Allow network access and read the trace

```python
from emberpool import SandboxPool

code = """
import urllib.request
print(urllib.request.urlopen("https://pypi.org/simple/", timeout=10).status)
"""

async with SandboxPool(size=2, network="allow:pypi.org") as pool:
    result = await pool.run(code, timeout=60)
    for event in result.trace:      # host-recorded, in order
        print(event)
    # DnsEvent(name='pypi.org', answers=('151.101.0.223', ...), ...)
    # ConnEvent(dst_ip='151.101.0.223', dst_port=443, name='pypi.org', verdict='allowed', ...)
```

With the default `network="deny"`, every lookup gets `NXDOMAIN` and every connection is dropped, and both show up in the trace.

### Configure in code

```python
from pathlib import Path
from emberpool import SandboxPool, Settings

settings = Settings(
    firecracker=Path("/opt/fc/firecracker"),
    jailer=Path("/opt/fc/jailer"),
    kernel=Path("/opt/fc/Image"),
    rootfs=Path("/opt/fc/rootfs.ext4"),
)
async with SandboxPool(size=2, settings=settings) as pool:
    ...
```

### Hold one VM before running

```python
async with pool.checkout(timeout=30) as sandbox:
    print("running on", sandbox.vm_id)
    result = await sandbox.run(code, timeout=30)   # one run, then the VM is destroyed
```

### Use it as an agent tool

```python
async def run_python(code: str) -> str:
    """Tool handler: run untrusted code and return what it printed."""
    result = await pool.run(code, timeout=30)
    if result.error == "timeout":
        return "error: timed out"
    if result.error == "agent":
        return "error: the sandbox did not return a result"
    return result.stdout + result.stderr
```

Treat `stdout`, `stderr` and `exit_code` as untrusted: code in the sandbox can forge them. `timed_out`, `error` and `trace` are recorded by the host.

### Handle errors

```python
from emberpool import IsolationError, SandboxPool

try:
    async with SandboxPool(size=2) as pool:
        result = await pool.run(code, timeout=30)
        if result.error is not None:   # "timeout" or "agent": no guest result, exit_code is -1
            print("no result:", result.error)
except ValueError as e:        # bad arguments or Settings (raised before anything is created)
    print("configuration:", e)
except IsolationError as e:    # the host could not isolate a sandbox; nothing ran unconfined
    print("isolation:", e)
except TimeoutError:           # no VM became free before the deadline; the code did not run
    print("pool busy")
```

## `SandboxPool`

`SandboxPool(size, network="deny", settings=None)`

Creating a pool builds the template VM (boot once, snapshot), then restores `size` VMs and keeps them idle.

- `size`: number of idle VMs kept ready. Fixed for the pool's lifetime in v0.1.
- `network`: egress policy for every sandbox in the pool.
  - `"deny"`: no network. The default.
  - `"allow:<name>,<name>,..."`: only these domain names resolve, and only connections to the addresses they resolved to are allowed.
- `settings`: where the backend files are; see [`Settings`](#settings). Fields left unset come from environment variables.

`await pool.run(code, timeout=30.0)` checks out an idle VM, starts a replacement restore in the background, runs `code` in the guest, destroys the VM and returns a `Result`.

- `code`: Python source to run in the guest.
- `timeout`: wall-clock limit in seconds, enforced by the host killing the VM. Defaults to 30; any value in (0, 86400] is accepted.

**When the pool is empty**, `run` waits for a replacement VM. `timeout` is one deadline that covers both the wait and the run:

- If no VM becomes idle before the deadline, `run` raises `TimeoutError` and no code ran. The message names the last restore error, if any.
- If the deadline passes while code is running, the host kills the VM and the `Result` has `timed_out` set and `error` `"timeout"`.

A failed replacement restore is retried in the background with backoff; it never blocks other runs or restores. Callers waiting on an empty pool are served in arrival order.

`size` is the number of idle VMs, at most 128. VMs checked out for a run are extra, so many concurrent runs can hold more than `size` VMs at once.

**Startup fails closed.** Entering the pool raises if the template build, a network namespace, any of the first `size` restores, or the VMGenID check fails. The VMGenID check runs on a separate probe VM restored from the template, which is destroyed and never serves a run. Everything created up to that point is torn down before the error propagates.

**Sandbox.** `pool.checkout(timeout)` is an async context manager that yields one `Sandbox` (waiting up to `timeout` seconds for an idle VM). `await sandbox.run(code, timeout=30.0)` runs code once and destroys the VM; a second call raises. Leaving the block destroys the VM if it was not used. `pool.run` is `checkout` plus `run` under one deadline.

**Errors.** Argument errors raise `TypeError` or `ValueError` before a VM is taken. If the guest agent dies or sends a bad reply, `run` still returns a `Result` with the host trace, `error` `"agent"`, `exit_code` `-1`, empty stdout and an emberpool message in stderr. A timed-out run has `error` `"timeout"` and also `exit_code` `-1`. Guest code can exit with `-1` itself, so check `error`, not `exit_code`, to tell whether the guest returned a result. If the host knows the trace may be missing events (the VM exceeded the per-run event cap, the log reader lost records, or the trace could not be finished), `run` returns it with `trace.complete` set to `False`; check it before treating the trace as the full record. If the pool's event stream itself fails, `run` raises `IsolationError`. Calling `run` after the pool has closed raises `RuntimeError`.

File transfer (a `files` argument) is planned for v0.2.

The API is asyncio only; there is no blocking variant in v0.1. The pool is an async context manager. Leaving it destroys every VM and network namespace it created. The process must run as root.

## `Settings`

A frozen object saying where emberpool finds its backend files and how it names what it creates. Every field is optional; a field left as `None` is filled from its environment variable, then from the default. If a required field is still missing, or any value is invalid (a relative path, a missing or non-executable file, a jail id of 0), creating the `SandboxPool` raises `ValueError` before anything is created.

| Field | Environment variable | Default | Meaning |
|---|---|---|---|
| `firecracker` | `EMBERPOOL_FIRECRACKER` | required | Firecracker binary (absolute path; its file name contains `firecracker`) |
| `jailer` | `EMBERPOOL_JAILER` | required | Jailer binary |
| `kernel` | `EMBERPOOL_KERNEL` | required | Guest kernel image |
| `rootfs` | `EMBERPOOL_ROOTFS` | required | Guest root filesystem with the emberpool agent |
| `jail_base` | `EMBERPOOL_JAIL_BASE` | `/srv/jailer` | Folder for jails and the template snapshot |
| `jail_uid`, `jail_gid` | `EMBERPOOL_JAIL_UID`, `EMBERPOOL_JAIL_GID` | `10123` | Identity the VM process runs as; never 0 |
| `prefix` | `EMBERPOOL_PREFIX` | `ep` | Start of every namespace, interface, nftables table and cgroup name: `ep`, or `ep-` plus up to 5 lowercase letters or digits |
| `vcpus` | `EMBERPOOL_VCPUS` | `1` | Guest vCPUs, 1 to 32. The VMM's cgroup gets as many CPUs' worth of time (`cpu.max`) |
| `memory_mib` | `EMBERPOOL_MEMORY_MIB` | `512` | Guest memory in MiB, 128 to 65536. The VMM's cgroup `memory.max` is this plus a fixed 64 MiB allowance for Firecracker itself |

### Default limits

Every sandbox gets these unless noted otherwise:

| Limit | Default | Enforced by |
|---|---|---|
| vCPUs | 1 | Firecracker, and the VMM's host cgroup (`vcpus` setting) |
| Guest memory | 512 MiB | Firecracker, and the VMM's host cgroup (`memory_mib` setting) |
| Writable disk | 1 GiB scratch drive, the guest's overlay upper layer; sparse on the host | Its size; a full drive gives the guest `ENOSPC` |
| Processes for the run's code | 256, counting everything the code starts | The guest agent: a pids cgroup in the guest, plus `RLIMIT_NPROC` |
| Run time | 30 s (`timeout`) | The host kills the VM |

The process limit lives in the guest, so code that takes over the guest can lift it; it keeps a fork bomb from making the guest unusable before the deadline. The run time limit is the bound that guest code cannot defeat. If the guest agent cannot apply the process limit, it does not run the code and the `Result` has exit code 127 and an emberpool message in stderr. The VMM's own host cgroup `pids.max` limits Firecracker's threads and is a separate limit.

Each VMM runs in its own cgroup v2 group under `<prefix>/` with `memory.max`, `cpu.max` and `pids.max` derived from these settings. emberpool reads the limits back from the host before the guest runs and refuses to start the VM if any is missing or different. A guest that uses all its memory meets its own kernel's OOM killer; the VMM stays inside its limit.

Each field is taken, in order, from the `Settings` object, the `EMBERPOOL_*` environment variable, the config file written by `emberpool setup` (`/var/lib/emberpool/config.json`, or the file named by `EMBERPOOL_CONFIG`), and the default. If the host has not been set up, the error says to run `sudo emberpool setup`. On a host that is not Linux, or has no `/dev/kvm`, `SandboxPool()` and `Settings.resolve()` raise `IsolationError` naming what is missing.

The host nftables table is named `emberpool` for the default prefix and after the prefix otherwise, so pools with different prefixes can share a host.

```python
from pathlib import Path
from emberpool import SandboxPool, Settings

settings = Settings(rootfs=Path("/srv/emberpool/rootfs.ext4"))  # the rest from EMBERPOOL_*
async with SandboxPool(size=2, settings=settings) as pool:
    ...
```

## `Result`

| Field | Meaning | Trust |
|---|---|---|
| `stdout`, `stderr` | Output of the run | Reported by the guest; code can forge it |
| `exit_code` | Exit status | Reported by the guest; code can forge it |
| `trace` | DNS queries and connection verdicts, in order | Recorded on the host; complete |
| `timed_out` | Whether the host killed the run at the deadline | Recorded on the host |
| `error` | `None` if the guest returned a result; otherwise `"timeout"` (the host killed the VM at the deadline) or `"agent"` (the exec channel failed: refused, short read, bad or oversized frame, agent died). Then `exit_code` is `-1`. Never guest text | Recorded on the host |
| file changes | Files that differ after the run | Advisory; end state only |

Treat the host-recorded fields as evidence and the guest-reported fields as a convenience.

## Trace

The trace is returned in `Result.trace`; v0.1 writes no trace file. `Result.trace.to_json()` gives a `schema_version` and an ordered list of events. There are two event types:

| Type | Fields |
|---|---|
| `dns` | time, queried name, answer (addresses) or `NXDOMAIN` |
| `conn` | time, destination IP, port, protocol, resolved name if known, `allowed` or `dropped` |

`trace.complete` is `True` when the host saw every event for the run, and `False` when it knows some may be missing; the JSON form carries it as `"complete"`. Before the trace is collected, the host waits for DNS queries the VM had in flight to be answered, so their events are included.

The schema is versioned; fields are only added within a major version. A trace written before `complete` existed reads as complete.

## Behaviour callers can rely on

- Each `run` gets a fresh VM. Nothing persists between runs.
- `os.urandom`, `secrets` and Python's `random` module differ between sandboxes: the guest kernel reseeds on restore, and each run's code starts in a fresh `python3` process.
- With the default policy, all DNS lookups fail and all outbound connections are dropped.

## Guest protocol (internal)

Documented for contributors; not a public API.

The host reaches the guest agent over vsock, never the network. Firecracker exposes the guest's vsock as a Unix socket on the host:

```
host                                   guest agent (vsock port 1024)
connect <vm>.vsock
send  "CONNECT 1024\n"
recv  "OK <port>\n"
send  [4-byte length][JSON request]   ──▶  run code in a subprocess
recv  [4-byte length][JSON response]  ◀──  {stdout, stderr, exit_code}
```

Frames are length-prefixed, not newline-delimited, because output routinely contains newlines. The request reserves an optional `files` field for v0.2 file transfer; v0.1 agents ignore it. The agent's listening socket survives snapshot restore, so a restored VM is ready without relaunching it.
