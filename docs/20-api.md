# API

The public Python API.

Related: [scope](00-scope.md) · [setup](10-setup.md) · [decisions](30-decisions.md)

> **Alpha.** This page describes the 0.2 API as implemented. Names and signatures may change in a 0.x minor release; see the changelog.

## Public surface

Only these names, exported from `emberpool`, are public and stable once released:

| Name | What it is |
|---|---|
| `SandboxPool` | Owns the warm pool of restored VMs |
| `Sandbox` | One checked-out VM, used for a single run |
| `Result` | What a run returns: output, exit code and network trace |
| `Settings` | Where the backend files are and how sandboxes are named |
| `IsolationError` | Raised when the host cannot set up or verify a sandbox's isolation |
| `PoolExhausted` | A `TimeoutError` raised when no VM became free before the deadline |
| `PoolStats` | What `SandboxPool.stats()` returns: the pool's current counts |
| `FilePolicy` | Turns on file transfer for a pool, per direction, with size and count limits |
| `FileRecord` | One transferred file as the host measured it: path, size, SHA-256 |
| `SyncSandboxPool` | Blocking wrapper around `SandboxPool` for threads, scripts and notebooks |
| `Policy` | A reviewed TOML policy file: network, pool shape, limits, file transfer, service limits |
| `export_jsonl`, `verify_jsonl`, `VerifyResult` | Tamper-evident trace export (hash chain, optional HMAC) and its verification |

Everything else, including modules whose names start with `_`, is internal.

## Examples

Install it from PyPI:

```
pip install emberpool
# or, in a uv project:
uv add emberpool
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

### Grow under load, shrink when idle

```python
# One VM ready when quiet, up to 8 under a burst, back to 1 after 5 idle minutes.
async with SandboxPool(min_size=1, max_size=8) as pool:
    results = await asyncio.gather(*(pool.run(c, timeout=60) for c in codes))
    print(pool.stats())   # ready, running, restoring, waiting, counters
```

### Hold one VM before running

```python
async with pool.checkout(timeout=30) as sandbox:
    print("running on", sandbox.vm_id)
    result = await sandbox.run(code, timeout=30)   # one run, then the VM is destroyed
```

### Move files in and out

```python
from emberpool import FilePolicy, SandboxPool

code = """
import pathlib
rows = pathlib.Path("in/data.csv").read_text().splitlines()
pathlib.Path("out/count.txt").write_text(str(len(rows)))
"""

async with SandboxPool(size=2, files=FilePolicy(inbound=True, outbound=True)) as pool:
    result = await pool.run(
        code, timeout=60,
        files={"data.csv": b"a,1\nb,2\n"},   # written to in/ before the code starts
        outputs=["count.txt"],                # read from out/ by the host after the VM is killed
    )
    print(result.outputs["count.txt"])        # b"2"   untrusted bytes
    print(result.files_in, result.files_out)  # FileRecord(path, size, sha256), host-measured
    print(result.outputs_refused)             # {} or {"path": "missing" | "not a regular file" | "too large"}
```

The code runs in `/tmp/ep-run` in the guest; inputs are under `in/` and outputs are expected under `out/`, both relative to it.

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
from emberpool import IsolationError, PoolExhausted, SandboxPool

try:
    async with SandboxPool(size=2) as pool:
        result = await pool.run(code, timeout=30)
        if result.error is not None:   # "timeout" or "agent": no guest result, exit_code is -1
            print("no result:", result.error)
except ValueError as e:        # bad arguments or Settings (raised before anything is created)
    print("configuration:", e)
except IsolationError as e:    # the host could not isolate a sandbox; nothing ran unconfined
    print("isolation:", e)
except PoolExhausted as e:     # a TimeoutError: no VM became free before the deadline; no code ran
    print("pool busy:", e.running, "running,", e.waiting, "waiting")
```

## `SandboxPool`

```
SandboxPool(size=None, network="deny", settings=None, *,
            min_size=None, max_size=None, low_water=None,
            refill_concurrency=None, idle_ttl=300,
            template_max_age=None, files=None)
```

A pool runs in one of two modes, chosen by its arguments:

- **Fixed**, `SandboxPool(size)`: keeps `size` VMs ready. Every checkout starts one replacement restore, and checked-out VMs are extra.
- **Elastic**, `SandboxPool(max_size=M, ...)`: grows under load up to `max_size` VMs in total and shrinks back to `min_size` when idle.

Pass exactly one of `size` and `max_size`. Passing `size` together with any elastic argument, or neither of them, raises `TypeError`. All arguments are checked, types first (a `bool` is not an int), before anything is created.

Creating a pool builds the template VM (boot once, snapshot), checks VMGenID on a probe VM, then restores `size` VMs (fixed) or `min_size` VMs (elastic) and keeps them ready.

- `size`: number of ready VMs kept, 1 to 128. Fixed for the pool's lifetime.
- `network`: egress policy for every sandbox in the pool.
  - `"deny"`: no network. The default.
  - `"allow:<name>,<name>,..."`: only these domain names resolve, and only connections to the addresses they resolved to are allowed.
- `settings`: where the backend files are; see [`Settings`](#settings). Fields left unset come from environment variables.
- `template_max_age`: seconds after which the template is replaced; see [Templates](#templates). Default `None`: never.
- `files`: a [`FilePolicy`](#filepolicy) that turns on file transfer. Default `None`: off, and any `files` or `outputs` argument to `run` raises `ValueError`.

Elastic arguments:

| Argument | Meaning | Range | Default |
|---|---|---|---|
| `max_size` | Cap on ready + running + restoring VMs; the pool never holds more | 1 to 128 | required |
| `min_size` | VMs kept ready even when the pool is idle | 0 to `max_size` | 1 |
| `low_water` | While the pool is active, restore more when ready VMs fall to this number (so `low_water + 1` are kept on hand) | `min_size` to `max_size` | `min_size` |
| `refill_concurrency` | Restores in flight at once | 1 to 16 | 2 |
| `idle_ttl` | Seconds without a checkout after which ready VMs above `min_size` are destroyed; `None` never shrinks | > 0, or `None` | 300 |

The pool is *active* while there was a checkout within the last `idle_ttl` seconds. An elastic pool starts a restore when a caller is waiting, when ready VMs fall to `low_water` while it is active, or when ready VMs fall below `min_size`, always within `max_size` and `refill_concurrency`. Once the pool has been idle for `idle_ttl`, ready VMs above `min_size` are destroyed with the same teardown as after a run; checked-out VMs are never touched, and a VM is never returned to the pool after use. With `min_size=0` an idle pool holds no VM at all, but it still builds the template and runs the VMGenID check at start, and the first run waits for a restore.

**Choosing values.** Set `max_size` from the memory and CPU the host can give sandboxes (each VM uses its `memory_mib` plus a small VMM allowance) and from the largest burst you want served without waiting. `min_size` is the number of runs that start at once without waiting after a quiet period; it costs that many idle VMs all the time. Raise `low_water` above `min_size` to keep more VMs ready during busy periods, so a steady stream of runs rarely waits for a restore. Raise `refill_concurrency` if the host has spare CPU and runs wait for restores during bursts; lower it to keep restores from competing with running code. Lower `idle_ttl` to give memory back sooner after a burst, or set it to `None` for a pool that, once busy, stays at its working size. A fixed pool (`size`) suits a steady load and needs no tuning; it has no cap beyond `size` plus whatever is checked out.

`pool.stats()` returns a `PoolStats` snapshot, synchronously and without I/O:

| Field | Meaning |
|---|---|
| `ready` | VMs restored and waiting for a checkout |
| `running` | VMs checked out and not yet destroyed |
| `restoring` | Restores in flight, including ones backing off after a failure |
| `waiting` | Callers waiting for a VM |
| `max_size` | The elastic cap; `None` for a fixed pool |
| `restores_total` | Successful restores since the pool started (the VMGenID probe excluded) |
| `restore_failures_total` | Failed restore attempts |
| `waits_total` | Checkouts that had to wait |
| `shrinks_total` | Ready VMs destroyed because the pool was idle |
| `templates` | Templates the pool restores from: always 1 |
| `template_rebuilds_total` | Template rebuilds started by `template_max_age` |

`pool.size` is the fixed size, or `None` for an elastic pool.

`await pool.run(code, timeout=30.0, files=None, outputs=None)` checks out a ready VM, starts restores in the background as the mode says, runs `code` in the guest, destroys the VM and returns a `Result`.

- `code`: Python source to run in the guest.
- `timeout`: wall-clock limit in seconds, enforced by the host killing the VM. Defaults to 30; any value in (0, 86400] is accepted.
- `files`: input files, a mapping of relative path to `bytes`, written under `in/` before the code starts. Needs a pool `FilePolicy` with `inbound=True`. See [File transfer](#file-transfer).
- `outputs`: a list of relative paths under `out/` for the host to read after the run. Needs a pool `FilePolicy` with `outbound=True`.

**When no VM is ready**, `run` waits. Waiting callers are served first in, first out. `timeout` is one deadline that covers the wait, sending the input files and the run:

- If no VM becomes free before the deadline, `run` raises `PoolExhausted` and no code ran. `PoolExhausted` is a subclass of `TimeoutError`, so `except TimeoutError` still catches it. Its attributes `ready`, `running`, `restoring`, `waiting` (other callers still waiting) and `max_size` (`None` for a fixed pool) are host facts from the moment the deadline passed. The message names the last restore error, if any.
- If the deadline passes while code is running, the host kills the VM and the `Result` has `timed_out` set and `error` `"timeout"`.

A failed restore is retried in the background with backoff and counted in `restore_failures_total`; it never blocks other runs or restores.

In a fixed pool, VMs checked out for a run are extra, so many concurrent runs can hold more than `size` VMs at once. In an elastic pool, ready, running and restoring VMs together never exceed `max_size`.

**Startup fails closed.** Entering the pool raises if the template build, a network namespace, any of the first `size` (fixed) or `min_size` (elastic) restores, or the VMGenID check fails. The VMGenID check runs on a separate probe VM restored from the template, which is destroyed and never serves a run. Everything created up to that point is torn down before the error propagates.

**Sandbox.** `pool.checkout(timeout)` is an async context manager that yields one `Sandbox` (waiting up to `timeout` seconds for a ready VM, or raising `PoolExhausted`). `await sandbox.run(code, timeout=30.0, files=None, outputs=None)` runs code once and destroys the VM; a second call raises. Leaving the block destroys the VM if it was not used. `pool.run` is `checkout` plus `run` under one deadline.

**Errors.** Argument errors raise `TypeError` or `ValueError` before a VM is taken (for `Sandbox.run`, before its VM is used, so the sandbox can still run once). If the guest agent dies or sends a bad reply, `run` still returns a `Result` with the host trace, `error` `"agent"`, `exit_code` `-1`, empty stdout and an emberpool message in stderr. A timed-out run has `error` `"timeout"` and also `exit_code` `-1`. Guest code can exit with `-1` itself, so check `error`, not `exit_code`, to tell whether the guest returned a result. If the host knows the trace may be missing events (the VM exceeded the per-run event cap, the log reader lost records, or the trace could not be finished), `run` returns it with `trace.complete` set to `False`; check it before treating the trace as the full record. If the pool's event stream itself fails, `run` raises `IsolationError`. Calling `run` after the pool has closed raises `RuntimeError`.

### Templates

Every VM is restored from one template: a snapshot of a VM booted once with the guest agent ready. A pool has exactly one template at a time.

**The guest kernel has no KASLR.** The supported guest kernel is built without `CONFIG_RANDOMIZE_BASE`, so its memory layout is the same on every boot, and every VM, from any template, shares one kernel layout. Rebuilding or rotating templates does not change that. What each VM does get fresh is its random state: the guest kernel reseeds on restore (VMGenID), and each run starts a new `python3` process.

**Rotation.** With `template_max_age` (seconds, at most one year), the pool builds a replacement template in the background once the current one is older than that, probes it (VMGenID) and swaps it in; the old one is retired, and its files are removed once the last VM restored from it is destroyed. A failed rebuild leaves the old template serving and is retried with backoff, so the pool always has a template. Age counts from when this pool started serving the template, a saved one included. Cost: a template's memory file is up to `memory_mib` on disk, plus sparse copies of the root filesystem and scratch drive; a rotation briefly holds a second template. Each build checks that the work directory has room for one memory file. The rebuild's template VM and probe VM are short-lived and not counted against `max_size`.

**Saved templates.** A pool keeps its template in `Settings.template_dir` (default `templates` next to the config file, normally `/var/lib/emberpool/templates`), so the next pool start restores from it instead of booting a template VM. At start the store checks that the saved template matches this host and these settings (emberpool, Firecracker, jailer, guest kernel and root filesystem hashes, host CPU and kernel, vCPUs and memory) and that every file's hash is intact; then the pool probes it like a fresh one. A saved template that fails any check is discarded and never used, and a fresh one is built and saved in its place. A rotation replaces the saved copy too.

`template_dir` must be a folder owned by root with mode 0700 (created on first save if its parent exists), on a local filesystem, and on the same filesystem as `jail_base`: saved files are hard-linked into each VM's jail. If the template cannot be saved (another filesystem, another pool holding the store, a full disk), the pool logs it and serves its template unsaved; nothing else changes. One pool at a time uses a store; a second pool with the same `template_dir` builds its own template and does not save it. `sudo emberpool setup --rebuild-templates` deletes the saved templates.

### File transfer

Off unless the pool has a `FilePolicy`, and each direction is off unless the policy turns it on. The host decides every byte that moves; the guest never sends a file.

- **In.** `run(files={...})` checks the paths, count and total size against the policy before a VM is taken, then sends the files in the exec request. The guest agent writes them under `/tmp/ep-run/in/` as read-only regular files before the code starts; if it cannot, the code does not run.
- **Out.** `run(outputs=[...])` names the exact paths under `/tmp/ep-run/out/`. After the VM is killed, and before its scratch drive is removed, the host reads only those paths from the drive with userspace tools, never mounting it. Only regular files with a single link are read; each file, and all outputs together, are capped at `max_out_bytes`. Outputs are read after a timeout or an agent failure too.

Paths are relative, at most 8 components deep, each component 1 to 64 characters of `A-Z a-z 0-9 . _ -` and not made of dots only. An input path cannot also be the folder of another input, and an output path is listed once. A bad request raises `ValueError` and no VM is used.

Each requested output ends up in exactly one of `Result.outputs` (its bytes) and `Result.outputs_refused` (a fixed reason: `"missing"`, `"not a regular file"` or `"too large"`), except when the host could not read the scratch drive at all: then it is in neither, and the failure is logged. Output content is written by guest code: treat it as untrusted. The manifests, `files_in` and `files_out`, are computed by the host from the bytes it sent and read.

The guest's disk is read after the VM is killed. Before it replies, the guest agent flushes the guest's disk (waiting a bounded time), so a normal run's outputs are there. When a run times out, outputs still in the guest's memory and not yet written to disk come back as `"missing"` (or truncated, if partly written).

#### `FilePolicy`

```
FilePolicy(inbound=False, outbound=False, max_in_bytes=8 MiB, max_out_bytes=8 MiB, max_files=64)
```

| Field | Meaning | Range |
|---|---|---|
| `inbound` | `run(files=...)` is allowed | bool |
| `outbound` | `run(outputs=[...])` is allowed | bool |
| `max_in_bytes` | Input bytes per run, all files together | 1 to 8 MiB |
| `max_out_bytes` | Output bytes per file, and per run in total | 1 to 64 MiB |
| `max_files` | Input files per run, and output paths per run | 1 to 256 |

Output bytes are held in host memory, in the `Result`; size `max_out_bytes` for that.

#### `FileRecord`

A named tuple `(path, size, sha256)`: the relative path, the size in bytes and the lowercase hex SHA-256 of the content, measured on the host.

The API is asyncio first; `SyncSandboxPool` (below) wraps it for blocking code. The pool is an async context manager. Leaving it destroys every VM and network namespace it created. The process must run as root.

## Blocking use

`SyncSandboxPool` is a blocking wrapper around `SandboxPool`, for scripts, notebooks and frameworks that call tools from worker threads. It takes exactly `SandboxPool`'s arguments and checks them when it is created, before anything starts. Isolation is the same: the async pool does all the work.

```python
from emberpool import SyncSandboxPool

with SyncSandboxPool(size=2) as pool:
    result = pool.run("print(1)", timeout=30)
    print(result.stdout, pool.stats().ready)
```

- `with SyncSandboxPool(...) as pool:` starts the pool and closes it on exit. `pool.start()` (returns the pool) and `pool.close()` do the same by hand. A pool starts once.
- `pool.run(code, timeout=30.0, files=None, outputs=None)` behaves like `await SandboxPool.run(...)` and returns the same `Result`; its arguments and errors are the same (`PoolExhausted`, `ValueError` for files without a `FilePolicy`, and so on).
- `pool.stats()` returns a `PoolStats`.
- `run` and `stats` raise `RuntimeError` if the pool is not open.

**How it works.** The pool owns one private event loop in one daemon thread, and the async pool lives on that loop. Each call is handed to that loop and the calling thread waits for it. Any number of threads may call `run` at once; each call checks out its own VM.

**Every wait is bounded.** Starting waits at most a fixed limit for the template build and the first restores. A run waits at most its `timeout` plus a fixed margin for teardown; past that the run is cancelled, its VM destroyed, and `TimeoutError` is raised. Closing is bounded too.

**Not inside an event loop.** Calling `start`, `run` or `stats` from a thread that is running an event loop raises `RuntimeError`: it would block that loop. In async code, use `SandboxPool` directly.

**Startup fails closed.** If starting fails, everything started is torn down (the loop thread included) and the error is raised, as for `SandboxPool`.

**Closing.** `close()` closes the async pool on its loop, destroying every VM, then stops and joins the loop thread. It is idempotent. Runs still in progress end with the pool's error or `RuntimeError`. A pool still open when the main thread finishes is closed as the interpreter shuts down, even if the program dropped every reference to it (runs still in progress in other threads then end with `RuntimeError`); the exit hook holds pools only weakly, and an open pool stays reachable through its loop thread until it is closed. Prefer `with` or an explicit `close()`: the exit hook does not run if the process is killed.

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
| `template_dir` | `EMBERPOOL_TEMPLATE_DIR` | `templates` next to the config file (`/var/lib/emberpool/templates`) | Folder for [saved templates](#templates); same filesystem as `jail_base` |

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

## Policy files

A policy file holds a deployment's network allowlist, pool shape, guest limits, file transfer and service limits in one TOML file, so changes to them are reviewed in a pull request like code. A full example is in [examples/policy.toml](examples/policy.toml).

```python
from emberpool import Policy, SandboxPool, Settings

policy = Policy.load("/etc/emberpool/policy.toml")
async with SandboxPool(**policy.pool_kwargs(), settings=policy.settings(Settings())) as pool:
    ...
```

- `Policy.load(path)` reads and parses a file. The file must be a regular file (a symlink is refused), owned by root or the current user, not writable by group or others, and at most 64 KiB: the same checks as the config file `emberpool setup` writes.
- `Policy.parse(text)` parses TOML text.
- `policy.pool_kwargs()` returns the `SandboxPool` keyword arguments: `network`, either `size` or the elastic arguments the file sets, `files` (a `FilePolicy`, or `None`) and `template_max_age`.
- `policy.settings(base=None)` returns `base` (or an empty `Settings`) with `vcpus` and `memory_mib` replaced where the file sets them. The file wins over `base`; every other field is left as it was.
- `policy.service_limits()` returns a dict of plain values for a service in front of the pool: `default_timeout` and `max_timeout` (seconds) and `max_code_bytes`.

Parsing is strict. An unknown table or key, a value of the wrong type (`true` is never a number, and `2.0` is not an integer), or a value out of range raises `ValueError` naming the key and its line, and nothing is created.

| Key | Meaning | Range | When absent |
|---|---|---|---|
| `schema` | Schema version | `1` | required |
| `network.allow` | Domain names code may reach; validated and lowercased as for `network="allow:..."`, duplicates dropped | list of names | deny |
| `pool.size` | Fixed pool size | 1 to 128 | one of `size` and `max_size` is required |
| `pool.max_size`, `min_size`, `low_water`, `refill_concurrency`, `idle_ttl` | Elastic pool, as for [`SandboxPool`](#sandboxpool); not combined with `size` | as for `SandboxPool` | `SandboxPool` defaults |
| `pool.template_max_age` | Seconds before the template is replaced | > 0, at most one year | never |
| `limits.vcpus` | Guest vCPUs | 1 to 32 | from `Settings` |
| `limits.memory_mib` | Guest memory in MiB | 128 to 65536 | from `Settings` |
| `files.inbound`, `files.outbound` | File transfer directions, as for [`FilePolicy`](#filepolicy) | bool | `false` |
| `files.max_in_bytes`, `max_out_bytes`, `max_files` | Transfer limits | as for `FilePolicy` | `FilePolicy` defaults |
| `service.default_timeout` | Run timeout when the caller gives none, in seconds | > 0, at most `max_timeout` | 30, or `max_timeout` if lower |
| `service.max_timeout` | Largest run timeout a caller may ask for, in seconds | > 0, at most 86400 | 300 |
| `service.max_code_bytes` | Largest code a caller may send | 1 to 1 MiB | 1 MiB |

Without a `[files]` table, file transfer is off. With one, a key it leaves out takes the `FilePolicy` default, so `[files]` with only `inbound = true` allows inputs up to 8 MiB. `idle_ttl` cannot be set to "never" in a policy file; pass `idle_ttl=None` to `SandboxPool` for that.

## `Result`

| Field | Meaning | Trust |
|---|---|---|
| `stdout`, `stderr` | Output of the run | Reported by the guest; code can forge it |
| `exit_code` | Exit status | Reported by the guest; code can forge it |
| `trace` | DNS queries and connection verdicts, in order | Recorded on the host; complete |
| `timed_out` | Whether the host killed the run at the deadline | Recorded on the host |
| `error` | `None` if the guest returned a result; otherwise `"timeout"` (the host killed the VM at the deadline) or `"agent"` (the exec channel failed: refused, short read, bad or oversized frame, agent died). Then `exit_code` is `-1`. Never guest text | Recorded on the host |
| `file_changes` | Paths in the guest that differ after the run, read from the scratch drive | Advisory; end state only |
| `files_in` | Input files sent, as `FileRecord`s | Recorded on the host |
| `files_out` | Outputs read, as `FileRecord`s, in the order asked | Recorded on the host |
| `outputs` | Output path to content (`bytes`) | Content written by guest code; untrusted |
| `outputs_refused` | Output path to a fixed reason: `"missing"`, `"not a regular file"` or `"too large"`. Never guest text | Recorded on the host |

Treat the host-recorded fields as evidence and the guest-reported fields as a convenience.

`file_changes` is not filtered. Every run uses the fixed working directory `/tmp/ep-run`, so the list always includes `/tmp`, `/tmp/ep-run`, `/tmp/ep-run/main.py` (the code) and `/tmp/ep-run/out`, plus `/tmp/ep-run/in` and the input files when there are any. It is advisory: guest code can hide changes from it, and it misses files created and then deleted.

The file transfer fields are empty unless the pool has a `FilePolicy` and the run asked for files or outputs.

## Trace

The trace is returned in `Result.trace`; v0.1 writes no trace file. `Result.trace.to_json()` gives a `schema_version` and an ordered list of events. There are two event types:

| Type | Fields |
|---|---|
| `dns` | time, queried name, answer (addresses) or `NXDOMAIN` |
| `conn` | time, destination IP, port, protocol, resolved name if known, `allowed` or `dropped` |

`trace.complete` is `True` when the host saw every event for the run, and `False` when it knows some may be missing; the JSON form carries it as `"complete"`. Before the trace is collected, the host waits for DNS queries the VM had in flight to be answered, so their events are included.

The schema is versioned; fields are only added within a major version. A trace written before `complete` existed reads as complete.

## Trace export

To store a run's trace and later prove it was not edited, truncated or reordered, export it as hash-chained JSON lines:

```python
from emberpool import export_jsonl, verify_jsonl

text = export_jsonl(result.trace, run_id="run-42", key=secret)   # str, one JSON object per line
...
check = verify_jsonl(text, run_id="run-42", key=secret)
if not check.ok:
    raise RuntimeError(f"trace export failed verification: {check.reason}")
```

- `export_jsonl(trace, *, run_id, key=None) -> str`
- `verify_jsonl(text, *, run_id, key=None) -> VerifyResult` with `ok`, `count` (events), `complete` (the trace's own flag) and `reason` (`"ok"` or a fixed failure reason such as `"broken chain"`, `"head mismatch"` or `"hmac mismatch"`).

`run_id` is chosen by the caller and bound into every hash, so an export cannot be passed off as another run's. It is 1 to 128 characters of letters, digits, `.`, `_` and `-`, starting with a letter or digit. A `key` is 16 to 1024 bytes. An invalid `run_id` or `key` raises `ValueError` or `TypeError`; the exported text itself never makes `verify_jsonl` raise.

Format `emberpool-trace-export/1`, separate from the trace's own schema. Every line is canonical JSON (sorted keys, no spaces, UTF-8, no NaN) and ends in a newline:

```
{"schema":"emberpool-trace-export/1"}
{"event":{...},"hash":"<hex>","prev":"<hex>","seq":0}
...
{"complete":true,"count":N,"head":"<hex>","hmac":"<hex>","type":"end"}
```

Each `event` is the event as it appears in `Trace.to_json()`. With digests as raw 32-byte values:

```
prev_0   = sha256("emberpool-trace-v1" || run_id)
hash_n   = sha256(prev_n || canonical({"seq": n, "run_id": run_id, "event": event_n}))
prev_n+1 = hash_n
head     = sha256(prev_N || canonical({"type": "end", "count": N, "complete": complete, "run_id": run_id}))
hmac     = HMAC-SHA256(key, head)        only with a key
```

`head` is the last link, so it covers every event, its position, the count and the `complete` flag. An incomplete trace exports `"complete":false` and verifies as incomplete; that flag cannot be changed without breaking the head.

What it proves:

- **Without a key** the chain catches damage and edits by anyone who does not recompute it. Anyone can recompute it, so against a deliberate editor keep `head` somewhere they cannot reach, or use a key.
- **With a key** an edit cannot be hidden without the key. If a key is given, the export must carry a matching `hmac`; if none is given, it must carry none.

`verify_jsonl` treats its input as hostile: total size and line count are bounded, each line must be byte-for-byte canonical, duplicate keys and NaN are rejected, and each event must be a valid trace event. Only the host-recorded trace is exported; guest output never is.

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

Frames are length-prefixed, not newline-delimited, because output routinely contains newlines. The request has an optional `files` field carrying the input files (relative path to base64 content), which the agent writes under `in/` before running the code. Nothing about files comes back on the channel: the host reads outputs from the scratch drive after the kill. The agent's listening socket survives snapshot restore, so a restored VM is ready without relaunching it.
