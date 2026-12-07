# Decisions

Design decisions, newest last. Related: [scope](00-scope.md) · [API](20-api.md)

## Firecracker microVMs, not containers
**Date:** 2026-11-27
**Decision:** Each sandbox is a Firecracker microVM under KVM with its own guest kernel, run under the jailer.
**Why:** Untrusted agent code must not share the host kernel. Firecracker is small, starts fast and supports snapshot restore.
**Rejected:** Containers and gVisor: they share or emulate the host kernel, a weaker boundary for hostile code.

## Snapshot once, restore per sandbox, never reuse
**Date:** 2026-11-27
**Decision:** Boot a template VM once with Python imported, snapshot it, restore one VM per run and destroy it afterwards.
**Why:** Restore skips kernel boot and interpreter start-up. One VM per run keeps runs from seeing each other's leftovers.
**Rejected:** Cold boot per run: too slow. Reusing VMs: leaks state between runs.

## Enforce and observe on the host
**Date:** 2026-11-27
**Decision:** Egress control, network trace and timeouts live on the host. The guest agent only carries code and output.
**Why:** Code in the sandbox can kill or lie to anything inside the guest, so guest-side controls prove nothing.
**Rejected:** Guest-side firewalling or logging.

## Name-based egress allowlist via our own resolver
**Date:** 2026-11-27
**Decision:** Default deny. The guest's DNS goes to an emberpool resolver that answers only allowlisted names; nftables allows only the IPs it returned and logs every verdict.
**Why:** The trace shows names, not bare IPs, and rules stay correct when CDNs rotate addresses.
**Rejected:** Static IP allowlists: break on CDN changes and give unreadable traces.

## vsock with length-prefixed frames
**Date:** 2026-11-27
**Decision:** Code and results travel over vsock port 1024 as 4-byte-length-prefixed JSON frames.
**Why:** Keeps the control channel off the guest network. Output routinely contains newlines. Listening sockets survive restore.
**Rejected:** Newline-delimited framing; a network-based channel.

## Swappable engine behind a protocol
**Date:** 2026-11-27
**Decision:** All Firecracker-specific code sits behind an `Engine` protocol (start, snapshot, restore, kill) in one private module.
**Why:** A faster implementation, such as Rust, could replace it later without touching the pool or the public API.
**Rejected:** Calling Firecracker directly from the pool.

## Guest kernel 6.1 with device-tree VMGenID
**Date:** 2026-11-27
**Decision:** Use the Firecracker CI 6.1 kernel (`CONFIG_VMGENID=y`), and refuse to start if the template VM does not have the `vmgenid` driver bound.
**Why:** Clones share one memory image, and VMGenID makes the guest kernel reseed its random number generator on restore. On aarch64 it needs device-tree support, which this build carries. Verified in the dev VM: two restores gave different `/dev/urandom` output; with the driver unbound they matched.
**Rejected:** Stock upstream 6.1: may lack device-tree VMGenID and silently repeat random output.

## Per-VM network namespace for restored clones
**Date:** 2026-11-27
**Decision:** Each restored VM gets its own network namespace holding a tap named `tap0` with a fixed MAC, identical addressing inside, and a unique veth uplink with masquerade.
**Why:** Clones share the snapshot's guest IP and MAC, so they only stay unambiguous on separate network stacks. The guest caches the template tap's MAC in ARP, so a tap with a new MAC breaks connectivity until a flush. Verified in the dev VM on Firecracker v1.18.0.
**Rejected:** `network_overrides` with a unique tap and subnet per VM, re-addressing the guest over vsock: connectivity would depend on guest code.

## v0.1 runs as root
**Date:** 2026-11-27
**Decision:** emberpool v0.1 must run as root on the host.
**Why:** The jailer needs root for chroot, uid/gid drop and cgroups, and per-VM namespaces, taps and nftables rules need `CAP_NET_ADMIN`. Each Firecracker process still drops privileges under the jailer.
**Rejected:** A privileged helper with an unprivileged library: safer, but too much to build for v0.1. Revisit later.

## Shared read-only rootfs plus a per-VM scratch drive
**Date:** 2026-11-27
**Decision:** All clones share one read-only root filesystem. Each VM gets a small sparse scratch drive as the guest's overlayfs upper layer, at the same path inside its jailer chroot.
**Why:** No per-VM rootfs copy, and the host can list the scratch drive's files after teardown for the advisory file-change list. The host reads it with userspace tools only and never mounts it: a guest-written filesystem is hostile input to the host kernel.
**Rejected:** Full rootfs copy per VM: 512 MB each. tmpfs upper layer: the host cannot see file changes.

## One host resolver, policy in the root namespace
**Date:** 2026-11-27
**Decision:** One shared DNS resolver runs on the host. Each VM namespace only forwards DNS to it and masquerades traffic. Allow/drop rules and logging live in one root-namespace nftables table, keyed on each VM's veth, with one allow set per VM that the resolver fills.
**Why:** One log stream for the trace and one table to manage. The veth subnet tells the resolver which VM asked.
**Rejected:** A resolver and nftables table per namespace: N processes and N log streams.

## Versioned trace schema
**Date:** 2026-11-27
**Decision:** `trace.json` carries `schema_version` and an ordered list of `dns` events (name, answer or `NXDOMAIN`, time) and `conn` events (destination IP, port, protocol, resolved name if known, allowed or dropped, time).
**Why:** The trace is part of the public contract, so it needs a fixed, versioned shape before `TraceWriter` is written.
**Rejected:** Raw nftables log lines: unstable and hard to consume.

## Default network policy is deny
**Date:** 2026-11-27
**Decision:** A pool's default network policy is `"deny"`. PyPI and anything else must be allowlisted explicitly.
**Why:** Safe by default, and every allowed destination shows up in the caller's code.
**Rejected:** Allowing PyPI by default: convenient, but opens a path to an arbitrary-upload host without the caller asking.

## Fixed pool size in v0.1
**Superseded** in 0.2.0 by "Elastic pool" below; `size=N` keeps this behaviour.
**Date:** 2026-11-27
**Decision:** A pool keeps a fixed number of idle VMs, set by `size`.
**Why:** Predictable memory use and simpler code. Growing to a ceiling can be added later without changing the API.
**Rejected:** Autoscaling under load in v0.1.

## asyncio-only API
**Date:** 2026-11-27
**Decision:** The public API and the `Engine` protocol are async (asyncio). No blocking API in v0.1.
**Why:** Agents call tools concurrently, and the pool restores replacements in the background. A blocking wrapper can be added later.
**Rejected:** A sync API first, or both from the start.

## File transfer deferred to v0.2
**Superseded** in 0.2.0 by "File transfer, host-initiated and off by default" below.
**Date:** 2026-11-27
**Decision:** v0.1 runs code only. The request frame reserves an optional `files` field so v0.2 can add file transfer without a protocol change.
**Why:** Protects the v0.1 schedule while keeping the guest protocol stable.
**Rejected:** File transfer in v0.1.

## Fresh python3 per run
**Date:** 2026-11-27
**Decision:** The snapshot holds only the warm guest agent. Each run's code starts in a new `python3` process; there is no pre-imported interpreter or fork server.
**Why:** Per-process state, such as Python's `random` seed, is never shared between clones of one snapshot, and nothing one run's interpreter does can reach the next.
**Rejected:** A fork server or a pre-imported interpreter in the snapshot: faster start, but every clone would share the same interpreter state.

## Per-clone copy of the template's scratch drive
**Date:** 2026-11-27
**Decision:** Each restored VM gets a sparse byte copy of the template's scratch drive, taken after the template was paused.
**Why:** The guest kernel's view of the scratch filesystem is part of the snapshot. A freshly formatted drive would not match it. Verified in the dev VM.
**Rejected:** A new empty scratch drive per clone; sharing one scratch drive.

## Refuse to start on a blocking host firewall
**Date:** 2026-11-27
**Decision:** The network policy reads the host ruleset at start and refuses to start if another table would drop forwarded traffic from emberpool's uplinks. It names the chain and the rules an operator can add.
**Why:** emberpool's table cannot override a drop elsewhere, and failing later would look like a sandbox network fault. emberpool never edits rules it does not own.
**Rejected:** Adding exemption rules to other tables automatically; starting anyway.

## Host-wide IP forwarding
**Date:** 2026-11-27
**Decision:** emberpool turns on `net.ipv4.ip_forward` for the host.
**Why:** Sandbox traffic is forwarded from each VM's uplink. emberpool's table still drops every new connection that is not allowlisted.
**Rejected:** Per-interface forwarding settings: more moving parts for no extra control.

## Settings object with environment fallback
**Date:** 2026-11-27
**Decision:** Backend paths, jail identity and the name prefix come from a frozen `Settings` object passed to `SandboxPool`. Unset fields fall back to `EMBERPOOL_*` environment variables, then defaults. Missing or invalid values raise before anything is created.
**Why:** Paths differ per host. Explicit settings suit library callers; environment variables suit deployments and tests.
**Rejected:** Hard-coded paths; environment variables only; a configuration file.

## No trace file in v0.1
**Date:** 2026-11-27
**Decision:** The trace is returned in `Result.trace` only. v0.1 writes no `trace.json`.
**Why:** The caller decides where evidence is kept. A file would need a location and a retention policy that v0.1 does not have.
**Rejected:** Writing `trace.json` per run into the pool's work folder.

## Host-recorded error in Result
**Date:** 2026-11-29
**Decision:** `Result` gains a last field, `error: str | None = None`. `None` means the guest returned a result; otherwise it is a fixed host-written reason: `"timeout"` when the host killed the VM at the deadline, `"agent"` when the exec channel failed. `exit_code` stays `-1` in both cases.
**Why:** A timeout or a dead agent showed only as `exit_code -1`, which guest code can also produce. The reason comes from what the host observed, so guest code cannot forge it. A defaulted last field keeps existing code working.
**Rejected:** Reusing `exit_code` or `stderr` for the reason: both are guest-controlled. Raising an exception: it would drop the host trace, which is most useful exactly when a run fails.

## Default limits per sandbox
**Date:** 2026-11-29
**Decision:** By default a sandbox has 1 vCPU, 512 MiB of memory, a 1 GiB sparse scratch drive, at most 256 processes for the run's code inside the guest, and a 30 s `timeout` for `run()`. The guest agent applies the process limit before exec with a guest pids cgroup (`pids.max` 256) and `RLIMIT_NPROC` 256; if it cannot, it does not run the code.
**Why:** Sensible bounds for agent-generated code without the caller choosing each one. Guest code runs as root, and the kernel never applies `RLIMIT_NPROC` to uid 0, so a pids cgroup is what actually stops a fork bomb inside the guest. The process limit is a guest-side convenience; the host-enforced timeout remains the real bound.
**Rejected:** `RLIMIT_NPROC` alone: a no-op for root. Running the code as an unprivileged guest user: changes what code can do in the guest, out of scope for v0.1. Relying on the VMM's host `pids.max`: it limits Firecracker's threads, not guest processes.

## Mark incomplete traces instead of failing the run
**Date:** 2026-11-29
**Decision:** `Trace` gains `complete: bool` (added within schema version 1). When the host knows events may be missing, `run` returns the trace with `complete=False` instead of raising. Before collecting a trace, the pool calls `NetPolicy.drain`, which stops the resolver answering that VM and waits, bounded, for queries already in flight. `Template` gains an optional `scratch_path` so the engine no longer derives it from `state_path`.
**Why:** Raising threw away the guest's result and the events that were recorded. A marked trace keeps both and still never passes a partial record off as complete. Draining closes the window where a late DNS answer was emitted after the trace was taken.
**Rejected:** Raising on any incomplete trace (the previous behaviour); silently returning a partial trace.

## Elastic pool
**Date:** 2026-12-04
**Decision:** Besides `size=N` (unchanged), a pool can be elastic: `max_size` caps ready, running and restoring VMs; `min_size` VMs stay ready when idle; restoring starts when ready VMs fall to `low_water`, at most `refill_concurrency` at a time; after `idle_ttl` seconds without a checkout, ready VMs above `min_size` are destroyed. A wait that runs out raises `PoolExhausted`, a subclass of `TimeoutError` carrying host-side counts. `pool.stats()` reports the counts. Waiting callers are served first in, first out.
**Why:** Bursts no longer wait on one replacement restore per run, and an idle pool gives its memory back. Subclassing `TimeoutError` keeps existing handlers working.
**Rejected:** Keeping the fixed size until v0.2 (the user chose to ship it now); a hard cap in fixed mode, which would change existing behaviour.

## Guest clock set from the host on every run
**Date:** 2026-12-04
**Decision:** Protocol version 2. Each request carries `host_time_ns`, the host's wall clock when it is sent; the agent sets the guest's `CLOCK_REALTIME` from it before starting the code. If setting the clock fails, the code still runs. Version 1 frames are rejected.
**Why:** A restored clone resumed with the wall clock from snapshot time: measured in the dev VM, a clone restored 60 s after the snapshot was 60 s behind, so a long-running pool would give code a stale clock and break TLS checks. The guest clock is a convenience for the code, not a control: trace times are recorded on the host.
**Rejected:** NTP in the guest (network and time to converge); failing the run when the clock cannot be set (the clock is not an isolation step).

## No signal handlers in the library
**Date:** 2026-12-04
**Decision:** emberpool installs no signal handlers. Leaving the pool's `async with`, including through cancellation, tears everything down; after a crash or SIGKILL, the next start with the same prefix recovers from the ledger. The setup docs show how an application turns SIGTERM into a clean shutdown.
**Why:** Signal handling belongs to the application; a library that installs handlers fights the application's own.
**Rejected:** Handlers for SIGTERM and SIGINT inside `SandboxPool`.

## No secret scan of the template
**Date:** 2026-12-04
**Decision:** The template is not scanned for secret patterns.
**Why:** The template is built from the public guest image with no caller input, and nothing from the host is passed into the guest (rule 11, tested by the adversarial host-environment test). A pattern scan would add false confidence, not protection.
**Rejected:** Scanning the rootfs and the snapshot memory for key patterns at build time.

## One template per pool, rotated by age; no KASLR in the guest kernel
**Date:** 2026-12-04
**Decision:** A pool serves from one template. `template_max_age` rebuilds it in the background after the given age: the replacement is built, passes the VMGenID probe, and is swapped in; the old one is removed when its last VM is gone. A failed rebuild keeps the old template serving.
**Why:** Several templates from separate boots were built to vary the guest kernel's layout, but the supported guest kernel is built without KASLR (`CONFIG_RANDOMIZE_BASE` is not set): every VM on every host shares one kernel layout, so separate boots only varied the warm agent's own userspace layout. Rotation still bounds how long one snapshot, saved or not, serves.
**Rejected:** Several templates per pool (no benefit with this kernel; revisit with a KASLR-enabled kernel); switching to a custom kernel in 0.2.0.

## Saved templates
**Date:** 2026-12-04
**Decision:** A pool keeps its template on disk in `template_dir` and starts from it next time. Each saved template has a strict manifest: emberpool, protocol, Firecracker, jailer, kernel and rootfs hashes, host CPU and kernel, guest shape, and every file's sha256. It is used only if every field matches this host and settings and every hash matches; otherwise it is deleted and rebuilt, with one log line naming what changed. The store is root-owned, never followed through a symlink, written atomically, and used by one pool at a time. `emberpool setup --rebuild-templates` clears it.
**Why:** Faster pool starts, without ever restoring a snapshot that no longer matches the host.
**Rejected:** Trusting a saved template by age or name alone; restoring across Firecracker versions.

## File transfer, host-initiated and off by default
**Date:** 2026-12-04
**Decision:** A pool accepts files only with `files=FilePolicy(...)`, which switches each direction on separately and sets size and count limits; without it, any `files` or `outputs` argument fails before a VM is used. Inputs are sent by the host in the request frame, checked on both sides, and written read-only under the run's `in/`. Outputs are pulled by the host, only the paths the caller names under `out/`, read from the scratch drive with debugfs after the VM is killed: regular files with one link, within the limits, never mounted. The guest never sends files. The host records size and sha256 of every file both ways in `Result`; nothing about files enters the network trace.
**Why:** The user's requirement: transfers are secured and need the host's permission. Pulling outputs from the disk after the kill means guest code cannot push data or choose what leaves.
**Rejected:** File transfer on by default; outputs sent by the guest agent; mounting the scratch drive to read outputs.

## Servers are optional extras over one execution layer
**Date:** 2026-12-07
**Decision:** The MCP server (`emberpool[mcp]`) and the HTTP server (`emberpool[server]`) are optional extras; `import emberpool` never imports their dependencies. Both call one framework-neutral layer, `emberpool.service`, which parses and limits requests and returns results split into host-recorded, guest-reported and advisory sections. The layer is internal in 0.3.
**Why:** Every check happens once, below the interfaces, so MCP and HTTP cannot drift apart; the core stays dependency-minimal.
**Rejected:** Servers in the core package; each server validating requests on its own.

## Server security defaults
**Date:** 2026-12-07
**Decision:** Both servers bind 127.0.0.1 by default and refuse to start a network transport without a bearer token (from an environment variable or a root-owned mode 0600 file), compared in constant time. They run one process with one pool. The network policy comes from the server's policy file, never from a request. TLS is left to a reverse proxy.
**Why:** Running code on request is remote code execution by design; an open default would be an incident.
**Rejected:** Unauthenticated localhost servers; several workers; a per-request network policy.

## Blocking API on a private event loop
**Date:** 2026-12-07
**Decision:** `SyncSandboxPool` runs the async pool on one private event loop in a daemon thread. Calls are thread-safe and bounded; it refuses to run from inside a running event loop. Pools still open at interpreter exit are closed by a `threading` exit hook, which runs before executors shut down.
**Why:** Scripts and thread-based frameworks need a blocking call; a private loop keeps the async pool unchanged.
**Rejected:** A second, synchronous implementation; `asyncio.run` per call (a pool per call).

## Trace export with a hash chain
**Date:** 2026-12-07
**Decision:** `export_jsonl` writes a separate, versioned format (`emberpool-trace-export/1`): one line per event, each chained to the previous with sha256 over canonical JSON, and an end line whose hash also covers the event count and completeness. An optional key adds an HMAC over the final hash. `verify_jsonl` never raises on hostile input. The `Trace` schema itself is unchanged.
**Why:** Callers keeping traces as evidence need to detect edits. Without a key the chain only catches accidental damage; with a key, or with the final hash stored elsewhere, it catches deliberate edits.
**Rejected:** Changing the `Trace` schema; signing inside the library with a built-in key.

## Policy files
**Date:** 2026-12-07
**Decision:** A strict TOML file (schema 1, read with `tomllib`) holds the network allowlist, pool shape, guest limits, file transfer and service limits. Unknown keys and out-of-range values are rejected with the key and line named; domain names go through the same parser as `network=`; the file must be a regular file owned by root or the current user and not writable by others.
**Why:** A deployment's policy should be reviewable in a pull request, and both servers need one configuration source.
**Rejected:** Policy in environment variables; YAML (a dependency); a lenient parser.

