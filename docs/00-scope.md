# Scope

What emberpool does and does not do.

Related: [setup](10-setup.md) · [API](20-api.md) · [MCP server](25-mcp.md) · [HTTP server](26-http.md) · [decisions](30-decisions.md) · [threat model](decisions/0001-threat-model.md)

## Status

Alpha. The library is implemented for 0.3 and runs end to end under nested virtualization on aarch64 and x86_64: warm pool, jailed Firecracker restores, per-VM network namespaces, the host resolver and nftables policy, and the host-recorded trace. It is on PyPI but has not yet been run on bare metal. Any number marked `TARGET` is a goal, not a measurement.

## What it is

A Python library that gives an AI agent a disposable Linux microVM for each piece of code it runs, and a record of what that code tried to do over the network.

- **Isolation by a real VM.** Each sandbox is a Firecracker microVM under KVM with its own guest kernel. Untrusted code never shares the host kernel.
- **Fast checkout from a warm pool.** A template VM is booted once and snapshotted once the in-guest agent is ready. Sandboxes are restored from that snapshot and kept idle until needed. `TARGET`: restore under 50 ms on bare metal.
- **One sandbox per run.** A VM is destroyed after a single run, never reused, so nothing from one run reaches the next.
- **Network audit trail.** Every DNS query and every connection verdict is recorded on the host and returned with the result.
- **Default-deny egress.** Code has no network unless the caller allowlists domain names.
- **Host-controlled file transfer.** Off by default. With a file policy, the caller can send input files with a run and name output files for the host to read back after the VM is killed.
- **Async and blocking APIs.** `SandboxPool` for asyncio; `SyncSandboxPool`, a thin wrapper that runs it on a private event loop thread, for scripts and worker threads. Isolation is the same.
- **Optional servers.** An MCP server and an HTTP server put one pool behind a network interface, configured by a policy file. They are adapters over the library, not a separate sandbox (see [Adapters](#adapters)).

## How it works

```
  your agent ── await pool.run(code) ──▶ emberpool (host, Python)
                                            │ restore from snapshot
                                            ▼
                                     Firecracker microVM (guest)
                                       own kernel · 1 vCPU · 512 MiB · 1 GiB disk
                                       agent listening on vsock
```

1. **Build once.** At pool startup, boot a template VM from the kernel and root filesystem, wait until the in-guest agent reports ready, then snapshot memory and device state.
2. **Restore many.** Each sandbox gets a fresh jailer chroot, its own copy of the template's scratch drive on top of the shared read-only root filesystem, and a fresh network namespace, then loads the snapshot. Restored VMs wait idle in the pool.
3. **Run.** The caller checks out an idle VM, a replacement restore starts in the background, and code goes to the guest over vsock. Results come back the same way.
4. **Tear down.** The VM is killed, the host reads any requested output files from its scratch drive, its network namespace is deleted, and the trace returned to the caller.

## Trust model

Everything the sandbox cannot be trusted to report honestly is enforced and observed on the host. The in-guest agent is a convenience, not a control: code in the sandbox can kill it or lie to it, which only costs the caller their own result.

| Guarantee | Enforced by | Can guest code defeat it? |
|---|---|---|
| Code cannot reach the host kernel | Firecracker + KVM, separate guest kernel | No |
| VMM process is confined | Jailer: chroot, uid/gid drop, seccomp, cgroups | No |
| Egress limited to the allowlist | nftables on the host side of the VM's tap | No |
| Network trace is complete | nftables logging and DNS resolver, both on the host | No |
| Wall-clock timeout | Host kills the VM process | No |
| Filesystem change list | Host reads the VM's scratch drive after teardown, in userspace, never mounted | Partially; advisory only |
| File transfer | Host-initiated and host-recorded: the host checks and sends the inputs, reads only the outputs it named from the scratch drive after the kill (userspace, never mounted, size-capped) and computes every manifest | No for what moved and its manifests; output content is written by guest code and untrusted |
| stdout / stderr accuracy | Agent inside the guest | Yes; convenience only |

## Adapters

The MCP server (`emberpool mcp`, [docs](25-mcp.md)) and the HTTP server (`emberpool serve`, [docs](26-http.md)) are optional extras. They change who can ask for a run, not how a run is isolated.

- **No isolation of their own.** Every request goes through one service layer, which checks it against the server's limits and file policy before a VM is taken, then runs it with `SandboxPool.run`. The VM, jailer, namespace, egress policy and trace are the library's, unchanged.
- **The policy file decides.** Egress, pool shape, file transfer and request limits come only from the policy file the server was started with. A request has no network field and cannot widen any of them.
- **One process, one pool.** Each server runs a single worker. A pool's network resources are host-wide, so a second worker would be a second pool fighting over them; the HTTP server refuses `--workers` other than 1.
- **Token auth.** Over HTTP both servers refuse to start without a bearer token (from a root-owned private file, or an environment variable), check it in constant time on every request, and answer 401 to a missing or wrong token. The one exception is an anonymous `GET /health` on the HTTP server, which reveals only whether the pool is ready.
- **Loopback by default.** Both bind `127.0.0.1` unless told otherwise, and speak plain HTTP. Serving beyond the host needs a TLS-terminating reverse proxy in front. On loopback the MCP server also checks `Host` and `Origin` against DNS rebinding.
- **Results keep their labels.** Every response separates `host` (recorded by the host: evidence), `guest` (reported by sandboxed code: untrusted) and `advisory` (the scratch drive's end state). Error messages are fixed host-chosen text and never repeat the request.

Known limits:

- **MCP over stdio reads one message per line, without a size limit.** The peer is the client that launched the server, which can already run the command. The HTTP transports bound every request body.
- **An MCP stdio client may kill the server early.** Some clients send SIGKILL a few seconds after closing the server's stdin. Pool teardown can then be cut short and leave VMs, namespaces or jails behind; the next start with the same prefix recovers them from the ledger, and `sudo emberpool teardown` removes them.

## Networking

- Each VM runs in its own network namespace with identical inside addressing, so clones of one snapshot never clash. See [decisions](30-decisions.md).
- The VM's DNS goes to one resolver run by emberpool on the host, shared by all sandboxes. It logs every query and only resolves allowlisted names; everything else gets `NXDOMAIN`.
- nftables on the host allows connections only to IPs the resolver returned for that sandbox's allowlisted names, logs every verdict, and drops the rest. All policy lives in one host table with one allow set per sandbox; each namespace only forwards DNS and masquerades.
- The default policy is deny. Every allowed destination must be named by the caller. Allowlisting names rather than IPs keeps rules correct when CDNs rotate addresses, and makes the trace read `pypi.org` instead of a bare IP.
- Code and results travel over vsock, never over the network.

## Not in scope

- Multi-host scheduling, clustering or persistence between runs. One host, one pool per prefix; the pool can be fixed-size or grow and shrink between limits.
- Running without root. emberpool must run as root on the host.
- Long-lived or interactive sandboxes. A sandbox lives for one run.
- Non-Linux hosts. Firecracker needs Linux with KVM. On a Mac, run inside a Linux VM with nested virtualization, for development only.
- GPU access.
- A complete record of filesystem activity (see limitations).

## Known limitations

- **Shared snapshot state.** Every clone resumes from the same memory image. Only the guest agent is warm in it; each run's code starts in a fresh `python3` process, so per-process state such as Python's `random` seed is not shared between sandboxes. The guest kernel reseeds its random number generator on restore (VMGenID), so `os.urandom` and `secrets` differ too. The guest wall clock would also resume at snapshot time, so the agent sets it from the host's clock before every run.
- **VMGenID depends on the guest kernel build.** On aarch64 the reseed needs a kernel whose VMGenID driver supports device tree. The supported kernel is verified; a different kernel may silently lose the reseed. emberpool will refuse to start if the template VM does not have the driver bound.
- **No KASLR in the guest kernel.** The supported guest kernel is built without KASLR, so every sandbox on every host has the same kernel layout. This makes a guest-kernel exploit easier to write and reuse; the boundary to the host is still KVM and the jailer. See the [threat model](decisions/0001-threat-model.md).
- **Filesystem auditing is advisory.** The guest kernel owns the block device. The post-run file list shows end state only and misses files created and then deleted. The host never mounts the guest's disk; it reads it with userspace tools under size and entry limits.
- **Architecture.** Developed on aarch64. aarch64 and x86_64 both pass the full test suite under nested virtualization (x86_64 on a GitHub-hosted runner); neither has run on bare metal.
- **Performance numbers.** Development runs in a nested-virtualization VM, where timings are inflated 2 to 3x. Those timings are never published as benchmarks.

## Open questions

- A privileged helper so the library need not run as root.
