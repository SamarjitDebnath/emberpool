# 0001: Threat model

Status: accepted for 0.1.0a1 · Related: [scope](../00-scope.md) · [decisions](../30-decisions.md) · [engineering rules](../40-rules.md)

## The attacker

The attacker controls the code passed to `run()`. That code may have been written by an agent that was manipulated through prompt injection, or written on purpose to attack the host. Inside its VM it runs as root, so it controls the guest kernel's view of everything: processes, files, the network interface, the vsock channel and the guest agent itself.

The attacker does not control the host, the emberpool process, the Python code that calls `run()`, or the files `emberpool setup` installs.

## Assets

1. **The host:** its kernel, files, credentials and other processes.
2. **The network the host can reach,** including cloud metadata services and internal addresses.
3. **Other sandboxes** on the same host, running before, alongside or after this one.
4. **The audit trail:** the record of what the code tried to do over the network.
5. **Host resources:** CPU, memory, disk, processes, and the pool's ability to keep serving.

## What emberpool defends against

| Threat | Defence | Evidence |
|---|---|---|
| Escaping to the host kernel | Each run is a Firecracker microVM under KVM with its own guest kernel; untrusted code never shares the host kernel | Design; `tests/adversarial/test_vmm_confinement.py` |
| A compromised VMM | Firecracker runs under the jailer: chroot via pivot_root, a dedicated non-root uid and gid, no capabilities, seccomp, its own mount and network namespaces, and a cgroup | `tests/adversarial/test_vmm_confinement.py` |
| Network egress the caller did not allow | Default deny. The VM's DNS goes to emberpool's own resolver, which answers only allowlisted names; nftables on the host admits connections only to addresses the resolver returned for that VM | `test_ip_egress.py`, `tests/test_e2e_vm.py` |
| Connecting by IP address, or to metadata and host addresses | Not in the VM's allow set, so dropped and logged | `test_ip_egress.py` |
| Data exfiltration through DNS | Names outside the allowlist get `NXDOMAIN` and are never looked up upstream; subdomains of an allowed name are not allowed | `test_dns_tunnel.py`, `tests/test_fuzz.py` |
| Forging or hiding audit events | The trace is built only from what the host observes (the resolver and nftables logs, attributed by host-side interface). Nothing the guest prints, writes or sends over vsock can enter it | `test_forged_trace.py` |
| Leaks between runs | One VM per run, destroyed afterwards; a fresh jail, scratch drive and network namespace per VM; the shared root filesystem is read-only | `test_persistence.py` |
| Shared random state between clones | VMGenID makes the guest kernel reseed on restore; the pool refuses to start if the driver is not bound; each run starts a fresh `python3` | `test_rng.py` (100 restores, 100 distinct values each from `/dev/urandom`, `random`, `hash()` and `secrets`) |
| Host environment leaking in | No host environment, files or credentials are passed to the guest or placed in a jail | `test_host_env.py` |
| Resource exhaustion | Per-VM cgroup limits on the VMM (memory, CPU, processes); a 256-process limit for user code in the guest; a capped scratch drive; capped output; a host-enforced timeout that kills the VM process | `test_fork_bomb.py`, `test_memory_bomb.py`, `test_disk_fill.py`, `test_output_flood.py`, `test_timeout_overrun.py` |
| A hostile guest disk attacking the host | The scratch drive is never mounted on the host; it is read with userspace tools under size, entry and time limits | `tests/test_engine_vm.py`, `test_disk_fill.py` |
| Malformed data from the guest | Strict length-prefixed frames with size checks before allocation, strict JSON, fuzzed parsers | `tests/test_fuzz.py`, `tests/test_protocol.py` |
| Host left in a bad state after a crash | A ledger records each host resource by exact name; the next start removes what a killed pool left behind | `tests/test_ledger_vm.py` |

## What emberpool does not defend against

- **Forged output.** `stdout`, `stderr` and `exit_code` come from the guest agent, which the code can kill or replace. Treat them as a convenience; `error`, `timed_out` and `trace` are host-recorded.
- **Bugs in KVM, Firecracker or the host kernel.** The VM boundary is only as strong as they are. Keep the host patched and Firecracker current.
- **Side channels** such as timing or cache attacks between sandboxes, or between a sandbox and the host.
- **No KASLR in the guest kernel.** The supported guest kernel (the Firecracker CI 6.1 build) is built without KASLR (`CONFIG_RANDOMIZE_BASE` is not set). Every sandbox, in every pool and on every host, runs with the same, publicly known kernel layout, so an attacker never has to defeat kernel address randomisation inside the guest. This makes a guest-kernel exploit easier to write and to reuse. It does not weaken the boundary to the host, which is still KVM and the jailer, and it does not let one sandbox reach another. Several templates from separate boots would not help with this kernel (they vary only the guest agent's own userspace layout), so 0.2.0 uses one template per pool. A KASLR-enabled guest kernel is possible future work.
- **Misuse of allowed destinations.** Once a name is allowlisted, the code can send it anything over the allowed connections.
- **The guest's own process limit.** Code running as root in the guest can leave the guest's process cgroup. The host's VMM cgroup and timeout remain the real bounds.
- **A complete record of filesystem activity.** The file-change list is advisory: end state only, and the guest can delay or skip the disk flush it depends on.
- **Denial of service against the host by the caller.** A caller who opens many pools or sets very large limits is trusted; limits protect against the sandboxed code, not against the program using emberpool.
- **Untrusted hosts.** emberpool runs as root and trusts the host it runs on.

## Why these choices

**Firecracker rather than containers or gVisor.** Containers share the host kernel, so a kernel bug in a system call reachable from the container is a host compromise. gVisor narrows that surface by reimplementing the kernel in user space, but it is still a large shared component on the host. A microVM puts a separate guest kernel behind KVM, a small device model and the jailer. Firecracker also supports snapshot restore, which is what makes a warm pool of fresh VMs practical.

**The trace lives on the host.** Anything inside the guest can be controlled by the code being audited. DNS answers come from emberpool's resolver and connection verdicts from nftables on the host side of each VM's link, so the code cannot hide a lookup or a connection attempt, and cannot add events to the trace.

**Allowlisting names, not addresses.** An address allowlist breaks when a CDN rotates addresses and produces a trace of bare IPs. Resolving the allowed name on the host and admitting only the answers keeps rules correct and makes the trace read `pypi.org`.

**Reseeding randomness with VMGenID, not a seed sent over vsock.** Every clone resumes from the same memory image, so without a reseed they would share random state. VMGenID tells the guest kernel it has been restored and it reseeds itself. The pool refuses to start if the template VM lacks the driver. Sending a seed over vsock would depend on the guest agent, which the code controls, and would change the guest protocol.

**Saved templates are checked, never trusted.** Since 0.2.0 a pool can keep its template on disk between starts. A saved template is used only if its manifest matches this host and settings exactly (Firecracker, jailer, kernel and rootfs hashes, host CPU and kernel, guest shape) and every file's sha256 matches; the store is root-owned and never followed through a symlink. Anything else is deleted and rebuilt, so a stale or tampered snapshot is never restored. `template_max_age` bounds how long one snapshot serves.

**Fail closed.** If any isolation step fails (jailer, namespace, firewall table or set, VMGenID check, cgroup limits), the VM does not start or is killed. emberpool never falls back to a weaker mode.
