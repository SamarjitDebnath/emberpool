# Setup

How to build and run emberpool.

Related: [scope](00-scope.md) · [API](20-api.md) · [decisions](30-decisions.md)

## Requirements

| Component | Version | Notes |
|---|---|---|
| Host OS | Linux with KVM | `/dev/kvm` must exist and be accessible |
| Architecture | aarch64 or x86_64 | Both verified under nested virtualization; not yet on bare metal |
| Firecracker | v1.18.0 | Single static binary, used with its jailer |
| Guest kernel | 6.1 LTS, `CONFIG_VMGENID=y` | On aarch64 it must support VMGenID through device tree; see below |
| Guest root filesystem | Alpine 3.20 + Python 3, ext4 | Built by `emberpool setup`; no Docker needed |
| Python (host) | 3.12+ | Managed with `uv` |
| Host tools | `iproute2`, `nftables`, `curl`, `e2fsprogs` | |
| Privileges | root | v0.1 runs as root: the jailer and per-VM network setup need it |

### Developing on a Mac

Firecracker is Linux-only. On Apple Silicon (M3 or newer, macOS 15 or newer), run an Ubuntu VM with nested virtualization turned on and do everything inside it. `/dev/kvm` appears in that VM, but timings measured there are inflated by nesting and must not be reported as benchmark results.

### Running on Windows (WSL2, untested)

emberpool does not run on Windows itself: Firecracker, the jailer and the per-VM networking are Linux-only. On Windows 11 it can run inside WSL2, which is a Linux kernel in a Hyper-V VM. That is nested virtualization, like the Mac setup above, so treat it as a development host and never report its timings as benchmarks. **This path has not been tested yet.** `sudo emberpool check` reports anything missing.

1. Use Windows 11 on an x64 (Intel or AMD) machine with virtualization turned on in the firmware. Windows 10 ignores the nested-virtualization setting.
2. Install WSL and Ubuntu from PowerShell: `wsl --install -d Ubuntu-24.04`.
3. Turn on nested virtualization, and the cgroup v2 hierarchy the jailer needs, in `%UserProfile%\.wslconfig`:

   ```
   [wsl2]
   nestedVirtualization=true
   kernelCommandLine=cgroup_no_v1=all
   ```

4. Turn on systemd inside Ubuntu, in `/etc/wsl.conf`:

   ```
   [boot]
   systemd=true
   ```

5. Restart WSL from PowerShell with `wsl --shutdown`, open Ubuntu again, and check that `/dev/kvm` exists and that `/sys/fs/cgroup` is cgroup2: `ls -l /dev/kvm` and `stat -fc %T /sys/fs/cgroup` (it should print `cgroup2fs`).
6. Inside Ubuntu, install the host tools (`sudo apt install nftables iproute2 e2fsprogs python3-venv`), then follow [Setting up with the emberpool command](#setting-up-with-the-emberpool-command).

Under WSL, `sudo emberpool check` also reports these causes, each with its fix:

- WSL1 instead of WSL2: WSL1 has no Linux kernel; convert with `wsl --set-version <distro> 2`.
- No `/dev/kvm`: nested virtualization is off (`nestedVirtualization=true`, step 3).
- `/sys/fs/cgroup` not a unified cgroup v2 hierarchy, or missing the `cpu`, `memory` or `pids` controller: `kernelCommandLine=cgroup_no_v1=all` (step 3) and systemd (step 4).
- Kernel options emberpool uses, read from `/proc/config.gz`: network namespaces, veth, tun, nftables (inet and ip tables, connection tracking, NAT, masquerade, log), nflog (`CONFIG_NETFILTER_NETLINK_LOG`) and seccomp filters. If one is missing, the fix is a WSL kernel built with it and set with `kernel=` under `[wsl2]` in `.wslconfig`. Without `/proc/config.gz` this is a warning only: the options cannot be read, and the pool refuses to start if one is missing.
- The setup folder, jail base or VM files on a Windows drive (`/mnt/c` and the like, a 9p, drvfs or virtiofs mount): keep them in the Linux filesystem, for example `sudo emberpool setup --dir /var/lib/emberpool`.

If Docker Engine runs inside the same Ubuntu distribution, its firewall needs the same exception as on any Docker host; see [Hosts with another firewall](#hosts-with-another-firewall-for-example-docker). Docker Desktop runs in its own WSL distribution and does not touch Ubuntu's firewall.

To run the full test suite there from GitHub Actions, see [WSL2 test runner](ci-wsl-runner.md).

## Setting up with the emberpool command

Installing the package gives an `emberpool` command that prepares a host in one step:

```
sudo emberpool setup      # into /var/lib/emberpool (--dir to change, --force to rebuild)
sudo emberpool check      # one line per problem; exit code 0 only when ready
sudo emberpool teardown   # remove what setup created, after crash recovery for the prefix
```

`setup` downloads Firecracker v1.18.0, the 6.1 guest kernel this project verified, and the Alpine minirootfs, and checks each against a SHA256 pinned in the package; a mismatch fails and nothing unverified is used. It builds the guest image without Docker and without mounting anything (the root filesystem is assembled in a folder and written with `mkfs.ext4 -d`), with the guest agent and init taken from the installed package. Running it again keeps files that are already correct.

The guest kernel is pinned to a build in Firecracker's CI storage. If that URL ever disappears, `sudo emberpool setup --kernel <https-mirror-or-absolute-file>` takes the same kernel from a mirror or a local copy; it must still match the pinned SHA256, so nothing unverified can be used.

It writes `/var/lib/emberpool/config.json`, which `Settings` reads after the `EMBERPOOL_*` environment variables and before the defaults. Point `EMBERPOOL_CONFIG` at another file to use it instead. The file must be strict JSON, owned by root or the current user and writable only by its owner, or it is refused.

The numbered sections below are the manual path, for development or for hosts where you build the parts yourself.

## 1. Host access

```
ls -l /dev/kvm                    # crw-rw---- ... kvm
sudo usermod -aG kvm $USER        # then log out and back in
```

Building the root filesystem also uses Docker, so add yourself to the `docker` group as well.

## 2. Firecracker

Download the release for your architecture and keep the binaries outside the repository, for example in `~/fc`:

```
mkdir -p ~/fc && cd ~/fc
ARCH="$(uname -m)"
VER=v1.18.0
curl -L -o fc.tgz https://github.com/firecracker-microvm/firecracker/releases/download/${VER}/firecracker-${VER}-${ARCH}.tgz
tar -xzf fc.tgz
cp release-${VER}-${ARCH}/firecracker-${VER}-${ARCH} firecracker
cp release-${VER}-${ARCH}/jailer-${VER}-${ARCH} jailer
./firecracker --version
```

## 3. Guest kernel

Use a 6.1 kernel from Firecracker's CI artifacts. On aarch64 the file is a PE-format `Image`, not `vmlinux`, even though upstream names it `vmlinux-6.1.*`. Save it as `Image`.

```
file ~/fc/Image     # Linux kernel ARM64 boot executable Image
```

**VMGenID is required.** Every sandbox resumes from the same snapshot, and VMGenID is what makes the guest kernel reseed its random number generator on restore. On x86_64, Firecracker exposes VMGenID through ACPI, which the driver has long supported. On aarch64, Firecracker exposes it through device tree. Upstream Linux only added device-tree support to the VMGenID driver in later kernels; the Firecracker CI 6.1 build (verified on `6.1.188`) carries it. Check any kernel before using it:

1. The kernel was built with `CONFIG_VMGENID=y`.
2. Inside a booted guest, `ls /sys/bus/platform/drivers/vmgenid` lists a device such as `801ffff0.vmgenid`.

If the driver is not bound, clones of one snapshot produce identical `/dev/urandom` output. Do not use that kernel.

## 4. Root filesystem

Build a 512 MB ext4 image from Alpine with Python:

```
cd ~/fc
rm -f rootfs.ext4
dd if=/dev/zero of=rootfs.ext4 bs=1M count=512
mkfs.ext4 rootfs.ext4
sudo mkdir -p /tmp/rootfs && sudo mount rootfs.ext4 /tmp/rootfs
docker export $(docker create arm64v8/alpine:3.20) | sudo tar -xC /tmp/rootfs
echo "nameserver 1.1.1.1" | sudo tee /tmp/rootfs/etc/resolv.conf
sudo chroot /tmp/rootfs /sbin/apk add --no-cache python3 openrc
echo 'ttyS0::respawn:/sbin/getty -L 115200 ttyS0 vt100' | sudo tee -a /tmp/rootfs/etc/inittab
sudo chroot /tmp/rootfs /bin/sh -c 'passwd -d root'
cd ~ && sudo umount /tmp/rootfs
```

The `resolv.conf` line lets `apk` reach the mirror during the build. `openrc` and the `inittab` line give a login on the serial console, which is useful for manual debugging. This plain image is only for the smoke test below; sandboxes need the guest image from step 6.

## 5. Smoke test

```
cd ~/fc
cat > vm.json <<'EOF'
{
  "boot-source": {"kernel_image_path": "Image", "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"},
  "drives": [{"drive_id": "rootfs", "path_on_host": "rootfs.ext4", "is_root_device": true, "is_read_only": false}],
  "machine-config": {"vcpu_count": 1, "mem_size_mib": 512}
}
EOF
./firecracker --no-api --config-file vm.json
```

You should reach a `login:` prompt. Log in as `root`, run `python3 --version`, then `reboot` to exit.

## 6. Guest image

Sandboxes boot an image that carries the emberpool guest agent. Build it with the script in the repository (it needs root, Docker and `mkfs.ext4`; nothing is mounted on the host):

```
sudo scripts/build-rootfs.sh ~/fc/emberpool-rootfs.ext4
```

The image mounts an overlay with its upper layer on the per-VM scratch drive, brings up `eth0` as `172.16.0.2`, points DNS at `172.16.0.1` and keeps the agent listening on vsock port 1024. The script's header describes the boot sequence in full.

## 7. Python environment

From the repository root:

```
uv sync
uv run python -c "import emberpool"
```

Always run Python through `uv run`.

Tell emberpool where the files are, either with a `Settings` object or with environment variables (see [API](20-api.md)):

```
export EMBERPOOL_FIRECRACKER=$HOME/fc/firecracker
export EMBERPOOL_JAILER=$HOME/fc/jailer
export EMBERPOOL_KERNEL=$HOME/fc/Image
export EMBERPOOL_ROOTFS=$HOME/fc/emberpool-rootfs.ext4
```

The process that runs the pool must be root.

## Networking requirements

Each sandbox gets its own network namespace containing:

- a tap device named `tap0` with the fixed MAC `02:ee:00:00:00:01` and address `172.16.0.1/30` (the guest is `172.16.0.2`)
- a veth pair to the host with a unique `/30` per sandbox (for example `10.200.N.0/30`)
- IP forwarding on, and an nftables masquerade rule for traffic leaving through the veth
- an nftables rule forwarding the guest's DNS to emberpool's shared resolver on the host

The tap MAC must be the same for the template and every clone: the guest's ARP cache is part of the snapshot, and a tap with a different MAC gets no traffic until that cache is flushed.

Allow/drop rules and logging are not in the namespace. They live in one emberpool nftables table in the host's root namespace, matched on each sandbox's veth, with one allow set per sandbox. See [decisions](30-decisions.md).

emberpool turns on `net.ipv4.ip_forward` for the whole host.

### Hosts with another firewall (for example Docker)

emberpool refuses to start if another firewall table would drop forwarded sandbox traffic after emberpool's own table accepts it. Docker sets the `FORWARD` policy to drop, so on a Docker host add two accept rules for emberpool's uplinks first, where `<prefix>` is the `Settings.prefix` (`ep` by default):

```
sudo iptables -I DOCKER-USER -i <prefix>-h+ -j ACCEPT
sudo iptables -I DOCKER-USER -o <prefix>-h+ -j ACCEPT
```

emberpool's own table still drops every connection that is not on a sandbox's allowlist. These rules are not persistent across reboots unless you save them. emberpool never adds or changes rules it does not own.

## Disk layout per sandbox

All sandboxes share one read-only `rootfs.ext4`. Each sandbox also gets a sparse copy of the template's scratch drive, taken after the template was paused, which the guest uses as its overlayfs upper layer, so writes never touch the shared image. A freshly formatted drive would not work: the guest kernel's view of that filesystem is part of the snapshot. Both drives must appear at the same paths inside every sandbox's jailer chroot, because the snapshot records them. After teardown the host reads the scratch drive with userspace tools (never by mounting it) to produce the advisory file-change list.

## Saved templates

A pool can keep its templates on disk, so the next start restores from a saved snapshot instead of booting and snapshotting a template VM again. They live in `template_dir`: `EMBERPOOL_TEMPLATE_DIR`, or `templates` in the setup folder (`/var/lib/emberpool/templates` by default).

- The folder is owned by root with mode 0700, and must be on a local filesystem (ext4, xfs, btrfs, f2fs, zfs, bcachefs or tmpfs) and on the same filesystem as the jail base, because each sandbox's jail gets the snapshot files as hard links. On a network, FUSE or host-shared mount (9p, virtiofs, nfs and the like) the store is refused.
- Each template has one folder, `slot-<n>`, holding the snapshot files and a `manifest.json`. The snapshot files are owned by root, readable by the jail group and writable by nobody, so no jail can change a saved template. The manifest records the emberpool and guest protocol versions, the SHA256 of Firecracker, the jailer, the guest kernel and the root filesystem, the host CPU model and flags, the host kernel release, the guest vCPUs and memory, and the SHA256 of every snapshot file.
- At start, a saved template is used only if every recorded value matches this host and these settings and every file matches its hash. Anything else (an upgrade, a new guest image, another CPU, a changed file, a wrong owner or mode, a symlink, an unknown entry) discards it and builds a fresh one, with one log line naming what changed, for example `saved template 0 was built with Firecracker 6f9e08df0a00; this host has b33f46cd6d88; rebuilding`. A template that failed a check is never used.
- Saving is atomic: a slot holds either the old template or the new one. One pool at a time uses a store; a second pool on the same store builds its own templates and does not save them.

To throw saved templates away, for example after changing something the manifest cannot see, run `sudo emberpool setup --rebuild-templates`. `sudo emberpool teardown` removes the store with the rest of the setup folder. Both refuse, or report it, while a pool is using the store.

## Cleanup

Firecracker API sockets are created as `/tmp/fc-*.sock`. Remove any left behind after a run that creates VMs, along with any leftover network namespaces and veth devices.

## Production checklist

emberpool is alpha. It has run end to end only under nested virtualization (an aarch64 development VM and an x86_64 GitHub-hosted runner), never on bare metal. Work through this list on the production machine before sending it real traffic, and treat any item you cannot tick as a blocker.

### 1. Host

- [ ] Linux with KVM: `/dev/kvm` exists. Bare metal, or a cloud instance type that exposes KVM (a metal instance, or one with nested virtualization enabled). Most ordinary cloud VMs do not.
- [ ] Architecture checked. aarch64 and x86_64 are verified, both only under nested virtualization. `emberpool setup` fetches the guest kernel and image for the host's architecture.
- [ ] cgroup v2 (the unified hierarchy) mounted at `/sys/fs/cgroup`. The jailer places each VM in a cgroup there.
- [ ] A dedicated machine, or at least a dedicated pool: one emberpool pool per host. A second pool with the same prefix refuses to start (it cannot take the prefix's lock), and pools with different prefixes still compete for the same uplink addresses and log group.
- [ ] One process owns the pool. A web server that forks workers (`uvicorn --workers N`, `gunicorn -w N`) creates one pool per worker, and every worker after the first fails to start. Run a single worker process; the pool is async and serves concurrent requests from one event loop. Scale out with more hosts, not more workers.
- [ ] Host kernel and packages kept patched. The VM boundary is only as strong as KVM and Firecracker on this host.

### 2. Binaries and images

- [ ] Firecracker and its jailer at the supported version (`make firecracker`).
- [ ] A 6.1 guest kernel for this architecture with `CONFIG_VMGENID=y` and device-tree VMGenID support (see [Guest kernel](#3-guest-kernel)). emberpool refuses to start if the template VM does not have the `vmgenid` driver bound.
- [ ] The guest image built with `make rootfs` (Alpine with Python and the emberpool agent), from the same emberpool version you install.
- [ ] Host tools: `iproute2`, `nftables`, `e2fsprogs` (`debugfs`, `e2fsck`, `dumpe2fs`), `setpriv` and `cp`. `make check` lists anything missing.

### 3. Library

- [ ] Install a pinned version, not a moving branch: `uv add "git+https://github.com/SamarjitDebnath/emberpool@<tag-or-commit>"`.
- [ ] Python 3.12 or newer.

### 4. Configuration

- [ ] `EMBERPOOL_FIRECRACKER`, `EMBERPOOL_JAILER`, `EMBERPOOL_KERNEL` and `EMBERPOOL_ROOTFS` set, or the same fields passed in `Settings` (see the [API](20-api.md#settings)).
- [ ] `EMBERPOOL_JAIL_BASE` on a local filesystem with room for the template snapshot (guest memory size plus the root filesystem) and one sparse scratch drive per live VM.
- [ ] `EMBERPOOL_JAIL_UID` and `EMBERPOOL_JAIL_GID` set to a user and group that exist for nothing else. Never 0.
- [ ] `EMBERPOOL_PREFIX` left at `ep` unless something else on the host already uses `ep-` names.

### 5. Networking and firewall

- [ ] The address ranges are free on this host: `10.200.0.0/16` (one `/30` per sandbox) and `172.16.0.0/30` (inside each sandbox's namespace only).
- [ ] No nftables table named `emberpool` already exists. emberpool creates its own table and refuses to take over an existing one.
- [ ] Accept that `net.ipv4.ip_forward` is turned on host-wide and left on.
- [ ] Any other firewall that drops forwarded traffic exempts the sandbox uplinks, or emberpool refuses to start and names the chain. With Docker: `iptables -I DOCKER-USER -i ep-h+ -j ACCEPT` and `iptables -I DOCKER-USER -o ep-h+ -j ACCEPT`, made persistent (they are lost on reboot otherwise). emberpool's own table still drops new connections into sandboxes.
- [ ] The firewall is nftables-based. Rules from legacy (non-nft) iptables are invisible to emberpool's check.
- [ ] The host can reach an upstream DNS resolver. Sandboxes never talk to it directly; emberpool's resolver looks names up on their behalf.

### 6. Running the service

- [ ] Run as root under a service manager (for example a systemd unit) with a restart policy. Start the pool inside `async with SandboxPool(...)` so it is torn down on exit.
- [ ] Size the host for the pool: each sandbox can use up to `memory_mib` + 64 MiB of RAM and `vcpus` CPUs' worth of time (1 vCPU and 512 MiB by default). Plan for `size` idle VMs, plus every VM currently running code, plus replacements being restored. The host needs cgroup v2 with the `memory`, `cpu` and `pids` controllers. With swap enabled, `memory.max` does not stop swapping; disable swap or set swap limits if that matters to you.
- [ ] Choose `size` and per-run `timeout` for your load. A run waits for a free VM within its own timeout.
- [ ] Make SIGTERM shut the pool down cleanly (see below), and give the service manager a stop timeout long enough for teardown.

#### Shutting down

Leaving `async with SandboxPool(...)` tears everything down: replacement restores are stopped, every VM is killed, including ones still running code, and after the VMs the work folder, the trace reader, the nftables table and the namespaces go too. This happens on a normal exit, on an exception, and on task cancellation; teardown runs to the end even if the task is cancelled again meanwhile. A pool that fails or is cancelled while starting tears down what it had started.

emberpool installs no signal handlers. Python's default SIGTERM action ends the process at once, without teardown. An application that wants SIGTERM to shut down cleanly should cancel its main task, or otherwise leave the `async with` block:

```python
import asyncio
import contextlib
import signal

from emberpool import SandboxPool


async def main() -> None:
    task = asyncio.current_task()
    assert task is not None
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, task.cancel)
    async with SandboxPool(size=4) as pool:
        await serve(pool)  # your application


with contextlib.suppress(asyncio.CancelledError):
    asyncio.run(main())
```

After a SIGKILL, a crash, or a SIGTERM the application does not handle, nothing is torn down. The next pool start with the same prefix reads the ledger the dead pool left in the jail base and removes what it recorded before starting anything (see [Operations](#8-operations)).

### 7. Verify on this host before traffic

- [ ] `make check` reports `host OK`.
- [ ] `make test-all` passes with the VM tests actually running, not skipped. Set `TEST_PREFIX` to a prefix whose uplinks the firewall exempts.
- [ ] `make run CODE='print(1 + 1)'` prints `2`, and its trace holds no `allowed` events (the guest's own background traffic, such as multicast DNS, shows up as `dropped`).
- [ ] `make run NETWORK=allow:pypi.org CODE='import urllib.request as u; print(u.urlopen("https://pypi.org/simple/").status)'` prints `200`, and the trace shows the DNS answer and an `allowed` connection named `pypi.org`.
- [ ] `make leftovers` lists nothing afterwards.

### 8. Operations

- [ ] Restarts rebuild the template snapshot automatically; nothing persists between pool lifetimes.
- [ ] Crash recovery is automatic. A running pool records every host resource it creates (its nftables table, namespaces, veths, jail folders, cgroups, Firecracker processes and template folder) in `<EMBERPOOL_JAIL_BASE>/<prefix>.ledger`, and holds a lock on `<prefix>.ledger.lock` while it runs. If the process is killed before it can tear down, the next start with the same prefix finds the ledger unlocked and removes each recorded resource by its exact name before it starts anything. A clean shutdown removes the ledger.
- [ ] A live pool is never mistaken for a crashed one: while it holds the lock, a second pool with the same prefix refuses to start and touches nothing.
- [ ] If recovery cannot remove something, the pool refuses to start, logs what is left, and keeps the ledger so the next start tries again. It also refuses to start if the ledger file is not a private root-owned file. Fix the cause, or remove what is listed by its exact name (`nft delete table inet emberpool`, `ip netns del <name>`, the named jail folder). Never delete by wildcard.
- [ ] Leftovers from a version without the ledger, or from a crash in the short window before a resource is recorded, are not recovered: list them with `make leftovers` and remove them by exact name as above.
- [ ] Treat `stdout`, `stderr` and `exit_code` as untrusted; use `timed_out`, `error` and `trace` as evidence (see the [trust model](00-scope.md#trust-model)).
- [ ] Measure performance on this host yourself. No published numbers exist yet, and timings from a nested-virtualization VM are not benchmarks.
