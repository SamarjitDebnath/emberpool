"""VMM confinement: the Firecracker process that hosts hostile code runs
dropped, filtered, chrooted, in its own namespaces and cgroup, and holds
nothing it does not need (docs/40-rules.md rules 4 and 11)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from emberpool._jailer import CGROUP_ROOT
from tests.adversarial._hostile import hostile_pool
from tests.test_e2e_vm import JAIL_ID

pytestmark = pytest.mark.vm

# Every file a VMM may have open, as it sees the path inside its jail.
ALLOWED_FILES = {
    "/dev/null", "/dev/kvm", "/dev/net/tun", "/dev/urandom", "/dev/userfaultfd",
    "/snapshot.mem", "/rootfs.ext4", "/scratch.ext4",
}
# Files that are shared by every clone and must never be writable by a VMM.
SHARED = ("snapshot.mem", "snapshot.state", "rootfs.ext4")
JAIL_FILES = {
    "firecracker", "api.sock", "v.sock", "firecracker.pid",
    "snapshot.mem", "snapshot.state", "rootfs.ext4", "scratch.ext4",
}


def _status(pid: int) -> dict[str, str]:
    out = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        key, _, value = line.partition(":")
        out[key] = value.strip()
    return out


def _fd_flags(pid: int, fd: str) -> int:
    for line in Path(f"/proc/{pid}/fdinfo/{fd}").read_text().splitlines():
        if line.startswith("flags:"):
            return int(line.split()[1], 8)
    raise AssertionError(f"no flags for fd {fd}")


async def test_vmm_is_confined(engine_config, test_prefix):
    async with hostile_pool(engine_config, test_prefix) as (pool, _):
        async with pool.checkout(60) as sandbox:
            pid = sandbox._vm.handle.pid  # internal: the host-side VMM pid
            cgroup = CGROUP_ROOT / test_prefix / sandbox.vm_id
            st = _status(pid)
            root = f"/proc/{pid}/root"
            top = set(os.listdir(root))
            tree = sorted(
                os.path.relpath(os.path.join(d, f), root)
                for d, _, files in os.walk(root) for f in files
            )
            shared = {name: os.stat(f"{root}/{name}") for name in SHARED}
            fds = {fd: os.readlink(f"/proc/{pid}/fd/{fd}") for fd in os.listdir(f"/proc/{pid}/fd")}
            flags = {fd: _fd_flags(pid, fd) for fd, target in fds.items() if target.startswith("/")}
            ns = {n: (os.readlink(f"/proc/{pid}/ns/{n}"), os.readlink(f"/proc/self/ns/{n}"))
                  for n in ("mnt", "net")}
            procs = (cgroup / "cgroup.procs").read_text().split()
            limits = {n: (cgroup / n).read_text().strip() for n in ("pids.max", "memory.max")}
            r = await sandbox.run("print(1)", 60)
    assert r.stdout == "1\n"

    # Dropped to the jail user with no capabilities; no_new_privs and a
    # seccomp filter in place.
    assert st["Uid"].split() == [str(JAIL_ID)] * 4, st["Uid"]
    assert st["Gid"].split() == [str(JAIL_ID)] * 4, st["Gid"]
    assert st["Groups"] == "", st["Groups"]
    for cap in ("CapEff", "CapPrm", "CapInh", "CapAmb"):
        assert int(st[cap], 16) == 0, (cap, st[cap])
    assert st["NoNewPrivs"] == "1"
    assert st["Seccomp"] == "2"

    # Own mount and network namespaces, and a chroot holding only its files.
    for name, (vmm, host) in ns.items():
        assert vmm != host, name
    assert top <= JAIL_FILES | {"dev", "run", "sys"}, top
    assert "firecracker" in top
    for path in tree:
        assert path.split("/")[0] in JAIL_FILES | {"dev", "sys"}, path
        assert not path.startswith("sys/") or path.startswith("sys/devices/system/cpu/"), path

    # Only expected files are open, and the shared ones read-only.
    for fd, target in fds.items():
        if target.startswith("/"):
            assert target in ALLOWED_FILES, (fd, target)
        else:
            assert target.split(":")[0] in ("pipe", "socket", "anon_inode"), (fd, target)
    for fd, target in fds.items():
        if target.lstrip("/") in SHARED:
            assert flags[fd] & os.O_ACCMODE == os.O_RDONLY, (target, oct(flags[fd]))
    # The shared files are not the jail user's and not writable by others.
    for name, s in shared.items():
        assert s.st_uid != JAIL_ID, name
        assert not s.st_mode & (stat.S_IWGRP | stat.S_IWOTH), (name, oct(s.st_mode))

    # In its own cgroup under the pool's prefix, with limits set.
    assert procs == [str(pid)], procs
    assert limits["pids.max"] != "max" and limits["memory.max"] != "max", limits
