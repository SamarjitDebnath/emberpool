"""Crash recovery on the real backends. Root and KVM only.

A pool runs in a child process inside a private host namespace and is
SIGKILLed, once while it is idle with warm VMs and once while it is building
its template. Its VMMs, jails, cgroups, namespaces, veths, nftables table and
workdir stay behind. A fresh start with the same prefix must remove all of
them before it starts, and leave nothing behind when it exits.

Needs the same inputs as tests/test_e2e_vm.py (EMBERPOOL_FC_DIR,
EMBERPOOL_TEST_ROOTFS).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import sys
import time
from dataclasses import replace

import pytest

from emberpool._firecracker import FirecrackerConfig
from emberpool._jailer import CGROUP_ROOT
from emberpool._ledger import Entry, Ledger
from emberpool._names import run_command
from emberpool._wiring import real_backends
from tests.test_e2e_vm import _vmm_pids, engine_config, our_netns, private_host  # noqa: F401

pytestmark = pytest.mark.vm

START_TIMEOUT = 900.0  # template build and restores, slow under nested virtualization

CHILD = """
import asyncio, json, sys
from pathlib import Path
from emberpool import SandboxPool
from emberpool._firecracker import FirecrackerConfig
from emberpool._jailer import JailerConfig
from emberpool._wiring import real_backends

a = json.loads(sys.argv[1])
cfg = FirecrackerConfig(
    jailer=JailerConfig(
        jailer_bin=Path(a["jailer"]), firecracker_bin=Path(a["firecracker"]),
        chroot_base=Path(a["base"]), uid=a["uid"], gid=a["gid"],
        cgroups=tuple(a["cgroups"]), parent_cgroup=a["parent"],
    ),
    kernel_path=Path(a["kernel"]), rootfs_path=Path(a["rootfs"]), scratch_size_mib=64,
)

async def main():
    async with real_backends(cfg, prefix=a["prefix"], table=a["prefix"], nflog_netns=a["host"]) as b:
        print("backends", flush=True)
        async with SandboxPool(2, "deny", **b.pool_kwargs()):
            print("ready", flush=True)
            await asyncio.sleep(3600)

asyncio.run(main())
"""


@pytest.fixture
def cfg(engine_config: FirecrackerConfig) -> FirecrackerConfig:  # noqa: F811
    # With a cgroup limit, so the jailer makes a per-VM cgroup to recover too.
    return replace(engine_config, jailer=replace(engine_config.jailer, cgroups=("pids.max=64",)))


def child_args(cfg: FirecrackerConfig, prefix: str, host: str) -> str:
    j = cfg.jailer
    return json.dumps(
        {
            "jailer": str(j.jailer_bin),
            "firecracker": str(j.firecracker_bin),
            "base": str(j.chroot_base),
            "uid": j.uid,
            "gid": j.gid,
            "cgroups": list(j.cgroups),
            "parent": j.parent_cgroup,
            "kernel": str(cfg.kernel_path),
            "rootfs": str(cfg.rootfs_path),
            "prefix": prefix,
            "host": host,
        }
    )


async def read_until(proc: asyncio.subprocess.Process, word: str, timeout: float) -> None:
    assert proc.stdout is not None
    async with asyncio.timeout(timeout):
        while True:
            line = await proc.stdout.readline()
            if not line:
                raise AssertionError(f"child exited ({await proc.wait()}) before {word!r}")
            if line.decode().strip() == word:
                return


async def table_exists(name: str) -> bool:
    r = await run_command(["nft", "list", "table", "inet", name], timeout=15, check=False, max_output=4096)
    return r.returncode == 0


async def our_links(prefix: str) -> set[str]:
    out = (await run_command(["ip", "-j", "link", "show"], timeout=15)).stdout
    return {e["ifname"] for e in json.loads(out or b"[]") if e["ifname"].startswith(f"{prefix}-h")}


def jail_ids(cfg: FirecrackerConfig) -> set[str]:
    d = cfg.jailer.chroot_base / cfg.jailer.exec_name
    return {p.name for p in d.iterdir()} if d.is_dir() else set()


def cgroup_ids(cfg: FirecrackerConfig) -> set[str]:
    d = CGROUP_ROOT / cfg.jailer.parent_cgroup
    return {p.name for p in d.iterdir() if p.is_dir()} if d.is_dir() else set()


def workdirs(cfg: FirecrackerConfig, prefix: str) -> set[str]:
    return {p.name for p in cfg.jailer.chroot_base.glob(f"{prefix}-pool-*")}


async def snapshot(cfg: FirecrackerConfig, prefix: str, host: str) -> dict[str, object]:
    ids = jail_ids(cfg)
    return {
        "jails": ids,
        "vmms": set(_vmm_pids(ids)),
        "cgroups": cgroup_ids(cfg),
        "netns": await our_netns(prefix) - {host},
        "links": await our_links(prefix),
        "table": await table_exists(prefix),
        "workdirs": workdirs(cfg, prefix),
    }


async def crash_pool(cfg: FirecrackerConfig, prefix: str, host: str, when: str) -> dict[str, object]:
    """Run a pool in a child process, SIGKILL it at `when`, return what it left."""
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-c", CHILD, child_args(cfg, prefix, host),
        stdout=asyncio.subprocess.PIPE,
    )  # fmt: skip
    try:
        await read_until(proc, "backends", START_TIMEOUT)
        if when == "ready":
            await read_until(proc, "ready", START_TIMEOUT)
        else:  # while the template VM is booting
            deadline = time.monotonic() + START_TIMEOUT
            while not any(
                i.startswith("tmpl-") and _vmm_pids({i}) and i in cgroup_ids(cfg) for i in jail_ids(cfg)
            ):
                assert proc.returncode is None and time.monotonic() < deadline
                await asyncio.sleep(0.05)
    finally:
        if proc.returncode is None:
            proc.kill()  # SIGKILL: no finally, no teardown in the child
        await proc.wait()
    assert proc.returncode == -signal.SIGKILL
    return await snapshot(cfg, prefix, host)


@pytest.mark.parametrize("when", ["ready", "template"])
async def test_fresh_start_recovers_after_sigkill(cfg, test_prefix, when):
    base = cfg.jailer.chroot_base
    ledger_path = base / f"{test_prefix}.ledger"
    left: dict[str, object] = {}
    try:
        async with private_host(test_prefix) as host:
            left = await crash_pool(cfg, test_prefix, host, when)
            await check_recovery(cfg, test_prefix, host, left, when)
        assert not ledger_path.exists()
        assert not (base / f"{test_prefix}.ledger.lock").exists()
        assert await our_netns(test_prefix) == set()
    finally:
        # Safety net only: never leave the dead pool's VMMs running.
        stray = _vmm_pids(set(left.get("jails", ())))  # type: ignore[call-overload]
        for pid in stray:
            os.kill(pid, signal.SIGKILL)
        for vm_id in left.get("cgroups", ()):  # type: ignore[attr-defined]
            with contextlib.suppress(OSError):
                time.sleep(0.2)
                os.rmdir(CGROUP_ROOT / cfg.jailer.parent_cgroup / vm_id)
        assert not stray, f"VMMs of the dead pool left running: {stray}"


async def check_recovery(cfg: FirecrackerConfig, prefix: str, host: str, left: dict[str, object], when: str) -> None:
    # The dead pool left real resources behind, and its ledger.
    assert left["vmms"] and left["jails"] and left["cgroups"]
    assert left["netns"] and left["table"] and left["workdirs"]
    if when == "ready":
        assert left["links"]
    else:
        assert {i for i in left["jails"] if i.startswith("tmpl-")}  # type: ignore[attr-defined]
    assert (cfg.jailer.chroot_base / f"{prefix}.ledger").exists()

    async with real_backends(cfg, prefix=prefix, table=prefix, nflog_netns=host) as b:
        now = await snapshot(cfg, prefix, host)
        # Everything the dead pool had is gone; this pool has only its own
        # table and workdir.
        assert _vmm_pids(left["jails"]) == []  # type: ignore[arg-type]
        assert now["jails"] == set() and now["vmms"] == set() and now["cgroups"] == set()
        assert now["netns"] == set() and now["links"] == set()
        assert now["table"] is True  # recreated by this start
        assert now["workdirs"] == {b.workdir.name}
        ledger = b.engine._ledger
        assert ledger.live == [Entry.table(prefix), Entry.workdir(b.workdir.name)]
        assert ledger.stale and ledger.rejected == []

    assert await snapshot(cfg, prefix, host) == {
        "jails": set(), "vmms": set(), "cgroups": set(), "netns": set(),
        "links": set(), "table": False, "workdirs": set(),
    }  # fmt: skip


async def test_live_pool_blocks_a_second_start(cfg, test_prefix):
    """The lock, not the leftovers, decides: a live holder is never recovered."""
    base = cfg.jailer.chroot_base
    base.mkdir(parents=True, exist_ok=True)
    holder = Ledger.acquire(base, test_prefix)
    try:
        holder.add(Entry.table(test_prefix))
        with pytest.raises(Exception, match="another emberpool pool"):
            async with real_backends(cfg, prefix=test_prefix, table=test_prefix):
                pytest.fail("started while another pool holds the prefix")
        assert holder.live == [Entry.table(test_prefix)]
        assert (base / f"{test_prefix}.ledger").exists()
    finally:
        holder.release(Entry.table(test_prefix))
        holder.close()
    assert not os.path.exists(base / f"{test_prefix}.ledger")
