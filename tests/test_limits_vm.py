"""Default limits on real VMs: the guest process limit, the 1 GiB scratch
drive and the 30 s default timeout. Root and KVM only.

Every pool runs in a private namespace that plays the host, so nothing here
depends on or touches the real host firewall. The process limit is applied by
the guest agent, so these tests need an image built from this checkout
(EMBERPOOL_TEST_ROOTFS).
"""

from __future__ import annotations

import contextlib
import time
from collections.abc import AsyncIterator
from dataclasses import fields, replace

import pytest

from emberpool import SandboxPool
from emberpool._firecracker import FirecrackerConfig
from emberpool.pool import DEFAULT_TIMEOUT, ERROR_TIMEOUT
from emberpool._wiring import real_backends
from tests.test_e2e_vm import _vmm_pids, engine_config, our_netns, private_host  # noqa: F401

pytestmark = pytest.mark.vm

GUEST_MAX_PROCS = 256
DEFAULT_SCRATCH_MIB = next(f.default for f in fields(FirecrackerConfig) if f.name == "scratch_size_mib")


@contextlib.asynccontextmanager
async def default_pool(engine_config, prefix: str) -> AsyncIterator[SandboxPool]:  # noqa: F811
    """A deny pool of one with the engine's default VM shape (the shared
    fixture shrinks the scratch drive to keep other tests fast)."""
    cfg = replace(engine_config, scratch_size_mib=DEFAULT_SCRATCH_MIB)
    async with private_host(prefix) as host:
        async with real_backends(cfg, prefix=prefix, table=prefix, nflog_netns=host) as b:
            async with SandboxPool(1, "deny", **b.pool_kwargs()) as pool:
                yield pool
            assert b.engine.tracked() == []
    assert await our_netns(prefix) == set()


COUNT_FORKS = r"""
import os, time
print("cgroup=" + open("/proc/self/cgroup").read().strip())
pids = []
err = None
while len(pids) < 10_000:
    try:
        pid = os.fork()
    except OSError as e:
        err = e.errno
        break
    if pid == 0:
        time.sleep(60)
        os._exit(0)
    pids.append(pid)
print(f"forked={len(pids)}")
print(f"errno={err}")
"""


async def test_process_limit_stops_forks(engine_config, test_prefix):  # noqa: F811
    async with default_pool(engine_config, test_prefix) as pool:
        r = await pool.run(COUNT_FORKS, 120)
        after = await pool.run("print('ok')", 60)
    out = dict(line.partition("=")[::2] for line in r.stdout.splitlines())
    assert r.error is None and r.exit_code == 0, (r.stdout, r.stderr)
    assert out["cgroup"] == "0::/ep-run"
    assert out["errno"] == "11"  # EAGAIN from the pids limit
    # The python3 process itself counts, so fewer than the limit succeed.
    assert 0 < int(out["forked"]) < GUEST_MAX_PROCS
    assert after.stdout == "ok\n"


async def test_fork_bomb_is_stopped_and_next_run_works(engine_config, test_prefix):  # noqa: F811
    bomb = "import os\nwhile True:\n    try:\n        os.fork()\n    except OSError:\n        pass\n"
    async with default_pool(engine_config, test_prefix) as pool:
        async with pool.checkout(60) as sandbox:
            vm_id = sandbox.vm_id
            r = await sandbox.run(bomb, 10)
        after = await pool.run("print('ok')", 60)
    # The limit keeps the guest usable; the host still ends the run at the deadline.
    assert r.timed_out or r.exit_code != 0, r
    assert _vmm_pids({vm_id}) == []
    assert after.stdout == "ok\n", after.stderr


WRITE_300_MIB = r"""
import os
with open("/tmp/big", "wb") as f:
    for _ in range(300):
        f.write(b"\xa5" * (1 << 20))
    f.flush()
    os.fsync(f.fileno())
print(os.path.getsize("/tmp/big") >> 20)
"""


async def test_scratch_drive_takes_more_than_256_mib(engine_config, test_prefix):  # noqa: F811
    async with default_pool(engine_config, test_prefix) as pool:
        r = await pool.run(WRITE_300_MIB, 240)
    assert (r.stdout, r.exit_code, r.error) == ("300\n", 0, None), r.stderr
    assert any(p.endswith("big") for p in r.file_changes), r.file_changes


async def test_run_without_timeout_uses_30s(engine_config, test_prefix):  # noqa: F811
    assert DEFAULT_TIMEOUT == 30.0
    async with default_pool(engine_config, test_prefix) as pool:
        t0 = time.monotonic()
        r = await pool.run("while True:\n    pass\n")
        elapsed = time.monotonic() - t0
    assert r.timed_out and r.error == ERROR_TIMEOUT
    # Killing and tearing down the VM adds time after the deadline.
    assert DEFAULT_TIMEOUT - 0.5 <= elapsed < DEFAULT_TIMEOUT + 60, elapsed
