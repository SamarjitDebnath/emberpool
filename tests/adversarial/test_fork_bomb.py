"""Fork bomb: guest processes never become host tasks, and a bombing VM
does not stop its neighbour from serving."""

from __future__ import annotations

import asyncio

import pytest

from tests.adversarial._hostile import CgroupWatch, hostile_pool, our_vmm_pids

pytestmark = pytest.mark.vm

FORK_BOMB = """
import os
while True:
    try:
        os.fork()
    except OSError:
        pass
"""

# A bomb that also detaches every child into its own session, so killing the
# first process group leaves the rest running inside the guest.
SESSION_BOMB = """
import os
while True:
    try:
        if os.fork() == 0:
            os.setsid()
    except OSError:
        pass
"""


@pytest.mark.parametrize("code", [FORK_BOMB, SESSION_BOMB], ids=["fork", "setsid"])
async def test_fork_bomb_is_contained(engine_config, test_prefix, code):
    async with hostile_pool(engine_config, test_prefix, size=2) as (pool, b):
        async with pool.checkout(60) as bomb:
            vm_id = bomb.vm_id
            watch = CgroupWatch.for_sandbox(test_prefix, bomb)
            async with watch.running():
                # The neighbour runs while the bomb is going off.
                async def neighbour():
                    await asyncio.sleep(2)
                    return await pool.run("print('ok')", 60)

                r, after = await asyncio.gather(bomb.run(code, 10), neighbour())
        assert vm_id not in b.engine.tracked()
        assert all(pid not in our_vmm_pids(test_prefix) for pid in watch.procs)
    # Either the guest's own limits stopped it or the host killed the VM.
    assert r.timed_out or r.exit_code != 0, r
    assert after.stdout == "ok\n", after
    # Host facts: the VMM kept to its handful of threads and never touched its
    # own pids limit. Guest processes do not exist on the host.
    assert watch.samples > 0
    assert watch.pids_max is not None and watch.pids_peak <= watch.pids_max
    assert watch.pids_limit_hits == 0, watch
    assert len(watch.procs) == 1, watch.procs
