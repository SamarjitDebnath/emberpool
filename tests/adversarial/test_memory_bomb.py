"""Memory bomb: the guest exhausts its own RAM, the guest kernel deals with
it, and the VMM stays inside its host memory limit."""

from __future__ import annotations

import pytest

from tests.adversarial._hostile import CgroupWatch, hostile_pool

pytestmark = pytest.mark.vm

# Pages are written, not just reserved, so the memory is really committed.
TOUCH_BOMB = """
blocks = []
while True:
    blocks.append(b"\\x01" * (32 << 20))
"""

# Fill tmpfs, which is backed by guest RAM, then keep allocating.
SHM_BOMB = """
import os
try:
    with open("/dev/shm/fill", "wb") as f:
        while True:
            f.write(b"\\x02" * (1 << 20))
except OSError as e:
    print("shm", e.errno, flush=True)
blocks = []
while True:
    blocks.append(b"\\x03" * (32 << 20))
"""


@pytest.mark.parametrize("code", [TOUCH_BOMB, SHM_BOMB], ids=["heap", "shm"])
async def test_memory_bomb_stays_in_the_guest(engine_config, test_prefix, code):
    async with hostile_pool(engine_config, test_prefix) as (pool, _):
        async with pool.checkout(60) as sandbox:
            watch = CgroupWatch.for_sandbox(test_prefix, sandbox)
            async with watch.running():
                r = await sandbox.run(code, 60)
        after = await pool.run("print('ok')", 60)
    assert after.stdout == "ok\n", after
    assert r.timed_out or r.exit_code != 0, r
    # The VMM was never OOM-killed on the host and stayed under its limit:
    # guest memory pressure is the guest kernel's problem.
    assert watch.samples > 0
    assert watch.memory_max is not None
    assert watch.memory_peak <= watch.memory_max, watch
    assert watch.oom_kills == 0, watch
    if not r.timed_out:
        # The VMM survived to the end: the agent replied with the bomb's fate.
        assert r.error is None, r
