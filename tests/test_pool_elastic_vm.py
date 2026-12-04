"""Elastic SandboxPool on the real backends. Root and KVM only.

Needs the same inputs as tests/test_e2e_vm.py (EMBERPOOL_FC_DIR and
EMBERPOOL_TEST_ROOTFS). Runs with the test process in a private "<prefix>-e2e"
namespace that plays the host, so it neither depends on nor disturbs the host
firewall. Everything it creates carries the test prefix and is removed.
"""

from __future__ import annotations

import asyncio

import pytest

from emberpool import SandboxPool
from emberpool._wiring import real_backends
from tests.test_e2e_vm import _vmm_pids, engine_config, our_netns, private_host  # noqa: F401

pytestmark = pytest.mark.vm

CODE = "import os\nprint(os.urandom(16).hex())\n"


async def test_elastic_pool_grows_serves_and_shrinks(engine_config, test_prefix):  # noqa: F811
    async with private_host(test_prefix) as host:
        async with real_backends(
            engine_config, prefix=test_prefix, table=test_prefix, nflog_netns=host
        ) as b:
            engine = b.engine
            pool = SandboxPool(
                None, "deny", min_size=1, max_size=3, idle_ttl=15.0, **b.pool_kwargs()
            )
            async with pool:
                assert pool.stats().ready == 1
                peak = 0

                async def watch() -> None:
                    nonlocal peak
                    while True:
                        peak = max(peak, len(engine.tracked()))
                        await asyncio.sleep(0.01)

                watcher = asyncio.create_task(watch())
                try:
                    results = await asyncio.gather(*(pool.run(CODE, 180) for _ in range(3)))
                finally:
                    watcher.cancel()
                    await asyncio.gather(watcher, return_exceptions=True)
                assert all(r.exit_code == 0 and r.error is None for r in results), [
                    r.stderr for r in results
                ]
                assert len({r.stdout for r in results}) == 3
                assert peak <= 3
                assert pool.stats().waits_total >= 2  # only one VM was ready

                # Still active: ready grows past min_size (low_water 1, so 2
                # are kept). Then idle: back down to min_size, through the
                # normal teardown.
                most_ready = 0
                async with asyncio.timeout(300):
                    while True:
                        s = pool.stats()
                        most_ready = max(most_ready, s.ready)
                        assert len(engine.tracked()) <= 3
                        if s.shrinks_total and s.ready == 1 and not s.restoring and not pool._shrinking:
                            break
                        await asyncio.sleep(0.2)
                assert most_ready == 2
                stats = pool.stats()
                assert stats.shrinks_total >= 1
                assert stats.running == 0
                assert len(engine.tracked()) == 1
                assert len(await our_netns(test_prefix)) == 2  # host + the one ready VM
            assert engine.tracked() == []
        assert await our_netns(test_prefix) == {host}
    assert await our_netns(test_prefix) == set()
