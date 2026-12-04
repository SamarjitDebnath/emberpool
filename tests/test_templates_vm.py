"""Template rotation on the real backends. Root and KVM only.

Needs the same inputs as tests/test_e2e_vm.py (EMBERPOOL_FC_DIR and
EMBERPOOL_TEST_ROOTFS). Runs with the test process in a private "<prefix>-e2e"
namespace that plays the host. Everything it creates carries the test prefix
and is removed.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from emberpool import SandboxPool
from emberpool._wiring import real_backends
from tests.test_e2e_vm import _vmm_pids, engine_config, our_netns, private_host  # noqa: F401

pytestmark = pytest.mark.vm


async def test_rotation_serves_and_exits_with_rebuild_in_flight(engine_config, test_prefix):  # noqa: F811
    """A template older than a few seconds is rebuilt, again and again; runs
    keep working, retired templates' files go with their last VM, and closing
    the pool during a rebuild leaves nothing behind."""
    async with private_host(test_prefix) as host:
        async with real_backends(
            engine_config, prefix=test_prefix, table=test_prefix, nflog_netns=host
        ) as b:
            engine = b.engine
            workdir: Path = b.workdir
            pool = SandboxPool(1, "deny", template_max_age=2.0, **b.pool_kwargs())
            async with pool:
                first = pool._tmpl
                assert first is not None
                async with asyncio.timeout(600):
                    while pool.stats().template_rebuilds_total < 2 or pool._tmpl is first:
                        r = await pool.run("print(6 * 7)", 120)
                        assert r.exit_code == 0 and r.stdout == "42\n", r.stderr
                        await asyncio.sleep(0.5)
                assert pool.stats().templates == 1
                assert first.retired and first.owned_dir is not None
                in_use = any(vm.tmpl is first for vm in pool._live.values())
                assert in_use or not first.owned_dir.exists(), first.owned_dir
                # Wait for the next rebuild to be under way, then close.
                async with asyncio.timeout(60):
                    while not any(vm_id.startswith("tmpl-") for vm_id in engine.tracked()):
                        await asyncio.sleep(0.05)
            assert engine.tracked() == []
            assert not any(p.name.startswith("tmpl-") for p in workdir.iterdir())
        assert await our_netns(test_prefix) == {host}
    assert await our_netns(test_prefix) == set()
    assert not list(Path("/tmp").glob(f"fc-{test_prefix}-*.sock"))
