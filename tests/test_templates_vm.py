"""Several templates on the real backends. Root and KVM only.

Needs the same inputs as tests/test_e2e_vm.py (EMBERPOOL_FC_DIR and
EMBERPOOL_TEST_ROOTFS). Runs with the test process in a private "<prefix>-e2e"
namespace that plays the host. Everything it creates carries the test prefix
and is removed.

Each template comes from its own boot, so whatever the guest randomises at
boot differs between templates and is shared by clones of one template. The
guest agent's own address layout (libraries, heap) is randomised at boot.
The supported guest kernel is built without CONFIG_RANDOMIZE_BASE, so its
text address is the same on every boot; there is no kernel-layout test here.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from emberpool import SandboxPool
from emberpool._wiring import real_backends
from tests.test_e2e_vm import _vmm_pids, engine_config, our_netns, private_host  # noqa: F401

pytestmark = pytest.mark.vm

# The parent of the run's python3 is the warm agent, which was started at the
# template's boot and lives in its snapshot.
PROBE = """
import json, os
libs = []
heap = None
with open(f"/proc/{os.getppid()}/maps") as f:
    for line in f:
        parts = line.split()
        if len(parts) >= 6 and parts[1] == "r-xp" and ".so" in parts[5]:
            libs.append(parts[5] + "@" + parts[0].split("-")[0])
        elif heap is None and parts[-1] == "[heap]":
            heap = parts[0].split("-")[0]
print(json.dumps({"libs": sorted(libs), "heap": heap}))
"""

TEMPLATES = 3
MAX_RUNS = 40  # missing one of 3 templates in 40 random picks: about 1e-7


async def sample_templates(engine_config, test_prefix: str) -> dict[int, list[dict[str, Any]]]:  # noqa: F811
    """Run PROBE until VMs from every template answered (and one template
    answered twice); return the answers by template slot. Checks the pool's
    template counts and that nothing is left behind."""
    by_slot: dict[int, list[dict[str, Any]]] = {}
    async with private_host(test_prefix) as host:
        async with real_backends(
            engine_config, prefix=test_prefix, table=test_prefix, nflog_netns=host
        ) as b:
            engine = b.engine
            workdir: Path = b.workdir
            pool = SandboxPool(2, "deny", templates=TEMPLATES, **b.pool_kwargs())
            async with pool:
                stats = pool.stats()
                assert stats.templates == TEMPLATES and stats.template_rebuilds_total == 0
                folders = {t.owned_dir for t in pool._slots}
                assert len(folders) == TEMPLATES
                assert all(f is not None and f.is_dir() for f in folders)
                for _ in range(MAX_RUNS):
                    async with pool.checkout(180) as sb:
                        tmpl = sb._vm.tmpl
                        assert tmpl is not None
                        slot = tmpl.slot
                        r = await sb.run(PROBE, 120)
                    assert r.exit_code == 0 and r.error is None, r.stderr
                    by_slot.setdefault(slot, []).append(json.loads(r.stdout.strip().splitlines()[-1]))
                    if len(by_slot) == TEMPLATES and any(len(v) > 1 for v in by_slot.values()):
                        break
            assert engine.tracked() == []
            assert not any(p.name.startswith("tmpl-") for p in workdir.iterdir())
        assert await our_netns(test_prefix) == {host}
    assert await our_netns(test_prefix) == set()
    assert not list(Path("/tmp").glob(f"fc-{test_prefix}-*.sock"))
    assert len(by_slot) == TEMPLATES, sorted(by_slot)
    assert any(len(v) > 1 for v in by_slot.values()), {k: len(v) for k, v in by_slot.items()}
    return by_slot


def per_template(by_slot: dict[int, list[dict[str, Any]]], key: str) -> list[Any]:
    """The value of `key` for each template; clones of one template agree."""
    values = []
    for slot, answers in sorted(by_slot.items()):
        seen = {json.dumps(a[key], sort_keys=True) for a in answers}
        assert len(seen) == 1, (slot, key, seen)
        values.append(answers[0][key])
    return values


async def test_templates_come_from_separate_boots(engine_config, test_prefix):  # noqa: F811
    by_slot = await sample_templates(engine_config, test_prefix)
    libs = per_template(by_slot, "libs")
    heaps = per_template(by_slot, "heap")
    assert all(libs) and all(heaps), by_slot
    assert len({json.dumps(v) for v in libs}) == TEMPLATES, libs
    assert len(set(heaps)) == TEMPLATES, heaps


async def test_rotation_serves_and_exits_with_rebuild_in_flight(engine_config, test_prefix):  # noqa: F811
    """Templates older than a few seconds are rebuilt back to back; runs keep
    working, and closing the pool during a rebuild leaves nothing behind."""
    async with private_host(test_prefix) as host:
        async with real_backends(
            engine_config, prefix=test_prefix, table=test_prefix, nflog_netns=host
        ) as b:
            engine = b.engine
            workdir: Path = b.workdir
            pool = SandboxPool(1, "deny", templates=2, template_max_age=2.0, **b.pool_kwargs())
            async with pool:
                first = list(pool._slots)
                async with asyncio.timeout(600):
                    while pool.stats().template_rebuilds_total < 3 or any(
                        t in first for t in pool._slots
                    ):
                        r = await pool.run("print(6 * 7)", 120)
                        assert r.exit_code == 0 and r.stdout == "42\n", r.stderr
                        await asyncio.sleep(0.5)
                assert pool.stats().templates == 2
                # Retired templates' folders go with their last VM.
                for t in first:
                    assert t.retired and t.owned_dir is not None
                    in_use = any(vm.tmpl is t for vm in pool._live.values())
                    assert in_use or not t.owned_dir.exists(), t.owned_dir
                # Wait for the next rebuild to be under way, then close.
                async with asyncio.timeout(60):
                    while not engine.tracked() or all(
                        not vm_id.startswith("tmpl-") for vm_id in engine.tracked()
                    ):
                        await asyncio.sleep(0.05)
            assert engine.tracked() == []
            assert not any(p.name.startswith("tmpl-") for p in workdir.iterdir())
        assert await our_netns(test_prefix) == {host}
    assert await our_netns(test_prefix) == set()
    assert not list(Path("/tmp").glob(f"fc-{test_prefix}-*.sock"))
