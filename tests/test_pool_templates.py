"""Template rotation and the template store, on the in-memory fakes. No real
VMs."""

from __future__ import annotations

import asyncio
import errno
import logging
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from emberpool import pool as pool_mod
from emberpool._types import IsolationError, Template, VMHandle
from emberpool.pool import SandboxPool
from tests.fakes import FakeEngine, FakeExecClient, FakeNetPolicy

FILES = ("state", "mem", "rootfs.ext4", "scratch.ext4")


@dataclass
class TmplEngine(FakeEngine):
    """FakeEngine that writes each template's files into its folder and
    remembers which template every VM was restored from.

    fail_builds: number of upcoming builds to fail.
    bad_probe:   template folders whose VMGenID probe fails.
    build_gate:  when set, builds after the first `free_builds` wait on it.
    """

    fail_builds: int = 0
    bad_probe: set[Path] = field(default_factory=set)
    build_gate: asyncio.Event | None = None
    free_builds: int = 0
    builds: list[Path] = field(default_factory=list)
    building: int = 0
    origin: dict[str, Template] = field(default_factory=dict)
    probes: list[Template] = field(default_factory=list)

    async def build_template(self, workdir: Path, netns: str) -> Template:
        self.calls.append(("build_template", netns))
        self.builds.append(workdir)
        self.building += 1
        try:
            if self.build_gate is not None and len(self.builds) > self.free_builds:
                await self.build_gate.wait()
            if self.fail_builds:
                self.fail_builds -= 1
                raise IsolationError("fake: template build failed")
            workdir.mkdir(parents=True, exist_ok=True)
            for name in FILES:
                (workdir / name).write_text(name)
            return Template(*(workdir / name for name in FILES))
        finally:
            self.building -= 1

    async def restore(self, template: Template, vm_id: str, netns: str) -> VMHandle:
        for path in (template.state_path, template.mem_path):
            if not path.is_file():
                raise IsolationError(f"fake: template file missing: {path}")
        handle = await super().restore(template, vm_id, netns)
        self.origin[vm_id] = template
        return handle

    async def check_vmgenid(self, vm: VMHandle) -> bool:
        self.calls.append(("check_vmgenid", vm.vm_id))
        template = self.origin[vm.vm_id]
        self.probes.append(template)
        return template.state_path.parent not in self.bad_probe


@dataclass
class FakeStore:
    """TemplateStore in memory over copies of the files in `root`."""

    root: Path
    slots: dict[int, Template] = field(default_factory=dict)
    fail_save: bool = False
    calls: list[tuple[str, int]] = field(default_factory=list)
    _gen: int = 0

    async def load(self, slot: int) -> Template | None:
        self.calls.append(("load", slot))
        return self.slots.get(slot)

    async def save(self, slot: int, template: Template) -> Template:
        self.calls.append(("save", slot))
        if self.fail_save:
            raise OSError("fake: store is full")
        self._gen += 1
        folder = self.root / f"slot-{slot}-{self._gen}"
        folder.mkdir(parents=True)
        src = (template.state_path, template.mem_path, template.rootfs_path, template.scratch_path)
        for name, path in zip(FILES, src, strict=True):
            assert path is not None
            (folder / name).write_bytes(path.read_bytes())
        stored = Template(*(folder / name for name in FILES))
        self.slots[slot] = stored
        return stored

    async def discard(self, slot: int) -> None:
        self.calls.append(("discard", slot))
        self.slots.pop(slot, None)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def parts(tmp_path: Path, test_prefix: str):
    work = tmp_path / "work"
    work.mkdir()
    return TmplEngine(), FakeNetPolicy(prefix=test_prefix), FakeExecClient(), work


def make_pool(parts, size: int = 2, clock: FakeClock | None = None, **kw) -> SandboxPool:
    eng, net, ex, work = parts
    p = SandboxPool(size, _engine=eng, _netpolicy=net, _exec=ex, _workdir=work, **kw)
    p._retry_min = 0.01
    p._retry_max = 0.05
    p._rebuild_retry_min = 0.01
    p._rebuild_retry_max = 0.05
    p._rotate_poll = 0.01
    if clock is not None:
        p._now = clock
    return p


def template_dirs(work: Path) -> set[str]:
    return {p.name for p in work.iterdir() if p.name.startswith("tmpl-")}


def assert_clean(parts) -> None:
    eng, net, _, work = parts
    assert eng.leaks() == []
    assert net.leaks() == []
    assert template_dirs(work) == set()


async def until(cond, timeout: float = 5.0) -> None:
    async with asyncio.timeout(timeout):
        while not cond():
            await asyncio.sleep(0.005)


async def drain_ready(p: SandboxPool) -> None:
    """Check out (and so destroy) every VM that is ready now."""
    for _ in range(len(p._idle)):
        async with p.checkout(5):
            pass


# --------------------------------------------------------------------------
# Arguments
# --------------------------------------------------------------------------


def test_no_templates_argument(parts):
    with pytest.raises(TypeError):
        make_pool(parts, templates=2)


@pytest.mark.parametrize("bad", [True, "60"])
def test_max_age_type_checked(parts, bad):
    with pytest.raises(TypeError, match="template_max_age"):
        make_pool(parts, template_max_age=bad)


@pytest.mark.parametrize("bad", [0, -1.0, float("inf"), float("nan"), 1e12])
def test_max_age_range_checked(parts, bad):
    with pytest.raises(ValueError, match="template_max_age"):
        make_pool(parts, template_max_age=bad)


async def test_build_without_room_fails_closed(parts):
    eng, net, ex, work = parts
    p = make_pool(parts)
    p._memory_mib = 1 << 40  # more than any disk
    with pytest.raises(OSError) as info:
        async with p:
            pytest.fail("pool started")
    assert info.value.errno == errno.ENOSPC
    assert eng.builds == []
    assert_clean(parts)


# --------------------------------------------------------------------------
# Build and probe
# --------------------------------------------------------------------------


async def test_one_template_built_probed_and_reported(parts):
    eng, net, ex, work = parts
    async with make_pool(parts, size=3) as p:
        assert len(eng.builds) == 1
        assert eng.probes == [p._tmpl.template]
        assert p._template == p._tmpl.template
        assert all(eng.origin[vm.vm_id] == p._tmpl.template for vm in p._idle)
        stats = p.stats()
        assert stats.templates == 1 and stats.template_rebuilds_total == 0
        assert template_dirs(work) == {"tmpl-1"}
        assert not net.template_active
    assert_clean(parts)


async def test_probe_failure_at_start_fails_closed(parts):
    eng, net, ex, work = parts
    eng.bad_probe.add(work / "tmpl-1")
    with pytest.raises(IsolationError, match="vmgenid"):
        async with make_pool(parts, size=3):
            pytest.fail("pool started")
    assert sum(op == "restore" for op, _ in eng.calls) == 1  # the probe only
    assert_clean(parts)


async def test_build_failure_at_start_fails_closed(parts):
    eng, net, ex, work = parts
    eng.fail_builds = 1
    with pytest.raises(IsolationError):
        async with make_pool(parts):
            pytest.fail("pool started")
    assert not any(op == "restore" for op, _ in eng.calls)
    assert_clean(parts)


# --------------------------------------------------------------------------
# Rotation
# --------------------------------------------------------------------------


async def test_rotation_by_age_with_fake_clock(parts):
    eng, net, ex, work = parts
    clock = FakeClock()
    async with make_pool(parts, size=2, template_max_age=100, clock=clock) as p:
        old = p._tmpl
        await asyncio.sleep(0.05)
        assert len(eng.builds) == 1  # not old yet
        clock.now += 99
        await asyncio.sleep(0.05)
        assert len(eng.builds) == 1
        clock.now += 2
        await until(lambda: p._tmpl is not old)
        new = p._tmpl
        assert new.template.state_path.parent != old.template.state_path.parent
        assert new.template in eng.probes  # probed before it served
        assert old.retired
        assert p.stats().template_rebuilds_total == 1 and p.stats().templates == 1
        # The new one is young: no further rebuild.
        await asyncio.sleep(0.05)
        assert len(eng.builds) == 2
        # Restores now come from the new template only.
        await drain_ready(p)
        await until(lambda: len(p._idle) == 2)
        assert {eng.origin[vm.vm_id] for vm in p._idle} == {new.template}
    assert_clean(parts)


async def test_retired_files_removed_only_after_last_vm(parts):
    eng, net, ex, work = parts
    clock = FakeClock()
    async with make_pool(parts, size=2, template_max_age=100, clock=clock) as p:
        old = p._tmpl
        old_dir = old.owned_dir
        assert old_dir is not None
        from_old = [vm for vm in p._idle if vm.tmpl is old]
        assert len(from_old) == 2
        clock.now += 101
        await until(lambda: p._tmpl is not old)
        # Two ready VMs still come from the retired template: its files stay.
        assert old_dir.is_dir() and old in p._retired
        async with p.checkout(5) as sb:
            assert sb._vm in from_old
        assert old_dir.is_dir()  # one VM from it is left
        while any(vm.tmpl is old for vm in p._live.values()):
            async with p.checkout(5):
                pass
        await until(lambda: not old_dir.exists())
        assert old not in p._retired
        assert p._tmpl.owned_dir.is_dir()
    assert_clean(parts)


async def test_failed_rebuild_keeps_serving_and_retries(parts, caplog):
    eng, net, ex, work = parts
    clock = FakeClock()
    async with make_pool(parts, size=1, template_max_age=100, clock=clock) as p:
        before = p._tmpl
        eng.fail_builds = 3  # rebuilds tmpl-2, -3, -4
        eng.bad_probe.add(work / "tmpl-5")  # the 4th rebuild fails its probe
        clock.now += 101
        with caplog.at_level(logging.WARNING, logger="emberpool"):
            await until(lambda: p._rebuild_failures_total >= 3)
            assert p._tmpl is before and p.stats().templates == 1
            r = await p.run("print(1)", 5)
            assert r.exit_code == 0
            await until(lambda: p._rebuild_failures_total >= 4)
            assert p._tmpl is before
            # The probe-failed build left nothing behind.
            assert not (work / "tmpl-5").exists()
            await until(lambda: p._tmpl is not before)
        assert "rebuild failed" in caplog.text
        assert p.stats().template_rebuilds_total == 5  # 4 failed, 1 succeeded
        assert (await p.run("print(2)", 5)).exit_code == 0
    assert_clean(parts)


async def test_teardown_with_rebuild_in_flight(parts):
    eng, net, ex, work = parts
    clock = FakeClock()
    eng.build_gate = asyncio.Event()
    eng.free_builds = 1  # the start-up build
    p = make_pool(parts, size=2, template_max_age=100, clock=clock)
    async with p:
        clock.now += 101
        await until(lambda: eng.building == 1)
        assert len(eng.builds) == 2
        rotator = p._rotator
    assert rotator is not None and rotator.done()
    assert eng.building == 0
    assert_clean(parts)


async def test_teardown_while_rebuild_probe_runs(parts):
    eng, net, ex, work = parts
    clock = FakeClock()
    gate = asyncio.Event()
    probing = asyncio.Event()

    class SlowProbe(TmplEngine):
        async def check_vmgenid(self, vm: VMHandle) -> bool:
            if len(self.builds) > 1:
                probing.set()
                await gate.wait()
            return await super().check_vmgenid(vm)

    eng2 = SlowProbe()
    parts2 = (eng2, net, ex, work)
    async with make_pool(parts2, size=1, template_max_age=100, clock=clock):
        clock.now += 101
        async with asyncio.timeout(5):
            await probing.wait()
    assert_clean(parts2)


# --------------------------------------------------------------------------
# Template store
# --------------------------------------------------------------------------


async def test_store_saves_built_template_and_serves_the_stored_copy(parts, tmp_path):
    eng, net, ex, work = parts
    store = FakeStore(tmp_path / "store")
    async with make_pool(parts, size=2, _store=store) as p:
        assert store.calls == [("load", 0), ("save", 0)]
        assert p._tmpl.template == store.slots[0]
        assert p._tmpl.owned_dir is None
        # The unsaved build folder went away; restores use the store's files.
        assert template_dirs(work) == set()
        assert all(eng.origin[vm.vm_id] == store.slots[0] for vm in p._idle)
    assert_clean(parts)
    # The pool never removes the store's files.
    assert store.slots[0].mem_path.is_file()


async def test_store_load_skips_the_build(parts, tmp_path):
    eng, net, ex, work = parts
    store = FakeStore(tmp_path / "store")
    async with make_pool(parts, size=1, _store=store):
        pass
    saved = store.slots[0]
    eng.builds.clear()
    eng.probes.clear()
    store.calls.clear()
    async with make_pool(parts, size=1, _store=store) as p:
        assert eng.builds == []
        assert store.calls == [("load", 0)]
        assert p._tmpl.template == saved
        assert eng.probes == [saved]  # a loaded template is probed too
    assert_clean(parts)


async def test_loaded_template_failing_probe_is_discarded_and_rebuilt(parts, tmp_path):
    eng, net, ex, work = parts
    store = FakeStore(tmp_path / "store")
    async with make_pool(parts, size=1, _store=store):
        pass
    stale = store.slots[0]
    eng.bad_probe.add(stale.state_path.parent)
    store.calls.clear()
    async with make_pool(parts, size=1, _store=store) as p:
        assert store.calls == [("load", 0), ("discard", 0), ("save", 0)]
        assert p._tmpl.template != stale
        assert p._tmpl.template == store.slots[0]
    assert_clean(parts)


async def test_store_save_failure_serves_unsaved_template(parts, tmp_path, caplog):
    eng, net, ex, work = parts
    store = FakeStore(tmp_path / "store", fail_save=True)
    with caplog.at_level(logging.ERROR, logger="emberpool"):
        async with make_pool(parts, size=2, _store=store) as p:
            assert p._tmpl.owned_dir is not None
            assert template_dirs(work) == {"tmpl-1"}
            assert (await p.run("print(1)", 5)).exit_code == 0
    assert "save failed" in caplog.text
    assert_clean(parts)


async def test_store_load_error_builds_fresh(parts, tmp_path):
    eng, net, ex, work = parts

    class Broken(FakeStore):
        async def load(self, slot: int) -> Template | None:
            raise OSError("fake: unreadable")

    store = Broken(tmp_path / "store")
    async with make_pool(parts, size=1, _store=store) as p:
        assert len(eng.builds) == 1
        assert p._tmpl.template == store.slots[0]
    assert_clean(parts)


async def test_rotation_saves_replacement(parts, tmp_path):
    eng, net, ex, work = parts
    store = FakeStore(tmp_path / "store")
    clock = FakeClock()
    async with make_pool(parts, size=1, template_max_age=100, clock=clock, _store=store) as p:
        first = store.slots[0]
        clock.now += 101
        await until(
            lambda: store.calls.count(("save", 0)) == 2
            and p._tmpl.owned_dir is None
            and p._tmpl.template == store.slots[0]
        )
        assert store.slots[0] != first
        # The unsaved rebuild folder went away once the stored copy served.
        await drain_ready(p)
        await until(lambda: template_dirs(work) == set())
    assert_clean(parts)


async def test_rotation_waits_for_restores_reading_the_stored_files(parts, tmp_path):
    eng, net, ex, work = parts
    store = FakeStore(tmp_path / "store")
    clock = FakeClock()
    p = make_pool(parts, size=1, template_max_age=100, clock=clock, _store=store)
    async with p:
        old = p._tmpl
        old.restoring += 1  # as if a restore from the stored files were in flight
        vm = pool_mod._VM("deadbeef0001", 999, tmpl=old)
        p._live[vm.vm_id] = vm
        try:
            clock.now += 101
            await until(lambda: p._tmpl is not old)
            await asyncio.sleep(0.1)
            assert store.calls.count(("save", 0)) == 1  # not overwritten yet
            old.restoring -= 1
            await until(lambda: store.calls.count(("save", 0)) == 2)
        finally:
            p._live.pop(vm.vm_id, None)
    assert_clean(parts)
