"""Elastic SandboxPool (max_size and friends) on the in-memory fakes. No real VMs."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from pathlib import Path

import pytest

import emberpool
from emberpool import pool as pool_mod
from emberpool._types import IsolationError, PoolExhausted, PoolStats, Template, VMHandle
from emberpool.pool import SandboxPool
from tests.fakes import FakeEngine, FakeExecClient, FakeNetPolicy


def vm_of(path: Path) -> str:
    return path.parent.name


@dataclass
class CountingEngine(FakeEngine):
    """Records how many restores run at once and the most VMs alive at once."""

    in_flight: int = 0
    max_in_flight: int = 0
    max_alive: int = 0
    restored: list[str] = field(default_factory=list)

    async def restore(self, template: Template, vm_id: str, netns: str) -> VMHandle:
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            handle = await super().restore(template, vm_id, netns)
        finally:
            self.in_flight -= 1
        self.restored.append(vm_id)
        self.max_alive = max(self.max_alive, len(self.running()))
        return handle


@pytest.fixture
def parts(tmp_path: Path, test_prefix: str):
    return CountingEngine(), FakeNetPolicy(prefix=test_prefix), FakeExecClient(), tmp_path


def make(parts, **kw) -> SandboxPool:
    eng, net, ex, tmp = parts
    kw.setdefault("max_size", 3)
    p = SandboxPool(_engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp, **kw)
    p._retry_min = 0.01
    p._retry_max = 0.05
    return p


async def settle(p: SandboxPool) -> None:
    for _ in range(50):
        while p._pending:
            await asyncio.gather(*list(p._pending), return_exceptions=True)
        await asyncio.sleep(0)
    for _ in range(10):
        await asyncio.sleep(0)


async def until(cond, timeout: float = 2.0) -> None:
    async with asyncio.timeout(timeout):
        while not cond():
            await asyncio.sleep(0.002)


def assert_clean(eng: FakeEngine, net: FakeNetPolicy) -> None:
    assert eng.leaks() == []
    assert net.leaks() == []


def total(p: SandboxPool) -> int:
    s = p.stats()
    return s.ready + s.running + s.restoring + len(p._shrinking)


# --------------------------------------------------------------------------
# Arguments
# --------------------------------------------------------------------------


def test_exports():
    assert emberpool.PoolExhausted is PoolExhausted
    assert emberpool.PoolStats is PoolStats
    assert issubclass(PoolExhausted, TimeoutError)


@pytest.mark.parametrize(
    "kw",
    [
        {"min_size": 1},
        {"max_size": 3, "size": 2},
        {"size": 2, "min_size": 1},
        {"size": 2, "idle_ttl": None},
        {"size": 2, "low_water": 1},
        {"size": 2, "refill_concurrency": 1},
        {"max_size": None},
        {},
        {"max_size": True},
        {"max_size": 2.0},
        {"max_size": "3"},
        {"max_size": 3, "min_size": False},
        {"max_size": 3, "low_water": 1.0},
        {"max_size": 3, "refill_concurrency": True},
        {"max_size": 3, "idle_ttl": True},
        {"max_size": 3, "idle_ttl": "5"},
    ],
)
def test_type_errors(parts, kw):
    eng, net, _, _ = parts
    with pytest.raises(TypeError):
        make(parts, **kw) if "max_size" in kw or "size" in kw else SandboxPool(
            _engine=eng, _netpolicy=net, _exec=FakeExecClient(), _workdir=parts[3], **kw
        )
    assert eng.calls == [] and net.calls == []


@pytest.mark.parametrize(
    "kw",
    [
        {"max_size": 0},
        {"max_size": pool_mod.MAX_POOL_SIZE + 1},
        {"max_size": 3, "min_size": -1},
        {"max_size": 3, "min_size": 4},
        {"max_size": 3, "min_size": 2, "low_water": 1},
        {"max_size": 3, "low_water": 4},
        {"max_size": 3, "refill_concurrency": 0},
        {"max_size": 3, "refill_concurrency": pool_mod.MAX_REFILL_CONCURRENCY + 1},
        {"max_size": 3, "idle_ttl": 0},
        {"max_size": 3, "idle_ttl": -1},
        {"max_size": 3, "idle_ttl": float("nan")},
        {"max_size": 3, "idle_ttl": float("inf")},
        {"max_size": 3, "idle_ttl": pool_mod.MAX_IDLE_TTL + 1},
    ],
)
def test_value_errors(parts, kw):
    eng, net, _, _ = parts
    with pytest.raises(ValueError):
        make(parts, **kw)
    assert eng.calls == [] and net.calls == []


def test_defaults(parts):
    p = make(parts, max_size=5)
    assert (p._min, p._low, p._conc, p._ttl) == (1, 1, 2, 300.0)
    assert p.size is None
    p = make(parts, max_size=5, min_size=3, idle_ttl=None)
    assert (p._min, p._low, p._ttl) == (3, 3, None)


async def test_fixed_mode_stats_and_size(parts):
    eng, net, ex, tmp = parts
    async with SandboxPool(2, _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp) as p:
        assert p.size == 2
        s = p.stats()
        assert s == PoolStats(2, 0, 0, 0, None, 2, 0, 0, 0)
        await p.run("x", 5)
        await settle(p)
        s = p.stats()
        assert (s.ready, s.running, s.restores_total, s.max_size) == (2, 0, 3, None)
        assert p._reaper is None
    assert_clean(eng, net)


# --------------------------------------------------------------------------
# Startup
# --------------------------------------------------------------------------


async def test_starts_with_min_size_ready(parts):
    eng, net, ex, _ = parts
    async with make(parts, max_size=4, min_size=2) as p:
        await settle(p)
        assert p.stats().ready == 2
        assert sum(op == "check_vmgenid" for op, _ in eng.calls) == 1
        # No checkout yet: the pool does not grow on its own.
        assert len(eng.running()) == 2
    assert_clean(eng, net)


async def test_min_size_zero_still_probes_and_serves(parts):
    eng, net, ex, _ = parts
    async with make(parts, max_size=2, min_size=0) as p:
        assert sum(op == "check_vmgenid" for op, _ in eng.calls) == 1
        assert eng.running() == [] and p.stats().ready == 0
        r = await p.run("x", 5)
        assert r.exit_code == 0
    assert_clean(eng, net)


async def test_min_size_zero_fails_closed_on_vmgenid(parts):
    eng, net, ex, _ = parts
    eng.vmgenid_ok = False
    with pytest.raises(IsolationError, match="vmgenid"):
        async with make(parts, max_size=2, min_size=0):
            pytest.fail("pool started")
    assert_clean(eng, net)


async def test_failed_initial_restore_refuses_to_start(parts):
    eng, net, ex, _ = parts
    orig = eng.restore
    count = 0

    async def restore(template, vm_id, netns):
        nonlocal count
        count += 1
        if count == 3:  # probe, then the second of three initial restores
            raise IsolationError("fake: restore failed")
        return await orig(template, vm_id, netns)

    eng.restore = restore  # type: ignore[method-assign]
    with pytest.raises(IsolationError, match="restore failed"):
        async with make(parts, max_size=4, min_size=3):
            pytest.fail("pool started")
    assert_clean(eng, net)


# --------------------------------------------------------------------------
# Growth
# --------------------------------------------------------------------------


async def test_burst_grows_to_max_size_and_never_past_it(parts):
    eng, net, ex, _ = parts
    ex.delay = 0.03
    eng.restore_delay = 0.005
    async with make(parts, max_size=4, min_size=1, refill_concurrency=4, idle_ttl=None) as p:
        peak = 0

        async def watch() -> None:
            nonlocal peak
            while True:
                assert total(p) <= 4
                peak = max(peak, len(eng.running()))
                await asyncio.sleep(0)

        watcher = asyncio.create_task(watch())
        results = await asyncio.gather(*(p.run(f"print({i})", 10) for i in range(20)))
        if watcher.done():
            watcher.result()  # raises the watcher's failed assertion
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)
        assert all(r.exit_code == 0 for r in results)
        assert len({vm_of(c[0]) for c in ex.calls}) == 20  # fresh VM per run
        assert peak == 4  # it did grow to the cap, and no further
        assert eng.max_alive <= 4
        await settle(p)
        assert total(p) <= 4
    assert_clean(eng, net)


async def test_concurrent_runs_all_served_with_one_ready(parts):
    eng, net, ex, _ = parts
    ex.delay = 0.05
    async with make(parts, max_size=3, min_size=1) as p:
        rs = await asyncio.gather(*(p.run("x", 5) for _ in range(3)))
        assert [r.exit_code for r in rs] == [0, 0, 0]
        assert len({vm_of(c[0]) for c in ex.calls}) == 3
    assert_clean(eng, net)


async def test_low_water_triggers_refill(parts):
    eng, net, ex, _ = parts
    async with make(parts, max_size=8, min_size=1, low_water=2, refill_concurrency=8, idle_ttl=None) as p:
        await settle(p)
        assert p.stats().ready == 1  # idle: min_size only
        async with p.checkout(5):
            await settle(p)
            # Active and ready fell to/below low_water: keep low_water + 1.
            assert p.stats().ready == 3
            async with p.checkout(5):
                assert p.stats().ready == 2  # fell to low_water
                await settle(p)
                assert p.stats().ready == 3
        await settle(p)
        assert p.stats().ready == 3 and p.stats().running == 0
    assert_clean(eng, net)


async def test_refill_concurrency_is_honoured(parts):
    eng, net, ex, _ = parts
    eng.restore_delay = 0.02
    ex.delay = 0.01
    async with make(parts, max_size=8, min_size=0, refill_concurrency=2, idle_ttl=None) as p:
        eng.max_in_flight = 0
        rs = await asyncio.gather(*(p.run("x", 10) for _ in range(6)))
        assert all(r.exit_code == 0 for r in rs)
        assert eng.max_in_flight == 2
    assert_clean(eng, net)


async def test_waiters_are_served_first_in_first_out(parts):
    eng, net, ex, _ = parts
    order: list[str] = []
    async with make(parts, max_size=1, min_size=1) as p:
        async with p.checkout(5):
            async def caller(name: str) -> None:
                async with p.checkout(5):
                    order.append(name)

            tasks = []
            for name in "abcde":
                tasks.append(asyncio.create_task(caller(name)))
                await until(lambda: p.stats().waiting == len(tasks))
        await asyncio.gather(*tasks)
    assert order == list("abcde")
    assert_clean(eng, net)


async def test_fixed_mode_waiters_fifo_without_barging(parts):
    eng, net, ex, tmp = parts
    order: list[str] = []
    async with SandboxPool(1, _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp) as p:
        eng.restore_delay = 0.02
        async with p.checkout(5):
            async def caller(name: str) -> None:
                async with p.checkout(5):
                    order.append(name)

            tasks = [asyncio.create_task(caller("a"))]
            await until(lambda: p.stats().waiting == 1)
            tasks.append(asyncio.create_task(caller("b")))
            await until(lambda: p.stats().waiting == 2)
        await asyncio.gather(*tasks)
    assert order == ["a", "b"]
    assert_clean(eng, net)


# --------------------------------------------------------------------------
# PoolExhausted
# --------------------------------------------------------------------------


async def test_pool_exhausted_counts(parts):
    eng, net, ex, _ = parts
    async with make(parts, max_size=2, min_size=1) as p:
        async with p.checkout(5), p.checkout(5):
            waits = p.stats().waits_total
            other = asyncio.create_task(p.run("other", 0.5))
            await until(lambda: p.stats().waiting == 1)
            with pytest.raises(PoolExhausted, match="no idle sandbox") as info:
                await p.run("x", 0.05)
            e = info.value
            assert isinstance(e, TimeoutError)
            assert (e.ready, e.running, e.restoring, e.waiting, e.max_size) == (0, 2, 0, 1, 2)
            with pytest.raises(TimeoutError):
                await other
        assert p.stats().waits_total == waits + 2
        assert p.stats().waiting == 0
        assert not any(c[1] in ("x", "other") for c in ex.calls)
    assert_clean(eng, net)


async def test_pool_exhausted_in_fixed_mode(parts):
    eng, net, ex, tmp = parts
    async with SandboxPool(1, _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp) as p:
        eng.restore_delay = 5
        async with p.checkout(5):
            with pytest.raises(PoolExhausted) as info:
                async with p.checkout(0.05):
                    pass
        e = info.value
        assert (e.ready, e.running, e.restoring, e.waiting, e.max_size) == (0, 1, 1, 0, None)
    assert_clean(eng, net)


async def test_pool_exhausted_names_last_restore_error(parts):
    eng, net, ex, _ = parts
    async with make(parts, max_size=2, min_size=0) as p:
        eng.fail_restore = True
        with pytest.raises(PoolExhausted, match="last restore failed") as info:
            await p.run("x", 0.2)
        assert info.value.restoring >= 1
        assert p.stats().restore_failures_total >= 1
        eng.fail_restore = 0
        assert (await p.run("y", 5)).exit_code == 0
    assert_clean(eng, net)


# --------------------------------------------------------------------------
# Idle shrink
# --------------------------------------------------------------------------


async def test_idle_shrink_to_min_size(parts):
    eng, net, ex, _ = parts
    ex.delay = 0.02
    async with make(parts, max_size=4, min_size=1, low_water=3, refill_concurrency=4, idle_ttl=0.1) as p:
        await asyncio.gather(*(p.run("x", 5) for _ in range(4)))
        await settle(p)
        assert p.stats().ready == 4  # grown while active
        await until(lambda: p.stats().ready == 1 and not p._shrinking)
        s = p.stats()
        assert s.shrinks_total == 3 and s.running == 0
        assert len(eng.running()) == 1 and len(net.handles) == 1
        # Shrunk VMs went through the full teardown.
        for vm_id in eng.restored:
            if vm_id not in eng.running():
                assert ("cleanup", vm_id) in eng.calls
                assert ("drain", vm_id) in net.calls and ("teardown", vm_id) in net.calls
        await asyncio.sleep(0.3)
        assert p.stats().ready == 1  # stays at min_size, no grow/shrink loop
        assert (await p.run("again", 5)).exit_code == 0
    assert_clean(eng, net)
    assert len(p._free_indexes) == pool_mod.MAX_UPLINKS


async def test_no_shrink_below_min_size_or_of_checked_out_vms(parts):
    eng, net, ex, _ = parts
    async with make(parts, max_size=6, min_size=2, low_water=3, refill_concurrency=6, idle_ttl=0.05) as p:
        async with p.checkout(5) as a, p.checkout(5) as b:
            await settle(p)
            await asyncio.sleep(0.3)  # well past idle_ttl
            await until(lambda: not p._shrinking)
            assert p.stats().ready == 2
            assert p.stats().running == 2
            assert a.vm_id in eng.running() and b.vm_id in eng.running()
            ra, rb = await a.run("a", 5), await b.run("b", 5)
            assert (ra.exit_code, ra.error, rb.exit_code, rb.error) == (0, None, 0, None)
        assert p.stats().shrinks_total >= 1
    assert_clean(eng, net)


async def test_idle_ttl_none_never_shrinks(parts):
    eng, net, ex, _ = parts
    async with make(parts, max_size=4, min_size=1, low_water=2, idle_ttl=None) as p:
        await p.run("x", 5)
        await settle(p)
        await asyncio.sleep(0.1)
        assert p.stats().ready == 3 and p.stats().shrinks_total == 0
        assert p._reaper is None
    assert_clean(eng, net)


async def test_shrink_never_races_a_checkout(parts):
    eng, net, ex, _ = parts
    shrunk: set[str] = set()
    async with make(parts, max_size=5, min_size=1, low_water=4, refill_concurrency=5, idle_ttl=0.03) as p:
        orig = p._destroy

        def destroy(vm):
            if vm.vm_id in p._shrinking:
                shrunk.add(vm.vm_id)
            return orig(vm)

        p._destroy = destroy  # type: ignore[method-assign]
        for i in range(15):
            await p.run("warm", 5)
            await settle(p)
            # Land checkouts on both sides of the idle deadline.
            await asyncio.sleep(0.025 + (i % 5) * 0.003)
            rs = await asyncio.gather(*(p.run(str(n), 5) for n in range(3)))
            assert all(r.exit_code == 0 and r.error is None for r in rs)
        await asyncio.sleep(0.1)
        used = {vm_of(c[0]) for c in ex.calls}
        assert shrunk, "the reaper never ran"
        assert shrunk.isdisjoint(used)
    assert_clean(eng, net)


async def test_shrink_directly_after_take_spares_the_taken_vm(parts):
    eng, net, ex, _ = parts
    async with make(parts, max_size=4, min_size=0, low_water=2, idle_ttl=None) as p:
        await p.run("x", 5)
        await settle(p)
        ready = {vm.vm_id for vm in p._idle}
        vm = await p._take(5)
        p._shrink()  # min_size 0: everything ready goes
        assert vm.vm_id in ready and vm.vm_id not in p._shrinking
        assert vm.destroy_task is None
        await p._destroy(vm)
    assert_clean(eng, net)


# --------------------------------------------------------------------------
# Stats through a scenario
# --------------------------------------------------------------------------


async def test_stats_through_a_scenario(parts):
    eng, net, ex, _ = parts
    async with make(parts, max_size=3, min_size=1, low_water=1, refill_concurrency=2, idle_ttl=0.1) as p:
        assert p.stats() == PoolStats(1, 0, 0, 0, 3, 1, 0, 0, 0)
        async with p.checkout(5):
            s = p.stats()
            assert (s.ready, s.running, s.max_size) == (0, 1, 3)
            assert s.restoring == 2  # low_water + 1 = 2 wanted, concurrency 2
            await settle(p)
            assert p.stats().ready == 2 and p.stats().restores_total == 3
        await settle(p)
        assert p.stats().running == 0
        await until(lambda: p.stats().ready == 1 and not p._shrinking)
        s = p.stats()
        assert s == PoolStats(1, 0, 0, 0, 3, 3, 0, 0, 1)
    assert_clean(eng, net)


# --------------------------------------------------------------------------
# Errors during growth and shrink
# --------------------------------------------------------------------------


async def test_failing_restores_during_growth(parts):
    eng, net, ex, _ = parts
    ex.delay = 0.01
    async with make(parts, max_size=3, min_size=1) as p:
        eng.fail_restore = 4
        rs = await asyncio.gather(*(p.run("x", 5) for _ in range(5)))
        assert all(r.exit_code == 0 for r in rs)
        assert p.stats().restore_failures_total == 4
        assert eng.max_alive <= 3
    assert_clean(eng, net)


async def test_failing_net_setup_during_growth(parts):
    eng, net, ex, _ = parts
    async with make(parts, max_size=3, min_size=1) as p:
        net.fail_setup = 2
        rs = await asyncio.gather(*(p.run("x", 5) for _ in range(3)))
        assert all(r.exit_code == 0 for r in rs)
        assert p.stats().restore_failures_total == 2
    assert_clean(eng, net)


async def test_failing_teardown_during_shrink_retires_index(parts, caplog):
    eng, net, ex, tmp = parts

    class BadTeardown(FakeNetPolicy):
        async def teardown(self, handle):
            await super().teardown(handle)
            raise OSError("teardown failed")

    net = BadTeardown(prefix=net.prefix)
    p = SandboxPool(
        max_size=3, min_size=1, low_water=2, idle_ttl=0.05,
        _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp,
    )
    async with p:
        await p.run("x", 5)
        await settle(p)
        await until(lambda: p.stats().ready == 1 and not p._shrinking)
        assert p.stats().shrinks_total == 2
        assert (await p.run("y", 5)).exit_code == 0
    assert_clean(eng, net)
    assert "teardown failed" in caplog.text


async def test_shutdown_during_shrink_and_growth(parts):
    eng, net, ex, tmp = parts

    class SlowCleanup(CountingEngine):
        async def cleanup(self, vm):
            await asyncio.sleep(0.05)
            await super().cleanup(vm)

    eng = SlowCleanup()
    p = SandboxPool(
        max_size=4, min_size=0, low_water=3, refill_concurrency=4, idle_ttl=0.02,
        _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp,
    )
    async with p:
        await p.run("x", 5)
        await until(lambda: bool(p._shrinking) or p.stats().shrinks_total > 0)
        eng.restore_delay = 1
        waiter = asyncio.create_task(p.run("y", 5))
        await asyncio.sleep(0.01)
    with pytest.raises(RuntimeError):
        await waiter
    assert_clean(eng, net)
    assert p._reaper is not None and p._reaper.done()


async def test_cancelled_waiter_is_removed(parts):
    eng, net, ex, _ = parts
    async with make(parts, max_size=1, min_size=1) as p:
        async with p.checkout(5):
            t = asyncio.create_task(p.run("x", 5))
            await until(lambda: p.stats().waiting == 1)
            t.cancel()
            with pytest.raises(asyncio.CancelledError):
                await t
            assert p.stats().waiting == 0 and not p._waiters
        r = await p.run("y", 5)
        assert r.exit_code == 0
    assert_clean(eng, net)


async def test_event_stream_failure_fails_waiters(tmp_path, test_prefix):
    class Broken(FakeNetPolicy):
        trip: asyncio.Event | None = None

        async def events(self):
            assert self.trip is not None
            await self.trip.wait()
            raise OSError("log gone")
            yield  # pragma: no cover

    eng, net = FakeEngine(), Broken(prefix=test_prefix)
    net.trip = asyncio.Event()
    p = SandboxPool(max_size=1, _engine=eng, _netpolicy=net, _exec=FakeExecClient(), _workdir=tmp_path)
    async with p:
        async with p.checkout(5):
            t = asyncio.create_task(p.run("x", 5))
            await until(lambda: p.stats().waiting == 1)
            net.trip.set()
            with pytest.raises(IsolationError, match="event stream"):
                await t
    assert_clean(eng, net)
