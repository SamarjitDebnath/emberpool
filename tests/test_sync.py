"""SyncSandboxPool on the in-memory fakes. No real VMs.

These tests are plain functions: the blocking API refuses to run in a thread
that is running an event loop.
"""

from __future__ import annotations

import asyncio
import gc
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import pytest

import emberpool
from emberpool import sync as sync_mod
from emberpool._types import ExecResult, FilePolicy, IsolationError, PoolExhausted, PoolStats, Result
from emberpool.sync import SyncSandboxPool
from tests.fakes import FakeEngine, FakeExecClient, FakeNetPolicy

THREAD = "emberpool-sync"


def loop_threads() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == THREAD]


@pytest.fixture(autouse=True)
def no_thread_left_behind():
    assert loop_threads() == []
    yield
    assert loop_threads() == []
    assert len(sync_mod._open) == 0


@pytest.fixture
def parts(tmp_path: Path, test_prefix: str):
    return FakeEngine(), FakeNetPolicy(prefix=test_prefix), FakeExecClient(), tmp_path


def make(parts, size: int = 2, **kwargs) -> SyncSandboxPool:
    eng, net, ex, tmp = parts
    p = SyncSandboxPool(size, _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp, **kwargs)
    p._pool._retry_min = 0.01
    p._pool._retry_max = 0.05
    return p


def assert_clean(parts) -> None:
    eng, net, _, _ = parts
    assert eng.leaks() == []
    assert net.leaks() == []


@dataclass
class HangingExec(FakeExecClient):
    """A run that ignores the host's deadline and cancellation until released."""

    release: threading.Event = field(default_factory=threading.Event)
    started: threading.Event = field(default_factory=threading.Event)

    async def run(self, vsock_path, code, timeout, *, files=None) -> ExecResult:
        self.started.set()
        while not self.release.is_set():
            try:
                await asyncio.sleep(0.02)
            except asyncio.CancelledError:
                pass
        return ExecResult("late\n", "", 0)


# --------------------------------------------------------------------------
# Surface and arguments
# --------------------------------------------------------------------------


def test_exported():
    assert emberpool.SyncSandboxPool is SyncSandboxPool
    assert "SyncSandboxPool" in emberpool.__all__


@pytest.mark.parametrize(
    "kwargs",
    [
        {"size": 0},
        {"size": True},
        {"size": 2, "max_size": 3},
        {"size": None},
        {"size": 1, "network": "allow:"},
        {"size": 1, "files": {"inbound": True}},
    ],
)
def test_bad_arguments_raise_before_anything_starts(parts, kwargs):
    eng, net, ex, tmp = parts
    with pytest.raises((TypeError, ValueError)):
        SyncSandboxPool(**kwargs, _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp)
    assert eng.calls == []


def test_bad_run_arguments(parts):
    with make(parts) as p:
        with pytest.raises((TypeError, ValueError)):
            p.run("print(1)", timeout=0)
        with pytest.raises(TypeError):
            p.run("print(1)", timeout="5")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            p.run(b"print(1)")  # type: ignore[arg-type]
        assert p.run("print(1)").exit_code == 0  # nothing was used up


# --------------------------------------------------------------------------
# Lifecycle
# --------------------------------------------------------------------------


def test_context_manager_runs_and_cleans_up(parts):
    eng, _, ex, _ = parts
    with make(parts) as p:
        assert len(loop_threads()) == 1
        r = p.run("print(1)", 10)
        assert isinstance(r, Result)
        assert (r.stdout, r.exit_code, r.error, r.timed_out) == ("ran: print(1)\n", 0, None, False)
        s = p.stats()
        assert isinstance(s, PoolStats)
        assert s.max_size is None and s.restores_total >= 2
        assert 0 < ex.calls[0][2] <= 10  # the run's deadline, less the wait for a VM
    assert_clean(parts)
    assert eng.running() == []


def test_start_and_close(parts):
    p = make(parts, size=1)
    assert p.start() is p
    try:
        assert p.run("x").stdout == "ran: x\n"
    finally:
        p.close()
    assert_clean(parts)


def test_close_is_idempotent_and_final(parts):
    p = make(parts)
    p.start()
    p.close()
    p.close()
    with pytest.raises(RuntimeError, match="not open"):
        p.run("print(1)")
    with pytest.raises(RuntimeError, match="not open"):
        p.stats()
    with pytest.raises(RuntimeError, match="only once"):
        p.start()
    assert_clean(parts)


def test_close_before_start(parts):
    p = make(parts)
    p.close()
    p.close()
    with pytest.raises(RuntimeError, match="only once"):
        p.start()
    with pytest.raises(RuntimeError, match="not open"):
        p.run("x")
    assert parts[0].calls == []


def test_run_before_start(parts):
    p = make(parts)
    with pytest.raises(RuntimeError, match="not open"):
        p.run("x")
    p.close()


def test_start_failure_leaves_nothing(parts):
    eng = parts[0]
    eng.fail_build = True
    p = make(parts)
    with pytest.raises(IsolationError, match="template build failed"):
        p.start()
    assert loop_threads() == []
    assert_clean(parts)
    with pytest.raises(RuntimeError):
        p.run("x")
    p.close()  # still idempotent


def test_start_failure_in_context_manager(parts):
    parts[0].vmgenid_ok = False
    with pytest.raises(IsolationError):
        with make(parts):
            pytest.fail("entered a pool whose start failed")
    assert_clean(parts)


def test_start_timeout_tears_down(parts):
    eng = parts[0]
    eng.restore_delay = 5.0
    p = make(parts)
    p._start_timeout = 0.2
    t0 = time.monotonic()
    with pytest.raises(TimeoutError, match="start did not finish"):
        p.start()
    assert time.monotonic() - t0 < 5.0
    assert_clean(parts)


def test_exit_hook_closes_open_pools(parts):
    p = make(parts)
    p.start()
    assert p in sync_mod._open
    sync_mod._close_open_pools()
    assert p not in sync_mod._open
    with pytest.raises(RuntimeError, match="not open"):
        p.run("x")
    assert_clean(parts)


EXIT_SCRIPT = """
import atexit, sys, tempfile
from pathlib import Path
from emberpool import SyncSandboxPool
from tests.fakes import FakeEngine, FakeExecClient, FakeNetPolicy

eng, net = FakeEngine(), FakeNetPolicy(prefix="ep-t")
def report():  # atexit hooks run after the pool's exit hook
    print("leaks", eng.leaks(), net.leaks(), "kills", sum(c[0] == "kill" for c in eng.calls), flush=True)
atexit.register(report)
pool = SyncSandboxPool(2, _engine=eng, _netpolicy=net, _exec=FakeExecClient(),
                       _workdir=Path(tempfile.mkdtemp()))
pool.start()
print(pool.run("x").stdout.strip(), flush=True)
del pool  # dropped while open: the loop thread keeps it until exit
"""


def test_open_pool_is_closed_at_interpreter_exit():
    root = Path(__file__).resolve().parents[1]
    out = subprocess.run(
        [sys.executable, "-c", EXIT_SCRIPT], cwd=root, capture_output=True, text=True, timeout=60
    )
    assert out.returncode == 0, out.stderr
    lines = out.stdout.splitlines()
    assert lines[0] == "ran: x"
    assert lines[1].startswith("leaks [] [] kills ") and not lines[1].endswith(" 0"), out.stdout


def test_exit_hook_holds_pools_weakly(parts):
    p = make(parts)
    p.close()  # never started: never tracked
    assert len(sync_mod._open) == 0
    with make(parts) as q:
        assert list(sync_mod._open) == [q]
    assert len(sync_mod._open) == 0


# --------------------------------------------------------------------------
# Threads
# --------------------------------------------------------------------------


def test_concurrent_runs_from_eight_threads(parts):
    eng, _, ex, _ = parts
    ex.delay = 0.05
    with make(parts, size=2) as p:
        with ThreadPoolExecutor(8) as workers:
            results = list(workers.map(lambda i: p.run(f"print({i})", 30), range(8)))
        assert [r.stdout for r in results] == [f"ran: print({i})\n" for i in range(8)]
        assert all(r.exit_code == 0 and r.error is None for r in results)
        vms = {path for path, _, _ in ex.calls}
        assert len(vms) == 8  # one fresh VM per run
    assert_clean(parts)


def test_runs_from_many_threads_against_an_elastic_pool(parts):
    eng, net, ex, tmp = parts
    ex.delay = 0.05
    p = SyncSandboxPool(max_size=3, min_size=1, _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp)
    with p:
        with ThreadPoolExecutor(8) as workers:
            results = list(workers.map(lambda i: p.run(str(i), 30), range(8)))
        assert all(r.exit_code == 0 for r in results)
        assert p.stats().max_size == 3
    assert_clean(parts)


# --------------------------------------------------------------------------
# Errors propagate
# --------------------------------------------------------------------------


def test_pool_exhausted_propagates(parts):
    eng = parts[0]
    with make(parts, size=1) as p:
        eng.fail_restore = True  # no replacement ever comes
        assert p.run("first").exit_code == 0
        with pytest.raises(PoolExhausted) as info:
            p.run("second", timeout=0.2)
        assert isinstance(info.value, TimeoutError)
        assert info.value.ready == 0
    assert_clean(parts)


def test_files_without_policy_raise_value_error(parts):
    with make(parts) as p:
        with pytest.raises(ValueError):
            p.run("x", files={"a.txt": b"1"})
        with pytest.raises(ValueError):
            p.run("x", outputs=["a.txt"])
        assert parts[2].calls == []  # no VM was used
        assert p.stats().running == 0
    assert_clean(parts)


def test_files_with_policy(parts):
    _, _, ex, _ = parts
    with make(parts, files=FilePolicy(inbound=True)) as p:
        r = p.run("x", files={"a.txt": b"1"})
    assert r.exit_code == 0
    assert ex.files == [{"a.txt": b"1"}]
    assert [f.path for f in r.files_in] == ["a.txt"]


def test_agent_failure_is_a_result(parts):
    parts[2].fail = True
    with make(parts) as p:
        r = p.run("x")
    assert r.error == "agent" and r.exit_code == -1


# --------------------------------------------------------------------------
# Inside a running event loop
# --------------------------------------------------------------------------


def test_calls_from_a_running_loop_raise(parts):
    p = make(parts)

    async def try_start() -> None:
        p.start()

    with pytest.raises(RuntimeError, match="async API"):
        asyncio.run(try_start())
    assert loop_threads() == []

    with p:

        async def try_run() -> None:
            p.run("x")

        async def try_stats() -> None:
            p.stats()

        with pytest.raises(RuntimeError, match="async API"):
            asyncio.run(try_run())
        with pytest.raises(RuntimeError, match="async API"):
            asyncio.run(try_stats())
        assert p.run("x").exit_code == 0  # still usable
    assert_clean(parts)


def test_close_from_the_pools_own_loop_raises(parts):
    with make(parts) as p:

        async def close_inside() -> None:
            p.close()

        assert p._loop is not None
        fut = asyncio.run_coroutine_threadsafe(close_inside(), p._loop)
        with pytest.raises(RuntimeError, match="own loop"):
            fut.result(5)


# --------------------------------------------------------------------------
# Bounded waits when a run hangs
# --------------------------------------------------------------------------


@pytest.fixture
def hung(parts):
    """A pool of one whose runs hang. Afterwards the hung coroutine, stranded
    on the closed loop, is collected here, inside the test."""
    eng, net, _, tmp = parts
    ex = HangingExec()
    p = SyncSandboxPool(1, _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp)
    p._run_margin = 0.3
    p._settle_timeout = 0.3
    p._close_timeout = 5.0
    p._join_timeout = 2.0
    yield p, ex
    ex.release.set()
    p.close()
    del p, ex
    gc.collect()


HUNG = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")


@HUNG
def test_hanging_run_wait_is_bounded(hung):
    p, ex = hung
    with p:
        t0 = time.monotonic()
        with pytest.raises(TimeoutError, match="run did not finish"):
            p.run("x", timeout=0.2)
        assert time.monotonic() - t0 < 3.0
        t0 = time.monotonic()
    assert time.monotonic() - t0 < 3.0  # close: bounded although the run never ends


@HUNG
def test_close_while_a_run_hangs_is_bounded(hung):
    p, ex = hung
    errors: list[BaseException] = []

    def caller() -> None:
        try:
            p.run("x", timeout=60)
        except BaseException as e:
            errors.append(e)

    p.start()
    worker = threading.Thread(target=caller)
    worker.start()
    assert ex.started.wait(5)
    t0 = time.monotonic()
    p.close()
    assert time.monotonic() - t0 < 4.0
    p.close()  # idempotent
    worker.join(5)
    assert not worker.is_alive()
    assert len(errors) == 1 and isinstance(errors[0], RuntimeError)
