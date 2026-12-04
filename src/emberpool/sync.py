"""SyncSandboxPool: the blocking API, for scripts, notebooks and frameworks
that call tools from worker threads.

A thin wrapper around SandboxPool. It owns one private event loop in one
daemon thread, and the async pool lives on that loop. Isolation is exactly
SandboxPool's: nothing here creates, configures or tears down a VM itself.

Every blocking wait is bounded (rule 13): start by `_start_timeout`, a run by
its own timeout plus `_run_margin`, stats by `_stats_timeout`, close by
`_close_timeout` plus `_join_timeout`. A wait that runs out cancels the work
on the loop and raises.

Calling start, run or stats from a thread that is running an event loop
raises RuntimeError: it would block that loop, or deadlock on the pool's own.
"""

from __future__ import annotations

import asyncio
import atexit
import concurrent.futures
import concurrent.futures.thread  # noqa: F401  # its exit hook must be registered before ours
import logging
import threading
import weakref
from collections.abc import Coroutine, Mapping, Sequence
from types import TracebackType
from typing import Any, Literal, Self, TypeVar

from emberpool._settings import Settings
from emberpool._types import FilePolicy, PoolStats, Result
from emberpool.pool import _UNSET, DEFAULT_TIMEOUT, SandboxPool, _check_timeout

__all__ = ["SyncSandboxPool"]

log = logging.getLogger(__name__)

T = TypeVar("T")

_State = Literal["new", "starting", "open", "closing", "closed"]


def _refuse_in_loop(what: str) -> None:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return
    raise RuntimeError(
        f"SyncSandboxPool.{what}() blocks, and this thread is running an event loop; "
        "use the async API instead: `async with SandboxPool(...) as pool: await pool.run(...)`"
    )


class SyncSandboxPool:
    """A SandboxPool with a blocking API.

    Takes exactly SandboxPool's arguments (see SandboxPool) and checks them
    when created, before any thread or VM exists. Use as a context manager:

        with SyncSandboxPool(size=2) as pool:
            result = pool.run("print(1)")

    or call start() and close(). run() and stats() may be called from any
    number of threads at once. A pool still open when the main thread
    finishes is closed as the interpreter shuts down, before non-daemon
    threads are joined: their runs still in progress end with RuntimeError.
    """

    # Bounds on the blocking waits, in seconds. Class attributes so tests can
    # shorten them.
    _start_timeout = 900.0  # template build, VMGenID probe, first restores
    _run_margin = 120.0  # past a run's own timeout: teardown, outputs, trace
    _stats_timeout = 10.0
    _close_timeout = 180.0  # the async pool's shutdown, then tasks settling
    _settle_timeout = 60.0  # each wait for loop tasks to end during close
    _join_timeout = 10.0  # the loop thread stopping

    def __init__(
        self,
        size: int | None = None,
        network: str = "deny",
        settings: Settings | None = None,
        *,
        min_size: int | None = _UNSET,
        max_size: int | None = _UNSET,
        low_water: int | None = _UNSET,
        refill_concurrency: int | None = _UNSET,
        idle_ttl: float | None = _UNSET,
        template_max_age: float | None = None,
        files: FilePolicy | None = None,
        **_internal: Any,
    ) -> None:
        # Built here so bad arguments raise at once, with nothing started.
        # Nothing in SandboxPool's constructor binds to an event loop.
        self._pool = SandboxPool(
            size,
            network,
            settings,
            min_size=min_size,
            max_size=max_size,
            low_water=low_water,
            refill_concurrency=refill_concurrency,
            idle_ttl=idle_ttl,
            template_max_age=template_max_age,
            files=files,
            **_internal,
        )
        self._state: _State = "new"
        self._lock = threading.Lock()  # guards _state and submissions to the loop
        self._close_lock = threading.Lock()  # one teardown at a time
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._enter_task: asyncio.Task[None] | None = None
        # Calls waiting on the loop, failed at close if their work never ends.
        self._calls: set[concurrent.futures.Future[Any]] = set()

    def __repr__(self) -> str:
        return f"<SyncSandboxPool {self._state}>"

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def start(self) -> Self:
        """Start the loop thread and the async pool on it, and wait for the
        pool to be ready. If anything fails, everything started is torn down
        and the error is raised. A pool can be started once."""
        _refuse_in_loop("start")
        with self._lock:
            if self._state != "new":
                raise RuntimeError("a SyncSandboxPool can be started only once")
            _track(self)  # before the thread: a failure here leaves nothing behind
            loop = asyncio.new_event_loop()
            thread = threading.Thread(
                target=_serve, args=(self, loop), name="emberpool-sync", daemon=True
            )
            self._loop, self._thread = loop, thread
            self._state = "starting"
        try:
            thread.start()
            fut = asyncio.run_coroutine_threadsafe(self._enter(), loop)
            self._wait(fut, self._start_timeout, "start")
        except BaseException:
            try:
                self.close()
            except Exception:
                log.exception("emberpool: teardown after a failed start also failed")
            raise
        with self._lock:
            if self._state == "starting":
                self._state = "open"
                return self
        # close() ran in another thread while the pool was starting.
        raise RuntimeError("the pool was closed while it was starting")

    def close(self) -> None:
        """Close the async pool on its loop (every VM is destroyed), then
        stop and join the loop thread. Bounded and idempotent. Runs still in
        progress end with the pool's own error or RuntimeError."""
        if self._thread is not None and threading.current_thread() is self._thread:
            raise RuntimeError("SyncSandboxPool.close() cannot be called from the pool's own loop")
        with self._close_lock:
            with self._lock:
                if self._state == "closed":
                    return
                started = self._state != "new"
                self._state = "closing"
            if not started or self._thread is None or not self._thread.is_alive():
                self._finish_close()  # no loop running: nothing was started on it
                return
            assert self._loop is not None
            error: BaseException | None = None
            fut = asyncio.run_coroutine_threadsafe(self._shutdown(), self._loop)
            try:
                done, _ = concurrent.futures.wait([fut], timeout=self._close_timeout)
            except BaseException:  # interrupted: still stop the loop thread
                fut.cancel()
                self._finish_close()
                raise
            if not done:
                fut.cancel()
                log.error(
                    "emberpool: the pool did not close within %.0f s; stopping its loop anyway",
                    self._close_timeout,
                )
            elif not fut.cancelled() and fut.exception() is not None:
                error = fut.exception()
            self._finish_close()
            if error is not None:
                raise error

    def _finish_close(self) -> None:
        """Stop and join the loop thread (bounded), fail calls whose work never
        ended, close the loop, and mark the pool closed."""
        loop, thread = self._loop, self._thread
        try:
            if loop is not None and thread is not None and thread.is_alive():
                try:
                    loop.call_soon_threadsafe(loop.stop)
                except RuntimeError:
                    pass  # the loop is already closed
                thread.join(self._join_timeout)
            with self._lock:
                self._state = "closed"
                stranded = list(self._calls)
            # Work stuck on the stopped loop: wake its callers (RuntimeError).
            for fut in stranded:
                if fut.cancel():
                    try:
                        fut.set_running_or_notify_cancel()
                    except RuntimeError:
                        pass  # already notified
            if thread is not None and thread.is_alive():
                log.error(
                    "emberpool: the pool's loop thread did not stop within %.0f s", self._join_timeout
                )
            elif loop is not None and not loop.is_closed():
                loop.close()
        finally:
            with self._lock:
                self._state = "closed"
            _untrack(self)

    async def _enter(self) -> None:
        self._enter_task = asyncio.current_task()
        await self._pool.__aenter__()

    async def _shutdown(self) -> None:
        """On the loop: end a start still in progress, close the async pool,
        then let the remaining tasks end, each wait bounded."""
        loop = asyncio.get_running_loop()
        try:
            enter = self._enter_task
            if enter is not None and not enter.done():
                # A cancelled start tears down what it built itself.
                enter.cancel()
                await asyncio.wait({enter}, timeout=self._settle_timeout)
            await self._pool.__aexit__(None, None, None)
        finally:
            me = asyncio.current_task()
            others = {t for t in asyncio.all_tasks(loop) if t is not me}
            if others:
                _, pending = await asyncio.wait(others, timeout=self._settle_timeout)
                for task in pending:
                    task.cancel()
                if pending:
                    _, stuck = await asyncio.wait(pending, timeout=self._settle_timeout)
                    if stuck:
                        log.error("emberpool: %d task(s) did not end at close", len(stuck))
            await loop.shutdown_asyncgens()
            # The timeout argument is new in 3.12; the AbstractEventLoop stub lacks it.
            await loop.shutdown_default_executor(self._settle_timeout)  # type: ignore[call-arg]

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run(
        self,
        code: str,
        timeout: float = DEFAULT_TIMEOUT,
        files: Mapping[str, bytes] | None = None,
        outputs: Sequence[str] | None = None,
    ) -> Result:
        """SandboxPool.run, blocking: run `code` in a fresh VM and return its
        Result. Arguments, errors and the meaning of `timeout` are the async
        run's. The wait is bounded by `timeout` plus a fixed margin; past it
        the run is cancelled (its VM destroyed) and TimeoutError is raised.
        RuntimeError if the pool is not open."""
        _refuse_in_loop("run")
        bound = _check_timeout(timeout) + self._run_margin
        fut = self._submit(self._pool.run(code, timeout, files, outputs))
        return self._wait(fut, bound, "run")

    def stats(self) -> PoolStats:
        """SandboxPool.stats: a snapshot of the pool's counts, taken on its
        loop. RuntimeError if the pool is not open."""
        _refuse_in_loop("stats")
        fut = self._submit(self._stats())
        return self._wait(fut, self._stats_timeout, "stats")

    async def _stats(self) -> PoolStats:
        return self._pool.stats()

    # ------------------------------------------------------------------
    # Submitting to the loop
    # ------------------------------------------------------------------

    def _submit(self, coro: Coroutine[Any, Any, T]) -> concurrent.futures.Future[T]:
        with self._lock:
            if self._state != "open":
                coro.close()
                raise RuntimeError("the pool is not open")
            assert self._loop is not None
            fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
            self._calls.add(fut)
        fut.add_done_callback(self._calls.discard)
        return fut

    @staticmethod
    def _wait(fut: concurrent.futures.Future[T], bound: float, what: str) -> T:
        """The result of `fut`, waited for at most `bound` seconds. On expiry,
        or if the waiting thread is interrupted, the work is cancelled."""
        try:
            done, _ = concurrent.futures.wait([fut], timeout=bound)
        except BaseException:  # KeyboardInterrupt in the waiting thread
            fut.cancel()
            raise
        if not done:
            fut.cancel()
            raise TimeoutError(f"emberpool: {what} did not finish within {bound:.0f} s; cancelled")
        try:
            return fut.result()
        except concurrent.futures.CancelledError:
            raise RuntimeError(f"the pool was closed during {what}") from None


# ----------------------------------------------------------------------
# The loop thread and closing at exit
# ----------------------------------------------------------------------


def _serve(pool: SyncSandboxPool, loop: asyncio.AbstractEventLoop) -> None:
    """The loop thread. It holds `pool` until the loop stops, so an open pool
    stays reachable for the exit hook even if its caller dropped it."""
    asyncio.set_event_loop(loop)
    try:
        loop.run_forever()
    finally:
        asyncio.set_event_loop(None)


# Open pools, held weakly: the exit hook never keeps a pool alive.
_open: weakref.WeakSet[SyncSandboxPool] = weakref.WeakSet()
_open_lock = threading.Lock()
_hooked = False


def _close_open_pools() -> None:
    with _open_lock:
        pools = list(_open)
    for pool in pools:
        try:
            pool.close()
        except Exception:
            log.exception("emberpool: closing a pool at exit failed")


def _track(pool: SyncSandboxPool) -> None:
    global _hooked
    with _open_lock:
        if not _hooked:
            # threading's exit hooks run before the interpreter refuses new
            # executor work (concurrent.futures registers there too, earlier,
            # so ours runs first); atexit hooks run after, too late for a pool
            # whose shutdown uses asyncio.to_thread. atexit is the fallback.
            register = getattr(threading, "_register_atexit", atexit.register)
            register(_close_open_pools)
            _hooked = True
        _open.add(pool)


def _untrack(pool: SyncSandboxPool) -> None:
    with _open_lock:
        _open.discard(pool)
