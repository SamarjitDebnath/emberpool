"""The warm pool: SandboxPool and Sandbox.

The pool codes only against the protocols in `emberpool.engine`. It never talks
to Firecracker, `ip` or `nft` itself.

Lifecycle:

    enter   start the event dispatcher, build the template in a template
            namespace, restore one probe VM and refuse to start unless its
            VMGenID driver is bound, destroy the probe, restore `size` VMs
            (fixed mode) or `min_size` VMs (elastic mode).
    run     take a ready VM (waiting, first in first out, if none is ready),
            start restores in the background, run the code under a host
            deadline, destroy the VM, return its Result.
    exit    stop restores and the reaper, destroy every VM the pool still
            holds, stop the dispatcher, remove the work directory if the
            pool made it.

Two modes. Fixed (`size`): every checkout starts one replacement restore, so
`size` VMs stay ready and checked-out VMs are extra. Elastic (`max_size`):
ready + running + restoring VMs never exceed `max_size`; restores start when
callers wait, when ready VMs fall to `low_water` while the pool is active, or
when ready VMs fall below `min_size`, at most `refill_concurrency` at once.
The pool is active while there was a checkout within `idle_ttl` seconds; once
it is idle, the reaper destroys ready VMs above `min_size`. Shrinking only
ever takes VMs off the ready queue, synchronously, so it cannot race a
checkout, and each shrunk VM goes through the same teardown as after a run.

With a tracer (trace.TraceWriter, internal `_tracer`), each VM's network is
registered with it before the VM is restored, and its trace is finished after
the kill and before the network is torn down. The tracer then owns
NetPolicy.events(); the pool's own dispatcher is not started.

Every VM is destroyed through one memoised task, so a run finishing and the
pool closing at the same time release it exactly once, and the release keeps
going if the awaiting task is cancelled (docs/40-rules.md rule 12).
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import logging
import math
import shutil
import tempfile
from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, Protocol, Self, TypeVar

from emberpool._names import new_vm_id
from emberpool._protocol import MAX_CODE_BYTES, MAX_TIMEOUT
from emberpool._settings import Settings
from emberpool._types import (
    MAX_UPLINKS,
    ConnEvent,
    DnsEvent,
    Event,
    ExecError,
    ExecResult,
    IsolationError,
    NetHandle,
    NetworkPolicy,
    PoolExhausted,
    PoolStats,
    Result,
    Template,
    Trace,
    VMHandle,
)
from emberpool.engine import Engine, ExecClient, NetPolicy

__all__ = ["SandboxPool", "Sandbox", "Result", "PoolExhausted", "PoolStats"]

log = logging.getLogger("emberpool")

T = TypeVar("T")

# Idle VMs plus running ones must fit in the uplink index space, so cap the
# idle count (fixed mode) and the total (elastic max_size) well below it.
MAX_POOL_SIZE = MAX_UPLINKS // 2

# Elastic defaults and bounds.
DEFAULT_MIN_SIZE = 1
DEFAULT_REFILL_CONCURRENCY = 2
MAX_REFILL_CONCURRENCY = 16
DEFAULT_IDLE_TTL = 300.0
# Upper bound on idle_ttl, so the reaper's waits stay finite (rule 13).
MAX_IDLE_TTL = 30 * 86400.0


class _Unset:
    """Marks an argument the caller did not pass."""

    def __repr__(self) -> str:
        return "<unset>"


_UNSET: Any = _Unset()

# Per-VM trace cap. A guest that floods past it gets an error, not a silently
# truncated trace.
MAX_TRACE_EVENTS = 100_000

# exit_code reported when there is no guest result: the host killed the VM, or
# the guest agent did not reply properly.
NO_RESULT_EXIT_CODE = -1

# Result.error values, written by the host only (never guest text).
ERROR_TIMEOUT = "timeout"  # the host killed the VM at the deadline
ERROR_AGENT = "agent"  # the exec channel failed or the reply was not a result

# run() timeout in seconds when the caller does not pass one.
DEFAULT_TIMEOUT = 30.0

# Bounds on each lifecycle call (rule 13). Generous: they only stop a hang.
_BUILD_TIMEOUT = 600.0
_STEP_TIMEOUT = 120.0

# Yields given to the event dispatcher before a VM's trace is closed, so events
# already delivered by NetPolicy.events() are routed to it.
_TRACE_SETTLE_YIELDS = 5

_State = Literal["new", "starting", "open", "closed"]


class _TraceReport(Protocol):
    """What a tracer's finish() returns (trace.TraceReport)."""

    @property
    def trace(self) -> Trace: ...

    @property
    def complete(self) -> bool: ...


class _Tracer(Protocol):
    """Host-side trace collector (trace.TraceWriter). When the pool has one,
    the tracer consumes NetPolicy.events() and adds connection verdicts from
    the nftables log; the pool's own event dispatcher is not started."""

    async def register(self, net: NetHandle) -> None: ...

    async def finish(self, vm_id: str, path: Path | None = None) -> _TraceReport: ...

    def forget(self, vm_id: str) -> None: ...


async def _shielded(aw: Coroutine[Any, Any, T] | asyncio.Future[T]) -> T:
    """Await `aw` to completion even if the caller is cancelled meanwhile, then
    re-raise the cancellation."""
    task = asyncio.ensure_future(aw)
    cancelled = False
    while True:
        try:
            result = await asyncio.shield(task)
            break
        except asyncio.CancelledError:
            if task.done():
                raise
            cancelled = True
    if cancelled:
        raise asyncio.CancelledError
    return result


def _check_timeout(timeout: object) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise TypeError("timeout must be a number of seconds")
    if not math.isfinite(timeout) or not 0 < timeout <= MAX_TIMEOUT:
        raise ValueError(f"timeout must be in (0, {MAX_TIMEOUT}] seconds: {timeout!r}")
    return float(timeout)


def _check_count(name: str, value: object, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    if not lo <= value <= hi:
        raise ValueError(f"{name} must be in {lo}..{hi}: {value}")
    return value


def _check_idle_ttl(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("idle_ttl must be a number of seconds or None")
    if not math.isfinite(value) or not 0 < value <= MAX_IDLE_TTL:
        raise ValueError(f"idle_ttl must be in (0, {MAX_IDLE_TTL}] seconds or None: {value!r}")
    return float(value)


def _check_code(code: object) -> str:
    if not isinstance(code, str):
        raise TypeError("code must be a str")
    if len(code.encode("utf-8", "surrogatepass")) > MAX_CODE_BYTES:
        raise ValueError(f"code is larger than {MAX_CODE_BYTES} bytes")
    return code


@dataclass(eq=False)
class _VM:
    """One VM the pool holds, from net setup to final teardown."""

    vm_id: str
    index: int
    net: NetHandle | None = None
    handle: VMHandle | None = None
    events: list[Event] = field(default_factory=list)
    overflowed: bool = False
    file_changes: tuple[str, ...] = ()
    destroy_task: asyncio.Task[None] | None = None
    registered: bool = False
    report: _TraceReport | None = None


class Sandbox:
    """One checked-out VM, used for a single run.

    Get one from `SandboxPool.checkout()`. It is destroyed when `run` returns
    or when the checkout block exits, whichever comes first.
    """

    __slots__ = ("_pool", "_vm", "_used")

    def __init__(self, pool: SandboxPool, vm: _VM) -> None:
        self._pool = pool
        self._vm = vm
        self._used = False

    @property
    def vm_id(self) -> str:
        return self._vm.vm_id

    def __repr__(self) -> str:
        return f"<Sandbox {self._vm.vm_id}{' used' if self._used else ''}>"

    async def run(self, code: str, timeout: float = DEFAULT_TIMEOUT) -> Result:
        """Run `code` in the guest with a wall-clock limit of `timeout` seconds
        (default 30), enforced by the host killing the VM. The VM is destroyed
        afterwards."""
        _check_code(code)
        _check_timeout(timeout)
        return await self._run(code, timeout)

    async def _run(self, code: str, timeout: float) -> Result:
        if self._used:
            raise RuntimeError("a Sandbox runs code only once")
        self._used = True
        vm = self._vm
        pool = self._pool
        if vm.handle is None or vm.destroy_task is not None:
            raise RuntimeError("sandbox is no longer available")

        reply: ExecResult | None = None
        timed_out = False
        agent_failed = False
        try:
            try:
                async with asyncio.timeout(timeout):
                    reply = await pool._exec.run(vm.handle.vsock_path, code, max(timeout, 0.001))
            except TimeoutError:
                timed_out = True
            except ExecError as exc:
                agent_failed = True
                log.warning("vm %s: exec channel failed: %s", vm.vm_id, type(exc).__name__)
        finally:
            # The host kills: kill is the first step of destroy (rule 14).
            await _shielded(pool._destroy(vm))

        trace = pool._trace_of(vm)
        if timed_out:
            return Result(
                "", "", NO_RESULT_EXIT_CODE, True, trace, vm.file_changes, ERROR_TIMEOUT
            )
        if agent_failed or not isinstance(reply, ExecResult):
            return Result(
                "",
                "emberpool: the guest agent did not return a valid result\n",
                NO_RESULT_EXIT_CODE,
                False,
                trace,
                vm.file_changes,
                ERROR_AGENT,
            )
        return Result(reply.stdout, reply.stderr, reply.exit_code, False, trace, vm.file_changes)


class SandboxPool:
    """A warm pool of restored microVMs.

    Fixed mode, `SandboxPool(size)`: `size` ready VMs are kept; checked-out
    VMs are extra and every checkout starts one replacement restore.

    Elastic mode, `SandboxPool(max_size=M, ...)`: ready + running + restoring
    VMs never exceed `max_size`. `min_size` VMs (default 1) stay ready even
    when idle. While the pool is active, it restores more when ready VMs fall
    to `low_water` (default `min_size`); it also restores for every waiting
    caller. At most `refill_concurrency` restores (default 2) run at once.
    After `idle_ttl` seconds (default 300; None never) without a checkout,
    ready VMs above `min_size` are destroyed. `size` and the elastic
    arguments are exclusive, and one of `size` and `max_size` is required.

    `network` is "deny" (the default) or "allow:<name>,<name>,...".
    `settings` says where the Firecracker and jailer binaries, guest kernel
    and root filesystem are; fields left unset come from EMBERPOOL_*
    environment variables (see Settings). Use as an async context manager.

    The keyword arguments starting with an underscore are internal (tests and
    engine wiring) and not part of the public API.
    """

    _retry_min = 0.1
    _retry_max = 10.0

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
        _engine: Engine | None = None,
        _netpolicy: NetPolicy | None = None,
        _exec: ExecClient | None = None,
        _workdir: Path | None = None,
        _tracer: _Tracer | None = None,
    ) -> None:
        elastic_args = {
            "min_size": min_size,
            "max_size": max_size,
            "low_water": low_water,
            "refill_concurrency": refill_concurrency,
            "idle_ttl": idle_ttl,
        }
        given_elastic = [k for k, v in elastic_args.items() if v is not _UNSET]
        self._fixed: int | None = None
        self._max = self._min = self._low = 0
        self._conc = DEFAULT_REFILL_CONCURRENCY
        self._ttl: float | None = None
        if size is not None:
            if given_elastic:
                raise TypeError(f"size cannot be combined with {', '.join(given_elastic)}")
            self._fixed = _check_count("size", size, 1, MAX_POOL_SIZE)
        else:
            if max_size is _UNSET or max_size is None:
                raise TypeError("pass size (a fixed pool) or max_size (an elastic pool)")
            self._max = _check_count("max_size", max_size, 1, MAX_POOL_SIZE)
            self._min = _check_count(
                "min_size",
                DEFAULT_MIN_SIZE if min_size is _UNSET or min_size is None else min_size,
                0,
                self._max,
            )
            self._low = _check_count(
                "low_water",
                self._min if low_water is _UNSET or low_water is None else low_water,
                self._min,
                self._max,
            )
            self._conc = _check_count(
                "refill_concurrency",
                DEFAULT_REFILL_CONCURRENCY
                if refill_concurrency is _UNSET or refill_concurrency is None
                else refill_concurrency,
                1,
                MAX_REFILL_CONCURRENCY,
            )
            self._ttl = _check_idle_ttl(DEFAULT_IDLE_TTL if idle_ttl is _UNSET else idle_ttl)
        self._policy = NetworkPolicy.parse(network)
        given = (_engine, _netpolicy, _exec)
        # Real backends, started on enter. Settings are checked here, before
        # anything exists, so a bad path fails without side effects.
        self._backends: AbstractAsyncContextManager[Any] | None = None
        self._stack: contextlib.AsyncExitStack | None = None
        if all(g is None for g in given) and _tracer is None and _workdir is None:
            from emberpool import _wiring  # the real backends; tests pass fakes instead

            if settings is not None and not isinstance(settings, Settings):
                raise TypeError("settings must be an emberpool.Settings")
            self._backends = _wiring.settings_backends((settings or Settings()).resolve())
        elif any(g is None for g in given):
            raise TypeError("internal: pass all of _engine, _netpolicy and _exec, or none")
        elif settings is not None:
            raise TypeError("internal: settings and explicit backends are exclusive")
        self._engine: Engine = _engine  # type: ignore[assignment]  # set on enter if None
        self._net: NetPolicy = _netpolicy  # type: ignore[assignment]
        self._exec: ExecClient = _exec  # type: ignore[assignment]
        self._tracer: _Tracer | None = _tracer
        self._given_workdir = _workdir
        self._workdir: Path | None = None
        self._made_workdir = False

        self._state: _State = "new"
        self._template: Template | None = None
        self._live: dict[str, _VM] = {}
        # Ready VMs, oldest first.
        self._idle: collections.deque[_VM] = collections.deque()
        # Callers waiting for a VM, served first in, first out.
        self._waiters: collections.deque[asyncio.Future[_VM]] = collections.deque()
        # Checked-out VMs, until their teardown has finished.
        self._out: set[str] = set()
        # Ready VMs taken by the reaper, until their teardown has finished.
        self._shrinking: set[str] = set()
        # Restore tasks in flight (replacements, or elastic refills).
        self._pending: set[asyncio.Task[None]] = set()
        self._free_indexes: set[int] = set(range(MAX_UPLINKS))
        self._index_sem = asyncio.Semaphore(MAX_UPLINKS)
        self._dispatcher: asyncio.Task[None] | None = None
        self._reaper: asyncio.Task[None] | None = None
        self._reap_kick = asyncio.Event()
        self._last_checkout: float | None = None
        self._broken: BaseException | None = None
        self._last_restore_error: BaseException | None = None
        self._restores_total = 0
        self._restore_failures_total = 0
        self._waits_total = 0
        self._shrinks_total = 0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @property
    def size(self) -> int | None:
        """The fixed pool size; None for an elastic pool."""
        return self._fixed

    @property
    def network(self) -> str:
        return str(self._policy)

    def stats(self) -> PoolStats:
        """A snapshot of the pool's counts. Synchronous; no I/O."""
        return PoolStats(
            ready=len(self._idle),
            running=len(self._out),
            restoring=len(self._pending),
            waiting=self._n_waiting(),
            max_size=None if self._fixed is not None else self._max,
            restores_total=self._restores_total,
            restore_failures_total=self._restore_failures_total,
            waits_total=self._waits_total,
            shrinks_total=self._shrinks_total,
        )

    async def __aenter__(self) -> Self:
        if self._state != "new":
            raise RuntimeError("a SandboxPool can be entered only once")
        self._state = "starting"
        try:
            await self._start()
        except BaseException:
            await _shielded(self._shutdown())
            raise
        self._state = "open"
        if self._fixed is None and self._ttl is not None:
            self._reaper = asyncio.create_task(self._reap())
        self._refill()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await _shielded(self._shutdown())

    async def run(self, code: str, timeout: float = DEFAULT_TIMEOUT) -> Result:
        """Run `code` in a fresh VM and return its Result.

        `timeout` (default 30 seconds) is one wall-clock deadline covering both
        the wait for a ready VM and the run itself. If no VM becomes free
        before the deadline, PoolExhausted (a TimeoutError) is raised and no
        code ran. If the deadline passes during the run, the host kills the VM
        and the Result has timed_out=True.
        """
        _check_code(code)
        timeout = _check_timeout(timeout)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        async with self.checkout(timeout) as sandbox:
            return await sandbox._run(code, deadline - loop.time())

    def checkout(self, timeout: float) -> AbstractAsyncContextManager[Sandbox]:
        """Check out one ready VM as a Sandbox, waiting up to `timeout` seconds
        for one (PoolExhausted if none). The VM is destroyed when the block
        exits."""
        return self._checkout(_check_timeout(timeout))

    # ------------------------------------------------------------------
    # Start and shutdown
    # ------------------------------------------------------------------

    async def _start(self) -> None:
        if self._backends is not None:
            self._stack = contextlib.AsyncExitStack()
            b = await self._stack.enter_async_context(self._backends)
            self._engine, self._net, self._exec = b.engine, b.netpolicy, b.exec_client
            self._tracer, self._given_workdir = b.tracer, b.workdir
        if self._tracer is None:
            self._dispatcher = asyncio.create_task(self._dispatch_events())
        if self._given_workdir is not None:
            self._workdir = self._given_workdir
        else:
            self._workdir = Path(await asyncio.to_thread(tempfile.mkdtemp, prefix="ep-pool-"))
            self._made_workdir = True

        async with self._net.template_netns() as netns:
            async with asyncio.timeout(_BUILD_TIMEOUT):
                template = await self._engine.build_template(self._workdir, netns)
        if not isinstance(template, Template):
            raise IsolationError("engine returned no template")
        self._template = template

        # Runs even when an elastic pool starts with no ready VM (min_size 0).
        await self._check_vmgenid()

        initial = self._fixed if self._fixed is not None else self._min
        results = await asyncio.gather(
            *(self._restore_one() for _ in range(initial)), return_exceptions=True
        )
        failures = [r for r in results if isinstance(r, BaseException)]
        self._restore_failures_total += len(failures)
        for r in results:
            if isinstance(r, _VM):
                self._restores_total += 1
                self._idle.append(r)  # destroyed by _shutdown if a sibling failed
        if failures:
            raise failures[0]
        self._raise_if_broken()

    async def _check_vmgenid(self) -> None:
        """Restore one probe VM and require its vmgenid driver to be bound. The
        probe is destroyed either way; it never serves a run (rule 15)."""
        vm = await self._restore_one()
        try:
            assert vm.handle is not None
            async with asyncio.timeout(_STEP_TIMEOUT):
                ok = await self._engine.check_vmgenid(vm.handle)
        finally:
            await _shielded(self._destroy(vm))
        if ok is not True:
            raise IsolationError(
                "the template VM has no vmgenid driver bound; refusing to start "
                "(clones would share random state)"
            )

    async def _shutdown(self) -> None:
        if self._state == "closed":
            return
        self._state = "closed"
        self._fail_waiters(lambda: RuntimeError("the pool is not open"))

        tasks = list(self._pending)
        if self._reaper is not None:
            tasks.append(self._reaper)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

        # Running sandboxes are destroyed too; their run() gets the same task.
        live = list(self._live.values())
        await asyncio.gather(*(self._destroy(vm) for vm in live), return_exceptions=True)
        self._idle.clear()

        if self._dispatcher is not None:
            self._dispatcher.cancel()
            await asyncio.gather(self._dispatcher, return_exceptions=True)

        if self._made_workdir and self._workdir is not None:
            await asyncio.to_thread(shutil.rmtree, self._workdir, True)

        # Real backends last: the trace reader, network table and namespaces,
        # and the template folder outlive every VM.
        if self._stack is not None:
            stack, self._stack = self._stack, None
            await stack.aclose()

    # ------------------------------------------------------------------
    # Checkout and waiting
    # ------------------------------------------------------------------

    def _raise_if_broken(self) -> None:
        if self._broken is not None:
            raise self._broken_error()

    def _broken_error(self) -> IsolationError:
        err = IsolationError("network event stream failed; traces would be incomplete")
        err.__cause__ = self._broken
        return err

    def _ensure_open(self) -> None:
        self._raise_if_broken()
        if self._state != "open":
            raise RuntimeError("the pool is not open")

    def _n_waiting(self) -> int:
        return sum(1 for f in self._waiters if not f.done())

    def _fail_waiters(self, make: Callable[[], BaseException]) -> None:
        while self._waiters:
            fut = self._waiters.popleft()
            if not fut.done():
                fut.set_exception(make())

    @asynccontextmanager
    async def _checkout(self, timeout: float) -> AsyncIterator[Sandbox]:
        vm = await self._take(timeout)
        try:
            yield Sandbox(self, vm)
        finally:
            await _shielded(self._destroy(vm))

    def _commit(self, vm: _VM) -> None:
        """`vm` leaves the ready queue for a caller. Synchronous, so nothing
        (the reaper included) can see it in between."""
        self._out.add(vm.vm_id)
        self._last_checkout = asyncio.get_running_loop().time()
        if self._fixed is not None:
            self._spawn_replacement()

    async def _take(self, timeout: float) -> _VM:
        self._ensure_open()
        if self._idle and self._n_waiting() == 0:
            vm = self._idle.popleft()
            self._commit(vm)
            self._refill()
            return vm

        fut: asyncio.Future[_VM] = asyncio.get_running_loop().create_future()
        self._waiters.append(fut)
        self._waits_total += 1
        self._refill()
        try:
            async with asyncio.timeout(timeout):
                # Shielded so the timeout does not cancel `fut` behind our back:
                # _abandon decides whether a VM was handed over.
                return await asyncio.shield(fut)
        except TimeoutError:
            vm = self._abandon(fut)
            if vm is not None:
                return vm  # handed over just as the deadline passed
            raise self._exhausted(timeout) from None
        except BaseException:
            vm = self._abandon(fut)
            if vm is not None:
                await _shielded(self._destroy(vm))
            raise

    def _abandon(self, fut: asyncio.Future[_VM]) -> _VM | None:
        """Withdraw a waiter. Returns the VM if one was already handed to it."""
        if fut.done():
            if not fut.cancelled() and fut.exception() is None:
                return fut.result()
            return None
        fut.cancel()
        with contextlib.suppress(ValueError):
            self._waiters.remove(fut)
        return None

    def _exhausted(self, timeout: float) -> PoolExhausted:
        s = self.stats()
        msg = (
            f"no idle sandbox within {timeout}s (ready {s.ready}, running {s.running}, "
            f"restoring {s.restoring}, waiting {s.waiting}, max_size {s.max_size})"
        )
        if self._last_restore_error is not None:
            msg += f"; last restore failed: {self._last_restore_error!r}"
        return PoolExhausted(
            msg,
            ready=s.ready,
            running=s.running,
            restoring=s.restoring,
            waiting=s.waiting,
            max_size=s.max_size,
        )

    def _hand_out(self) -> None:
        """Give ready VMs to waiting callers, oldest caller first."""
        while self._idle and self._waiters:
            fut = self._waiters.popleft()
            if fut.done():
                continue
            vm = self._idle.popleft()
            self._commit(vm)
            fut.set_result(vm)

    # ------------------------------------------------------------------
    # Restores in the background
    # ------------------------------------------------------------------

    def _active(self) -> bool:
        """Whether there was a checkout within idle_ttl seconds."""
        if self._last_checkout is None:
            return False
        if self._ttl is None:
            return True
        return asyncio.get_running_loop().time() - self._last_checkout < self._ttl

    def _refill(self) -> None:
        """Elastic mode: start the restores the pool wants now, within
        max_size and refill_concurrency. Synchronous; fixed mode does nothing
        here (it replaces one VM per checkout instead)."""
        if self._fixed is not None or self._state != "open" or self._broken is not None:
            return
        ready, restoring = len(self._idle), len(self._pending)
        # Active: keep more than low_water on hand. Idle: keep min_size.
        floor = self._low + 1 if self._active() else self._min
        want = self._n_waiting() + floor - ready - restoring
        room = self._max - (ready + len(self._out) + restoring + len(self._shrinking))
        for _ in range(min(want, room, self._conc - restoring)):
            self._spawn_replacement()

    def _spawn_replacement(self) -> None:
        task = asyncio.create_task(self._replace())
        self._pending.add(task)
        task.add_done_callback(self._replace_done)

    def _replace_done(self, task: asyncio.Task[None]) -> None:
        self._pending.discard(task)
        self._refill()

    async def _replace(self) -> None:
        """Restore one VM into the ready queue, retrying with backoff until it
        succeeds or the pool closes. A failure never blocks other restores."""
        delay = self._retry_min
        while self._state == "open" and self._broken is None:
            try:
                vm = await self._restore_one()
            except Exception as exc:
                self._last_restore_error = exc
                self._restore_failures_total += 1
                log.warning("replacement restore failed, retrying in %.1fs: %r", delay, exc)
                await asyncio.sleep(delay)
                delay = min(delay * 2, self._retry_max)
                continue
            if self._state != "open":
                await _shielded(self._destroy(vm))
                return
            self._restores_total += 1
            self._last_restore_error = None
            # No longer restoring: counted as ready from here on, not both.
            task = asyncio.current_task()
            if task is not None:
                self._pending.discard(task)  # type: ignore[arg-type]
            self._idle.append(vm)
            self._hand_out()
            self._reap_kick.set()
            return

    # ------------------------------------------------------------------
    # Idle shrink (elastic mode with idle_ttl)
    # ------------------------------------------------------------------

    async def _reap(self) -> None:
        """Destroy ready VMs above min_size once the pool has been idle for
        idle_ttl seconds. Woken early when a restore lands."""
        assert self._ttl is not None
        loop = asyncio.get_running_loop()
        while self._state == "open":
            self._reap_kick.clear()
            if self._active():
                assert self._last_checkout is not None
                wait = self._last_checkout + self._ttl - loop.time()
            else:
                self._shrink()
                wait = self._ttl
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(max(wait, 0.001)):
                    await self._reap_kick.wait()

    def _shrink(self) -> None:
        """Take ready VMs above min_size (and above what waiting callers need)
        off the ready queue and destroy them. Synchronous, so a checkout can
        never get a VM that is being shrunk, and checked-out VMs are never in
        the ready queue."""
        excess = len(self._idle) - self._min - self._n_waiting()
        for _ in range(max(excess, 0)):
            vm = self._idle.pop()  # newest first; any ready VM is equally fresh
            self._shrinking.add(vm.vm_id)
            self._shrinks_total += 1
            self._destroy(vm)  # same teardown as after a run; held in vm.destroy_task

    # ------------------------------------------------------------------
    # One VM: restore and destroy
    # ------------------------------------------------------------------

    async def _alloc_index(self) -> int:
        await self._index_sem.acquire()
        return self._pop_index()

    def _pop_index(self) -> int:
        index = min(self._free_indexes)
        self._free_indexes.remove(index)
        return index

    def _release_index(self, index: int) -> None:
        self._free_indexes.add(index)
        self._index_sem.release()

    def _new_vm_id(self) -> str:
        while (vm_id := new_vm_id()) in self._live:
            pass
        return vm_id

    async def _restore_one(self) -> _VM:
        if self._template is None:
            raise RuntimeError("no template")
        index = await self._alloc_index()
        vm = _VM(self._new_vm_id(), index)
        self._live[vm.vm_id] = vm
        try:
            async with asyncio.timeout(_STEP_TIMEOUT):
                net = await self._net.setup(vm.vm_id, index, self._policy)
            vm.net = net
            if net.vm_id != vm.vm_id or net.index != index:
                raise IsolationError(f"net setup returned a handle for another VM: {net!r}")
            if self._tracer is not None:
                # Before the VM exists, so no packet of it goes unrecorded.
                vm.registered = True
                async with asyncio.timeout(_STEP_TIMEOUT):
                    await self._tracer.register(net)
            async with asyncio.timeout(_STEP_TIMEOUT):
                handle = await self._engine.restore(self._template, vm.vm_id, net.netns)
            vm.handle = handle
            if handle.vm_id != vm.vm_id or handle.netns != net.netns:
                raise IsolationError(f"restore returned a VM outside its namespace: {handle!r}")
        except BaseException:
            await _shielded(self._destroy(vm))
            raise
        return vm

    def _destroy(self, vm: _VM) -> asyncio.Task[None]:
        """Release one VM. Memoised: every caller awaits the same task."""
        if vm.destroy_task is None:
            vm.destroy_task = asyncio.create_task(self._destroy_steps(vm))
        return vm.destroy_task

    async def _step(self, what: str, vm: _VM, aw: Coroutine[Any, Any, T]) -> tuple[bool, T | None]:
        try:
            async with asyncio.timeout(_STEP_TIMEOUT):
                return True, await aw
        except Exception as exc:
            log.error("vm %s: %s failed: %r", vm.vm_id, what, exc)
            return False, None

    async def _destroy_steps(self, vm: _VM) -> None:
        released = True
        if vm.handle is not None:
            killed, _ = await self._step("kill", vm, self._engine.kill(vm.handle))
            if killed:
                ok, changes = await self._step("list_changes", vm, self._engine.list_changes(vm.handle))
                if ok and isinstance(changes, tuple) and all(isinstance(c, str) for c in changes):
                    vm.file_changes = changes
                if vm.net is not None:
                    # The VM can send nothing more: wait for its last DNS events.
                    await self._step("net drain", vm, self._net.drain(vm.net))
                if vm.registered and self._tracer is not None:
                    # After kill, before net teardown: the VM can send nothing more.
                    _, vm.report = await self._step("trace finish", vm, self._tracer.finish(vm.vm_id))
            cleaned, _ = await self._step("cleanup", vm, self._engine.cleanup(vm.handle))
            released = released and cleaned
        if vm.registered and self._tracer is not None:
            # No-op after finish; drops the VM's events on every other path.
            try:
                self._tracer.forget(vm.vm_id)
            except Exception as exc:
                log.error("vm %s: trace forget failed: %r", vm.vm_id, exc)
        if vm.net is not None:
            torn, _ = await self._step("net teardown", vm, self._net.teardown(vm.net))
            released = released and torn

        # Let the dispatcher route events NetPolicy has already delivered.
        for _ in range(_TRACE_SETTLE_YIELDS):
            await asyncio.sleep(0)
        self._live.pop(vm.vm_id, None)
        self._out.discard(vm.vm_id)
        self._shrinking.discard(vm.vm_id)
        if released:
            self._release_index(vm.index)
        else:
            # Keep the uplink index out of use: something may still hold it.
            log.error("vm %s: not fully released; uplink %d retired", vm.vm_id, vm.index)
        self._refill()  # room under max_size may have opened

    # ------------------------------------------------------------------
    # Trace
    # ------------------------------------------------------------------

    async def _dispatch_events(self) -> None:
        stream = self._net.events()
        try:
            async for event in stream:
                if not isinstance(event, (DnsEvent, ConnEvent)):
                    raise TypeError(f"not a trace event: {type(event).__name__}")
                vm = self._live.get(event.vm_id)
                if vm is None:
                    continue
                if len(vm.events) < MAX_TRACE_EVENTS:
                    vm.events.append(event)
                else:
                    vm.overflowed = True
            raise IsolationError("network event stream ended")
        except Exception as exc:
            log.error("network event stream failed: %r", exc)
            self._broken = exc
            self._fail_waiters(self._broken_error)
        finally:
            aclose = getattr(stream, "aclose", None)
            if aclose is not None:
                try:
                    await aclose()
                except Exception:
                    pass

    def _trace_of(self, vm: _VM) -> Trace:
        """The VM's trace. When the host knows events may be missing, the trace
        is returned with complete=False rather than passed off as complete."""
        if self._tracer is not None:
            report = vm.report
            if report is None or not isinstance(report.trace, Trace):
                log.warning("vm %s: no trace was recorded; returning an incomplete one", vm.vm_id)
                return Trace(complete=False)
            if report.complete is not True:
                return Trace(events=report.trace.events, complete=False)
            return report.trace
        self._raise_if_broken()
        if vm.overflowed:
            return Trace(events=tuple(vm.events), complete=False)
        return Trace(events=tuple(vm.events))
