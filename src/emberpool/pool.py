"""The warm pool: SandboxPool and Sandbox.

The pool codes only against the protocols in `emberpool.engine`. It never talks
to Firecracker, `ip` or `nft` itself.

Lifecycle:

    enter   start the event dispatcher; load the saved template from the
            store or build one in a template namespace; restore one probe VM
            from it and refuse to start unless its VMGenID driver is bound,
            destroy the probe; then restore `size` VMs (fixed mode) or
            `min_size` VMs (elastic mode).
    run     take a ready VM (waiting, first in first out, if none is ready),
            start restores in the background, run the code under a host
            deadline, destroy the VM, return its Result.
    exit    stop restores, the reaper and any template rebuild, destroy
            every VM the pool still holds, remove the template files the
            pool built, stop the dispatcher, remove the work directory if
            the pool made it, release the template store.

Two modes. Fixed (`size`): every checkout starts one replacement restore, so
`size` VMs stay ready and checked-out VMs are extra. Elastic (`max_size`):
ready + running + restoring VMs never exceed `max_size`; restores start when
callers wait, when ready VMs fall to `low_water` while the pool is active, or
when ready VMs fall below `min_size`, at most `refill_concurrency` at once.
The pool is active while there was a checkout within `idle_ttl` seconds; once
it is idle, the reaper destroys ready VMs above `min_size`. Shrinking only
ever takes VMs off the ready queue, synchronously, so it cannot race a
checkout, and each shrunk VM goes through the same teardown as after a run.

Template. Every VM is restored from one template (snapshot) and resumes from
that template's boot. The supported guest kernel is built without KASLR
(CONFIG_RANDOMIZE_BASE is not set), so its layout is the same on every boot
and every VM shares it, whatever the template. With `template_max_age`, a
rotation task replaces the template once it is older than that, so no
snapshot serves for ever (a saved one included): it builds and probes the
replacement, swaps it in and retires the old one, whose files are removed
once the last VM restored from it is destroyed. A failed rebuild leaves the
old template serving and is retried with backoff; the pool always has a
template. A TemplateStore (internal `_store`, see emberpool._tstore) keeps
the template between pool starts in slot 0; files of a stored template
belong to the store and are never removed by the pool.

File transfer (only with a FilePolicy, `files=`): run() checks the input
files and output paths against the policy before a VM is taken
(emberpool._files.check_request; ValueError, no VM used), pushes the inputs
in the exec request, and reads the named outputs from the scratch drive
after the kill and before cleanup (Engine.read_outputs), also when the run
timed out or the agent failed. Manifests are computed on the host.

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
import errno
import logging
import math
import shutil
import tempfile
import time
from collections.abc import AsyncIterator, Callable, Coroutine, Mapping, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, Protocol, Self, TypeVar

from emberpool import _files
from emberpool._names import new_vm_id
from emberpool._protocol import MAX_CODE_BYTES, MAX_TIMEOUT
from emberpool._settings import Settings
from emberpool._tstore import FileTemplateStore, NullStore, TemplateStore
from emberpool._types import (
    MAX_UPLINKS,
    ConnEvent,
    DnsEvent,
    Event,
    ExecError,
    ExecResult,
    FilePolicy,
    IsolationError,
    NetHandle,
    NetworkPolicy,
    OUTPUT_REFUSALS,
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


# Upper bound on template_max_age, so the rotation's waits stay finite (rule 13).
MAX_TEMPLATE_AGE = 365 * 86400.0
# Longest wait for restores in flight from a stored template before its slot
# is overwritten by a rotation (each restore is bounded by _STEP_TIMEOUT).
_SLOT_QUIET_TIMEOUT = 300.0
# The store slot the pool's one template is kept in.
_SLOT = 0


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


def _check_max_age(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("template_max_age must be a number of seconds or None")
    if not math.isfinite(value) or not 0 < value <= MAX_TEMPLATE_AGE:
        raise ValueError(
            f"template_max_age must be in (0, {MAX_TEMPLATE_AGE}] seconds or None: {value!r}"
        )
    return float(value)


def _check_code(code: object) -> str:
    if not isinstance(code, str):
        raise TypeError("code must be a str")
    if len(code.encode("utf-8", "surrogatepass")) > MAX_CODE_BYTES:
        raise ValueError(f"code is larger than {MAX_CODE_BYTES} bytes")
    return code


@dataclass(eq=False)
class _Tmpl:
    """One template the pool restores from, and who still uses it.

    owned_dir is the folder the pool built it in, removed when the template
    is retired and no VM restored from it is left; None for a template whose
    files belong to the store."""

    template: Template
    born: float
    owned_dir: Path | None
    users: int = 0  # VMs restored (or restoring) from it, not yet destroyed
    restoring: int = 0  # restores from it in flight
    retired: bool = False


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
    tmpl: _Tmpl | None = None
    # Output paths the run asked for, and what the host read after the kill.
    out_paths: tuple[str, ...] = ()
    outputs: dict[str, bytes] = field(default_factory=dict)
    refused: dict[str, str] = field(default_factory=dict)


# Checked input files and output paths of one run (_files.check_request).
_Inputs = tuple[tuple[str, bytes], ...]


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

    async def run(
        self,
        code: str,
        timeout: float = DEFAULT_TIMEOUT,
        files: Mapping[str, bytes] | None = None,
        outputs: Sequence[str] | None = None,
    ) -> Result:
        """Run `code` in the guest with a wall-clock limit of `timeout` seconds
        (default 30), enforced by the host killing the VM. The VM is destroyed
        afterwards. `files` and `outputs` as for SandboxPool.run; they are
        checked before the VM is used."""
        _check_code(code)
        _check_timeout(timeout)
        inputs, paths = _files.check_request(self._pool._file_policy, files, outputs)
        return await self._run(code, timeout, inputs, paths)

    async def _run(
        self, code: str, timeout: float, inputs: _Inputs = (), paths: tuple[str, ...] = ()
    ) -> Result:
        if self._used:
            raise RuntimeError("a Sandbox runs code only once")
        self._used = True
        vm = self._vm
        pool = self._pool
        if vm.handle is None or vm.destroy_task is not None:
            raise RuntimeError("sandbox is no longer available")
        # Read by the destroy task after the kill, whoever starts it.
        vm.out_paths = paths

        reply: ExecResult | None = None
        timed_out = False
        agent_failed = False
        try:
            try:
                async with asyncio.timeout(timeout):
                    t = max(timeout, 0.001)
                    if inputs:
                        reply = await pool._exec.run(vm.handle.vsock_path, code, t, files=dict(inputs))
                    else:
                        reply = await pool._exec.run(vm.handle.vsock_path, code, t)
            except TimeoutError:
                timed_out = True
            except ExecError as exc:
                agent_failed = True
                log.warning("vm %s: exec channel failed: %s", vm.vm_id, type(exc).__name__)
        finally:
            # The host kills: kill is the first step of destroy (rule 14).
            await _shielded(pool._destroy(vm))

        trace = pool._trace_of(vm)
        # Host-recorded, whatever happened to the run: what was sent, and
        # what the host read from the scratch drive after the kill.
        transfer: dict[str, Any] = {
            "files_in": _files.manifest(inputs),
            "files_out": _files.manifest(vm.outputs.items()),
            "outputs": vm.outputs,
            "outputs_refused": vm.refused,
        }
        if timed_out:
            return Result(
                "", "", NO_RESULT_EXIT_CODE, True, trace, vm.file_changes, ERROR_TIMEOUT, **transfer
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
                **transfer,
            )
        return Result(
            reply.stdout, reply.stderr, reply.exit_code, False, trace, vm.file_changes, **transfer
        )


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

    `template_max_age` (seconds, default None: never) replaces the template
    once it is older than that, in the background, so a fresh snapshot
    serves after that age; a failed rebuild keeps the old template serving
    and is retried with backoff. It does not vary the guest kernel's layout:
    the supported guest kernel has no KASLR, so every VM shares one kernel
    layout. Cost: the template's memory file is up to the guest memory size
    (`memory_mib`), plus a sparse copy of the root filesystem and the
    scratch drive, on disk in the pool's work directory; a rotation briefly
    holds a second template, and a retired one stays until its last VM is
    destroyed. Each build checks that the work directory has room for one
    memory file. Like the build and probe at start, a rebuild's template VM
    and its probe VM are short-lived and not counted against `max_size`.
    Template age counts from when this pool started serving it.

    Saved templates: with the real backends, the template is saved in
    `settings.template_dir` and the next pool start restores from it after
    the store has checked it still matches this host and these settings and
    its files are intact; one that fails is never used, and a fresh one is
    built. A store that cannot save leaves the pool serving its template
    unsaved (logged).

    `files`, a FilePolicy, turns on file transfer (default None: off). With
    it, run() takes input `files` and output paths `outputs`, as far as the
    policy allows.

    The keyword arguments starting with an underscore are internal (tests and
    engine wiring) and not part of the public API.
    """

    _retry_min = 0.1
    _retry_max = 10.0
    # Template rotation: backoff after a failed rebuild, and the longest
    # sleep between age checks.
    _rebuild_retry_min = 5.0
    _rebuild_retry_max = 600.0
    _rotate_poll = 60.0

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
        _engine: Engine | None = None,
        _netpolicy: NetPolicy | None = None,
        _exec: ExecClient | None = None,
        _workdir: Path | None = None,
        _tracer: _Tracer | None = None,
        _store: TemplateStore | None = None,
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
        self._max_age = _check_max_age(template_max_age)
        if files is not None and not isinstance(files, FilePolicy):
            raise TypeError("files must be an emberpool.FilePolicy or None")
        self._file_policy: FilePolicy | None = files
        self._policy = NetworkPolicy.parse(network)
        given = (_engine, _netpolicy, _exec)
        # Guest memory size, when known (real backends): space a build needs.
        self._memory_mib: int | None = None
        # Real backends, started on enter. Settings are checked here, before
        # anything exists, so a bad path fails without side effects.
        self._backends: AbstractAsyncContextManager[Any] | None = None
        self._stack: contextlib.AsyncExitStack | None = None
        # A store the pool made itself (real backends), closed at exit.
        own_store: FileTemplateStore | None = None
        if all(g is None for g in given) and _tracer is None and _workdir is None:
            from emberpool import _wiring  # the real backends; tests pass fakes instead

            if settings is not None and not isinstance(settings, Settings):
                raise TypeError("settings must be an emberpool.Settings")
            resolved = (settings or Settings()).resolve()
            self._memory_mib = resolved.memory_mib
            self._backends = _wiring.settings_backends(resolved)
            if _store is None:
                # No I/O here: the store opens its folder on first use.
                own_store = _wiring.settings_store(resolved)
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
        self._own_store = own_store
        self._store: TemplateStore = (
            _store if _store is not None else own_store if own_store is not None else NullStore()
        )

        self._state: _State = "new"
        # The template restores use.
        self._tmpl: _Tmpl | None = None
        # Retired templates whose files the pool still has to remove.
        self._retired: list[_Tmpl] = []
        self._tmpl_gen = 0
        self._rotator: asyncio.Task[None] | None = None
        self._rebuilds_total = 0
        self._rebuild_failures_total = 0
        # Clock for template age (tests replace it).
        self._now: Callable[[], float] = time.monotonic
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

    @property
    def files(self) -> FilePolicy | None:
        """The pool's file-transfer policy; None means file transfer is off."""
        return self._file_policy

    @property
    def is_open(self) -> bool:
        """True while the pool is started, not closed and not broken."""
        return self._state == "open" and self._broken is None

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
            templates=1,
            template_rebuilds_total=self._rebuilds_total,
        )

    @property
    def _template(self) -> Template | None:
        """The template restores use."""
        return self._tmpl.template if self._tmpl is not None else None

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
        if self._max_age is not None:
            self._rotator = asyncio.create_task(self._rotate())
        self._refill()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await _shielded(self._shutdown())

    async def run(
        self,
        code: str,
        timeout: float = DEFAULT_TIMEOUT,
        files: Mapping[str, bytes] | None = None,
        outputs: Sequence[str] | None = None,
    ) -> Result:
        """Run `code` in a fresh VM and return its Result.

        `timeout` (default 30 seconds) is one wall-clock deadline covering the
        wait for a ready VM, sending the input files and the run itself. If no
        VM becomes free before the deadline, PoolExhausted (a TimeoutError) is
        raised and no code ran. If the deadline passes during the run, the
        host kills the VM and the Result has timed_out=True.

        File transfer needs a pool created with a FilePolicy. `files` maps
        relative paths to bytes, written under the run's in/ folder before
        the code starts. `outputs` lists relative paths under its out/
        folder, read by the host from the VM's scratch drive after the VM is
        killed (also after a timeout or agent failure). Both are checked
        against the policy before a VM is taken: ValueError, no VM used.
        """
        _check_code(code)
        timeout = _check_timeout(timeout)
        inputs, paths = _files.check_request(self._file_policy, files, outputs)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        async with self.checkout(timeout) as sandbox:
            return await sandbox._run(code, deadline - loop.time(), inputs, paths)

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

        # Probed before it serves, even when an elastic pool starts with no
        # ready VM (min_size 0).
        tmpl = await self._load()
        if tmpl is None:
            built = await self._build()
            self._tmpl = built  # removed by _shutdown if start fails later
            saved = await self._save(built)
            if saved is not built:
                self._tmpl = saved
                await self._retire(built)
        else:
            self._tmpl = tmpl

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

    async def _check_vmgenid(self, tmpl: _Tmpl) -> None:
        """Restore one probe VM from `tmpl` and require its vmgenid driver to
        be bound. The probe is destroyed either way; it never serves a run
        (rule 15)."""
        vm = await self._restore_one(tmpl)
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
        if self._rotator is not None:
            tasks.append(self._rotator)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

        # Running sandboxes are destroyed too; their run() gets the same task.
        live = list(self._live.values())
        await asyncio.gather(*(self._destroy(vm) for vm in live), return_exceptions=True)
        self._idle.clear()

        # No VM is left: remove every template folder the pool built.
        current = [self._tmpl] if self._tmpl is not None else []
        owned = [t for t in (*current, *self._retired) if t.owned_dir is not None]
        self._retired.clear()
        for t in owned:
            t.retired = True
            await self._remove_dir(t.owned_dir)

        if self._dispatcher is not None:
            self._dispatcher.cancel()
            await asyncio.gather(self._dispatcher, return_exceptions=True)

        if self._made_workdir and self._workdir is not None:
            await asyncio.to_thread(shutil.rmtree, self._workdir, True)

        # Real backends last: the trace reader, network table and namespaces,
        # and the template folder outlive every VM. The store's lock goes
        # whatever happens to them.
        try:
            if self._stack is not None:
                stack, self._stack = self._stack, None
                await stack.aclose()
        finally:
            if self._own_store is not None:
                store, self._own_store = self._own_store, None
                await store.close()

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
    # Templates: build, load, save, rotate, retire
    # ------------------------------------------------------------------

    async def _remove_dir(self, path: Path | None) -> None:
        if path is not None:
            await _shielded(asyncio.to_thread(shutil.rmtree, path, True))

    def _check_room(self, workdir: Path) -> None:
        """Fail before a build that cannot fit one memory file."""
        if self._memory_mib is None:
            return
        need = self._memory_mib << 20
        free = shutil.disk_usage(workdir).free
        if free < need:
            raise OSError(
                errno.ENOSPC,
                f"template build needs {self._memory_mib} MiB free in the work "
                f"directory, {free >> 20} MiB left",
            )

    async def _build(self) -> _Tmpl:
        """Build a template in its own folder and probe it. On any failure its
        folder is removed and nothing of it is left."""
        assert self._workdir is not None
        self._tmpl_gen += 1
        folder = self._workdir / f"tmpl-{self._tmpl_gen}"
        try:
            await asyncio.to_thread(self._check_room, self._workdir)
            async with self._net.template_netns() as netns:
                async with asyncio.timeout(_BUILD_TIMEOUT):
                    template = await self._engine.build_template(folder, netns)
            if not isinstance(template, Template):
                raise IsolationError("engine returned no template")
            tmpl = _Tmpl(template, self._now(), folder)
            await self._check_vmgenid(tmpl)
        except BaseException:
            await self._remove_dir(folder)
            raise
        return tmpl

    async def _load(self) -> _Tmpl | None:
        """The stored template, probed, or None. A stored template that fails
        its probe is discarded; the caller builds a fresh one."""
        try:
            async with asyncio.timeout(_BUILD_TIMEOUT):
                loaded = await self._store.load(_SLOT)
        except Exception as exc:
            log.error("template store: load failed: %r", exc)
            return None
        if loaded is None:
            return None
        if not isinstance(loaded, Template):
            log.error("template store: load returned no template")
            await self._discard()
            return None
        tmpl = _Tmpl(loaded, self._now(), None)
        try:
            await self._check_vmgenid(tmpl)
        except Exception as exc:
            log.error("template store: stored template failed its probe: %r", exc)
            await self._discard()
            return None
        return tmpl

    async def _discard(self) -> None:
        try:
            async with asyncio.timeout(_STEP_TIMEOUT):
                await self._store.discard(_SLOT)
        except Exception as exc:
            log.error("template store: discard failed: %r", exc)

    async def _save(self, tmpl: _Tmpl) -> _Tmpl:
        """Store a built, probed template. Returns the stored template, or
        `tmpl` itself when the store kept its paths or the save failed."""
        try:
            async with asyncio.timeout(_BUILD_TIMEOUT):
                saved = await self._store.save(_SLOT, tmpl.template)
            if not isinstance(saved, Template):
                raise TypeError(f"store returned {type(saved).__name__}, not a Template")
        except Exception as exc:
            log.error("template store: save failed; serving the template unsaved: %r", exc)
            return tmpl
        if saved == tmpl.template:
            return tmpl
        return _Tmpl(saved, tmpl.born, None)

    async def _retire(self, tmpl: _Tmpl) -> None:
        """No new restores from `tmpl`; its folder goes with its last VM."""
        tmpl.retired = True
        if tmpl.owned_dir is None:
            return
        if tmpl.users == 0:
            await self._remove_dir(tmpl.owned_dir)
        else:
            self._retired.append(tmpl)

    async def _swap(self, old: _Tmpl, new: _Tmpl) -> None:
        self._tmpl = new  # synchronous: restores use `new` from here on
        await self._retire(old)

    async def _rotate(self) -> None:
        """Replace the template once it is older than template_max_age. A
        failed rebuild keeps the old one serving and is retried with backoff."""
        assert self._max_age is not None
        delay = self._rebuild_retry_min
        while self._state == "open" and self._broken is None:
            old = self._tmpl
            assert old is not None
            wait = old.born + self._max_age - self._now()
            if wait > 0:
                await asyncio.sleep(min(wait, self._rotate_poll))
                continue
            self._rebuilds_total += 1
            try:
                new = await self._build()
            except Exception as exc:
                self._rebuild_failures_total += 1
                log.warning(
                    "template rebuild failed, old template keeps serving; retrying in %.1fs: %r",
                    delay,
                    exc,
                )
                await asyncio.sleep(delay)
                delay = min(delay * 2, self._rebuild_retry_max)
                continue
            delay = self._rebuild_retry_min
            await self._swap(old, new)
            log.info("template replaced")
            await self._save_rotated(new)

    async def _save_rotated(self, new: _Tmpl) -> None:
        """Save a rotated-in template. Waits first until no restore is
        reading the previous stored files."""
        try:
            async with asyncio.timeout(_SLOT_QUIET_TIMEOUT):
                while self._store_reading():
                    await asyncio.sleep(0.05)
        except TimeoutError:
            log.error("template store: restores still reading the old template; not saved")
            return
        saved = await self._save(new)
        if saved is not new and self._tmpl is new:
            await self._swap(new, saved)

    def _store_reading(self) -> bool:
        """Whether a restore from a retired stored template is in flight."""
        return any(
            vm.tmpl is not None
            and vm.tmpl.retired
            and vm.tmpl.owned_dir is None
            and vm.tmpl.restoring > 0
            for vm in self._live.values()
        )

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

    async def _restore_one(self, tmpl: _Tmpl | None = None) -> _VM:
        """Restore one VM from `tmpl`, or from the pool's template."""
        t = tmpl if tmpl is not None else self._tmpl
        if t is None:
            raise RuntimeError("no template")
        index = await self._alloc_index()
        vm = _VM(self._new_vm_id(), index, tmpl=t)
        t.users += 1  # released in _destroy_steps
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
            t.restoring += 1
            try:
                async with asyncio.timeout(_STEP_TIMEOUT):
                    handle = await self._engine.restore(t.template, vm.vm_id, net.netns)
            finally:
                t.restoring -= 1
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

    def _take_outputs(self, vm: _VM, got: object) -> None:
        """Keep what read_outputs returned, if it has the promised shape:
        content or a fixed reason for requested paths only, never both. On
        anything else no output is kept and the run reports none."""
        try:
            if not isinstance(got, tuple) or len(got) != 2:
                raise TypeError("not an (outputs, refused) pair")
            outputs, refused = got
            if not isinstance(outputs, Mapping) or not isinstance(refused, Mapping):
                raise TypeError("outputs and refused must be mappings")
            asked = set(vm.out_paths)
            if not set(outputs) <= asked or not set(refused) <= asked or set(outputs) & set(refused):
                raise ValueError("paths that were not asked for, or both read and refused")
            kept: dict[str, bytes] = {}
            why: dict[str, str] = {}
            for path in vm.out_paths:  # in the order asked
                if path in outputs:
                    data = outputs[path]
                    if not isinstance(data, bytes):
                        raise TypeError("output content must be bytes")
                    kept[path] = data
                elif path in refused:
                    reason = refused[path]
                    if reason not in OUTPUT_REFUSALS:
                        raise ValueError("refusal reason not allowed")
                    why[path] = reason
        except (TypeError, ValueError) as exc:
            log.error("vm %s: read_outputs returned a bad result: %s", vm.vm_id, exc)
            return
        vm.outputs, vm.refused = kept, why

    async def _destroy_steps(self, vm: _VM) -> None:
        released = True
        if vm.handle is not None:
            killed, _ = await self._step("kill", vm, self._engine.kill(vm.handle))
            if killed:
                ok, changes = await self._step("list_changes", vm, self._engine.list_changes(vm.handle))
                if ok and isinstance(changes, tuple) and all(isinstance(c, str) for c in changes):
                    vm.file_changes = changes
                if vm.out_paths and self._file_policy is not None:
                    # After the kill, before cleanup removes the scratch drive.
                    ok, got = await self._step(
                        "read_outputs",
                        vm,
                        self._engine.read_outputs(vm.handle, vm.out_paths, self._file_policy),
                    )
                    if ok:
                        self._take_outputs(vm, got)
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
        t, vm.tmpl = vm.tmpl, None
        if t is not None and released:
            # A VM not fully released keeps its template's files until exit.
            t.users -= 1
            if t.retired and t.users == 0 and t in self._retired:
                self._retired.remove(t)
                if t.owned_dir is not None:
                    await self._remove_dir(t.owned_dir)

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
