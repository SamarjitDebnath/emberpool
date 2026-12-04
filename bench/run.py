"""Run the emberpool benchmark and write a results file.

    sudo ... uv run --no-sync python -m bench.run --scenario smoke

Needs root, KVM and the EMBERPOOL_* settings (see docs/20-api.md). Boots real
VMs: on a shared host, hold the VM lock (`make bench-smoke` does). Writes
bench/results/<timestamp>-<host>.json and a markdown table next to it.

Everything is measured from outside the library (decision D1): `pool.run`
and `SandboxPool.__aenter__` through the public API, and the engine's
`restore` and `build_template` by wrapping FirecrackerEngine's methods in this
process before any pool exists. Idle memory per VM is read from /proc for the
Firecracker pids those restores returned (bench/memory.py). See
docs/bench/method.md.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime as dt
import functools
import json
import os
import sys
import time
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bench import hostinfo, memory
from bench.report import SCHEMA, render

REPO = Path(__file__).resolve().parent.parent
RESULTS_DIR = REPO / "bench" / "results"

RUN_CODE = "print(1)"
EXPECTED_STDOUT = "1\n"


@dataclass(frozen=True)
class Scenario:
    sizes: tuple[int, ...]
    runs: int  # timed warm runs per size, and again runs for the throughput phase
    warmup: int  # untimed runs per size before the latency phase
    cold_boots: int  # extra size-1 pool starts, for template-build samples
    metal_only: bool


SCENARIOS: dict[str, Scenario] = {
    "smoke": Scenario(sizes=(4,), runs=50, warmup=2, cold_boots=2, metal_only=False),
    "full": Scenario(sizes=(4, 16, 64), runs=1000, warmup=10, cold_boots=10, metal_only=True),
}


# ----------------------------------------------------------------------
# Engine timing (D1): wrap FirecrackerEngine's methods in this process.
# ----------------------------------------------------------------------


@dataclass
class Recorder:
    """Durations of engine calls, grouped by the harness phase they ran in."""

    phase: str = "idle"
    restore_s: dict[str, list[float]] = field(default_factory=dict)
    restore_failures: int = 0
    restores_ok: int = 0
    build_s: list[float] = field(default_factory=list)
    # Running VMs, vm_id -> Firecracker pid, from the VMHandle each restore
    # returned (host facts). A VM leaves when the engine kills or cleans it up.
    live: dict[str, int] = field(default_factory=dict)
    _restored: asyncio.Event | None = None

    def restored(self, seconds: float, handle: Any = None) -> None:
        self.restore_s.setdefault(self.phase, []).append(seconds)
        self.restores_ok += 1
        self.track(handle)
        if self._restored is not None:
            self._restored.set()

    def track(self, handle: Any) -> None:
        from emberpool._types import VMHandle

        if isinstance(handle, VMHandle):
            self.live[handle.vm_id] = handle.pid

    def untrack(self, handle: Any) -> None:
        vm_id = getattr(handle, "vm_id", None)
        if isinstance(vm_id, str):
            self.live.pop(vm_id, None)

    async def wait_restores(self, count: int, timeout: float) -> None:
        """Wait until at least `count` restores have succeeded in total."""
        async with asyncio.timeout(timeout):
            while self.restores_ok < count:
                self._restored = asyncio.Event()
                await self._restored.wait()


def _timed(
    method: Callable[..., Awaitable[Any]],
    on_ok: Callable[[float, Any], None],
    on_fail: Callable[[], None],
) -> Callable[..., Awaitable[Any]]:
    """`method`, calling on_ok(seconds, value) when it returns."""

    @functools.wraps(method)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        start = time.perf_counter()
        try:
            value = await method(*args, **kwargs)
        except BaseException:
            on_fail()
            raise
        on_ok(time.perf_counter() - start, value)
        return value

    return wrapper


def _untracking(method: Callable[..., Awaitable[Any]], rec: Recorder) -> Callable[..., Awaitable[Any]]:
    """`method(self, vm)`, first dropping `vm` from the running VMs."""

    @functools.wraps(method)
    async def wrapper(self: Any, vm: Any, *args: Any, **kwargs: Any) -> Any:
        rec.untrack(vm)
        return await method(self, vm, *args, **kwargs)

    return wrapper


@contextlib.contextmanager
def instrument(rec: Recorder) -> Iterator[None]:
    """Time FirecrackerEngine.restore and build_template for the duration, and
    track running VMs (restore adds the returned VMHandle's pid, kill and
    cleanup remove it) for the memory measurements.

    The pool's engine subclasses FirecrackerEngine and calls these through
    super(), so the class attributes are what runs. A pool start that records
    no sample means this wrapping no longer reaches the engine; run_size
    checks that and stops rather than report numbers without it.
    """
    from emberpool._firecracker import FirecrackerEngine

    original_restore = FirecrackerEngine.restore
    original_build = FirecrackerEngine.build_template
    original_kill = FirecrackerEngine.kill
    original_cleanup = FirecrackerEngine.cleanup

    def failed() -> None:
        rec.restore_failures += 1

    def built(seconds: float, _template: Any) -> None:
        rec.build_s.append(seconds)

    FirecrackerEngine.restore = _timed(original_restore, rec.restored, failed)  # type: ignore[method-assign]
    FirecrackerEngine.build_template = _timed(original_build, built, lambda: None)  # type: ignore[method-assign]
    FirecrackerEngine.kill = _untracking(original_kill, rec)  # type: ignore[method-assign]
    FirecrackerEngine.cleanup = _untracking(original_cleanup, rec)  # type: ignore[method-assign]
    try:
        yield
    finally:
        FirecrackerEngine.restore = original_restore  # type: ignore[method-assign]
        FirecrackerEngine.build_template = original_build  # type: ignore[method-assign]
        FirecrackerEngine.kill = original_kill  # type: ignore[method-assign]
        FirecrackerEngine.cleanup = original_cleanup  # type: ignore[method-assign]


# ----------------------------------------------------------------------
# Phases
# ----------------------------------------------------------------------


def log(msg: str) -> None:
    print(f"[bench {time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


def _failure(result: Any) -> str | None:
    """Why a run did not give the expected result, or None. Guest output is
    only compared, never stored."""
    if result.error is not None:
        return f"error:{result.error}"
    if result.exit_code != 0:
        return "exit_code"
    if result.stdout != EXPECTED_STDOUT:
        return "stdout"
    return None


def _count(reasons: dict[str, int], reason: str) -> None:
    reasons[reason] = reasons.get(reason, 0) + 1


async def _one_run(pool: Any, timeout: float, reasons: dict[str, int]) -> tuple[float | None, bool]:
    """(seconds from call to Result or None if the run failed, whether a VM
    was taken). Only TimeoutError from an empty pool takes no VM."""
    start = time.perf_counter()
    try:
        result = await pool.run(RUN_CODE, timeout=timeout)
    except TimeoutError:
        _count(reasons, "no-idle-vm")
        return None, False
    elapsed = time.perf_counter() - start
    reason = _failure(result)
    if reason is not None:
        _count(reasons, reason)
        return None, True
    return elapsed, True


IDLE_SETTLE_S = 1.0  # after the last restore, before reading memory


async def idle_memory(rec: Recorder) -> dict[str, Any]:
    """Memory of the running VMs and the host, with the pool idle.

    Waits IDLE_SETTLE_S so the last restored VM reaches the idle queue and its
    guest settles after resume. The pids are the recorder's, from VMHandles.
    MemAvailable is sampled after PSS, as several readings.
    """
    await asyncio.sleep(IDLE_SETTLE_S)
    snap = memory.snapshot(dict(rec.live))
    snap["mem_available"] = await memory.sample_mem_available()
    return snap


async def run_size(size: int, sc: Scenario, args: argparse.Namespace, rec: Recorder) -> dict[str, Any]:
    from emberpool import SandboxPool

    out: dict[str, Any] = {"size": size, "runs": sc.runs, "warmup": sc.warmup}
    reasons: dict[str, int] = {}
    builds_before = len(rec.build_s)
    restores_before = rec.restores_ok
    # Restores are recorded by phase into this size's own dict. Replacements
    # still in flight when the pool closes land under "shutdown".
    rec.restore_s = out["restore_s"] = {}
    pool = SandboxPool(size=size, network=args.network)
    mem: dict[str, Any] = {"mem_available_before": await memory.sample_mem_available()}
    out["memory"] = mem

    rec.phase = "startup"
    log(f"size {size}: starting the pool")
    start = time.perf_counter()
    await pool.__aenter__()
    out["pool_startup_s"] = time.perf_counter() - start
    try:
        # A size-N start builds one template and restores N VMs plus the probe.
        if len(rec.build_s) != builds_before + 1 or rec.restores_ok - restores_before < size + 1:
            raise RuntimeError(
                "engine timing recorded nothing: wrapping FirecrackerEngine no longer reaches "
                "the pool's engine (D1). Stop and raise a change request."
            )
        out["build_template_s"] = rec.build_s[-1]
        base = rec.restores_ok
        mem["idle_startup"] = await idle_memory(rec)

        # Warm runs, one at a time. Before each, wait until the replacement
        # for every earlier run has been restored, so an idle VM is ready and
        # no earlier restore competes with the timed run.
        done = 0
        latency: list[float] = []
        failures_before = sum(reasons.values())
        for phase, count in (("warmup", sc.warmup), ("latency", sc.runs)):
            rec.phase = phase
            log(f"size {size}: {count} {phase} runs")
            for _ in range(count):
                await rec.wait_restores(base + done, args.restore_wait)
                await asyncio.sleep(0.05)  # let the restored VM reach the idle queue
                elapsed, took_vm = await _one_run(pool, args.run_timeout, reasons)
                done += took_vm
                if phase == "latency" and elapsed is not None:
                    latency.append(elapsed)
        await rec.wait_restores(base + done, args.restore_wait)
        out["latency_s"] = latency
        out["latency_failures"] = sum(reasons.values()) - failures_before

        # Throughput: `size` callers share `runs` runs.
        rec.phase = "throughput"
        log(f"size {size}: {sc.runs} runs with {size} concurrent callers")
        tp_reasons: dict[str, int] = {}
        remaining = sc.runs
        completed = 0

        async def caller() -> None:
            nonlocal remaining, completed, done
            while remaining > 0:
                remaining -= 1
                elapsed, took_vm = await _one_run(pool, args.run_timeout, tp_reasons)
                completed += elapsed is not None
                done += took_vm

        start = time.perf_counter()
        await asyncio.gather(*(caller() for _ in range(size)))
        out["throughput"] = {
            "concurrency": size,
            "requested": sc.runs,
            "completed": completed,
            "failures": sum(tp_reasons.values()),
            "elapsed_s": time.perf_counter() - start,
        }
        for k, v in tp_reasons.items():
            reasons[k] = reasons.get(k, 0) + v

        # Idle again: every run's replacement restored, no run in flight.
        await rec.wait_restores(base + done, args.restore_wait)
        mem["idle_after_runs"] = await idle_memory(rec)
    finally:
        rec.phase = "shutdown"
        log(f"size {size}: closing the pool")
        start = time.perf_counter()
        await pool.__aexit__(None, None, None)
        out["pool_shutdown_s"] = time.perf_counter() - start
        rec.phase = "idle"
    # Reached only when the pool ran and closed normally. The baseline for the
    # after-runs host figure: the same moment minus the pool, which the
    # shutdown above has just removed (nothing is torn down for it).
    await asyncio.sleep(IDLE_SETTLE_S)
    mem["mem_available_after_shutdown"] = await memory.sample_mem_available()
    memory.add_host_figures(mem)
    out["failure_reasons"] = reasons
    return out


async def cold_boots(count: int, args: argparse.Namespace, rec: Recorder) -> None:
    """Start and close `count` size-1 pools; each records one template build."""
    from emberpool import SandboxPool

    rec.phase = "cold-boot"
    rec.restore_s = {}  # not reported; keeps them out of the last size's samples
    for i in range(count):
        log(f"cold boot {i + 1}/{count}")
        async with SandboxPool(size=1, network=args.network):
            pass
    rec.phase = "idle"


async def bench(sc: Scenario, args: argparse.Namespace) -> dict[str, Any]:
    rec = Recorder()
    sizes: list[dict[str, Any]] = []
    with instrument(rec):
        for size in sc.sizes:
            sizes.append(await run_size(size, sc, args, rec))
        await cold_boots(sc.cold_boots, args, rec)
    return {
        "sizes": sizes,
        "cold_boot_s": list(rec.build_s),
        "restore_failures": rec.restore_failures,
    }






# ----------------------------------------------------------------------
# Entry point
# ----------------------------------------------------------------------


def _chown_to_invoker(path: Path) -> None:
    """Results written under sudo belong to the user who ran sudo."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if os.geteuid() == 0 and uid and gid and uid.isdigit() and gid.isdigit():
        os.chown(path, int(uid), int(gid))


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="python -m bench.run", description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", choices=sorted(SCENARIOS), default="smoke")
    ap.add_argument(
        "--force",
        action="store_true",
        help="run a metal-only scenario on a virtualized host (still labelled not a benchmark)",
    )
    ap.add_argument("--network", default="deny", help="pool network policy (default deny)")
    ap.add_argument("--run-timeout", type=float, default=120.0, help="timeout per pool.run, seconds")
    ap.add_argument(
        "--restore-wait", type=float, default=300.0, help="longest wait for a replacement restore, seconds"
    )
    ap.add_argument("--out-dir", type=Path, default=RESULTS_DIR)
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    sc = SCENARIOS[args.scenario]
    if os.geteuid() != 0:
        print("bench.run: needs root (emberpool v0.1 runs as root)", file=sys.stderr)
        return 1

    from emberpool import Settings

    settings = Settings().resolve()  # raises before anything is created
    host = hostinfo.collect(
        firecracker=settings.firecracker, kernel=settings.kernel, rootfs=settings.rootfs, repo=REPO
    )
    if host["virtualized"] is not False:
        log(
            f"virtualized host (detect-virt: {host['detect_virt'] or 'unknown'}, hypervisor flag: "
            f"{host['hypervisor_flag']}): results are harness checks, not benchmarks"
        )
        if sc.metal_only and not args.force:
            print(
                f"bench.run: scenario {args.scenario!r} is for bare metal; this host is or may be "
                "virtualized. Use --scenario smoke, or --force (results still not a benchmark).",
                file=sys.stderr,
            )
            return 2

    started = dt.datetime.now(dt.UTC)
    measured = asyncio.run(bench(sc, args))
    finished = dt.datetime.now(dt.UTC)

    results: dict[str, Any] = {
        "schema": SCHEMA,
        "scenario": args.scenario,
        "forced": bool(args.force and sc.metal_only and host["virtualized"] is not False),
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": finished.isoformat(timespec="seconds"),
        "host": host,
        "config": {
            "network": args.network,
            "code": RUN_CODE,
            "run_timeout_s": args.run_timeout,
            "sizes": list(sc.sizes),
            "runs": sc.runs,
            "warmup": sc.warmup,
            "cold_boots": sc.cold_boots,
            "vcpus": settings.vcpus,
            "memory_mib": settings.memory_mib,
        },
        **measured,
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    _chown_to_invoker(args.out_dir)
    stem = f"{started.strftime('%Y%m%dT%H%M%SZ')}-{host['hostname']}"
    json_path = args.out_dir / f"{stem}.json"
    md_path = args.out_dir / f"{stem}.md"
    json_path.write_text(json.dumps(results, indent=2) + "\n")
    table = render(results)
    md_path.write_text(table)
    for p in (json_path, md_path):
        _chown_to_invoker(p)
    print(table)
    log(f"wrote {json_path.relative_to(REPO) if json_path.is_relative_to(REPO) else json_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
