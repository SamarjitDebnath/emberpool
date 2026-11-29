"""Helpers for the adversarial suite.

`hostile_pool` runs a pool on the real backends inside a private namespace
that plays the host, and checks on exit that nothing with the test prefix is
left: no tracked VM, no namespace, no VMM process in the prefix's cgroups.

VMMs are counted only through the cgroups under the test prefix, so pools of
other sessions on the same host are never seen or touched.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path

from emberpool import SandboxPool
from emberpool._jailer import CGROUP_ROOT
from emberpool._resolver import LookupResult
from emberpool._types import ConnEvent, DnsEvent, Result
from emberpool._wiring import Backends, real_backends
from tests.test_e2e_vm import our_netns, private_host

# An address the stand-in upstream resolver returns for allowlisted names
# (TEST-NET-3: never routed on the internet).
STUB_IP = "203.0.113.10"


class StubLookup:
    """Upstream lookup that records every name asked for and resolves only
    `names`, to STUB_IP. Nothing leaves the host."""

    def __init__(self, names: frozenset[str] = frozenset({"pypi.org"})) -> None:
        self.names = names
        self.calls: list[str] = []

    async def __call__(self, name: str) -> LookupResult:
        self.calls.append(name)
        return LookupResult((STUB_IP,) if name in self.names else None, 30)


def our_vmm_pids(prefix: str) -> list[int]:
    """Every process in a per-VM cgroup under `prefix` (ours only)."""
    pids: list[int] = []
    parent = CGROUP_ROOT / prefix
    if not parent.is_dir():
        return pids
    for child in parent.iterdir():
        with contextlib.suppress(OSError):
            pids += [int(p) for p in (child / "cgroup.procs").read_text().split()]
    return pids


@contextlib.asynccontextmanager
async def hostile_pool(
    engine_config,
    prefix: str,
    network: str = "deny",
    *,
    size: int = 1,
    lookup: StubLookup | None = None,
) -> AsyncIterator[tuple[SandboxPool, Backends]]:
    """A pool on the real backends in a private host namespace. The upstream
    lookup is always a stub, so no query ever leaves the host."""
    lookup = lookup if lookup is not None else StubLookup()
    async with private_host(prefix) as host:
        async with real_backends(
            engine_config, prefix=prefix, table=prefix, lookup=lookup, nflog_netns=host
        ) as b:
            async with SandboxPool(size, network, **b.pool_kwargs()) as pool:
                yield pool, b
            assert b.engine.tracked() == []
    assert await our_netns(prefix) == set()
    assert our_vmm_pids(prefix) == []


def conns(r: Result) -> list[ConnEvent]:
    return [e for e in r.trace if isinstance(e, ConnEvent)]


def dns(r: Result) -> list[DnsEvent]:
    return [e for e in r.trace if isinstance(e, DnsEvent)]


def lines(r: Result) -> dict[str, str]:
    """stdout as key=value lines."""
    out = {}
    for line in r.stdout.splitlines():
        key, _, value = line.partition("=")
        out[key] = value
    return out


def last_json(r: Result) -> object:
    """The last stdout line, parsed as JSON."""
    assert r.stdout.strip(), (r.stdout, r.stderr, r.error)
    return json.loads(r.stdout.strip().splitlines()[-1])


def assert_host_only(r: Result, vm_id: str) -> None:
    """Every trace event belongs to `vm_id` and nothing was allowed."""
    assert all(e.vm_id == vm_id for e in r.trace), r.trace.to_dict()
    assert not [e for e in conns(r) if e.verdict == "allowed"], r.trace.to_dict()
    times = [e.time for e in r.trace]
    assert times == sorted(times)


def _read_int(path: Path) -> int | None:
    try:
        text = path.read_text().strip()
    except OSError:
        return None
    return None if text == "max" else int(text)


def _read_keyed(path: Path) -> dict[str, int]:
    try:
        return {k: int(v) for k, v in (ln.split() for ln in path.read_text().splitlines())}
    except OSError:
        return {}


@dataclass
class CgroupWatch:
    """Samples one VMM's host cgroup and scratch drive while a run is in
    progress, keeping the maxima. Host facts only."""

    cgroup: Path
    scratch: Path
    samples: int = 0
    pids_max: int | None = None
    memory_max: int | None = None
    pids_peak: int = 0
    memory_peak: int = 0
    pids_limit_hits: int = 0
    oom_kills: int = 0
    scratch_apparent: int = 0
    scratch_allocated: int = 0
    procs: set[int] = field(default_factory=set)

    @classmethod
    def for_sandbox(cls, prefix: str, sandbox) -> CgroupWatch:
        handle = sandbox._vm.handle  # internal: the host-side handle
        return cls(CGROUP_ROOT / prefix / sandbox.vm_id, handle.scratch_path)

    def sample(self) -> None:
        if not self.cgroup.is_dir():
            return
        self.samples += 1
        self.pids_max = _read_int(self.cgroup / "pids.max") or self.pids_max
        self.memory_max = _read_int(self.cgroup / "memory.max") or self.memory_max
        for name in ("pids.peak", "pids.current"):
            self.pids_peak = max(self.pids_peak, _read_int(self.cgroup / name) or 0)
        for name in ("memory.peak", "memory.current"):
            self.memory_peak = max(self.memory_peak, _read_int(self.cgroup / name) or 0)
        self.pids_limit_hits = max(
            self.pids_limit_hits, _read_keyed(self.cgroup / "pids.events").get("max", 0)
        )
        self.oom_kills = max(
            self.oom_kills, _read_keyed(self.cgroup / "memory.events").get("oom_kill", 0)
        )
        with contextlib.suppress(OSError):
            self.procs.update(int(p) for p in (self.cgroup / "cgroup.procs").read_text().split())
        with contextlib.suppress(OSError):
            st = os.stat(self.scratch)
            self.scratch_apparent = max(self.scratch_apparent, st.st_size)
            self.scratch_allocated = max(self.scratch_allocated, st.st_blocks * 512)

    @contextlib.asynccontextmanager
    async def running(self, interval: float = 0.1) -> AsyncIterator[CgroupWatch]:
        async def loop() -> None:
            while True:
                await asyncio.to_thread(self.sample)
                await asyncio.sleep(interval)

        self.sample()
        task = asyncio.create_task(loop())
        try:
            yield self
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
