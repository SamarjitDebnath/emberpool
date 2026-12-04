"""What an idle VM costs the host in memory.

PSS of each Firecracker process from /proc/<pid>/smaps_rollup, and host
MemAvailable from /proc/meminfo, sampled several times per measurement so
its noise can be told from a real change. The parsers are pure and unit-tested; the
readers are bounded and treat a process that exits between listing and
reading as gone. Pids come from the VMHandle the engine's restore returned
(host facts), never from the guest. See docs/bench/method.md.
"""

from __future__ import annotations

import asyncio
import os
import re
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any

from bench.stats import drift, host_used_per_vm, reading

PROC = Path("/proc")
MAX_SMAPS_ROLLUP = 16 * 1024  # a few hundred bytes in practice
MAX_MEMINFO = 64 * 1024  # a couple of KiB in practice
MAX_CMDLINE = 16 * 1024

# smaps_rollup and meminfo fields this module reads, by the key it records.
_ROLLUP_FIELDS = {"Rss": "rss", "Pss": "pss", "Pss_Anon": "pss_anon", "Pss_File": "pss_file"}
_LINE = re.compile(r"([A-Za-z_()]+):\s+(\d+) kB")


def read_bounded(path: Path, cap: int) -> bytes | None:
    """The file's bytes, or None if it cannot be read or is larger than `cap`.

    A process that exits between listing and reading gives an OSError
    (ENOENT, ESRCH), which is None like any other unreadable file.
    """
    try:
        with open(path, "rb") as f:
            data = f.read(cap + 1)
    except OSError:
        return None
    return None if len(data) > cap else data


def _kb_fields(text: str, wanted: Mapping[str, str]) -> dict[str, int] | None:
    """`wanted` fields of a `Key:   <n> kB` file, in bytes, by their mapped
    key. None if a wanted field appears twice: the file is not what it seems."""
    out: dict[str, int] = {}
    for line in text.splitlines():
        m = _LINE.fullmatch(line.strip())
        if m is None or m.group(1) not in wanted:
            continue
        key = wanted[m.group(1)]
        if key in out:
            return None
        out[key] = int(m.group(2)) * 1024
    return out


def parse_smaps_rollup(text: str) -> dict[str, int] | None:
    """Rss, Pss, Pss_Anon and Pss_File in bytes from /proc/<pid>/smaps_rollup.

    None without a complete `Pss:` line (missing, truncated or repeated).
    The other fields are optional: older kernels lack the Pss_* split.
    """
    fields = _kb_fields(text, _ROLLUP_FIELDS)
    if fields is None or "pss" not in fields:
        return None
    return fields


def parse_mem_available(text: str) -> int | None:
    """MemAvailable in bytes from /proc/meminfo, or None if it is not there once."""
    fields = _kb_fields(text, {"MemAvailable": "available"})
    return None if fields is None else fields.get("available")


def is_vm_process(cmdline: bytes, vm_id: str) -> bool:
    """True if this command line is a Firecracker started for `vm_id`.

    Guards against pid reuse: the pid came from the VMHandle, and the process
    the host now has under it must still be that VM's VMM.
    """
    argv = cmdline.split(b"\x00")
    if not argv or b"firecracker" not in os.path.basename(argv[0]):
        return False
    want = vm_id.encode()
    return any(a == b"--id" and b == want for a, b in zip(argv, argv[1:], strict=False))


def vm_rollup(pid: int, vm_id: str, proc: Path = PROC) -> dict[str, int] | None:
    """The smaps_rollup fields of `vm_id`'s Firecracker, or None if that
    process is gone (or its pid now belongs to something else)."""
    base = proc / str(pid)

    def still_ours() -> bool:
        cmdline = read_bounded(base / "cmdline", MAX_CMDLINE)
        return cmdline is not None and is_vm_process(cmdline, vm_id)

    if not still_ours():
        return None
    raw = read_bounded(base / "smaps_rollup", MAX_SMAPS_ROLLUP)
    if raw is None or not still_ours():  # checked again: the pid may have been reused
        return None
    return parse_smaps_rollup(raw.decode("ascii", "replace"))


def mem_available(proc: Path = PROC) -> int | None:
    raw = read_bounded(proc / "meminfo", MAX_MEMINFO)
    return None if raw is None else parse_mem_available(raw.decode("ascii", "replace"))


MEM_SAMPLES = 5  # MemAvailable readings per measurement
MEM_SAMPLE_INTERVAL_S = 0.2
_MAX_SAMPLES = 50


async def sample_mem_available(
    count: int = MEM_SAMPLES,
    interval: float = MEM_SAMPLE_INTERVAL_S,
    proc: Path = PROC,
    sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
) -> dict[str, Any]:
    """`count` MemAvailable readings, `interval` seconds apart: the raw
    samples plus n, median, min and max (see stats.reading), or no summary
    if none could be read. Bounded: at most (count - 1) * interval seconds."""
    if not 1 <= count <= _MAX_SAMPLES or not 0 <= interval <= 5:
        raise ValueError(f"bad sampling: {count} samples, {interval} s apart")
    samples: list[int] = []
    for i in range(count):
        if i:
            await sleep(interval)
        value = mem_available(proc)
        if value is not None:
            samples.append(value)
    return {"samples_bytes": samples, **(reading(samples) or {})}


def snapshot(vms: Mapping[str, int], proc: Path = PROC) -> dict[str, Any]:
    """PSS and friends of every VM in `vms` (vm_id -> pid) still running.

    Lists of samples, one entry per measured VM in the same order (the
    Pss_* split only when the kernel has it); `listed` VMs were tracked,
    `measured` could still be read.
    """
    out: dict[str, Any] = {
        "listed": len(vms),
        "measured": 0,
        "pss_bytes": [],
        "rss_bytes": [],
        "pss_anon_bytes": [],
        "pss_file_bytes": [],
    }
    for vm_id, pid in sorted(vms.items()):
        fields = vm_rollup(pid, vm_id, proc)
        if fields is None:
            continue
        out["measured"] += 1
        for key in ("pss", "rss", "pss_anon", "pss_file"):
            if key in fields:
                out[f"{key}_bytes"].append(fields[key])
    return out


# Which MemAvailable reading each idle measurement is compared with.
HOST_BASELINES = {
    "idle_startup": "mem_available_before",  # just before the pool started
    "idle_after_runs": "mem_available_after_shutdown",  # just after it closed
}


def host_figure(mem: Mapping[str, Any], point: str) -> dict[str, Any] | None:
    """What each running VM of one idle measurement took from MemAvailable,
    against that measurement's baseline (HOST_BASELINES), with the noise rule
    of stats.host_used_per_vm. The drift is that of this size's two
    no-pool baselines; it is unknown (None) when either is missing.
    None if the idle reading or its baseline is missing or malformed."""
    snap = mem.get(point)
    if not isinstance(snap, Mapping):
        return None
    listed = snap.get("listed")
    vms = listed if isinstance(listed, int) and not isinstance(listed, bool) else 0
    baseline = HOST_BASELINES[point]
    figure = host_used_per_vm(
        mem.get(baseline),
        snap.get("mem_available"),
        vms,
        drift(mem.get("mem_available_before"), mem.get("mem_available_after_shutdown")),
    )
    return None if figure is None else {"baseline": baseline, **figure}


def add_host_figures(mem: dict[str, Any]) -> None:
    """Set `host` on each idle measurement in a size's `memory` object."""
    for point in HOST_BASELINES:
        snap = mem.get(point)
        if isinstance(snap, dict):
            snap["host"] = host_figure(mem, point)
