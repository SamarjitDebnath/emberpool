"""What an idle VM costs the host in memory.

PSS of each Firecracker process from /proc/<pid>/smaps_rollup, and host
MemAvailable from /proc/meminfo. The parsers are pure and unit-tested; the
readers are bounded and treat a process that exits between listing and
reading as gone. Pids come from the VMHandle the engine's restore returned
(host facts), never from the guest. See docs/bench/method.md.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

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


def snapshot(vms: Mapping[str, int], proc: Path = PROC) -> dict[str, Any]:
    """One idle measurement: per-VM smaps_rollup fields for every VM in
    `vms` (vm_id -> pid) still running, and host MemAvailable.

    Lists of samples, one entry per measured VM in the same order; `listed`
    VMs were tracked, `measured` could still be read.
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
    out["mem_available_bytes"] = mem_available(proc)
    return out
