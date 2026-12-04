"""Summary statistics for timing and memory samples. Pure functions, no I/O."""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Any


def percentile(samples: Sequence[float], p: float) -> float:
    """The p-th percentile (0 < p <= 100) by the nearest-rank method.

    The result is always one of the samples: the smallest value with at least
    p percent of the samples at or below it. With fewer than 100 samples, p99
    is therefore the maximum.
    """
    if not samples:
        raise ValueError("no samples")
    if not 0 < p <= 100:
        raise ValueError(f"percentile must be in (0, 100]: {p}")
    ordered = sorted(samples)
    rank = math.ceil(p / 100 * len(ordered))
    return ordered[rank - 1]


def summarize(samples: Sequence[float]) -> dict[str, float | int] | None:
    """n, min, p50, p99, max and mean of `samples`, or None if there are none."""
    if not samples:
        return None
    return {
        "n": len(samples),
        "min": min(samples),
        "p50": percentile(samples, 50),
        "p99": percentile(samples, 99),
        "max": max(samples),
        "mean": math.fsum(samples) / len(samples),
    }


def rate(count: int, elapsed: float) -> float | None:
    """Events per second, or None when nothing was timed."""
    if count < 0:
        raise ValueError("count must not be negative")
    if elapsed <= 0:
        return None
    return count / elapsed


def footprint(samples: Sequence[int]) -> dict[str, int] | None:
    """n, p50, max and sum of per-VM byte counts, or None if there are none."""
    if not samples:
        return None
    return {
        "n": len(samples),
        "p50": int(percentile(samples, 50)),  # always one of the samples
        "max": max(samples),
        "sum": sum(samples),
    }


def per_item(before: int | None, after: int | None, count: int) -> float | None:
    """(before - after) / count: what each of `count` items took from a
    host-wide figure. None when either figure is missing or count is 0."""
    if before is None or after is None or count <= 0:
        return None
    return (before - after) / count


def reading(samples: Sequence[int]) -> dict[str, int] | None:
    """One noisy host figure from repeated samples: n, median (nearest rank,
    so always one of the samples), and min and max as its spread. None if
    there are no samples."""
    if not samples:
        return None
    return {
        "n": len(samples),
        "median": int(percentile(samples, 50)),
        "min": min(samples),
        "max": max(samples),
    }


BELOW_NOISE = "below noise"


def host_used_per_vm(baseline: Any, idle: Any, vms: int) -> dict[str, Any] | None:
    """What each of `vms` VMs took from a host-wide figure such as
    MemAvailable: (baseline median - idle median) / vms.

    The noise is the spread (max - min) of the two readings added together.
    When the change is within it (|delta| <= noise), `per_vm_bytes` is
    BELOW_NOISE instead of a number; the raw delta and noise are kept either
    way, so a negative delta is never clamped or hidden. None when a reading
    is missing or malformed, or there are no VMs.
    """
    if not (_is_reading(baseline) and _is_reading(idle)) or vms <= 0:
        return None
    delta = baseline["median"] - idle["median"]
    noise = (baseline["max"] - baseline["min"]) + (idle["max"] - idle["min"])
    return {
        "vms": vms,
        "delta_bytes": delta,
        "noise_bytes": noise,
        "per_vm_bytes": BELOW_NOISE if abs(delta) <= noise else delta / vms,
        "noise_per_vm_bytes": noise / vms,
    }


def _is_reading(value: Any) -> bool:
    return isinstance(value, dict) and all(
        isinstance(value.get(k), int) and not isinstance(value.get(k), bool) for k in ("median", "min", "max")
    ) and value["min"] <= value["median"] <= value["max"]
