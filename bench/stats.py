"""Summary statistics for timing samples. Pure functions, no I/O."""

from __future__ import annotations

import math
from collections.abc import Sequence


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
