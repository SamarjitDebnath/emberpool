"""Guest wall clock: a clone restored long after the template was snapshotted
still sees the host's time, not the time of the snapshot.

The pool snapshots its template once, at start. The test lets the pool idle
for WAIT seconds, then runs twice in a row: first on the clone restored at
start (which has been running idle since), then on its replacement, restored
from the old snapshot after the wait. Each run's guest time must lie between
the host's time taken just before and just after the run, give or take TOLERANCE.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from tests.adversarial._hostile import hostile_pool, last_json

pytestmark = pytest.mark.vm

WAIT = 60.0
TOLERANCE_NS = 1_000_000_000

READ = "import time; print(time.time_ns())"


async def _drift(pool) -> tuple[int, int, int]:
    """Run once; return (guest - host_before, host_after - guest, run length), in ns."""
    before = time.time_ns()
    r = await pool.run(READ, 60)
    after = time.time_ns()
    assert r.error is None and r.exit_code == 0, (r.error, r.stderr)
    guest = last_json(r)
    assert isinstance(guest, int)
    return guest - before, after - guest, after - before


async def test_guest_clock_follows_host_after_idle(engine_config, test_prefix):
    async with hostile_pool(engine_config, test_prefix, size=1) as (pool, _):
        await asyncio.sleep(WAIT)
        drifts = [await _drift(pool), await _drift(pool)]
    labels = ("idle clone", "late restore")
    for label, (ahead_of_before, behind_after, span) in zip(labels, drifts):
        print(
            f"{label}: guest - host_before = {ahead_of_before / 1e9:+.3f} s, "
            f"host_after - guest = {behind_after / 1e9:+.3f} s, run took {span / 1e9:.3f} s"
        )
    for label, (ahead_of_before, behind_after, _) in zip(labels, drifts):
        assert ahead_of_before >= -TOLERANCE_NS, f"{label}: guest clock behind the host"
        assert behind_after >= -TOLERANCE_NS, f"{label}: guest clock ahead of the host"
