"""Random state: clones of one snapshot never share it. VMGenID reseeds the
guest kernel on restore, and each run starts a fresh python3 (see
docs/30-decisions.md)."""

from __future__ import annotations

import asyncio

import pytest

from tests.adversarial._hostile import hostile_pool, last_json

pytestmark = pytest.mark.vm

RUNS = 100
POOL = 4

READ = r'''
import json, random, secrets
with open("/dev/urandom", "rb") as f:
    raw = f.read(16).hex()
print(json.dumps([raw, random.getrandbits(64), random.random(), hash("x"), secrets.token_hex(16)]))
'''


async def test_100_restores_give_100_random_values(engine_config, test_prefix):
    sem = asyncio.Semaphore(POOL)

    vm_ids: list[str] = []

    async def one(pool):
        async with sem, pool.checkout(300) as sandbox:
            vm_ids.append(sandbox.vm_id)
            return await sandbox.run(READ, 120)

    async with hostile_pool(engine_config, test_prefix, size=POOL) as (pool, _):
        results = await asyncio.gather(*(one(pool) for _ in range(RUNS)))
    assert all(r.error is None and r.exit_code == 0 for r in results), [
        (r.error, r.stderr) for r in results if r.error or r.exit_code
    ]
    values = [last_json(r) for r in results]
    assert len(set(vm_ids)) == RUNS  # 100 distinct restores
    urandom = [v[0] for v in values]
    assert all(len(u) == 32 for u in urandom)
    assert len(set(urandom)) == RUNS, "two restores read the same /dev/urandom bytes"
    # Python's own generator, seeded per process, differs between runs too.
    assert len({v[1] for v in values}) == RUNS
    assert len({v[2] for v in values}) == RUNS
    # str hashing is salted per process (PYTHONHASHSEED unset in the guest).
    assert all(isinstance(v[3], int) for v in values)
    assert len({v[3] for v in values}) == RUNS, "two restores share the str hash seed"
    # secrets reads the kernel's generator, reseeded on restore by VMGenID.
    assert all(isinstance(v[4], str) and len(v[4]) == 32 for v in values)
    assert len({v[4] for v in values}) == RUNS, "two restores gave the same secrets token"
