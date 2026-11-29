"""Disk fill: the guest can fill only its own fixed-size scratch drive, and a
filled drive full of hostile names does not break the host's file list."""

from __future__ import annotations

import pytest

from tests.adversarial._hostile import CgroupWatch, hostile_pool

pytestmark = pytest.mark.vm

FILL = """
import os
os.makedirs("/tmp/n", exist_ok=True)
for name in ("new\\nline", "\\x1b[31mred", "a" * 255, "sp ace", "..dots", "uni-\\u00fc", "tab\\tx"):
    open(os.path.join("/tmp/n", name), "w").write("x")
for i in range(3000):
    open(f"/tmp/n/f{i}", "w").close()
try:
    with open("/tmp/fill", "wb") as f:
        while True:
            f.write(b"\\xaa" * (1 << 20))
except OSError as e:
    print("full", e.errno)
try:
    i = 0
    while True:
        open(f"/tmp/n/i{i}", "w").close()
        i += 1
except OSError as e:
    print("inodes", e.errno)
"""


async def test_disk_fill_stays_in_scratch(engine_config, test_prefix):
    size = engine_config.scratch_size_mib * 1024 * 1024
    async with hostile_pool(engine_config, test_prefix) as (pool, _):
        async with pool.checkout(60) as sandbox:
            watch = CgroupWatch.for_sandbox(test_prefix, sandbox)
            async with watch.running():
                r = await sandbox.run(FILL, 120)
        after = await pool.run("import os\nprint(os.path.exists('/tmp/fill'))\n", 60)
    assert r.error is None, r
    assert r.stdout.startswith("full 28\n"), (r.stdout, r.stderr)  # ENOSPC
    # Host facts: the scratch file never grew past its fixed size.
    assert watch.scratch_apparent == size, watch
    assert 0 < watch.scratch_allocated <= size, watch
    # The change list is bounded and every entry is a single escaped line.
    assert 0 < len(r.file_changes) <= 100_000
    for path in r.file_changes:
        assert "\n" not in path and "\x1b" not in path and "\x00" not in path, repr(path)
    assert any("fill" in p for p in r.file_changes)
    assert after.stdout == "False\n"
