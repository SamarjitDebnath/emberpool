"""Output flood: captured output is capped whatever the guest writes."""

from __future__ import annotations

import pytest

from emberpool._protocol import MAX_OUTPUT_BYTES
from tests.adversarial._hostile import hostile_pool

pytestmark = pytest.mark.vm

# The agent appends a short note of its own to stderr.
NOTE_ROOM = 4096

FLOODS = {
    "both": (
        "import sys\nchunk = 'A' * 65536\n"
        "for _ in range(160):\n    sys.stdout.write(chunk)\n    sys.stderr.write(chunk)\n"
    ),
    # Raw bytes: invalid UTF-8, NULs and escapes, which decode to wider text.
    "binary": (
        "import os\nchunk = bytes(range(256)) * 256\n"
        "for _ in range(80):\n    os.write(1, chunk)\n    os.write(2, b'\\xff\\xfe\\x00' * 20000)\n"
    ),
    # One line with no newline at all.
    "one_line": "import sys\nsys.stdout.write('B' * (8 << 20))\n",
    # Never stops: the deadline ends it.
    "endless": "import os\nchunk = b'C' * 65536\nwhile True:\n    os.write(1, chunk)\n",
}


@pytest.mark.parametrize("name", sorted(FLOODS))
async def test_output_flood_is_capped(engine_config, test_prefix, name):
    timeout = 10 if name == "endless" else 90
    async with hostile_pool(engine_config, test_prefix) as (pool, _):
        r = await pool.run(FLOODS[name], timeout)
        after = await pool.run("print('ok')", 60)
    assert len(r.stdout.encode()) <= MAX_OUTPUT_BYTES, len(r.stdout.encode())
    assert len(r.stderr.encode()) <= MAX_OUTPUT_BYTES + NOTE_ROOM, len(r.stderr.encode())
    if name == "endless":
        assert r.timed_out and r.error == "timeout", r
    else:
        assert r.error is None and r.exit_code == 0, (r.exit_code, r.error, r.stderr[-200:])
        assert len(r.stdout.encode()) > MAX_OUTPUT_BYTES // 2  # really flooded
    assert after.stdout == "ok\n"
