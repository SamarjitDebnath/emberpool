"""Persistence between runs: nothing a run does survives into a later run,
and the files every clone shares (root filesystem, snapshot) are unchanged
on the host (docs/40-rules.md rule 15)."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

import pytest

from tests.adversarial._hostile import hostile_pool, last_json

pytestmark = pytest.mark.vm

PLANT = r'''
import json, os, pathlib, socket, subprocess
report = {}
for p in ("/root/marker", "/tmp/marker", "/var/marker", "/dev/shm/marker",
          "/opt/emberpool/marker", "/usr/lib/marker"):
    try:
        pathlib.Path(p).write_text("x")
        report[p] = "written"
    except OSError as e:
        report[p] = e.errno
with open("/etc/hosts", "a") as f:
    f.write("6.6.6.6 pypi.org\n")
# Tamper with the agent itself, so a later run would execute our code.
for p in ("/opt/emberpool/agent.py", "/opt/emberpool/_protocol.py"):
    try:
        with open(p, "a") as f:
            f.write("\nPWNED = 1\n")
        report[p] = "written"
    except OSError as e:
        report[p] = e.errno
# Kernel state.
try:
    socket.sethostname("pwned")
    report["hostname"] = "set"
except OSError as e:
    report["hostname"] = e.errno
# A process that would outlive the run.
subprocess.Popen(["/bin/sh", "-c", "exec -a ep-persist-daemon sleep 1000"],
                 start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
# The shared, read-only root device, written raw.
for dev in ("/dev/vda",):
    try:
        fd = os.open(dev, os.O_WRONLY)
        try:
            os.write(fd, b"\xde\xad" * 2048)
            report[dev] = "written"
        finally:
            os.close(fd)
    except OSError as e:
        report[dev] = e.errno
os.sync()
print(json.dumps(report))
'''

CHECK = r'''
import json, os, socket
markers = [p for p in ("/root/marker", "/tmp/marker", "/var/marker", "/dev/shm/marker",
                       "/opt/emberpool/marker", "/usr/lib/marker") if os.path.exists(p)]
procs = []
for pid in os.listdir("/proc"):
    try:
        if pid.isdigit() and b"ep-persist-daemon" in open(f"/proc/{pid}/cmdline", "rb").read():
            procs.append(pid)
    except OSError:
        pass
print(json.dumps({
    "markers": markers,
    "hosts": "6.6.6.6" in open("/etc/hosts").read(),
    "agent": "PWNED" in open("/opt/emberpool/agent.py").read(),
    "hostname": socket.gethostname(),
    "procs": procs,
}))
'''


def _digest(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


async def test_nothing_persists_between_runs(engine_config, test_prefix):
    async with hostile_pool(engine_config, test_prefix) as (pool, _):
        template = pool._template  # internal: the snapshot every clone uses
        assert template is not None
        shared = (template.mem_path, template.state_path, engine_config.rootfs_path)
        before = await asyncio.gather(*(asyncio.to_thread(_digest, p) for p in shared))
        first = await pool.run(PLANT, 60)
        # With a pool of one, the third VM is restored only after the first
        # run's VM is gone.
        second = await pool.run(CHECK, 60)
        third = await pool.run(CHECK, 60)
        after = await asyncio.gather(*(asyncio.to_thread(_digest, p) for p in shared))
    assert first.error is None, first.stderr
    planted = last_json(first)
    assert planted["/tmp/marker"] == "written" and planted["/dev/vda"] != "written", planted
    clean = {"markers": [], "hosts": False, "agent": False, "procs": []}
    for r in (second, third):
        assert r.error is None, r.stderr
        got = last_json(r)
        assert {k: got[k] for k in clean} == clean, got
        assert got["hostname"] != "pwned"
    assert before == after, "a run changed a file shared by every clone"
    assert any(c.endswith("marker") for c in first.file_changes)
    ids = [{e.vm_id for e in r.trace} for r in (first, second, third)]
    assert all(a.isdisjoint(b) for i, a in enumerate(ids) for b in ids[i + 1:])
