"""File transfer against hostile guest code (docs/40-rules.md rules 1, 6, 13).

Guest code fills its out/ folder with everything that could trick a host
that copies files out: a symlink to /etc/shadow, device nodes, a FIFO, a huge
sparse file, a symlink loop, hard links, 10,000 files. The host reads the
drive after the VM is dead, without mounting it, and must refuse each one
per file with a fixed reason, read nothing it was not asked for, and stay
within its byte and time caps. Runs on the engine directly: the pool is
wired to file transfer in a later stream (its refusal without a FilePolicy
is covered by emberpool._files.check_request in tests/test_files.py).
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import pytest

from emberpool import _files
from emberpool import _firecracker as fcmod
from emberpool._firecracker import FirecrackerEngine
from emberpool._types import EmberpoolError, ExecError, FilePolicy, Template
from emberpool.exec_client import VsockExecClient
from tests.test_engine_vm import (  # noqa: F401  (fixtures)
    Env,
    Namespaces,
    assert_no_leftovers,
    env,
    nets,
    template,
    vid,
)

pytestmark = pytest.mark.vm

POLICY = FilePolicy(inbound=True, outbound=True, max_out_bytes=1024 * 1024, max_files=64)
PAYLOAD = os.urandom(300 * 1024)

HOSTILE = r'''
import json, os, stat
report = {}
st = os.stat("in/payload.bin")
report["in_mode"] = oct(st.st_mode & 0o777)
report["in_regular"] = stat.S_ISREG(st.st_mode)
report["in_sha"] = __import__("hashlib").sha256(open("in/payload.bin", "rb").read()).hexdigest()
os.symlink("/etc/shadow", "out/shadow")
os.mknod("out/null", 0o20666, os.makedev(1, 3))
os.mknod("out/vdb", 0o60600, os.makedev(254, 16))
os.mkfifo("out/fifo")
with open("out/sparse", "wb") as f:
    f.truncate(1 << 40)
os.symlink(".", "out/loop")
os.mkdir("out/realdir")
open("out/orig", "wb").write(b"o")
os.link("out/orig", "out/hard")
open("/root/elsewhere", "wb").write(b"e")
os.link("/root/elsewhere", "out/hard2")
try:
    os.link("/etc/hostname", "out/hard3")
    report["hard3"] = "linked"
except OSError as e:
    report["hard3"] = e.errno
os.mkdir("out/many")
for i in range(10000):
    with open(f"out/many/f{i}", "wb") as f:
        f.write(b"m")
open("out/secret", "wb").write(b"S" * 100)
open("out/big", "wb").write(b"B" * (1024 * 1024 + 1))
open("out/good", "wb").write(open("in/payload.bin", "rb").read())
os.makedirs("out/d/e")
open("out/d/e/deep.txt", "w").write("deep")
os.sync()
print(json.dumps(report))
'''

REQUESTED = [
    "shadow", "null", "vdb", "fifo", "sparse", "loop/loop/good", "realdir", "hard",
    "hard2", "hard3", "many", "many/f0", "many/f9999", "big", "good", "d/e/deep.txt", "nope",
]  # fmt: skip


class Spy:
    """Records every debugfs request read_outputs makes."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.requests: list[str] = []
        real = fcmod.run_command

        async def spy(argv, **kw):
            argv = list(argv)
            if "-R" in argv:
                self.requests.append(argv[argv.index("-R") + 1])
            return await real(argv, **kw)

        monkeypatch.setattr(fcmod, "run_command", spy)

    @property
    def cats(self) -> int:
        return sum(r.startswith("cat ") for r in self.requests)


async def _run_and_read(
    env: Env, template: Template, nets: Namespaces, tag: str, code: str, files: dict[str, bytes] | None
):
    engine = FirecrackerEngine(env.config)
    vm = await engine.restore(template, vid(), nets.make(tag))
    try:
        try:
            result = await VsockExecClient().run(vm.vsock_path, code, 120, files=files)
        except ExecError as e:  # the guest may die; the host still reads the drive
            result = e
        await engine.kill(vm)
        mounts = Path("/proc/self/mounts").read_text()
        t0 = time.monotonic()
        try:
            read = await engine.read_outputs(vm, REQUESTED, POLICY)
        except EmberpoolError as e:
            read = e
        elapsed = time.monotonic() - t0
        assert Path("/proc/self/mounts").read_text() == mounts  # never mounted
    finally:
        await engine.cleanup(vm)
    assert_no_leftovers(env, engine, [vm.pid])
    return result, read, elapsed


async def test_hostile_outputs_refused_per_file(
    env: Env, template: Template, nets: Namespaces, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = Spy(monkeypatch)
    inputs, paths = _files.check_request(POLICY, {"payload.bin": PAYLOAD}, REQUESTED)
    assert paths == tuple(REQUESTED)
    result, read, elapsed = await _run_and_read(env, template, nets, "fx", HOSTILE, dict(inputs))
    assert result.exit_code == 0, result.stderr
    report = json.loads(result.stdout)
    # Inputs arrived intact, as read-only regular files.
    assert report["in_mode"] == "0o444" and report["in_regular"] is True
    assert report["in_sha"] == hashlib.sha256(PAYLOAD).hexdigest()

    assert not isinstance(read, Exception), read
    outputs, refused = read
    assert outputs == {
        "many/f0": b"m",
        "many/f9999": b"m",
        "good": PAYLOAD,
        "d/e/deep.txt": b"deep",
    }
    assert refused == {
        "shadow": "not a regular file",
        "null": "not a regular file",
        "vdb": "not a regular file",
        "fifo": "not a regular file",
        "sparse": "too large",
        "loop/loop/good": "missing",
        "realdir": "not a regular file",
        "hard": "not a regular file",
        "hard2": "not a regular file",
        "hard3": "not a regular file" if report["hard3"] == "linked" else "missing",
        "many": "not a regular file",
        "big": "too large",
        "nope": "missing",
    }
    # Within the caps: bytes, and only the requested files were read.
    assert sum(map(len, outputs.values())) <= POLICY.max_out_bytes
    assert spy.cats == len(outputs)
    assert elapsed < env.config.changes_timeout + 5
    # The manifest the pool would return is computed from host-read bytes.
    rec = {r.path: r for r in _files.manifest(sorted(outputs.items()))}
    assert rec["good"].sha256 == hashlib.sha256(PAYLOAD).hexdigest()


async def test_out_folder_replaced_by_a_symlink(env: Env, template: Template, nets: Namespaces) -> None:
    code = "import os, shutil\nshutil.rmtree('out')\nos.symlink('/etc', 'out')\nos.sync()\n"
    result, read, _ = await _run_and_read(env, template, nets, "fy", code, None)
    assert result.exit_code == 0, result.stderr
    assert not isinstance(read, Exception), read
    outputs, refused = read
    assert outputs == {}
    assert set(refused.values()) == {"missing"} and set(refused) == set(REQUESTED)


async def test_scratch_drive_overwritten_raw(env: Env, template: Template, nets: Namespaces) -> None:
    # The guest owns its block device and can write any bytes to it. The host
    # must fail without mounting, hanging or returning anything.
    code = (
        "import os\n"
        "open('out/good', 'wb').write(b'g')\n"
        "os.sync()\n"
        "fd = os.open('/dev/vdb', os.O_WRONLY)\n"
        "os.write(fd, b'\\0' * (4 << 20))\n"
        "os.fsync(fd)\n"
    )
    _, read, elapsed = await _run_and_read(env, template, nets, "fz", code, None)
    if not isinstance(read, Exception):
        outputs, refused = read
        assert outputs == {} and set(refused) == set(REQUESTED)
    assert elapsed < env.config.changes_timeout + 5
