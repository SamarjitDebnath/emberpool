"""The crash-recovery ledger, without root: writing, locking, stale detection,
hostile lines, and recovery against a stubbed host (command runner, /proc and
cgroup tree in temp dirs)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

import pytest

from emberpool import _ledger
from emberpool._ledger import Entry, Ledger, LedgerBusy, is_vmm, parse_ledger, recover
from emberpool._names import CommandError, CommandResult
from emberpool._types import IsolationError

linux_only = pytest.mark.skipif(not hasattr(os, "pidfd_open"), reason="needs Linux pidfds")


@pytest.fixture
def base():
    """A short jail base: jail paths must leave room for Unix socket names."""
    path = Path(tempfile.mkdtemp(prefix="epl-", dir="/tmp"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def write_ledger(base: Path, data: bytes, prefix: str = "ep-t") -> Path:
    path = base / f"{prefix}.ledger"
    path.write_bytes(data)
    os.chmod(path, 0o600)
    return path


# -- writing and locking ----------------------------------------------------------------


def test_add_and_release_are_durable_lines(base):
    led = Ledger.acquire(base, "ep-t")
    assert led.stale == [] and not led.path.exists()  # nothing written yet
    assert led.add(Entry.netns("ep-t-abc"))
    assert not led.add(Entry.netns("ep-t-abc"))  # already live: no second line
    led.add(Entry.vmm(1234, "abc"))
    led.release(Entry.netns("ep-t-abc"))
    led.release(Entry.netns("ep-t-zzz"))  # never added: no line
    assert oct(os.stat(led.path).st_mode & 0o777) == "0o600"
    assert lines(led.path) == [
        {"v": 1, "op": "add", "kind": "netns", "name": "ep-t-abc"},
        {"v": 1, "op": "add", "kind": "vmm", "pid": 1234, "vm_id": "abc"},
        {"v": 1, "op": "del", "kind": "netns", "name": "ep-t-abc"},
    ]
    assert led.live == [Entry.vmm(1234, "abc")]
    assert led.close() is False  # something still live: the ledger stays
    assert led.path.exists()


def test_clean_close_removes_ledger_and_lock(base):
    led = Ledger.acquire(base, "ep-t")
    led.add(Entry.table("ep-t"))
    led.release(Entry.table("ep-t"))
    assert led.close() is True
    assert list(base.iterdir()) == []
    assert led.close() is True  # idempotent
    with pytest.raises(IsolationError, match="closed"):
        led.add(Entry.table("ep-t"))


def test_invalid_entries_are_never_written(base):
    led = Ledger.acquire(base, "ep-t")
    for bad in (
        Entry.netns("ep-other-1"),  # another prefix
        Entry.netns("../../x"),
        Entry.link("tap0"),
        Entry.table("filter"),
        Entry.vmm(1, "abc"),
        Entry.jail("abc", "sh"),
        Entry.jail("../x", "firecracker"),
        Entry.cgroup("..", "abc"),
        Entry.workdir("ep-t-pool-../../etc"),
        Entry("mount", (("name", "/"),)),
    ):
        with pytest.raises(ValueError):
            led.add(bad)
    assert not led.path.exists()
    led.close()


def test_second_acquire_is_refused_while_held(base):
    led = Ledger.acquire(base, "ep-t")
    with pytest.raises(LedgerBusy, match="ep-t"):
        Ledger.acquire(base, "ep-t")
    other = Ledger.acquire(base, "ep-u")  # another prefix is independent
    other.close()
    led.close()
    Ledger.acquire(base, "ep-t").close()


def test_dead_holder_leaves_a_stale_ledger(base):
    # A pool in another process records two resources and is SIGKILLed.
    script = textwrap.dedent(
        f"""
        import sys, time
        from pathlib import Path
        from emberpool._ledger import Entry, Ledger
        led = Ledger.acquire(Path({str(base)!r}), "ep-t")
        led.add(Entry.table("ep-t"))
        led.add(Entry.netns("ep-t-abc"))
        led.add(Entry.link("ep-t-h0"))
        led.release(Entry.link("ep-t-h0"))
        print("ready", flush=True)
        time.sleep(60)
        """
    )
    child = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout is not None
        assert child.stdout.readline().strip() == "ready"
        with pytest.raises(LedgerBusy):
            Ledger.acquire(base, "ep-t")
    finally:
        child.kill()
        child.wait(10)
    led = Ledger.acquire(base, "ep-t")
    assert led.stale == [Entry.table("ep-t"), Entry.netns("ep-t-abc")]
    assert led.rejected == []
    assert led.live == led.stale  # live until recovery says otherwise
    led.reset([])
    assert led.path.read_bytes() == b""
    assert led.close() is True


def test_compaction_keeps_only_live_entries(base):
    led = Ledger.acquire(base, "ep-t")
    led.add(Entry.table("ep-t"))
    for i in range(1500):
        led.add(Entry.netns(f"ep-t-{i:x}"))
        led.release(Entry.netns(f"ep-t-{i:x}"))
    assert len(lines(led.path)) < 1100
    assert parse_ledger(led.path.read_bytes(), base, "ep-t") == ([Entry.table("ep-t")], [])
    led.add(Entry.link("ep-t-h1"))  # appends still work after the rewrite
    assert parse_ledger(led.path.read_bytes(), base, "ep-t")[0] == [Entry.table("ep-t"), Entry.link("ep-t-h1")]
    led._live.clear()
    led.close()


# -- hostile or broken files ----------------------------------------------------------------


def test_hostile_and_corrupt_lines_are_rejected(base):
    good = Entry.netns("ep-t-good").to_line("add")
    bad_lines = [
        b"not json",
        b"[1,2]",
        b'{"v":2,"op":"add","kind":"netns","name":"ep-t-a"}',
        b'{"v":true,"op":"add","kind":"netns","name":"ep-t-a"}',
        b'{"v":1,"op":"wipe","kind":"netns","name":"ep-t-a"}',
        b'{"v":1,"op":"add","kind":"mount","name":"/"}',
        b'{"v":1,"op":"add","kind":"netns","name":"ep-t-a","extra":1}',
        b'{"v":1,"op":"add","kind":"netns","name":"ep-t-a","name":"ep-t-b"}',
        b'{"v":1,"op":"add","kind":"netns"}',
        b'{"v":1,"op":"add","kind":"netns","name":["ep-t-a"]}',
        b'{"v":1,"op":"add","kind":"netns","name":"ep-other"}',
        b'{"v":1,"op":"add","kind":"netns","name":"ep-t-a b"}',
        b'{"v":1,"op":"add","kind":"link","name":"tap0"}',
        b'{"v":1,"op":"add","kind":"link","name":"ep-t-hhhhhhhhhhhhhh"}',
        b'{"v":1,"op":"add","kind":"table","name":"filter"}',
        b'{"v":1,"op":"add","kind":"vmm","pid":"1234","vm_id":"abc"}',
        b'{"v":1,"op":"add","kind":"vmm","pid":true,"vm_id":"abc"}',
        b'{"v":1,"op":"add","kind":"vmm","pid":1234.0,"vm_id":"abc"}',
        b'{"v":1,"op":"add","kind":"vmm","pid":NaN,"vm_id":"abc"}',
        b'{"v":1,"op":"add","kind":"vmm","pid":1,"vm_id":"abc"}',
        b'{"v":1,"op":"add","kind":"vmm","pid":99999999,"vm_id":"abc"}',
        b'{"v":1,"op":"add","kind":"jail","vm_id":"..","exec":"firecracker"}',
        b'{"v":1,"op":"add","kind":"jail","vm_id":"abc","exec":"../../bin"}',
        b'{"v":1,"op":"add","kind":"cgroup","parent":"../..","vm_id":"abc"}',
        b'{"v":1,"op":"add","kind":"cgroup","parent":"a/b","vm_id":"abc"}',
        b'{"v":1,"op":"add","kind":"workdir","name":"../../etc"}',
        b'{"v":1,"op":"add","kind":"workdir","name":"ep-t-pool-0123456789ab/.."}',
        '{"v":1,"op":"add","kind":"netns","name":"ep-t-é"}'.encode(),
        b"\xff\xfe",
        b'{"v":1,"op":"add","kind":"netns","name":"ep-t-' + b"a" * 2000 + b'"}',
        b"[" * 5000 + b"]" * 5000,
        b"",
    ]
    data = good + b"".join(line + b"\n" for line in bad_lines) + b'{"v":1,"op":"add","kind":"netns","name":"ep-t-torn'
    live, rejected = parse_ledger(data, base, "ep-t")
    assert live == [Entry.netns("ep-t-good")]
    assert len(rejected) == len(bad_lines) + 1
    assert rejected[-1].endswith("incomplete (torn write)")


def test_del_without_add_and_readd(base):
    a, b = Entry.netns("ep-t-a"), Entry.netns("ep-t-b")
    data = b.to_line("del") + a.to_line("add") + a.to_line("del") + a.to_line("add") + b.to_line("add")
    assert parse_ledger(data, base, "ep-t") == ([a, b], [])


@pytest.mark.parametrize(
    "setup,match",
    [
        (lambda p: (p.write_text(""), os.chmod(p, 0o644)), "accessible to others"),
        (lambda p: p.symlink_to("/etc/passwd"), "symlink"),
        (lambda p: p.mkdir(), "regular file|Is a directory"),
        (lambda p: (p.write_bytes(b"\n" * (_ledger.MAX_FILE + 1)), os.chmod(p, 0o600)), "too large"),
    ],
)
def test_untrusted_ledger_file_is_refused(base, setup, match):
    setup(base / "ep-t.ledger")
    with pytest.raises((IsolationError, OSError), match=match):
        Ledger.acquire(base, "ep-t")
    Ledger.acquire(base, "ep-u").close()  # the failed acquire released its lock
    with pytest.raises((IsolationError, OSError), match=match):
        Ledger.acquire(base, "ep-t")  # and did not hold it


def test_untrusted_lock_file_is_refused(base):
    (base / "ep-t.ledger.lock").symlink_to(base / "elsewhere")
    with pytest.raises(OSError):
        Ledger.acquire(base, "ep-t")
    assert not (base / "elsewhere").exists()


def test_bad_prefix_or_base(base):
    with pytest.raises(ValueError):
        Ledger.acquire(base, "../x")
    with pytest.raises(ValueError):
        Ledger.acquire(Path("relative"), "ep-t")


# -- recovery ------------------------------------------------------------------------------


class Host:
    """Stub `ip` and `nft`: tracks namespaces, links and tables."""

    def __init__(self, netns=(), links=(), tables=()) -> None:
        self.netns, self.links, self.tables = set(netns), set(links), set(tables)
        self.calls: list[list[str]] = []
        self.fail: set[str] = set()

    async def __call__(self, argv, *, timeout, check=True, max_output=0, **kw):
        argv = list(argv)
        self.calls.append(argv)
        rc, out = 0, b""
        match argv:
            case ["ip", "-j", "netns", "list"]:
                out = json.dumps([{"name": n} for n in sorted(self.netns)]).encode()
            case ["ip", "netns", "del", name]:
                rc = 1 if name in self.fail or name not in self.netns else 0
                if not rc:
                    self.netns.discard(name)
            case ["ip", "link", "show", "dev", name]:
                rc = 0 if name in self.links else 1
            case ["ip", "link", "del", "dev", name]:
                rc = 1 if name in self.fail else 0
                if not rc:
                    self.links.discard(name)
            case ["nft", "list", "table", "inet", name]:
                rc = 0 if name in self.tables else 1
            case ["nft", "delete", "table", "inet", name]:
                self.tables.discard(name)
            case _:
                raise AssertionError(f"unexpected command {argv}")
        result = CommandResult(tuple(argv), rc, out, b"stub error")
        if check and rc:
            raise CommandError(result)
        return result


async def test_recover_removes_exactly_what_was_recorded(base):
    host = Host(
        netns={"ep-t-a", "ep-t-other", "ep-t-tmpl-1"},
        links={"ep-t-h0", "ep-t-h9"},
        tables={"ep-t", "ep-u"},
    )
    jail = base / "firecracker" / "a" / "root"
    jail.mkdir(parents=True)
    (base / "firecracker" / "keep").mkdir()
    cg = base / "cg"
    (cg / "ep-t" / "a").mkdir(parents=True)
    (cg / "ep-t" / "keep").mkdir()
    work = base / "ep-t-pool-0123456789ab"
    (work / "sub").mkdir(parents=True)
    entries = [
        Entry.netns("ep-t-a"),
        Entry.netns("ep-t-tmpl-1"),
        Entry.netns("ep-t-gone"),
        Entry.link("ep-t-h0"),
        Entry.link("ep-t-h1"),
        Entry.table("ep-t"),
        Entry.jail("a", "firecracker"),
        Entry.cgroup("ep-t", "a"),
        Entry.workdir(work.name),
    ]
    report = await recover(entries, base=base, runner=host, proc_root=base / "noproc", cgroup_root=cg)
    assert report.failed == []
    assert len(report.removed) == 7 and len(report.absent) == 2
    assert host.netns == {"ep-t-other"} and host.links == {"ep-t-h9"} and host.tables == {"ep-u"}
    assert not jail.parent.exists() and (base / "firecracker" / "keep").exists()
    assert not (cg / "ep-t" / "a").exists() and (cg / "ep-t" / "keep").exists()
    assert not work.exists()
    deletes = [c for c in host.calls if "del" in c or "delete" in c]
    assert deletes == [
        ["ip", "netns", "del", "ep-t-a"],
        ["ip", "netns", "del", "ep-t-tmpl-1"],
        ["ip", "link", "del", "dev", "ep-t-h0"],
        ["nft", "delete", "table", "inet", "ep-t"],
    ]

    # Idempotent: a second run finds everything gone and deletes nothing.
    host.calls.clear()
    again = await recover(entries, base=base, runner=host, proc_root=base / "noproc", cgroup_root=cg)
    assert again.failed == [] and again.removed == [] and len(again.absent) == len(entries)
    assert not [c for c in host.calls if "del" in c or "delete" in c]


async def test_recover_reports_failures_and_carries_on(base):
    host = Host(netns={"ep-t-a", "ep-t-b"}, links={"ep-t-h0"})
    host.fail = {"ep-t-a", "ep-t-h0"}
    report = await recover(
        [Entry.netns("ep-t-a"), Entry.netns("ep-t-b"), Entry.link("ep-t-h0")],
        base=base,
        runner=host,
        proc_root=base / "noproc",
    )
    assert report.failed_entries == [Entry.netns("ep-t-a"), Entry.link("ep-t-h0")]
    assert host.netns == {"ep-t-a"}
    assert "ep-t-a" in report.summary()


async def test_recover_never_follows_symlinks(base):
    victim = base / "victim"
    victim.mkdir()
    (victim / "keep").write_text("x")
    # A jail whose contents link outside, and a jail and workdir that are links.
    (base / "firecracker" / "a" / "root").mkdir(parents=True)
    (base / "firecracker" / "a" / "root" / "escape").symlink_to(victim)
    (base / "firecracker" / "b").symlink_to(victim)
    (base / "ep-t-pool-0123456789ab").symlink_to(victim)
    report = await recover(
        [Entry.jail("a", "firecracker"), Entry.jail("b", "firecracker"), Entry.workdir("ep-t-pool-0123456789ab")],
        base=base,
        runner=Host(),
        proc_root=base / "noproc",
    )
    assert (victim / "keep").exists()
    assert not (base / "firecracker" / "a").exists()
    assert report.failed_entries == [Entry.jail("b", "firecracker"), Entry.workdir("ep-t-pool-0123456789ab")]


async def test_recover_is_bounded(base):
    async def hang(argv, **kw):
        await __import__("asyncio").sleep(30)

    t0 = time.monotonic()
    report = await recover([Entry.table("ep-t")], base=base, runner=hang, total_timeout=0.2)
    assert time.monotonic() - t0 < 5
    assert report.failed_entries == [Entry.table("ep-t")]
    assert "timed out" in report.failed[0][1]


# -- processes -----------------------------------------------------------------------------


def fake_proc(proc_root: Path, pid: int, argv: list[str], root: Path | str, cgroup: str = "/") -> None:
    d = proc_root / str(pid)
    d.mkdir(parents=True)
    (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    (d / "root").symlink_to(root)
    (d / "cgroup").write_text(f"0::{cgroup}\n")


def test_is_vmm_needs_id_and_jail_root(base):
    proc = base / "proc"
    jail_root = base / "firecracker" / "abc" / "root"
    jail_root.mkdir(parents=True)
    (base / "firecracker" / "abcd" / "root").mkdir(parents=True)
    # Same directory by device and inode, whatever the link text says.
    fake_proc(proc, 100, ["firecracker", "--id", "abc", "--api-sock", "/api.sock"], jail_root)
    # Jail gone, but the process sits in the VM's cgroup.
    fake_proc(proc, 101, ["/firecracker", "--id", "abc"], "/ (deleted)", cgroup="/ep-t/abc")
    fake_proc(proc, 102, ["firecracker", "--id", "abc"], "/")  # not in our jail
    fake_proc(proc, 103, ["firecracker", "--id", "abcd"], base / "firecracker" / "abcd" / "root")
    fake_proc(proc, 104, ["sleep", "--id", "abc"], jail_root)
    jailer = ["jailer", "--id", "abc", "--exec-file", "/x/firecracker", "--chroot-base-dir", str(base)]
    fake_proc(proc, 105, jailer, "/")
    fake_proc(proc, 106, [*jailer[:-1], "/elsewhere"], "/")
    fake_proc(proc, 107, ["jailer", "--id", "abc", "--exec-file", "/bin/sh", "--chroot-base-dir", str(base)], "/")
    fake_proc(proc, 108, ["firecracker", "--id"], jail_root)
    fake_proc(proc, 109, ["firecracker", "--id", "abc"], "/ (deleted)", cgroup="/ep-t/abcd")
    fake_proc(proc, 110, ["firecracker", "--id", "abc"], base / "firecracker")  # a parent dir
    fake_proc(proc, 111, ["firecracker", "--id", "abc"], "/ (deleted)", cgroup="/ep-t/abc/x")
    matches = [pid for pid in range(100, 112) if is_vmm(pid, "abc", base, cgroup_parent="ep-t", proc_root=proc)]
    assert matches == [100, 101, 105]
    assert [pid for pid in range(100, 112) if is_vmm(pid, "abc", base, proc_root=proc)] == [100, 105]


@linux_only
async def test_recover_kills_only_verified_vmms(base):
    proc = base / "proc"
    jail_root = base / "firecracker" / "abc" / "root"
    jail_root.mkdir(parents=True)
    script = "import time; time.sleep(60)"
    # Real processes that pose as Firecracker; the fake /proc says which is ours.
    ours = subprocess.Popen(["firecracker", "-c", script, "--id", "abc"], executable=sys.executable)
    found = subprocess.Popen(["firecracker", "-c", script, "--id", "abc"], executable=sys.executable)
    other = subprocess.Popen(["firecracker", "-c", script, "--id", "abc"], executable=sys.executable)
    try:
        fake_proc(proc, ours.pid, ["firecracker", "--id", "abc"], jail_root)
        fake_proc(proc, found.pid, ["firecracker", "--id", "abc"], jail_root)  # pid never recorded
        fake_proc(proc, other.pid, ["firecracker", "--id", "abc"], "/")  # another base
        report = await recover(
            [Entry.vmm(ours.pid, "abc"), Entry.vmm(other.pid, "abc"), Entry.jail("abc", "firecracker")],
            base=base,
            runner=Host(),
            proc_root=proc,
        )
        assert ours.wait(10) == -9 and found.wait(10) == -9
        assert other.poll() is None
        assert report.failed == []
        assert any("found running" in r for r in report.removed)
        assert f"vmm pid={other.pid} vm_id=abc" in report.absent
        assert not jail_root.exists()
    finally:
        for p in (ours, found, other):
            p.kill()
            p.wait(10)


@linux_only
async def test_recover_skips_a_pid_that_is_gone(base):
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait(10)
    report = await recover([Entry.vmm(p.pid, "abc")], base=base, runner=Host(), proc_root=base / "noproc")
    assert report.failed == [] and report.absent == [f"vmm pid={p.pid} vm_id=abc"]
