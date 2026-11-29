"""Wiring of the real backends, without root: start order, fail-closed paths
and teardown after errors, with the network policy and log reader stubbed."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import stat
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

from emberpool import _wiring
from emberpool import netpolicy as np_mod
from emberpool import trace as tr_mod
from emberpool._firecracker import FirecrackerConfig, FirecrackerEngine
from emberpool._jailer import JailerConfig
from emberpool._ledger import Entry, Ledger, LedgerBusy
from emberpool._types import IsolationError, NetHandle, NetworkPolicy, Template, VMHandle
from emberpool.netpolicy import HostNetPolicy


@pytest.fixture
def tmp_path():
    """A short temp dir: jail paths must leave room for Unix socket names."""
    path = Path(tempfile.mkdtemp(prefix="epw-", dir="/tmp"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def config(tmp_path: Path) -> FirecrackerConfig:
    return FirecrackerConfig(
        jailer=JailerConfig(
            jailer_bin=tmp_path / "jailer",
            firecracker_bin=tmp_path / "firecracker",
            chroot_base=tmp_path / "j",
            uid=10123,
            gid=10124,
        ),
        kernel_path=tmp_path / "Image",
        rootfs_path=tmp_path / "rootfs.ext4",
    )


class Log:
    def __init__(self) -> None:
        self.calls: list[str] = []


@pytest.fixture
def stubs(monkeypatch: pytest.MonkeyPatch):
    log = Log()
    made: dict[str, object] = {}

    class StubNet:
        fail_start = False

        def __init__(self, **kw: object) -> None:
            made["net_kw"] = kw

        async def __aenter__(self):
            log.calls.append("net start")
            if StubNet.fail_start:
                raise IsolationError("stub: forward path blocked")
            return self

        async def __aexit__(self, *exc: object) -> None:
            log.calls.append("net close")

        async def events(self):  # pragma: no cover - never iterated here
            if False:
                yield None

    class StubReader:
        def __init__(self, group: int, *, netns: str | None = None) -> None:
            made["reader"] = (group, netns)

    class StubTracer:
        fail_start = False

        def __init__(self, events: object, source: object) -> None:
            made["tracer_source"] = source

        async def __aenter__(self):
            log.calls.append("tracer start")
            if StubTracer.fail_start:
                raise IsolationError("stub: nflog bind refused")
            return self

        async def __aexit__(self, *exc: object) -> None:
            log.calls.append("tracer close")

    monkeypatch.setattr(_wiring, "_RecordedNetPolicy", StubNet)
    monkeypatch.setattr(_wiring, "NflogReader", StubReader)
    monkeypatch.setattr(_wiring, "TraceWriter", StubTracer)
    return log, made, StubNet, StubTracer


def test_log_format_has_one_definition():
    # netpolicy writes exactly the format trace reads: the same objects, not copies.
    assert np_mod.DEFAULT_NFLOG_GROUP is tr_mod.NFLOG_GROUP
    assert np_mod.NFLOG_SNAPLEN is tr_mod.NFLOG_SNAPLEN
    assert np_mod.LOG_PREFIX_ALLOWED is tr_mod.LOG_PREFIX_ALLOWED
    assert np_mod.LOG_PREFIX_DROPPED is tr_mod.LOG_PREFIX_DROPPED


async def test_backends_agree_and_clean_up(stubs, tmp_path):
    log, made, *_ = stubs
    cfg = config(tmp_path)
    async with _wiring.real_backends(cfg, prefix="ep-x", table="ep-x", nflog_netns="ep-x-host") as b:
        assert made["net_kw"]["tap_owner"] == (10123, 10124)
        assert made["net_kw"]["nflog_group"] == tr_mod.NFLOG_GROUP
        assert made["net_kw"]["prefix"] == "ep-x"
        assert made["reader"] == (tr_mod.NFLOG_GROUP, "ep-x-host")
        assert b.engine._exec is b.exec_client  # VMGenID check has a client
        assert b.workdir.parent == cfg.jailer.chroot_base  # same filesystem
        assert b.workdir.is_dir()
        kw = b.pool_kwargs()
        assert set(kw) == {"_engine", "_netpolicy", "_exec", "_tracer", "_workdir"}
        workdir = b.workdir
    assert log.calls == ["net start", "tracer start", "tracer close", "net close"]
    assert not workdir.exists()


async def test_error_in_body_still_cleans_up(stubs, tmp_path):
    log, *_ = stubs
    with pytest.raises(RuntimeError):
        async with _wiring.real_backends(config(tmp_path)) as b:
            workdir = b.workdir
            raise RuntimeError("boom")
    assert log.calls == ["net start", "tracer start", "tracer close", "net close"]
    assert not workdir.exists()


async def test_net_start_failure_starts_nothing_else(stubs, tmp_path):
    log, _made, StubNet, _ = stubs
    StubNet.fail_start = True
    with pytest.raises(IsolationError, match="forward path"):
        async with _wiring.real_backends(config(tmp_path)):
            pytest.fail("must not get here")
    assert log.calls == ["net start"]
    assert list((tmp_path / "j").iterdir()) == []  # no workdir, no ledger, no lock


async def test_tracer_start_failure_closes_net(stubs, tmp_path):
    log, _made, _, StubTracer = stubs
    StubTracer.fail_start = True
    with pytest.raises(IsolationError, match="nflog"):
        async with _wiring.real_backends(config(tmp_path)):
            pytest.fail("must not get here")
    assert log.calls == ["net start", "tracer start", "net close"]
    assert list((tmp_path / "j").iterdir()) == []


# -- crash-recovery ledger ----------------------------------------------------------


def ledger_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


async def test_ledger_records_workdir_and_goes_on_clean_exit(stubs, tmp_path):
    _log, made, *_ = stubs
    base = tmp_path / "j"
    async with _wiring.real_backends(config(tmp_path), prefix="ep-x", table="ep-x") as b:
        ledger = made["net_kw"]["ledger"]
        assert isinstance(ledger, Ledger) and ledger.base == base and ledger.prefix == "ep-x"
        assert b.engine._ledger is ledger
        assert Entry.workdir(b.workdir.name) in ledger.live
        assert {"v": 1, "op": "add", "kind": "workdir", "name": b.workdir.name} in ledger_lines(ledger.path)
        assert stat.S_IMODE(os.stat(ledger.path).st_mode) == 0o600
        # One live pool per prefix.
        with pytest.raises(LedgerBusy, match="ep-x"):
            async with _wiring.real_backends(config(tmp_path), prefix="ep-x", table="ep-x"):
                pytest.fail("second pool started")
    assert list(base.iterdir()) == []


async def test_stale_ledger_is_recovered_before_anything_starts(stubs, tmp_path):
    log, *_ = stubs
    base = tmp_path / "j"
    base.mkdir()
    old = base / "ep-x-pool-0123456789ab"
    (old / "tmpl").mkdir(parents=True)
    jail = base / "firecracker" / "dead1" / "root"
    jail.mkdir(parents=True)
    ledger_file = base / "ep-x.ledger"
    ledger_file.write_bytes(
        Entry.workdir(old.name).to_line("add")
        + Entry.jail("dead1", "firecracker").to_line("add")
        + b'{"v":1,"op":"add","kind":"workdir","name":"../../etc"}\n'
    )
    os.chmod(ledger_file, 0o600)

    async def check_start() -> None:
        assert not old.exists() and not jail.parent.exists()

    async with _wiring.real_backends(config(tmp_path), prefix="ep-x", table="ep-x") as b:
        await check_start()
        assert log.calls == ["net start", "tracer start"]
        live = b.engine._ledger.live
        assert live == [Entry.workdir(b.workdir.name)]
    assert list(base.iterdir()) == [base / "firecracker"]


async def test_failed_recovery_refuses_to_start_and_keeps_ledger(stubs, tmp_path):
    log, *_ = stubs
    base = tmp_path / "j"
    base.mkdir()
    target = tmp_path / "victim"
    target.mkdir()
    (target / "keep").write_text("x")
    (base / "ep-x-pool-0123456789ab").symlink_to(target)
    ledger_file = base / "ep-x.ledger"
    ledger_file.write_bytes(Entry.workdir("ep-x-pool-0123456789ab").to_line("add"))
    os.chmod(ledger_file, 0o600)
    with pytest.raises(IsolationError, match="crash recovery incomplete"):
        async with _wiring.real_backends(config(tmp_path), prefix="ep-x", table="ep-x"):
            pytest.fail("started after a failed recovery")
    assert log.calls == []
    assert (target / "keep").exists()  # the symlink was not followed
    assert ledger_lines(ledger_file) == [
        {"v": 1, "op": "add", "kind": "workdir", "name": "ep-x-pool-0123456789ab"}
    ]
    Ledger.acquire(base, "ep-x").close()  # and can be taken again


async def test_hostile_ledger_file_refuses_to_start(stubs, tmp_path):
    log, *_ = stubs
    base = tmp_path / "j"
    base.mkdir()
    (base / "ep-x.ledger").write_text("")
    os.chmod(base / "ep-x.ledger", 0o644)
    with pytest.raises(IsolationError, match="accessible to others"):
        async with _wiring.real_backends(config(tmp_path), prefix="ep-x", table="ep-x"):
            pytest.fail("started")
    assert log.calls == []


async def test_shutdown_sweeps_what_is_still_recorded(stubs, tmp_path):
    base = tmp_path / "j"
    async with _wiring.real_backends(config(tmp_path), prefix="ep-x", table="ep-x") as b:
        ledger = b.engine._ledger
        leftover = base / "firecracker" / "lost1"
        (leftover / "root").mkdir(parents=True)
        ledger.add(Entry.jail("lost1", "firecracker"))
    assert not leftover.exists()
    assert not (base / "ep-x.ledger").exists()


async def test_shutdown_keeps_ledger_for_what_cannot_be_removed(stubs, tmp_path):
    base = tmp_path / "j"
    target = tmp_path / "victim"
    target.mkdir()
    async with _wiring.real_backends(config(tmp_path), prefix="ep-x", table="ep-x") as b:
        ledger = b.engine._ledger
        (base / "ep-x-pool-aaaaaaaaaaaa").symlink_to(target)
        ledger.add(Entry.workdir("ep-x-pool-aaaaaaaaaaaa"))
    assert target.exists()
    assert ledger_lines(base / "ep-x.ledger") == [
        {"v": 1, "op": "add", "kind": "workdir", "name": "ep-x-pool-aaaaaaaaaaaa"}
    ]


# -- recorded engine (FirecrackerEngine calls replaced) -------------------------------


@pytest.fixture
def ledger(tmp_path: Path):
    base = tmp_path / "j"
    base.mkdir()
    led = Ledger.acquire(base, "ep-x")
    yield led
    led._live.clear()
    led.close()


def fake_handle(vm_id: str, base: Path) -> VMHandle:
    return VMHandle(vm_id, 4242, base / "v.sock", base / "s.ext4", f"ep-x-{vm_id}")


def recorded_engine(tmp_path: Path, ledger: Ledger, cgroups: tuple[str, ...] = ()) -> _wiring._RecordedEngine:
    cfg = config(tmp_path)
    cfg = replace(cfg, jailer=replace(cfg.jailer, cgroups=cgroups, parent_cgroup="ep-x"))
    return _wiring._RecordedEngine(cfg, None, ledger)


async def test_restore_records_jail_before_and_pid_after(monkeypatch, tmp_path, ledger):
    engine = recorded_engine(tmp_path, ledger, cgroups=("pids.max=64",))
    seen: list[list[Entry]] = []

    async def restore(self, template, vm_id, netns):
        seen.append(ledger.live)  # what was recorded before the jail was made
        self.config.jailer.layout(vm_id).root.mkdir(parents=True)
        self._vms[vm_id] = object()
        return fake_handle(vm_id, ledger.base)

    async def kill(self, vm):
        pass

    async def cleanup(self, vm):
        shutil.rmtree(self.config.jailer.layout(vm.vm_id).id_dir)
        self._vms.pop(vm.vm_id)

    monkeypatch.setattr(FirecrackerEngine, "restore", restore)
    monkeypatch.setattr(FirecrackerEngine, "kill", kill)
    monkeypatch.setattr(FirecrackerEngine, "cleanup", cleanup)
    handle = await engine.restore(None, "abc1", "ep-x-abc1")  # type: ignore[arg-type]
    assert seen == [[Entry.jail("abc1", "firecracker"), Entry.cgroup("ep-x", "abc1")]]
    assert Entry.vmm(4242, "abc1") in ledger.live
    await engine.kill(handle)
    assert Entry.vmm(4242, "abc1") not in ledger.live  # pid 4242 is no VMM of ours
    assert Entry.jail("abc1", "firecracker") in ledger.live  # jail kept for list_changes
    await engine.cleanup(handle)
    # The jail is gone; the cgroup path never existed on this host.
    assert ledger.live == []


async def test_failed_restore_keeps_records_for_what_is_left(monkeypatch, tmp_path, ledger):
    engine = recorded_engine(tmp_path, ledger)

    async def restore(self, template, vm_id, netns):
        self.config.jailer.layout(vm_id).root.mkdir(parents=True)  # and "fails" to remove it
        raise IsolationError("boom")

    monkeypatch.setattr(FirecrackerEngine, "restore", restore)
    with pytest.raises(IsolationError, match="boom"):
        await engine.restore(None, "abc2", "ep-x-abc2")  # type: ignore[arg-type]
    assert ledger.live == [Entry.jail("abc2", "firecracker")]


async def test_template_jail_is_recorded_through_layout(monkeypatch, tmp_path, ledger):
    engine = recorded_engine(tmp_path, ledger)
    during: list[list[Entry]] = []

    async def build_template(self, workdir, netns):
        layout = self.config.jailer.layout("tmpl-0a0b0c0d")
        during.append(ledger.live)
        layout.root.mkdir(parents=True)
        shutil.rmtree(layout.id_dir)
        return Template(workdir / "s", workdir / "m", workdir / "r")

    monkeypatch.setattr(FirecrackerEngine, "build_template", build_template)
    await engine.build_template(tmp_path, "ep-x-tmpl-1")
    assert during == [[Entry.jail("tmpl-0a0b0c0d", "firecracker")]]
    assert ledger.live == []
    kinds = [(line["op"], line["kind"]) for line in ledger_lines(ledger.path)]
    assert kinds == [("add", "jail"), ("del", "jail")]


async def test_unrecordable_restore_is_destroyed(monkeypatch, tmp_path, ledger):
    engine = recorded_engine(tmp_path, ledger)
    cleaned: list[str] = []

    async def restore(self, template, vm_id, netns):
        return fake_handle(vm_id, ledger.base)

    async def cleanup(self, vm):
        cleaned.append(vm.vm_id)

    real_add = ledger.add

    def add(entry: Entry) -> bool:
        if entry.kind == "vmm":
            raise OSError("disk full")
        return real_add(entry)

    monkeypatch.setattr(FirecrackerEngine, "restore", restore)
    monkeypatch.setattr(FirecrackerEngine, "cleanup", cleanup)
    monkeypatch.setattr(ledger, "add", add)
    with pytest.raises(IsolationError, match="could not record"):
        await engine.restore(None, "abc3", "ep-x-abc3")  # type: ignore[arg-type]
    assert cleaned == ["abc3"]


async def test_unwritable_ledger_blocks_restore(monkeypatch, tmp_path, ledger):
    engine = recorded_engine(tmp_path, ledger)
    called: list[str] = []

    async def restore(self, template, vm_id, netns):
        called.append(vm_id)

    def add(entry: Entry) -> bool:
        raise OSError("disk full")

    monkeypatch.setattr(FirecrackerEngine, "restore", restore)
    monkeypatch.setattr(ledger, "add", add)
    with pytest.raises(OSError, match="disk full"):
        await engine.restore(None, "abc4", "ep-x-abc4")  # type: ignore[arg-type]
    assert called == []  # nothing created that is not recorded


# -- recorded net policy (HostNetPolicy calls replaced) -------------------------------


def recorded_net(ledger: Ledger) -> _wiring._RecordedNetPolicy:
    return _wiring._RecordedNetPolicy(ledger=ledger, prefix="ep-x", table="ep-x")


async def test_net_records_table_namespace_and_veth(monkeypatch, ledger):
    seen: list[list[Entry]] = []

    async def start(self):
        seen.append(ledger.live)

    async def setup(self, vm_id, index, policy):
        seen.append(ledger.live)
        return NetHandle(vm_id, index, f"ep-x-{vm_id}", f"ep-x-h{index}")

    async def teardown(self, handle):
        pass

    async def close(self):
        pass

    for name, fn in (("start", start), ("setup", setup), ("teardown", teardown), ("close", close)):
        monkeypatch.setattr(HostNetPolicy, name, fn)
    net = recorded_net(ledger)
    async with net:
        handle = await net.setup("abc1", 3, NetworkPolicy())
        assert seen[0] == [Entry.table("ep-x")]  # before the table is made
        assert seen[-1] == [Entry.table("ep-x"), Entry.netns("ep-x-abc1"), Entry.link("ep-x-h3")]
        await net.teardown(handle)
        assert ledger.live == [Entry.table("ep-x")]
        await net.setup("abc2", 4, NetworkPolicy())
    assert ledger.live == []  # a clean close removed them all


async def test_net_start_failure_unrecords_table(monkeypatch, ledger):
    async def start(self):
        raise IsolationError("table exists")

    monkeypatch.setattr(HostNetPolicy, "start", start)
    with pytest.raises(IsolationError):
        await recorded_net(ledger).start()
    assert ledger.live == []  # someone else's table is never recovered


async def test_net_close_failure_keeps_records(monkeypatch, ledger):
    async def start(self):
        pass

    async def close(self):
        raise IsolationError("net cleanup incomplete")

    monkeypatch.setattr(HostNetPolicy, "start", start)
    monkeypatch.setattr(HostNetPolicy, "close", close)
    net = recorded_net(ledger)
    await net.start()
    with pytest.raises(IsolationError):
        await net.close()
    assert ledger.live == [Entry.table("ep-x")]


async def test_template_netns_recorded_while_it_exists(monkeypatch, ledger):
    @contextlib.asynccontextmanager
    async def template_netns(self):
        yield "ep-x-tmpl-abcdef"

    monkeypatch.setattr(HostNetPolicy, "template_netns", template_netns)
    net = recorded_net(ledger)
    async with net.template_netns() as ns:
        assert ns == "ep-x-tmpl-abcdef"
        assert ledger.live == [Entry.netns(ns)]
    assert ledger.live == []
    with pytest.raises(RuntimeError):
        async with net.template_netns():
            raise RuntimeError("build failed")
    assert ledger.live == [Entry.netns("ep-x-tmpl-abcdef")]  # kept until proven gone
