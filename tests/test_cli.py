"""emberpool setup / check / teardown and the settings config file, with every
download and host command stubbed. No root needed."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from emberpool import SandboxPool, Settings, _settings, _setup, cli
from emberpool._ledger import Entry, Ledger, RecoveryReport
from emberpool._names import CommandError, CommandResult
from emberpool._types import IsolationError

ARCH = "aarch64"
V = _setup.FC_VERSION
FC_BIN, JAILER_BIN = b"firecracker-binary", b"jailer-binary"
KERNEL = b"\0" * 56 + b"ARM\x64" + b"kernel"
ALPINE = b"alpine-minirootfs"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tgz(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


FC_TGZ = tgz({
    f"release-{V}-{ARCH}/firecracker-{V}-{ARCH}": FC_BIN,
    f"release-{V}-{ARCH}/jailer-{V}-{ARCH}": JAILER_BIN,
    f"release-{V}-{ARCH}/LICENSE": b"x",
})  # fmt: skip


def pins(**over: object) -> dict[str, _setup.ArchPins]:
    p = {
        "firecracker_tgz": _setup.Pin("https://fc.test/fc.tgz", sha(FC_TGZ), 1 << 20),
        "firecracker_sha256": sha(FC_BIN),
        "jailer_sha256": sha(JAILER_BIN),
        "kernel": _setup.Pin("https://ci.test/Image", sha(KERNEL), 1 << 20),
        "alpine": _setup.Pin("https://alpine.test/mini.tgz", sha(ALPINE), 1 << 20),
        "kernel_verified": True,
    }
    p.update(over)
    return {ARCH: _setup.ArchPins(**p)}  # type: ignore[arg-type]


class Net:
    """Stub downloads: url -> bytes."""

    def __init__(self) -> None:
        self.content = {
            "https://fc.test/fc.tgz": FC_TGZ,
            "https://ci.test/Image": KERNEL,
            "https://alpine.test/mini.tgz": ALPINE,
        }
        self.calls: list[str] = []

    async def __call__(self, url: str, dest: Path, max_bytes: int) -> None:
        self.calls.append(url)
        dest.write_bytes(self.content[url])


class Host:
    """Stub host commands for the guest image build."""

    def __init__(self, fail: str | None = None) -> None:
        self.calls: list[list[str]] = []
        self.fail = fail
        self.image_root: dict[str, object] = {}

    async def __call__(self, argv, *, timeout, check=True, max_output=0, env=None, stdin=None):
        argv = list(argv)
        self.calls.append(argv)
        if self.fail is not None and argv[0] == self.fail:
            result = CommandResult(tuple(argv), 1, b"", b"boom")
            if check:
                raise CommandError(result)
            return result
        if argv[0] == "tar":
            root = Path(argv[argv.index("-C") + 1])
            for d in ("etc", "sbin", "dev", "usr/lib/python3.12", "opt"):
                (root / d).mkdir(parents=True, exist_ok=True)
            (root / "sbin" / "init").symlink_to("/bin/busybox")
            (root / "etc" / "resolv.conf").write_text("nameserver 9.9.9.9\n")
        elif argv[0] == "mknod":
            Path(argv[3]).write_bytes(b"")
        elif argv[0] == "chroot":
            assert env is not None and set(env) <= {"PATH", "HOME", "LC_ALL", *_setup._PROXY_VARS}
        elif argv[0] == "mkfs.ext4":
            root, out = Path(argv[argv.index("-d") + 1]), Path(argv[-1])
            self.image_root = {
                "init": os.readlink(root / "sbin" / "init"),
                "resolv": (root / "etc" / "resolv.conf").read_text(),
                "dev": sorted(os.listdir(root / "dev")),
                "agent": (root / "opt" / "emberpool" / "agent.py").read_bytes(),
                "ep-init-mode": (root / "sbin" / "ep-init").stat().st_mode & 0o777,
                "dirs": all((root / d).is_dir() for d in ("mnt/lower", "mnt/scratch", "mnt/root", "oldroot")),
            }
            assert out.stat().st_size == _setup.IMAGE_SIZE
            out.write_bytes(b"\0" * 1080 + b"\x53\xef")
        return CommandResult(tuple(argv), 0, b"", b"")


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    """No real config file, a working platform, no inherited EMBERPOOL_* vars."""
    monkeypatch.setattr(_settings, "DEFAULT_DIR", tmp_path / "no-default")
    monkeypatch.setattr(_settings, "platform_problem", lambda: None)
    for var in [*_settings._ENV.values(), _settings.CONFIG_ENV]:
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def layout(tmp_path) -> _setup.Layout:
    return _setup.Layout(tmp_path / "ep")


async def do_setup(layout, net=None, host=None, **kw):
    net = net or Net()
    host = host or Host()
    lines: list[str] = []
    await _setup.setup(
        layout, arch=ARCH, fetch=net, runner=host, say=lines.append, pins=kw.pop("pins", pins()),
        checks=False, **kw,
    )
    return net, host, lines


# -- settings: config file -----------------------------------------------------------


def write_config(path: Path, doc: object, mode: int = 0o644) -> Path:
    path.write_text(json.dumps(doc))
    path.chmod(mode)
    return path


async def test_setup_config_is_what_settings_read(layout):
    await do_setup(layout)
    s = Settings().resolve({_settings.CONFIG_ENV: str(layout.config)})
    assert (s.firecracker, s.jailer, s.kernel, s.rootfs) == (
        layout.firecracker, layout.jailer, layout.kernel, layout.rootfs,
    )
    assert s.jail_base == layout.jail and s.prefix == "ep"
    # Environment variables still win over the file.
    other = layout.dir.parent / "other-kernel"
    other.write_bytes(b"k")
    s = Settings().resolve({_settings.CONFIG_ENV: str(layout.config), "EMBERPOOL_KERNEL": str(other)})
    assert s.kernel == other


async def test_default_config_location_is_used(layout, monkeypatch):
    await do_setup(layout)
    monkeypatch.setattr(_settings, "DEFAULT_DIR", layout.dir)
    assert Settings().resolve({}).rootfs == layout.rootfs


def test_no_settings_and_no_setup_says_run_setup():
    with pytest.raises(ValueError, match=r"run `sudo emberpool setup`") as e:
        Settings().resolve({})
    assert "EMBERPOOL_ROOTFS" in str(e.value)
    with pytest.raises(ValueError, match=r"sudo emberpool setup"):
        SandboxPool(1)


def test_named_config_must_exist(tmp_path):
    with pytest.raises(ValueError, match="does not exist"):
        Settings().resolve({_settings.CONFIG_ENV: str(tmp_path / "nope.json")})
    with pytest.raises(ValueError, match="absolute"):
        Settings().resolve({_settings.CONFIG_ENV: "relative.json"})


@pytest.mark.parametrize(
    "doc, match",
    [
        ({"version": 2}, "version"),
        ({"firecracker": "/x"}, "version"),
        ({"version": True}, "version"),
        ({"version": 1, "extra": "/x"}, "unknown key"),
        ({"version": 1, "jail_uid": 0}, "unknown key"),
        ({"version": 1, "kernel": "relative"}, "absolute"),
        ({"version": 1, "kernel": 5}, "absolute"),
        ([1], "object"),
    ],
)
def test_bad_config_fails_closed(tmp_path, doc, match):
    cfg = write_config(tmp_path / "c.json", doc)
    with pytest.raises(ValueError, match=match):
        Settings().resolve({_settings.CONFIG_ENV: str(cfg)})


def test_config_duplicate_keys_and_junk_fail(tmp_path):
    cfg = tmp_path / "c.json"
    for text in ('{"version": 1, "version": 1}', "not json", '{"version": NaN}', "\xff"):
        cfg.write_bytes(text.encode("latin-1"))
        cfg.chmod(0o644)
        with pytest.raises(ValueError):
            Settings().resolve({_settings.CONFIG_ENV: str(cfg)})


def test_writable_or_linked_config_is_refused(tmp_path):
    cfg = write_config(tmp_path / "c.json", {"version": 1}, mode=0o666)
    with pytest.raises(ValueError, match="writable only by its owner"):
        Settings().resolve({_settings.CONFIG_ENV: str(cfg)})
    cfg.chmod(0o644)
    link = tmp_path / "link.json"
    link.symlink_to(cfg)
    with pytest.raises(ValueError, match="cannot open"):
        Settings().resolve({_settings.CONFIG_ENV: str(link)})
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (_settings._CONFIG_MAX + 1))
    big.chmod(0o644)
    with pytest.raises(ValueError, match="too large"):
        Settings().resolve({_settings.CONFIG_ENV: str(big)})


# -- platform guard ------------------------------------------------------------------


def test_platform_guard_non_linux(monkeypatch):
    monkeypatch.undo()  # the real guard
    monkeypatch.setattr(sys, "platform", "darwin")
    problem = _settings.platform_problem()
    assert problem is not None and "needs Linux" in problem and "darwin" in problem
    with pytest.raises(IsolationError, match="needs Linux"):
        Settings().resolve({})
    with pytest.raises(IsolationError, match="needs Linux"):
        SandboxPool(1)
    assert cli.main(["check"]) == 1


def test_platform_guard_no_kvm(monkeypatch, tmp_path, capsys):
    monkeypatch.undo()
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(_settings, "_KVM", tmp_path / "kvm")
    with pytest.raises(IsolationError, match=r"needs KVM: .*kvm does not exist"):
        SandboxPool(1)
    (tmp_path / "kvm").write_bytes(b"")
    with pytest.raises(IsolationError, match="not a character device"):
        Settings().resolve({})
    assert cli.main(["check"]) == 1
    assert "needs KVM" in capsys.readouterr().out
    assert cli.main(["setup", "--dir", str(tmp_path / "ep")]) == 1
    assert "needs KVM" in capsys.readouterr().err
    assert not (tmp_path / "ep").exists()


# -- setup ---------------------------------------------------------------------------


async def test_setup_installs_everything(layout):
    net, host, lines = await do_setup(layout)
    assert layout.firecracker.read_bytes() == FC_BIN and layout.jailer.read_bytes() == JAILER_BIN
    assert os.access(layout.firecracker, os.X_OK) and os.access(layout.jailer, os.X_OK)
    assert layout.kernel.read_bytes() == KERNEL
    assert layout.rootfs.is_file() and layout.rootfs_stamp.is_file() and layout.jail.is_dir()
    assert sorted(os.listdir(layout.dir)) == sorted(
        ["config.json", "firecracker", "jailer", "Image", "rootfs.ext4", "rootfs.json", "jail"]
    )  # the build folder is gone
    assert (layout.dir.stat().st_mode & 0o777) == 0o755
    # The image content handed to mkfs.ext4.
    img = host.image_root
    assert img["init"] == "/sbin/ep-init"
    assert img["resolv"] == "nameserver 172.16.0.1\n"
    assert img["dev"] == []  # build-time device nodes removed
    assert img["agent"] == _setup._guest_file("agent.py")
    assert img["ep-init-mode"] == 0o755 and img["dirs"]
    tools = [c[0] for c in host.calls]
    assert "mount" not in tools and "docker" not in tools
    assert sorted(set(tools)) == ["chroot", "mkfs.ext4", "mknod", "tar"]
    assert ["chroot", str(layout.build / "root"), "/sbin/apk", "add", "--no-cache", "python3"] in host.calls


async def test_setup_is_idempotent(layout):
    await do_setup(layout)
    before = {p: p.stat().st_mtime_ns for p in (layout.firecracker, layout.kernel, layout.rootfs)}
    net, host, lines = await do_setup(layout)
    assert net.calls == [] and host.calls == []
    assert [line.split()[0] for line in lines[:4]] == ["keep:"] * 4
    assert {p: p.stat().st_mtime_ns for p in before} == before


async def test_force_rebuilds_everything(layout):
    await do_setup(layout)
    net, host, _ = await do_setup(layout, force=True)
    assert sorted(net.calls) == sorted(Net().content)
    assert any(c[0] == "mkfs.ext4" for c in host.calls)


async def test_tampered_binary_is_replaced(layout):
    await do_setup(layout)
    layout.jailer.write_bytes(b"evil")
    net, host, _ = await do_setup(layout)
    assert net.calls == ["https://fc.test/fc.tgz"] and host.calls == []
    assert layout.jailer.read_bytes() == JAILER_BIN


async def test_changed_guest_files_rebuild_the_image(layout):
    await do_setup(layout)
    layout.rootfs_stamp.write_text("{}")
    net, host, _ = await do_setup(layout)
    assert net.calls == ["https://alpine.test/mini.tgz"]
    assert any(c[0] == "mkfs.ext4" for c in host.calls)


@pytest.mark.parametrize("url", ["https://fc.test/fc.tgz", "https://ci.test/Image", "https://alpine.test/mini.tgz"])
async def test_hash_mismatch_fails_closed(layout, url):
    net = Net()
    net.content[url] = net.content[url] + b"tampered"
    with pytest.raises(_setup.SetupError, match="SHA256 mismatch"):
        await do_setup(layout, net=net)
    assert not layout.config.exists() and not layout.build.exists()
    if url == "https://ci.test/Image":
        assert not layout.kernel.exists()
    if url == "https://alpine.test/mini.tgz":
        assert not layout.rootfs.exists()


async def test_binary_mismatch_inside_verified_tarball_fails(layout):
    with pytest.raises(_setup.SetupError, match="SHA256 mismatch for release-"):
        await do_setup(layout, pins=pins(jailer_sha256="0" * 64))
    assert not layout.jailer.exists() and not layout.config.exists()


async def test_missing_tar_member_fails(layout):
    net = Net()
    net.content["https://fc.test/fc.tgz"] = bad = tgz({"other": b"x"})
    with pytest.raises(_setup.SetupError, match="not in"):
        await do_setup(layout, net=net, pins=pins(firecracker_tgz=_setup.Pin("https://fc.test/fc.tgz", sha(bad), 1 << 20)))


async def test_oversized_download_fails(layout):
    with pytest.raises(_setup.SetupError, match="larger than"):
        await do_setup(layout, pins=pins(kernel=_setup.Pin("https://ci.test/Image", sha(KERNEL), 10)))
    assert not layout.kernel.exists()


async def test_build_command_failure_fails_closed(layout):
    with pytest.raises(_setup.SetupError, match="guest image build failed: chroot"):
        await do_setup(layout, host=Host(fail="chroot"))
    assert not layout.rootfs.exists() and not layout.rootfs_stamp.exists()
    assert not layout.config.exists() and not layout.build.exists()


async def test_unsafe_setup_folder_is_refused(layout):
    layout.dir.mkdir(mode=0o777)
    layout.dir.chmod(0o777)
    with pytest.raises(_setup.SetupError, match="writable only by its owner"):
        await do_setup(layout)
    link = layout.dir.parent / "link"
    link.symlink_to(layout.dir)
    with pytest.raises(_setup.SetupError, match="symlink"):
        await do_setup(_setup.Layout(link))


def test_unknown_arch_fails():
    with pytest.raises(_setup.SetupError, match="unsupported architecture"):
        _setup.pins_for("riscv64")


def test_pinned_urls_and_hashes_are_well_formed():
    for arch, p in _setup.PINS.items():
        for pin in (p.firecracker_tgz, p.kernel, p.alpine):
            assert pin.url.startswith("https://") and arch in pin.url
            assert len(pin.sha256) == 64 and int(pin.sha256, 16) >= 0
        assert _setup.FC_VERSION in p.firecracker_tgz.url
        assert "vmlinux-6.1." in p.kernel.url
    assert _setup.PINS["aarch64"].kernel_verified


def test_guest_files_come_from_package_data():
    files = _setup.guest_files()
    assert set(files) == {"opt/emberpool/agent.py", "opt/emberpool/_protocol.py", "sbin/ep-init", "etc/inittab"}
    assert files["sbin/ep-init"].startswith(b"#!/bin/sh")
    assert b"/opt/emberpool/agent.py" in files["etc/inittab"]


async def test_fetch_verified_removes_a_bad_download(tmp_path):
    async def fetch(url, dest, max_bytes):
        dest.write_bytes(b"bad")

    dest = tmp_path / "f"
    with pytest.raises(_setup.SetupError):
        await _setup.fetch_verified(fetch, _setup.Pin("https://x.test/f", "0" * 64, 100), dest)
    assert not dest.exists()


# -- teardown ------------------------------------------------------------------------


async def test_teardown_removes_exactly_what_setup_made(layout, tmp_path):
    await do_setup(layout)
    cg = tmp_path / "cg"
    (cg / "ep").mkdir(parents=True)
    (layout.jail / "firecracker").mkdir()
    lines: list[str] = []
    left = await _setup.teardown(layout, "ep", say=lines.append, cgroup_root=cg, checks=False)
    assert left == []
    assert not layout.dir.exists() and not (cg / "ep").exists()
    assert await _setup.teardown(layout, "ep", say=lines.append, cgroup_root=cg, checks=False) == []


async def test_teardown_keeps_and_lists_unknown_files(layout, tmp_path):
    await do_setup(layout)
    (layout.dir / "firecracker.bak").write_bytes(b"x")
    (layout.jail / "ep-x.ledger").write_bytes(b"")
    left = await _setup.teardown(layout, "ep", say=lambda _: None, cgroup_root=tmp_path, checks=False)
    assert (layout.dir / "firecracker.bak").exists() and (layout.jail / "ep-x.ledger").exists()
    assert not layout.firecracker.exists() and not layout.config.exists()
    joined = "\n".join(left)
    assert "firecracker.bak" in joined and "ep-x.ledger" in joined


def stale_ledger(base: Path, prefix: str, entries: list[Entry]) -> None:
    ledger = Ledger.acquire(base, prefix)
    for e in entries:
        ledger.add(e)
    ledger.close()  # entries still live: a crash, as far as the next start knows
    assert (base / f"{prefix}.ledger").exists()


async def test_teardown_recovers_the_ledger(layout, tmp_path):
    await do_setup(layout)
    entries = [Entry.netns("ep-cli-0"), Entry.table("ep-cli")]
    stale_ledger(layout.jail, "ep-cli", entries)
    seen = []

    async def recover(live, *, base):
        seen.append((list(live), base))
        return RecoveryReport(removed=[e.describe() for e in live])

    left = await _setup.teardown(layout, "ep-cli", say=lambda _: None, cgroup_root=tmp_path,
                                 checks=False, recover=recover)
    assert seen == [(entries, layout.jail)]
    assert left == [] and not layout.dir.exists()


async def test_teardown_lists_what_recovery_could_not_remove(layout, tmp_path):
    await do_setup(layout)
    entry = Entry.netns("ep-cli-0")
    stale_ledger(layout.jail, "ep-cli", [entry])

    async def recover(live, *, base):
        return RecoveryReport(failed=[(entry, "busy")])

    left = await _setup.teardown(layout, "ep-cli", say=lambda _: None, cgroup_root=tmp_path,
                                 checks=False, recover=recover)
    assert any("ep-cli-0" in line and "busy" in line for line in left)
    assert (layout.jail / "ep-cli.ledger").exists()  # kept for the next try
    assert layout.dir.exists()


async def test_teardown_refuses_while_a_pool_runs(layout, tmp_path):
    await do_setup(layout)
    live = Ledger.acquire(layout.jail, "ep")
    try:
        with pytest.raises(_setup.SetupError, match="another emberpool pool"):
            await _setup.teardown(layout, "ep", say=lambda _: None, cgroup_root=tmp_path, checks=False)
        assert layout.config.exists() and layout.rootfs.exists()
    finally:
        live.close()


async def test_teardown_validates_prefix_and_folder(layout, tmp_path):
    with pytest.raises(_setup.SetupError, match="prefix"):
        await _setup.teardown(layout, "../x", checks=False)
    assert await _setup.teardown(layout, "ep", say=lambda _: None, checks=False) == []  # nothing there
    layout.dir.mkdir()
    layout.dir.chmod(0o777)
    with pytest.raises(_setup.SetupError, match="writable only by its owner"):
        await _setup.teardown(layout, "ep", checks=False)


# -- check ---------------------------------------------------------------------------


class CheckHost:
    def __init__(self, ruleset: object = None, version: str = V) -> None:
        self.ruleset = ruleset if ruleset is not None else {"nftables": []}
        self.version = version

    async def __call__(self, argv, *, timeout, check=True, max_output=0, env=None, stdin=None):
        argv = list(argv)
        if argv[-1] == "--version":
            out = f"{Path(argv[0]).name} {self.version}\n".encode()
        elif argv[0] == "debugfs":
            out = _setup._guest_file("agent.py")
        elif argv[0] == "nft":
            out = json.dumps(self.ruleset).encode()
        else:
            raise AssertionError(argv)
        return CommandResult(tuple(argv), 0, out, b"")


@pytest.fixture
def cgroups(tmp_path) -> Path:
    (tmp_path / "cg").mkdir()
    (tmp_path / "cg" / "cgroup.controllers").write_text("cpuset cpu io memory pids\n")
    return tmp_path / "cg"


async def run_check(layout, cgroups, monkeypatch, host=None, root=True):
    monkeypatch.setattr(_setup.shutil, "which", lambda tool: f"/usr/bin/{tool}")
    env = {_settings.CONFIG_ENV: str(layout.config)}
    return await _setup.check(env, runner=host or CheckHost(), arch=ARCH, cgroup_root=cgroups, root=root)


async def test_check_ready_host(layout, cgroups, monkeypatch):
    await do_setup(layout)
    rep = await run_check(layout, cgroups, monkeypatch)
    assert rep.failures == [] and rep.ok
    assert any("not the verified build" in w for w in rep.warnings)  # stub kernel


async def test_check_one_line_per_problem(layout, cgroups, monkeypatch):
    await do_setup(layout)
    layout.kernel.write_bytes(b"ELF vmlinux")
    layout.rootfs.write_bytes(b"\0" * 2048)
    (cgroups / "cgroup.controllers").write_text("cpu\n")
    drop = {"nftables": [{"chain": {
        "family": "ip", "table": "filter", "name": "FORWARD", "handle": 1,
        "type": "filter", "hook": "forward", "prio": 0, "policy": "drop",
    }}]}  # fmt: skip
    rep = await run_check(layout, cgroups, monkeypatch, host=CheckHost(drop, version="v1.7.0"))
    text = "\n".join(rep.failures)
    assert "lacks controllers: memory, pids" in text
    assert "not an arm64 Image" in text
    assert "not an ext4 image" in text
    assert "firewall: " in text and "DOCKER-USER" in text
    assert text.count("expected v1.18.0") == 2
    assert all("\n" not in line for line in rep.failures)


async def test_check_stale_agent_and_missing_files(layout, cgroups, monkeypatch):
    await do_setup(layout)

    class Old(CheckHost):
        async def __call__(self, argv, **kw):
            r = await super().__call__(argv, **kw)
            return CommandResult(r.argv, 0, b"old agent", b"") if argv[0] == "debugfs" else r

    rep = await run_check(layout, cgroups, monkeypatch, host=Old())
    assert any("different guest agent" in f for f in rep.failures)
    layout.rootfs.unlink()
    layout.jailer.unlink()
    rep = await run_check(layout, cgroups, monkeypatch)
    assert any(f.startswith("missing: jailer") for f in rep.failures)
    assert any(f.startswith("missing: rootfs") for f in rep.failures)


async def test_check_not_set_up_and_not_root(cgroups, monkeypatch, tmp_path):
    monkeypatch.setattr(_setup.shutil, "which", lambda tool: None if tool == "nft" else "/x")
    rep = await _setup.check({}, runner=CheckHost(), arch=ARCH, cgroup_root=cgroups, root=False)
    assert rep.failures[0].startswith("not root")
    assert "missing tool: nft (package nftables)" in rep.failures
    assert sum("sudo emberpool setup" in f for f in rep.failures) == 4


def test_cli_check_exit_codes(layout, capsys, tmp_path):
    assert cli.main(["check", "--dir", str(tmp_path / "nothing")]) == 1
    out = capsys.readouterr().out
    assert "does not exist" in out and out.strip().endswith("problem(s)")


@pytest.mark.skipif(os.geteuid() == 0, reason="checks the non-root refusal")
def test_cli_root_commands_refuse_non_root(tmp_path, capsys):
    assert cli.main(["setup", "--dir", str(tmp_path / "ep")]) == 1
    assert "run as root" in capsys.readouterr().err
    assert not (tmp_path / "ep").exists()
    (tmp_path / "ep").mkdir()
    assert cli.main(["teardown", "--dir", str(tmp_path / "ep")]) == 1
    assert (tmp_path / "ep").exists()


def test_python_m_cli_help():
    r = subprocess.run([sys.executable, "-m", "emberpool.cli", "--help"], capture_output=True, timeout=60)
    assert r.returncode == 0
    for cmd in (b"setup", b"check", b"teardown", b"build-rootfs"):
        assert cmd in r.stdout
    r = subprocess.run([sys.executable, "-m", "emberpool.cli"], capture_output=True, timeout=60)
    assert r.returncode == 2


# -- kernel from a mirror or a local file ---------------------------------------------


async def test_kernel_from_mirror_is_verified(layout):
    net = Net()
    net.content["https://mirror.test/Image"] = KERNEL
    await do_setup(layout, net=net, kernel_source="https://mirror.test/Image")
    assert "https://mirror.test/Image" in net.calls and "https://ci.test/Image" not in net.calls
    assert layout.kernel.read_bytes() == KERNEL


async def test_kernel_mirror_with_other_content_fails_closed(layout):
    net = Net()
    net.content["https://mirror.test/Image"] = KERNEL + b"tampered"
    with pytest.raises(_setup.SetupError, match="SHA256 mismatch"):
        await do_setup(layout, net=net, kernel_source="https://mirror.test/Image")
    assert not layout.kernel.exists()


async def test_kernel_from_local_file(layout, tmp_path):
    src = tmp_path / "Image"
    src.write_bytes(KERNEL)
    net, _host, _lines = await do_setup(layout, kernel_source=str(src))
    assert "https://ci.test/Image" not in net.calls
    assert layout.kernel.read_bytes() == KERNEL


@pytest.mark.parametrize("bad", ["relative/Image", "http://insecure.test/Image"])
async def test_kernel_source_must_be_https_or_absolute(layout, bad):
    with pytest.raises(_setup.SetupError, match="https URL or an absolute path"):
        await do_setup(layout, kernel_source=bad)


async def test_kernel_local_file_with_other_content_fails_closed(layout, tmp_path):
    src = tmp_path / "Image"
    src.write_bytes(b"not the pinned kernel")
    with pytest.raises(_setup.SetupError, match="SHA256 mismatch"):
        await do_setup(layout, kernel_source=str(src))
    assert not layout.kernel.exists()
