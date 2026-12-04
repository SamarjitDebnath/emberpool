"""Settings: environment fallback, validation, and the pool's use of them.
No root needed."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

import pytest

from emberpool._jailer import vmm_cgroups

from emberpool import SandboxPool, Settings
from emberpool import _wiring
from emberpool._types import IsolationError
from tests.fakes import FakeEngine, FakeExecClient, FakeNetPolicy

VARS = (
    "FIRECRACKER", "JAILER", "KERNEL", "ROOTFS", "JAIL_BASE", "JAIL_UID", "JAIL_GID", "PREFIX",
    "VCPUS", "MEMORY_MIB",
)  # fmt: skip


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    out = {}
    for name in ("firecracker", "jailer", "Image", "rootfs.ext4"):
        path = tmp_path / name
        path.write_bytes(b"x")
        if name in ("firecracker", "jailer"):
            path.chmod(0o755)
        out[name] = path
    return out


@pytest.fixture
def env(files: dict[str, Path], tmp_path: Path) -> dict[str, str]:
    return {
        "EMBERPOOL_FIRECRACKER": str(files["firecracker"]),
        "EMBERPOOL_JAILER": str(files["jailer"]),
        "EMBERPOOL_KERNEL": str(files["Image"]),
        "EMBERPOOL_ROOTFS": str(files["rootfs.ext4"]),
        "EMBERPOOL_JAIL_BASE": str(tmp_path / "jails"),
    }


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in VARS:
        monkeypatch.delenv(f"EMBERPOOL_{var}", raising=False)


def test_env_fills_unset_fields_and_defaults(env, files, tmp_path):
    s = Settings().resolve(env)
    assert s.firecracker == files["firecracker"] and s.rootfs == files["rootfs.ext4"]
    assert s.jail_base == tmp_path / "jails"
    assert (s.jail_uid, s.jail_gid, s.prefix) == (10123, 10123, "ep")
    assert (s.vcpus, s.memory_mib) == (1, 512)


def test_guest_shape_from_env_and_explicit(env):
    env["EMBERPOOL_VCPUS"] = "2"
    env["EMBERPOOL_MEMORY_MIB"] = "1024"
    s = Settings().resolve(env)
    assert (s.vcpus, s.memory_mib) == (2, 1024)
    assert isinstance(s.vcpus, int) and isinstance(s.memory_mib, int)
    s = Settings(vcpus=4, memory_mib=128).resolve(env)
    assert (s.vcpus, s.memory_mib) == (4, 128)
    env["EMBERPOOL_VCPUS"] = ""  # empty means unset: the default
    assert Settings().resolve(env).vcpus == 1
    assert Settings(vcpus=32, memory_mib=65536).resolve(env).memory_mib == 65536


@pytest.mark.parametrize(
    "field, value",
    [
        ("vcpus", 0),
        ("vcpus", 33),
        ("vcpus", True),
        ("vcpus", 1.0),
        ("vcpus", -1),
        ("memory_mib", 127),
        ("memory_mib", 65537),
        ("memory_mib", "512MiB"),
        ("memory_mib", 512.5),
    ],
)
def test_guest_shape_out_of_bounds_fails(env, field, value):
    with pytest.raises(ValueError, match=f"settings.{field}"):
        Settings(**{field: value}).resolve(env)


def test_explicit_fields_win_over_env(env, files, tmp_path):
    other = tmp_path / "other-rootfs.ext4"
    other.write_bytes(b"y")
    env["EMBERPOOL_JAIL_UID"] = "2000"
    s = Settings(rootfs=other, jail_uid=3000, prefix="ep-a1").resolve(env)
    assert s.rootfs == other and s.jail_uid == 3000 and s.prefix == "ep-a1"
    assert s.jail_gid == 10123


def test_missing_required_names_every_variable():
    with pytest.raises(ValueError) as e:
        Settings().resolve({})
    for var in ("EMBERPOOL_FIRECRACKER", "EMBERPOOL_JAILER", "EMBERPOOL_KERNEL", "EMBERPOOL_ROOTFS"):
        assert var in str(e.value)


@pytest.mark.parametrize(
    "key, value, match",
    [
        ("EMBERPOOL_ROOTFS", "relative/rootfs.ext4", "absolute"),
        ("EMBERPOOL_KERNEL", "/nonexistent/ep-int/Image", "does not exist"),
        ("EMBERPOOL_JAIL_BASE", "jails", "absolute"),
        ("EMBERPOOL_JAIL_UID", "0", "never root"),
        ("EMBERPOOL_JAIL_GID", "-5", "number"),
        ("EMBERPOOL_JAIL_UID", "abc", "number"),
        ("EMBERPOOL_PREFIX", "xx", "prefix"),
        ("EMBERPOOL_PREFIX", "ep-toolong", "prefix"),
        ("EMBERPOOL_PREFIX", "ep-A", "prefix"),
        ("EMBERPOOL_VCPUS", "0", "vcpus"),
        ("EMBERPOOL_VCPUS", "64", "vcpus"),
        ("EMBERPOOL_VCPUS", "two", "vcpus"),
        ("EMBERPOOL_VCPUS", "-1", "vcpus"),
        ("EMBERPOOL_VCPUS", "\u00b2", "vcpus"),
        ("EMBERPOOL_MEMORY_MIB", "64", "memory_mib"),
        ("EMBERPOOL_MEMORY_MIB", "1e3", "memory_mib"),
        ("EMBERPOOL_MEMORY_MIB", "1" * 30, "memory_mib"),
        ("EMBERPOOL_MEMORY_MIB", " 512", "memory_mib"),
    ],
)
def test_invalid_values_fail(env, key, value, match):
    env[key] = value
    with pytest.raises(ValueError, match=match):
        Settings().resolve(env)


def test_directory_and_non_executable_fail(env, files, tmp_path):
    env["EMBERPOOL_ROOTFS"] = str(tmp_path)
    with pytest.raises(ValueError, match="regular file"):
        Settings().resolve(env)
    env["EMBERPOOL_ROOTFS"] = str(files["rootfs.ext4"])
    files["jailer"].chmod(0o644)  # no x bit at all: not executable, even for root
    with pytest.raises(ValueError, match="not executable"):
        Settings().resolve(env)


def test_default_jail_base(env):
    del env["EMBERPOOL_JAIL_BASE"]
    assert Settings().resolve(env).jail_base == Path("/srv/jailer")


def test_jail_base_must_be_a_folder(env, files):
    env["EMBERPOOL_JAIL_BASE"] = str(files["Image"])
    with pytest.raises(ValueError, match="folder"):
        Settings().resolve(env)


def test_settings_are_frozen():
    with pytest.raises(AttributeError):
        Settings().prefix = "ep"  # type: ignore[misc]


def test_engine_config_and_table(env):
    s = Settings(prefix="ep-x").resolve(env)
    cfg = _wiring.engine_config(s)
    assert cfg.jailer.chroot_base == s.jail_base
    assert cfg.jailer.parent_cgroup == "ep-x"
    assert (cfg.jailer.uid, cfg.jailer.gid) == (10123, 10123)
    assert (cfg.vcpu_count, cfg.mem_size_mib) == (1, 512)
    assert cfg.jailer.cgroups == vmm_cgroups(1, 512)
    cfg2 = _wiring.engine_config(Settings(vcpus=2, memory_mib=1024).resolve(env))
    assert (cfg2.vcpu_count, cfg2.mem_size_mib) == (2, 1024)
    assert "cpu.max=200000 100000" in cfg2.jailer.cgroups
    assert _wiring.table_name("ep") == "emberpool"
    assert _wiring.table_name("ep-x") == "ep-x"
    with pytest.raises(ValueError):
        _wiring.engine_config(Settings())


# -- the pool --------------------------------------------------------------------


def test_pool_without_settings_fails_before_creating_anything(clean_env, tmp_path):
    with pytest.raises(ValueError, match="settings missing"):
        SandboxPool(1)
    assert not (tmp_path / "jails").exists()


def test_pool_bad_settings_type(clean_env):
    with pytest.raises(TypeError):
        SandboxPool(1, settings={"rootfs": "/x"})  # type: ignore[arg-type]


def test_pool_internal_backends_are_all_or_nothing(tmp_path):
    with pytest.raises(TypeError):
        SandboxPool(1, _engine=FakeEngine())  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        SandboxPool(
            1, settings=Settings(), _engine=FakeEngine(), _netpolicy=FakeNetPolicy(), _exec=FakeExecClient()
        )


class Stub:
    """Real-backend stand-in: a Backends-like object over the fakes."""

    def __init__(self, tmp_path: Path, fail: bool = False) -> None:
        self.engine, self.netpolicy, self.exec_client = FakeEngine(), FakeNetPolicy(), FakeExecClient()
        self.tracer = None
        self.workdir = tmp_path / "work"
        self.fail = fail
        self.entered = self.exited = 0

    @asynccontextmanager
    async def cm(self, settings: Settings):
        self.entered += 1
        if self.fail:
            raise IsolationError("stub: firewall blocks forwarding")
        self.workdir.mkdir()
        try:
            yield self
        finally:
            self.exited += 1


async def test_pool_enters_and_leaves_real_backends(monkeypatch, env, tmp_path):
    stub = Stub(tmp_path)
    monkeypatch.setattr(_wiring, "settings_backends", stub.cm)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    pool = SandboxPool(1)
    assert stub.entered == 0  # nothing starts before enter
    async with pool:
        assert stub.entered == 1 and stub.exited == 0
        r = await pool.run("x", 5)
        assert r.exit_code == 0
    assert stub.exited == 1
    assert stub.engine.leaks() == [] and stub.netpolicy.leaks() == []


async def test_pool_backend_start_failure_propagates(monkeypatch, env, tmp_path):
    stub = Stub(tmp_path, fail=True)
    monkeypatch.setattr(_wiring, "settings_backends", stub.cm)
    pool = SandboxPool(1, settings=Settings().resolve(env))
    with pytest.raises(IsolationError, match="firewall"):
        async with pool:
            pass
    assert stub.entered == 1 and stub.exited == 0


async def test_pool_start_failure_leaves_real_backends(monkeypatch, env, tmp_path):
    stub = Stub(tmp_path)
    stub.engine.vmgenid_ok = False
    monkeypatch.setattr(_wiring, "settings_backends", stub.cm)
    pool = SandboxPool(1, settings=Settings().resolve(env))
    with pytest.raises(IsolationError, match="vmgenid"):
        async with pool:
            pass
    assert stub.exited == 1
    assert stub.engine.leaks() == [] and stub.netpolicy.leaks() == []


# -- saved templates in the real-backend path ------------------------------------


class SpyStore:
    """A template store that records what the pool does with it."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.calls: list[str] = []

    async def load(self, slot: int):
        self.calls.append(f"load {slot}")
        return None

    async def save(self, slot: int, template):
        self.calls.append(f"save {slot}")
        raise OSError("spy: cross-device link")  # the pool serves unsaved

    async def discard(self, slot: int) -> None:
        self.calls.append(f"discard {slot}")

    async def close(self) -> None:
        self.calls.append("close")


def test_settings_store_is_the_file_store_in_template_dir(env, tmp_path):
    from emberpool._tstore import FileTemplateStore

    env["EMBERPOOL_TEMPLATE_DIR"] = str(tmp_path / "saved")
    s = Settings().resolve(env)
    store = _wiring.settings_store(s)
    assert isinstance(store, FileTemplateStore)
    assert store.dir == tmp_path / "saved" and store.settings == s
    assert not (tmp_path / "saved").exists()  # no I/O before first use
    with pytest.raises(ValueError):
        _wiring.settings_store(Settings())


async def test_pool_uses_and_closes_the_settings_store(monkeypatch, env, tmp_path):
    stub = Stub(tmp_path)
    spies: list[SpyStore] = []
    monkeypatch.setattr(_wiring, "settings_backends", stub.cm)
    monkeypatch.setattr(_wiring, "settings_store", lambda s: spies.append(SpyStore(s)) or spies[-1])
    env["EMBERPOOL_TEMPLATE_DIR"] = str(tmp_path / "saved")
    pool = SandboxPool(1, settings=Settings().resolve(env))
    (spy,) = spies
    assert spy.settings.template_dir == tmp_path / "saved"
    assert spy.calls == []  # nothing before enter
    async with pool:
        assert spy.calls == ["load 0", "save 0"]
        r = await pool.run("x", 5)  # a failed save leaves the unsaved template serving
        assert r.exit_code == 0
    assert spy.calls[-1] == "close" and spy.calls.count("close") == 1
    assert stub.exited == 1


async def test_pool_closes_the_settings_store_when_start_fails(monkeypatch, env, tmp_path):
    for fail_backends in (True, False):
        stub = Stub(tmp_path / str(fail_backends), fail=fail_backends)
        (tmp_path / str(fail_backends)).mkdir()
        stub.engine.vmgenid_ok = False
        spies: list[SpyStore] = []
        monkeypatch.setattr(_wiring, "settings_backends", stub.cm)
        monkeypatch.setattr(_wiring, "settings_store", lambda s: spies.append(SpyStore(s)) or spies[-1])
        pool = SandboxPool(1, settings=Settings().resolve(env))
        with pytest.raises(IsolationError):
            async with pool:
                pass
        assert spies[0].calls[-1] == "close"
        assert stub.engine.leaks() == [] and stub.netpolicy.leaks() == []


async def test_explicit_backends_get_no_file_store(tmp_path):
    from emberpool._tstore import NullStore

    pool = SandboxPool(
        1, _engine=FakeEngine(), _netpolicy=FakeNetPolicy(), _exec=FakeExecClient(), _workdir=tmp_path
    )
    assert isinstance(pool._store, NullStore) and pool._own_store is None
