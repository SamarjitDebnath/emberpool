"""FileTemplateStore: saved templates on disk. No root needed.

As a normal user the store expects files owned by that user (as root, by
root); the jail group is the test's own group so files can be sealed.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
from pathlib import Path

import pytest

from emberpool import Settings, _settings, _setup, _tstore, _wsl
from emberpool._tstore import (
    MANIFEST_SCHEMA,
    FileTemplateStore,
    StoreBusy,
    StoreError,
    TemplateManifest,
    manifest_bytes,
    parse_manifest,
    remove_store,
)
from emberpool._types import Template

LOGGER = "emberpool.tstore"
HEX = "a" * 64


# -- fixtures ------------------------------------------------------------------------


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    host = tmp_path / "host"
    host.mkdir()
    for name, data in (("firecracker", b"fc-1"), ("jailer", b"jl-1"), ("Image", b"k-1"), ("rootfs.ext4", b"root" * 100)):
        (host / name).write_bytes(data)
    (tmp_path / "jail").mkdir()
    return Settings(
        firecracker=host / "firecracker",
        jailer=host / "jailer",
        kernel=host / "Image",
        rootfs=host / "rootfs.ext4",
        jail_base=tmp_path / "jail",
        jail_uid=10123,
        jail_gid=os.getegid(),
        prefix="ep",
        vcpus=1,
        memory_mib=128,
        template_dir=tmp_path / "templates",
    )


def build(settings: Settings, workdir: Path, tag: bytes = b"1") -> Template:
    """Sealed files as the engine leaves them in a template workdir."""
    workdir.mkdir(parents=True)
    contents = {
        "snapshot.state": b"state-" + tag,
        "snapshot.mem": b"mem-" + tag * 1000,
        "rootfs.ext4": Path(settings.rootfs).read_bytes(),  # type: ignore[arg-type]
        "scratch.ext4": b"scratch-" + tag,
    }
    for name, data in contents.items():
        (workdir / name).write_bytes(data)
        os.chmod(workdir / name, 0o440)
    return Template(
        workdir / "snapshot.state", workdir / "snapshot.mem", workdir / "rootfs.ext4", workdir / "scratch.ext4"
    )


@pytest.fixture
def template(settings: Settings, tmp_path: Path) -> Template:
    return build(settings, tmp_path / "jail" / "work")


# Host facts the store reads from /proc, faked so unit tests run the same on
# any host (macOS has no /proc). The vm test uses the real ones.
TRUSTED_MOUNTS = [_wsl.Mount("/", "ext4", "/dev/test")]
CPUINFO = "processor\t: 0\nmodel name\t: Test CPU\nflags\t\t: fpu sse\n"


def store(settings: Settings, **kw) -> FileTemplateStore:
    """A store using the fake host facts unless a test passes its own."""
    cpuinfo = Path(settings.firecracker).parent / "cpuinfo"  # type: ignore[arg-type]
    if not cpuinfo.exists():
        cpuinfo.write_text(CPUINFO)
    kw.setdefault("mounts", lambda: TRUSTED_MOUNTS)
    kw.setdefault("cpuinfo", cpuinfo)
    return FileTemplateStore(settings.template_dir, settings, **kw)  # type: ignore[arg-type]


async def saved(settings: Settings, template: Template) -> Path:
    """Save `template` in slot 0 with a store that is then closed; the slot folder."""
    async with store(settings) as s:
        await s.save(0, template)
    return Path(settings.template_dir) / "slot-0"  # type: ignore[arg-type]


async def load_fresh(settings: Settings, slot: int = 0, **kw) -> Template | None:
    async with store(settings, **kw) as s:
        return await s.load(slot)


def rewrite_manifest(slot_dir: Path, data: bytes) -> None:
    path = slot_dir / "manifest.json"
    os.chmod(path, 0o600)
    path.write_bytes(data)
    os.chmod(path, 0o400)


def edit_manifest(slot_dir: Path, **changes: object) -> None:
    doc = json.loads((slot_dir / "manifest.json").read_bytes())
    doc.update(changes)
    rewrite_manifest(slot_dir, json.dumps(doc).encode())


def manifest(**over: object) -> TemplateManifest:
    base = TemplateManifest(
        MANIFEST_SCHEMA, "0.2.0", 2, HEX, HEX, HEX, HEX, "cpu x", HEX, "6.8.0", 1, 512, 1.5,
        {n: HEX for n in _tstore.SNAPSHOT_FILES},
    )
    return dataclasses.replace(base, **over)


# -- manifest --------------------------------------------------------------------------


def test_manifest_round_trip() -> None:
    m = manifest()
    assert parse_manifest(manifest_bytes(m)) == m


@pytest.mark.parametrize(
    ("mutate", "why"),
    [
        (lambda d: d.update(extra=1), "unknown key"),
        (lambda d: d.pop("vcpus"), "missing key"),
        (lambda d: d.update(vcpus=True), "vcpus"),
        (lambda d: d.update(vcpus="1"), "vcpus"),
        (lambda d: d.update(memory_mib=-1), "memory_mib"),
        (lambda d: d.update(firecracker_sha256="A" * 64), "firecracker_sha256"),
        (lambda d: d.update(jailer_sha256="a" * 63), "jailer_sha256"),
        (lambda d: d.update(cpu_model=""), "cpu_model"),
        (lambda d: d.update(host_kernel="x\n"), "host_kernel"),
        (lambda d: d.update(created="now"), "created"),
        (lambda d: d.update(created=-1), "created"),
        (lambda d: d["files"].pop("snapshot.mem"), "files"),
        (lambda d: d["files"].update(other=HEX), "files"),
        (lambda d: d["files"].update({"snapshot.mem": 1}), "files"),
    ],
)
def test_manifest_rejects_bad_fields(mutate, why: str) -> None:
    doc = json.loads(manifest_bytes(manifest()))
    mutate(doc)
    with pytest.raises(ValueError, match=why):
        parse_manifest(json.dumps(doc).encode())


@pytest.mark.parametrize(
    "data",
    [
        b"not json",
        b"[]",
        b"\xff\xfe",
        b'{"schema": NaN}',
        b'{"schema": 1, "schema": 1}',
        b" " * (_tstore.MANIFEST_MAX + 1),
    ],
)
def test_manifest_rejects_bad_documents(data: bytes) -> None:
    with pytest.raises(ValueError):
        parse_manifest(data)


def test_cpu_facts_x86_and_arm(tmp_path: Path) -> None:
    x86 = tmp_path / "x86"
    x86.write_text("processor\t: 0\nmodel name\t: Some CPU\nflags\t\t: b a\n\nprocessor\t: 1\nmodel name\t: Some CPU\nflags\t\t: a b\n")
    model, flags = _tstore.cpu_facts(x86)
    assert model == "Some CPU" and len(flags) == 64
    arm = tmp_path / "arm"
    arm.write_text("processor\t: 0\nFeatures\t: fp asimd\nCPU implementer\t: 0x41\nCPU part\t: 0xd0c\n")
    model2, flags2 = _tstore.cpu_facts(arm)
    assert "implementer=0x41" in model2 and "part=0xd0c" in model2 and flags2 != flags
    empty = tmp_path / "empty"
    empty.write_text("nothing here\n")
    with pytest.raises(StoreError):
        _tstore.cpu_facts(empty)
    with pytest.raises(StoreError):
        _tstore.cpu_facts(tmp_path / "missing")


# -- save and load -----------------------------------------------------------------------


async def test_save_then_load_round_trip(settings: Settings, template: Template) -> None:
    async with store(settings) as s:
        assert await s.load(0) is None  # nothing saved yet
        stored = await s.save(0, template)
    slot = Path(settings.template_dir) / "slot-0"  # type: ignore[arg-type]
    assert stored == Template(
        slot / "snapshot.state", slot / "snapshot.mem", slot / "rootfs.ext4", slot / "scratch.ext4"
    )
    assert os.stat(settings.template_dir).st_mode & 0o777 == 0o700  # type: ignore[arg-type]
    assert os.stat(slot).st_mode & 0o777 == 0o700
    assert sorted(os.listdir(slot)) == sorted(["manifest.json", *_tstore.SNAPSHOT_FILES])
    assert os.stat(slot / "manifest.json").st_mode & 0o777 == 0o400
    for path in (stored.state_path, stored.mem_path, stored.rootfs_path, stored.scratch_path):
        st = os.stat(path)  # type: ignore[arg-type]
        # Never writable, by anyone: a jail's hard link shares this inode.
        assert (st.st_uid, st.st_gid, st.st_mode & 0o777) == (os.geteuid(), settings.jail_gid, 0o440)
    m = parse_manifest((slot / "manifest.json").read_bytes())
    assert (m.vcpus, m.memory_mib, m.host_kernel) == (1, 128, os.uname().release)
    assert m.files["rootfs.ext4"] == m.rootfs_sha256
    assert await load_fresh(settings) == stored


async def test_save_replaces_a_slot(settings: Settings, template: Template, tmp_path: Path) -> None:
    await saved(settings, template)
    other = build(settings, tmp_path / "jail" / "work2", b"2")
    async with store(settings) as s:
        stored = await s.save(0, other)
        assert stored.state_path.read_bytes() == b"state-2"
        assert sorted(os.listdir(settings.template_dir)) == ["slot-0", "store.lock"]  # type: ignore[arg-type]
    assert await load_fresh(settings) == stored


async def test_slots_are_independent(settings: Settings, template: Template, tmp_path: Path) -> None:
    async with store(settings) as s:
        await s.save(0, template)
        await s.save(3, build(settings, tmp_path / "jail" / "w3", b"3"))
        await s.discard(0)
        await s.discard(0)  # idempotent
        assert await s.load(0) is None
        t3 = await s.load(3)
        assert t3 is not None and t3.state_path.read_bytes() == b"state-3"


async def test_bad_arguments(settings: Settings, template: Template) -> None:
    async with store(settings) as s:
        for slot in (-1, _tstore.MAX_SLOTS, True, "0"):
            with pytest.raises(ValueError):
                await s.load(slot)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="scratch_path"):
            await s.save(0, dataclasses.replace(template, scratch_path=None))
        with pytest.raises(TypeError):
            await s.save(0, "x")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="absolute"):
        FileTemplateStore(Path("rel"), settings)
    with pytest.raises(ValueError, match="resolved"):
        FileTemplateStore(Path("/x"), Settings())


# -- every mismatch is a discard with one clear line ------------------------------------


def _other(key: str, value: object) -> object:
    if key.endswith("_sha256"):
        return "0" * 64
    if isinstance(value, int):
        return value + 1
    return "something else"


@pytest.mark.parametrize(("key", "label"), _tstore._COMPARED)
async def test_every_field_mismatch_discards(settings, template, caplog, key: str, label: str) -> None:
    slot = await saved(settings, template)
    doc = json.loads((slot / "manifest.json").read_bytes())
    edit_manifest(slot, **{key: _other(key, doc[key])})
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await load_fresh(settings) is None
    lines = [r.getMessage() for r in caplog.records if r.name == LOGGER]
    assert len(lines) == 1
    assert f"was built with {label} " in lines[0] and lines[0].endswith("rebuilding")
    assert not slot.exists()  # discarded; the next load is a clean miss
    assert await load_fresh(settings) is None


async def test_host_change_discards(settings, template, caplog) -> None:
    slot = await saved(settings, template)
    Path(settings.firecracker).write_bytes(b"fc-2")  # type: ignore[arg-type]
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await load_fresh(settings) is None
    assert any("was built with Firecracker" in r.getMessage() for r in caplog.records)
    assert not slot.exists()


async def test_guest_shape_change_discards(settings, template, caplog) -> None:
    await saved(settings, template)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await load_fresh(dataclasses.replace(settings, memory_mib=256)) is None
    assert any("was built with memory_mib 128; this host has 256" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("name", _tstore.SNAPSHOT_FILES)
async def test_file_hash_mismatch_discards(settings, template, caplog, name: str) -> None:
    slot = await saved(settings, template)
    path = slot / name
    os.chmod(path, 0o640)
    with open(path, "r+b") as f:
        f.write(b"X")
    os.chmod(path, 0o440)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await load_fresh(settings) is None
    assert any(f"{name} does not match its recorded sha256" in r.getMessage() for r in caplog.records)
    assert not slot.exists()


# -- hostile store -------------------------------------------------------------------------


async def test_symlinked_slot_is_removed_not_followed(settings, template, tmp_path) -> None:
    slot = await saved(settings, template)
    elsewhere = tmp_path / "elsewhere"
    os.rename(slot, elsewhere)
    os.symlink(elsewhere, slot)
    assert await load_fresh(settings) is None
    assert not os.path.lexists(slot)
    assert sorted(os.listdir(elsewhere)) == sorted(["manifest.json", *_tstore.SNAPSHOT_FILES])


@pytest.mark.parametrize("name", ["manifest.json", *_tstore.SNAPSHOT_FILES])
async def test_symlinked_file_discards(settings, template, tmp_path, name: str) -> None:
    slot = await saved(settings, template)
    target = tmp_path / "target"
    os.rename(slot / name, target)
    os.symlink(target, slot / name)
    assert await load_fresh(settings) is None
    assert not os.path.lexists(slot) and target.exists()


@pytest.mark.parametrize(
    ("name", "mode"),
    [("snapshot.mem", 0o444), ("snapshot.state", 0o640), ("rootfs.ext4", 0o400), ("manifest.json", 0o440), (".", 0o750)],
)
async def test_wrong_mode_discards(settings, template, caplog, name: str, mode: int) -> None:
    slot = await saved(settings, template)
    os.chmod(slot / name, mode)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await load_fresh(settings) is None
    assert any("wrong owner" in r.getMessage() for r in caplog.records)
    assert not slot.exists()


async def test_wrong_group_discards(settings, template) -> None:
    slot = await saved(settings, template)
    assert await load_fresh(dataclasses.replace(settings, jail_gid=settings.jail_gid + 1)) is None  # type: ignore[operator]
    assert not slot.exists()


async def test_extra_file_discards_and_is_reported(settings, template, caplog) -> None:
    slot = await saved(settings, template)
    (slot / "planted").write_bytes(b"x")
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await load_fresh(settings) is None
    text = " ".join(r.getMessage() for r in caplog.records)
    assert "unexpected entries ['planted']" in text
    # Only our own names were removed; the planted file is left and named.
    assert sorted(os.listdir(slot)) == ["planted"]
    assert "did not create" in text
    # A save still works: the leftover is moved aside, never trusted, and
    # named on every load until someone removes it.
    async with store(settings) as s:
        await s.save(0, template)
    assert (slot.parent / "slot-0.old" / "planted").exists()
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await load_fresh(settings) is not None
    assert any("slot-0.old holds entries emberpool did not create" in r.getMessage() for r in caplog.records)


async def test_missing_file_discards(settings, template) -> None:
    slot = await saved(settings, template)
    os.unlink(slot / "scratch.ext4")
    assert await load_fresh(settings) is None
    assert not slot.exists()


@pytest.mark.parametrize(
    "data",
    [
        b" " * (_tstore.MANIFEST_MAX + 1),
        b"{not json",
        b"[]",
    ],
)
async def test_bad_manifest_discards(settings, template, data: bytes) -> None:
    slot = await saved(settings, template)
    rewrite_manifest(slot, data)
    assert await load_fresh(settings) is None
    assert not slot.exists()


async def test_unknown_key_discards(settings, template, caplog) -> None:
    slot = await saved(settings, template)
    edit_manifest(slot, extra="x")
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await load_fresh(settings) is None
    assert any("unknown key 'extra'" in r.getMessage() for r in caplog.records)


async def test_oversized_file_discards(settings, template) -> None:
    await saved(settings, template)
    assert await load_fresh(settings, max_bytes=1000) is None


async def test_unsafe_store_folder_is_never_used_or_touched(settings, template, tmp_path, caplog) -> None:
    slot = await saved(settings, template)
    tdir = Path(settings.template_dir)  # type: ignore[arg-type]
    os.chmod(tdir, 0o755)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await load_fresh(settings) is None
    assert any("must be owned by root with mode 0700" in r.getMessage() for r in caplog.records)
    assert slot.exists()  # not ours to clean up in that state
    with pytest.raises(StoreError):
        async with store(settings) as s:
            await s.save(0, template)
    os.chmod(tdir, 0o700)
    real = tmp_path / "real-store"
    os.rename(tdir, real)
    os.symlink(real, tdir)
    assert await load_fresh(settings) is None
    with pytest.raises(StoreError, match="symlink"):
        async with store(settings) as s:
            await s.save(0, template)
    assert (real / "slot-0").exists()


async def test_untrusted_filesystem_is_refused(settings, template) -> None:
    tdir = str(settings.template_dir)
    shared = lambda: [_wsl.Mount("/", "ext4", "/dev/vda1"), _wsl.Mount(os.path.dirname(tdir), "virtiofs", "x")]  # noqa: E731
    with pytest.raises(StoreError, match="virtiofs"):
        async with store(settings, mounts=shared) as s:
            await s.save(0, template)
    await saved(settings, template)
    assert await load_fresh(settings, mounts=shared) is None
    assert await load_fresh(settings, mounts=lambda: None) is None
    assert await load_fresh(settings) is not None  # untouched by the refusals


async def test_missing_mount_table_is_refused(settings, template, caplog) -> None:
    # A host without a readable mount table (macOS has no /proc) fails closed.
    with pytest.raises(StoreError, match="cannot read the mount table"):
        async with store(settings, mounts=lambda: None) as s:
            await s.save(0, template)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await load_fresh(settings, mounts=lambda: None) is None
    assert any("cannot read the mount table" in r.getMessage() for r in caplog.records)


async def test_other_filesystem_than_jail_base_is_refused(settings, template) -> None:
    shm = Path("/dev/shm")
    if not shm.is_dir() or os.stat(shm).st_dev == os.stat(settings.jail_base).st_dev:  # type: ignore[arg-type]
        pytest.skip("needs /dev/shm on another filesystem than the test's tmp folder")
    with pytest.raises(StoreError, match="same filesystem as the jail base"):
        async with store(dataclasses.replace(settings, jail_base=shm)) as s:
            await s.save(0, template)


async def test_template_must_match_settings_rootfs(settings, template) -> None:
    os.chmod(template.rootfs_path, 0o640)
    template.rootfs_path.write_bytes(b"different")
    os.chmod(template.rootfs_path, 0o440)
    async with store(settings) as s:
        with pytest.raises(StoreError, match="rootfs"):
            await s.save(0, template)
    assert not (Path(settings.template_dir) / "slot-0.new").exists()  # type: ignore[arg-type]


async def test_save_size_is_bounded(settings, template) -> None:
    async with store(settings, max_bytes=100) as s:
        with pytest.raises(StoreError, match="limit"):
            await s.save(0, template)
    assert sorted(os.listdir(settings.template_dir)) == ["store.lock"]  # type: ignore[arg-type]


# -- atomic save ------------------------------------------------------------------------


async def test_interrupted_commit_keeps_the_old_template(settings, template, tmp_path, monkeypatch) -> None:
    await saved(settings, template)
    old = await load_fresh(settings)
    old_manifest = (Path(settings.template_dir) / "slot-0" / "manifest.json").read_bytes()  # type: ignore[arg-type]
    real = _tstore._rename
    calls: list[tuple[str, str]] = []

    def failing(dfd: int, src: str, dst: str) -> None:
        calls.append((src, dst))
        if src.endswith(".new"):
            raise OSError(5, "disk on fire")
        real(dfd, src, dst)

    monkeypatch.setattr(_tstore, "_rename", failing)
    async with store(settings) as s:
        with pytest.raises(OSError, match="disk on fire"):
            await s.save(0, build(settings, tmp_path / "jail" / "w2", b"2"))
    monkeypatch.setattr(_tstore, "_rename", real)
    assert calls[0] == ("slot-0", "slot-0.old")  # the old one was moved aside, then back
    tdir = Path(settings.template_dir)  # type: ignore[arg-type]
    assert sorted(os.listdir(tdir)) == ["slot-0", "store.lock"]
    assert (tdir / "slot-0" / "manifest.json").read_bytes() == old_manifest
    assert await load_fresh(settings) == old


async def test_interrupted_write_leaves_nothing(settings, template, monkeypatch) -> None:
    real = _tstore._sha256_fd
    n = [0]

    def failing(fd: int, limit: int, deadline: float) -> str:
        n[0] += 1
        if n[0] == 2:
            raise KeyboardInterrupt  # even a BaseException cleans up
        return real(fd, limit, deadline)

    async with store(settings) as s:
        await s.load(0)  # host facts hashed before the patch
        monkeypatch.setattr(_tstore, "_sha256_fd", failing)
        with pytest.raises(KeyboardInterrupt):
            await s.save(0, template)
    assert sorted(os.listdir(settings.template_dir)) == ["store.lock"]  # type: ignore[arg-type]


async def test_crash_leftovers_are_recovered(settings, template, tmp_path) -> None:
    slot = await saved(settings, template)
    tdir = slot.parent
    # Crash between the two commit renames: only slot-0.old and slot-0.new.
    os.rename(slot, tdir / "slot-0.old")
    os.mkdir(tdir / "slot-0.new", 0o700)
    (tdir / "slot-0.new" / "snapshot.mem").write_bytes(b"partial")
    loaded = await load_fresh(settings)
    assert loaded is not None and loaded.state_path.read_bytes() == b"state-1"
    assert sorted(os.listdir(tdir)) == ["slot-0", "store.lock"]


# -- one pool per store ---------------------------------------------------------------------


async def test_second_store_is_refused_while_first_is_open(settings, template, tmp_path, caplog) -> None:
    a = store(settings)
    b = store(settings)
    try:
        await a.save(0, template)
        with pytest.raises(StoreBusy):
            await b.save(0, build(settings, tmp_path / "jail" / "w2", b"2"))
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            assert await b.load(0) is None
        assert any("in use by another pool" in r.getMessage() for r in caplog.records)
        with pytest.raises(StoreBusy):
            await b.discard(0)
        assert (await a.load(0)) is not None  # the holder is unaffected
        await a.close()
        assert await b.load(0) is not None
    finally:
        await a.close()
        await b.close()
    with pytest.raises(StoreError, match="closed"):
        await a.save(0, template)


# -- settings, setup and teardown -------------------------------------------------------------


def _host_env(settings: Settings) -> dict[str, str]:
    return {
        "EMBERPOOL_FIRECRACKER": str(settings.firecracker),
        "EMBERPOOL_JAILER": str(settings.jailer),
        "EMBERPOOL_KERNEL": str(settings.kernel),
        "EMBERPOOL_ROOTFS": str(settings.rootfs),
    }


def test_template_dir_setting(settings: Settings, tmp_path: Path) -> None:
    os.chmod(settings.firecracker, 0o755)  # type: ignore[arg-type]
    os.chmod(settings.jailer, 0o755)  # type: ignore[arg-type]
    env = _host_env(settings)
    assert Settings().resolve(env).template_dir == _settings.DEFAULT_DIR / "templates"
    assert Settings().resolve({**env, "EMBERPOOL_TEMPLATE_DIR": "/x/t"}).template_dir == Path("/x/t")
    assert Settings(template_dir=Path("/y")).resolve(env).template_dir == Path("/y")
    setup_dir = tmp_path / "setup"
    setup_dir.mkdir()
    cfg = setup_dir / "config.json"
    cfg.write_text(json.dumps({"version": 1}))
    cfg.chmod(0o644)
    assert Settings().resolve({**env, _settings.CONFIG_ENV: str(cfg)}).template_dir == setup_dir / "templates"
    with pytest.raises(ValueError, match="template_dir must be an absolute path"):
        Settings().resolve({**env, "EMBERPOOL_TEMPLATE_DIR": "rel"})
    (tmp_path / "file").write_bytes(b"")
    with pytest.raises(ValueError, match="template_dir is not a folder"):
        Settings(template_dir=tmp_path / "file").resolve(env)


async def test_remove_store(settings, template, tmp_path) -> None:
    await saved(settings, template)
    tdir = Path(settings.template_dir)  # type: ignore[arg-type]
    async with store(settings) as s:
        await s.load(0)
        with pytest.raises(StoreBusy):
            remove_store(tdir)
    assert remove_store(tdir) == []
    assert not tdir.exists() and remove_store(tdir) == []
    await saved(settings, template)
    (tdir / "planted").write_bytes(b"")
    left = remove_store(tdir)
    assert left == [f"{tdir / 'planted'}: not created by emberpool"]
    assert sorted(os.listdir(tdir)) == ["planted"]


async def test_teardown_and_rebuild_templates_remove_the_store(tmp_path, template, settings) -> None:
    from tests.test_cli import ARCH, Host, Net, pins

    layout = _setup.Layout(tmp_path / "setup")
    settings = dataclasses.replace(settings, template_dir=layout.templates)
    layout.dir.mkdir(mode=0o755)
    os.chmod(layout.dir, 0o755)
    await saved(settings, template)
    lines: list[str] = []
    await _setup.setup(
        layout, arch=ARCH, fetch=Net(), runner=Host(), say=lines.append, pins=pins(), checks=False,
        rebuild_templates=True,
    )
    assert not layout.templates.exists() and f"removed: {layout.templates}" in lines
    await saved(settings, template)
    async with store(settings) as s:
        await s.load(0)
        with pytest.raises(_setup.SetupError, match="in use"):
            await _setup.setup(
                layout, arch=ARCH, fetch=Net(), runner=Host(), say=lines.append, pins=pins(),
                checks=False, rebuild_templates=True,
            )
        left = await _setup.teardown(layout, "ep", say=lines.append, cgroup_root=tmp_path / "cg", checks=False)
        assert any("in use by a running pool" in line for line in left)
    left = await _setup.teardown(layout, "ep", say=lines.append, cgroup_root=tmp_path / "cg", checks=False)
    assert left == [] and not layout.dir.exists()


# -- vm: a pool started twice with one store ------------------------------------------------


@pytest.mark.vm
async def test_vm_saved_template_is_built_once_then_restored(test_prefix, monkeypatch, caplog) -> None:
    import shutil
    import signal
    import tempfile

    from emberpool import _firecracker as fcmod
    from emberpool._firecracker import FirecrackerConfig, FirecrackerEngine
    from emberpool._jailer import CGROUP_ROOT, JailerConfig
    from tests.test_engine_vm import JAIL_UID, KNOWN_IDS, Namespaces, TestExec, _find_jailer, _our_vmm_pids, vid

    fc_text = os.environ.get("EMBERPOOL_FC_DIR")
    if not fc_text:
        pytest.skip("EMBERPOOL_FC_DIR not set")
    fc_dir = Path(fc_text)
    jailer = _find_jailer(fc_dir)
    rootfs = Path(os.environ.get("EMBERPOOL_TEST_ROOTFS", fc_dir / "ep-exec-rootfs.ext4"))
    for path in (fc_dir / "firecracker", fc_dir / "Image", rootfs):
        if not path.is_file():
            pytest.skip(f"missing {path}")
    if jailer is None:
        pytest.skip(f"no jailer in {fc_dir}")

    original = fcmod.new_vm_id

    def recording() -> str:
        vm_id = original()
        KNOWN_IDS.add(f"tmpl-{vm_id}")
        return vm_id

    monkeypatch.setattr(fcmod, "new_vm_id", recording)
    base = Path(tempfile.mkdtemp(prefix=f"{test_prefix}-", dir="/tmp"))
    os.chmod(base, 0o755)
    config = FirecrackerConfig(
        jailer=JailerConfig(
            jailer_bin=jailer,
            firecracker_bin=fc_dir / "firecracker",
            chroot_base=base / "j",
            uid=JAIL_UID,
            gid=JAIL_UID,
            parent_cgroup=test_prefix,
        ),
        kernel_path=fc_dir / "Image",
        rootfs_path=rootfs,
        scratch_size_mib=64,
        boot_timeout=120,
    )
    tdir = base / "templates"
    settings = Settings(
        firecracker=fc_dir / "firecracker", jailer=jailer, kernel=fc_dir / "Image", rootfs=rootfs,
        jail_base=base / "j", jail_uid=JAIL_UID, jail_gid=JAIL_UID, prefix=test_prefix,
        vcpus=config.vcpu_count, memory_mib=config.mem_size_mib, template_dir=tdir,
    )  # fmt: skip
    nets = Namespaces(test_prefix)
    builds = 0

    async def start_pool() -> Template:
        """What a pool start does with a store: load, else build and save;
        then restore a VM from the template and run code in it."""
        nonlocal builds
        engine = FirecrackerEngine(config, exec_client=TestExec())
        async with FileTemplateStore(tdir, settings) as st:
            tmpl = await st.load(0)
            if tmpl is None:
                builds += 1
                ns = nets.make(f"t{builds}")
                try:
                    built = await engine.build_template(base / f"w{builds}", ns)
                finally:
                    nets.remove(ns)
                tmpl = await st.save(0, built)
                shutil.rmtree(base / f"w{builds}")  # the pool drops its workdir; the store keeps its links
            assert tmpl.state_path.parent == tdir / "slot-0"
            ns = nets.make("c")
            vm = await engine.restore(tmpl, vid(), ns)
            try:
                for path in (tmpl.state_path, tmpl.mem_path, tmpl.rootfs_path, tmpl.scratch_path):
                    st_ = os.stat(path)  # type: ignore[arg-type]
                    # Sealed: the jail's hard link shares this inode, and the
                    # jail user can neither write nor chmod it.
                    assert (st_.st_uid, st_.st_gid, st_.st_mode & 0o777) == (0, JAIL_UID, 0o440)
                from emberpool._jailer import IN_JAIL_MEM

                in_jail = config.jailer.layout(vm.vm_id).host(IN_JAIL_MEM)
                assert os.stat(in_jail).st_ino == os.stat(tmpl.mem_path).st_ino  # linked, not copied
                result = await TestExec().run(vm.vsock_path, "print(6 * 7)", 30)
                assert (result.stdout, result.exit_code) == ("42\n", 0)
            finally:
                await engine.kill(vm)
                await engine.cleanup(vm)
                nets.remove(ns)
            assert engine.tracked() == []
            return tmpl

    try:
        first = await start_pool()
        assert builds == 1
        second = await start_pool()
        assert builds == 1 and second == first  # restored from the saved template

        manifest_path = tdir / "slot-0" / "manifest.json"
        doc = json.loads(manifest_path.read_bytes())
        doc["firecracker_sha256"] = "0" * 64
        rewrite_manifest(tdir / "slot-0", json.dumps(doc).encode())
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            await start_pool()
        assert builds == 2
        lines = [r.getMessage() for r in caplog.records if r.name == LOGGER]
        assert lines == [
            "saved template 0 was built with Firecracker 000000000000; "
            f"this host has {settings_sha(settings)[:12]}; rebuilding"
        ]
        await start_pool()
        assert builds == 2  # one rebuild only

        assert remove_store(tdir) == []
        assert not tdir.exists()
    finally:
        nets.remove_all()
        for pid in _our_vmm_pids():
            os.kill(pid, signal.SIGKILL)
        leftovers = {
            "vmm": _our_vmm_pids(),
            "jails": sorted(os.listdir(base / "j" / "firecracker")) if (base / "j" / "firecracker").is_dir() else [],
            "sockets": [str(p) for p in base.rglob("*.sock")],
            "tmp sockets": [str(p) for p in Path("/tmp").glob(f"fc-{test_prefix}*.sock")],
        }
        shutil.rmtree(base, ignore_errors=True)
        try:
            os.rmdir(CGROUP_ROOT / test_prefix)
        except OSError:
            pass
    assert leftovers == {"vmm": [], "jails": [], "sockets": [], "tmp sockets": []}


def settings_sha(settings: Settings) -> str:
    import hashlib

    return hashlib.sha256(Path(settings.firecracker).read_bytes()).hexdigest()  # type: ignore[arg-type]
