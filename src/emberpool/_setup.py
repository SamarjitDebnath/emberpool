"""Host setup for `emberpool setup`, `check`, `teardown` and `build-rootfs`.

setup puts everything a pool needs into one folder (default /var/lib/emberpool):

    firecracker, jailer   Firecracker FC_VERSION release binaries
    Image                 the verified 6.1 guest kernel (Firecracker CI build)
    rootfs.ext4           the guest image: Alpine minirootfs + python3 + agent
    rootfs.json           what rootfs.ext4 was built from (for idempotence)
    jail/                 the jail base (jails, template snapshot, ledger)
    templates/            saved templates, created by the first pool that
                          saves one (see _tstore.py); `setup
                          --rebuild-templates` and teardown remove it
    config.json           the paths above, read by Settings

Every download is checked against a SHA256 pinned here before it is used; a
mismatch fails closed. Nothing is mounted: the guest image is assembled in a
folder (`apk add` runs in a chroot of it) and written with `mkfs.ext4 -d`.
Only the exact names above are created or removed, nothing by wildcard.

The guest image
---------------
/sbin/init is /sbin/ep-init (emberpool/_assets/ep-init), which runs as PID 1:
  1. mounts the scratch drive /dev/vdb (ext4) at /mnt/scratch;
  2. mounts overlayfs on /mnt/root: lower = the read-only root, upper and
     work = folders on the scratch drive;
  3. pivots into the overlay and execs busybox init.
If any step fails the guest powers off, so it never runs on a writable shared
root and the agent never becomes ready (fail closed). Busybox init then runs
`ep-init --sysinit` (loopback, hostname, and eth0 as 172.16.0.2/30 via
172.16.0.1 if the VM has a network interface, with IPv6 and multicast off on
eth0) and keeps the agent running: `python3 -B /opt/emberpool/agent.py`,
respawned if killed. The agent listens on vsock port 1024 and is ready when a
CONNECT there succeeds.

The engine provides: boot args with `console=ttyS0 reboot=k panic=1 pci=off`;
drive 1 (vda) this image, read-only, shared; drive 2 (vdb) the scratch drive
(clones get a byte copy of the template's); a vsock device.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import glob
import hashlib
import importlib.resources
import json
import os
import platform
import shutil
import stat
import tarfile
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from emberpool import _settings, _wsl
from emberpool._names import CommandError, CommandResult, run_command

__all__ = [
    "FC_VERSION",
    "PINS",
    "ArchPins",
    "Layout",
    "Pin",
    "SetupError",
    "build_rootfs",
    "check",
    "setup",
    "teardown",
]

FC_VERSION = "v1.18.0"
ALPINE_VERSION = "3.20.10"
IMAGE_SIZE = 512 * 1024 * 1024
_MiB = 1024 * 1024

_FC_URL = "https://github.com/firecracker-microvm/firecracker/releases/download/{v}/firecracker-{v}-{a}.tgz"
_CI_URL = "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20261125-454a9e84e707-0/{a}/vmlinux-6.1.188"
_ALPINE_URL = (
    "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/{a}/alpine-minirootfs-{v}-{a}.tar.gz"
)


@dataclass(frozen=True, slots=True)
class Pin:
    url: str
    sha256: str
    max_bytes: int


@dataclass(frozen=True, slots=True)
class ArchPins:
    firecracker_tgz: Pin
    firecracker_sha256: str  # the binary inside the tarball
    jailer_sha256: str
    kernel: Pin
    alpine: Pin
    # The kernel was booted here and its vmgenid driver seen bound.
    kernel_verified: bool


PINS: dict[str, ArchPins] = {
    "aarch64": ArchPins(
        firecracker_tgz=Pin(
            _FC_URL.format(v=FC_VERSION, a="aarch64"),
            "2a6130ff0338901ff9d7fbd73ce046c6b1c6123889dc84a34d678aa53bd0c0c2",
            64 * _MiB,
        ),
        firecracker_sha256="6f9e08df0a0072e3e7086c51ff434c034d705845e349175a01beb3f9cc025ce3",
        jailer_sha256="7ea8f46abdc6f1d1a0b58ce89ce6ca38be8a292a43d7e61cf88275318263c540",
        kernel=Pin(
            _CI_URL.format(a="aarch64"),
            "1e92460f556e7f63fd7ce5c7e5e3b485a1a858af8303c4f8891a0d7ea1dc289f",
            128 * _MiB,
        ),
        alpine=Pin(
            _ALPINE_URL.format(v=ALPINE_VERSION, a="aarch64"),
            "61ac877fdbcee6914731bc22a4ed5668ea3470f201f97a7078931c48b71bbeec",
            64 * _MiB,
        ),
        kernel_verified=True,
    ),
    "x86_64": ArchPins(
        firecracker_tgz=Pin(
            _FC_URL.format(v=FC_VERSION, a="x86_64"),
            "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd",
            64 * _MiB,
        ),
        firecracker_sha256="b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba",
        jailer_sha256="ddadbaa15b5c942271a83b7040ca7259c8ccf92a9e08d44cce0b86fa407ba460",
        kernel=Pin(
            _CI_URL.format(a="x86_64"),
            "c4a387bc61810cc7d3b8fab6136964cbcdb4007a7b6586c08361b83595791648",
            128 * _MiB,
        ),
        alpine=Pin(
            _ALPINE_URL.format(v=ALPINE_VERSION, a="x86_64"),
            "0d44a414245f043ae56872a23762e6c9bee585da2cbe4aa81cbd0331eaf53223",
            64 * _MiB,
        ),
        kernel_verified=True,
    ),
}

# Host tools the pool runs, with the package that usually provides them.
POOL_TOOLS = {
    "ip": "iproute2",
    "nft": "nftables",
    "e2fsck": "e2fsprogs",
    "debugfs": "e2fsprogs",
    "dumpe2fs": "e2fsprogs",
    "mkfs.ext4": "e2fsprogs",
    "setpriv": "util-linux",
    "cp": "coreutils",
}
# Extra tools setup needs to build the guest image.
BUILD_TOOLS = {"tar": "tar", "chroot": "coreutils", "mknod": "coreutils", "mkfs.ext4": "e2fsprogs"}

Fetch = Callable[[str, Path, int], Awaitable[None]]
Runner = Callable[..., Awaitable[CommandResult]]
Say = Callable[[str], None]


class SetupError(Exception):
    """Setup, check or teardown cannot go on. The message says why."""


def machine() -> str:
    """The Firecracker name of this machine's architecture."""
    m = platform.machine().lower()
    return {"arm64": "aarch64", "amd64": "x86_64"}.get(m, m)


def pins_for(arch: str) -> ArchPins:
    try:
        return PINS[arch]
    except KeyError:
        raise SetupError(f"unsupported architecture {arch!r}; supported: {', '.join(PINS)}") from None


@dataclass(frozen=True, slots=True)
class Layout:
    """The exact names setup creates in `dir`."""

    dir: Path

    @property
    def firecracker(self) -> Path:
        return self.dir / "firecracker"

    @property
    def jailer(self) -> Path:
        return self.dir / "jailer"

    @property
    def kernel(self) -> Path:
        return self.dir / "Image"

    @property
    def rootfs(self) -> Path:
        return self.dir / "rootfs.ext4"

    @property
    def rootfs_stamp(self) -> Path:
        return self.dir / "rootfs.json"

    @property
    def config(self) -> Path:
        return self.dir / _settings.CONFIG_NAME

    @property
    def jail(self) -> Path:
        return self.dir / "jail"

    @property
    def templates(self) -> Path:
        return self.dir / _settings.TEMPLATES_NAME

    @property
    def build(self) -> Path:
        return self.dir / "build"  # temporary, removed after each setup

    def files(self) -> list[Path]:
        return [self.config, self.firecracker, self.jailer, self.kernel, self.rootfs, self.rootfs_stamp]

    def config_bytes(self) -> bytes:
        return _settings.render_config(
            {
                "firecracker": self.firecracker,
                "jailer": self.jailer,
                "kernel": self.kernel,
                "rootfs": self.rootfs,
                "jail_base": self.jail,
            }
        )


# -- small helpers ---------------------------------------------------------------


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _sha_ok(path: Path, want: str) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    return stat.S_ISREG(st.st_mode) and sha256_file(path) == want


def _write_atomic(path: Path, data: bytes, mode: int) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def _private_dir(path: Path, what: str) -> None:
    """`path` is a real folder owned by root (or this user) that nobody else
    can write. Raises SetupError otherwise."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise SetupError(f"{what} does not exist: {path}") from None
    if not stat.S_ISDIR(st.st_mode):
        raise SetupError(f"{what} is not a folder (or is a symlink): {path}")
    if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
        raise SetupError(f"{what} must be owned by root and writable only by its owner: {path}")


def _require_root() -> None:
    if os.geteuid() != 0:
        raise SetupError("run as root (for example: sudo emberpool ...)")


def _require_platform() -> None:
    problem = _settings.platform_problem()
    if problem is not None:
        raise SetupError(problem)


def _require_tools(tools: Mapping[str, str]) -> None:
    missing = [f"{t} (package {p})" for t, p in tools.items() if shutil.which(t) is None]
    if missing:
        raise SetupError("missing host tools: " + ", ".join(missing))


def _asset(name: str) -> bytes:
    return importlib.resources.files("emberpool").joinpath("_assets", name).read_bytes()


def _guest_file(name: str) -> bytes:
    return importlib.resources.files("emberpool").joinpath("guest", name).read_bytes()


def guest_files() -> dict[str, bytes]:
    """The files setup puts into the guest image, from package data. Raises
    SetupError if the agent's vendored protocol copy is out of date."""
    agent, proto = _guest_file("agent.py"), _guest_file("_protocol.py")
    host_proto = importlib.resources.files("emberpool").joinpath("_protocol.py").read_bytes()
    if proto != host_proto:
        raise SetupError("emberpool/guest/_protocol.py differs from emberpool/_protocol.py")
    return {
        "opt/emberpool/agent.py": agent,
        "opt/emberpool/_protocol.py": proto,
        "sbin/ep-init": _asset("ep-init"),
        "etc/inittab": _asset("inittab"),
    }


def _rootfs_stamp(pins: ArchPins, debug_console: bool) -> bytes:
    h = hashlib.sha256()
    for name, data in sorted(guest_files().items()):
        h.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
    doc = {
        "alpine": pins.alpine.sha256,
        "guest_files": h.hexdigest(),
        "image_size": IMAGE_SIZE,
        "debug_console": debug_console,
    }
    return (json.dumps(doc, sort_keys=True) + "\n").encode()


# -- downloads -------------------------------------------------------------------


async def http_fetch(url: str, dest: Path, max_bytes: int) -> None:
    """Download `url` to `dest` (at most `max_bytes`), with retries. The
    caller verifies the content; nothing here is trusted."""
    import httpx

    last: Exception | None = None
    for attempt in range(4):
        if attempt:
            await asyncio.sleep(2 * attempt)
        try:
            async with asyncio.timeout(900):
                async with httpx.AsyncClient(
                    follow_redirects=True, timeout=httpx.Timeout(30.0, read=60.0)
                ) as client:
                    async with client.stream("GET", url) as r:
                        r.raise_for_status()
                        size = 0
                        with open(dest, "wb") as f:
                            async for chunk in r.aiter_bytes(1 << 20):
                                size += len(chunk)
                                if size > max_bytes:
                                    raise SetupError(f"download larger than {max_bytes} bytes: {url}")
                                f.write(chunk)
            return
        except SetupError:
            raise
        except (httpx.HTTPError, TimeoutError, OSError) as e:
            last = e
    raise SetupError(f"download failed: {url}: {last}")


async def fetch_verified(fetch: Fetch, pin: Pin, dest: Path) -> None:
    """Download `pin` to `dest` and check its SHA256. On a mismatch the file
    is deleted and SetupError raised: nothing unverified is ever used."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(dest)
    try:
        await fetch(pin.url, dest, pin.max_bytes)
        if os.path.getsize(dest) > pin.max_bytes:
            raise SetupError(f"download larger than {pin.max_bytes} bytes: {pin.url}")
        got = await asyncio.to_thread(sha256_file, dest)
        if got != pin.sha256:
            raise SetupError(f"SHA256 mismatch for {pin.url}: expected {pin.sha256}, got {got}")
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(dest)
        raise


# -- setup -----------------------------------------------------------------------


async def setup(
    layout: Layout,
    *,
    force: bool = False,
    arch: str | None = None,
    fetch: Fetch = http_fetch,
    runner: Runner = run_command,
    say: Say = print,
    pins: Mapping[str, ArchPins] | None = None,
    checks: bool = True,
    kernel_source: str | None = None,
    rebuild_templates: bool = False,
) -> None:
    """Install binaries, kernel and guest image into `layout.dir` and write
    its config. Idempotent: a file whose hash (or build stamp) is right is
    kept; `force` rebuilds everything. `checks=False` skips the platform,
    root and host-tool checks (unit tests only). `kernel_source` takes the
    guest kernel from another https URL (a mirror) or a local file instead of
    the pinned URL; it must still match the pinned SHA256.
    `rebuild_templates` deletes the saved-template store first, so the next
    pool builds fresh templates."""
    if checks:
        _require_platform()
        _require_root()
        _require_tools(BUILD_TOOLS)
    arch = arch or machine()
    p = (pins or PINS).get(arch)
    if p is None:
        raise SetupError(f"unsupported architecture {arch!r}; supported: {', '.join(pins or PINS)}")
    if not layout.dir.is_absolute():
        raise SetupError(f"--dir must be an absolute path: {layout.dir}")
    if not layout.dir.exists():
        layout.dir.mkdir(mode=0o755, parents=True)
        os.chmod(layout.dir, 0o755)
    _private_dir(layout.dir, "setup folder")
    if rebuild_templates:
        _remove_templates(layout, say, raise_busy=True)
    if layout.build.exists() or layout.build.is_symlink():
        await asyncio.to_thread(_remove_build, layout)
    layout.build.mkdir(mode=0o700)
    try:
        await _install_firecracker(layout, p, arch, force=force, fetch=fetch, say=say)
        await _install_kernel(layout, p, force=force, fetch=fetch, say=say, source=kernel_source)
        stamp = _rootfs_stamp(p, False)
        if not force and _stamp_ok(layout, stamp):
            say(f"keep:    {layout.rootfs}")
        else:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(layout.rootfs_stamp)
            await build_rootfs(
                layout.rootfs, work=layout.build, pins=p, fetch=fetch, runner=runner, say=say
            )
            _write_atomic(layout.rootfs_stamp, stamp, 0o644)
        if not layout.jail.exists():
            layout.jail.mkdir(mode=0o755)
        _private_dir(layout.jail, "jail base")
        _write_atomic(layout.config, layout.config_bytes(), 0o644)
        say(f"config:  {layout.config}")
        if not p.kernel_verified:
            say(f"note: the {arch} guest kernel is pinned but not yet verified by the project; "
                "the pool still refuses to start unless VMGenID works")
    finally:
        await asyncio.to_thread(_remove_build, layout)


def _remove_templates(layout: Layout, say: Say, *, raise_busy: bool) -> list[str]:
    """Delete the saved-template store in the setup folder by exact names.
    Returns what was left. A store in use raises SetupError (raise_busy) or
    is reported as left."""
    from emberpool import _tstore

    existed = os.path.lexists(layout.templates)
    try:
        left = _tstore.remove_store(layout.templates)
    except _tstore.StoreBusy as e:
        if raise_busy:
            raise SetupError(f"{e}; stop it first") from None
        return [f"{layout.templates}: in use by a running pool; stop it first"]
    except OSError as e:
        left = [f"{layout.templates}: {e.strerror}"]
    if left and raise_busy:
        raise SetupError("could not delete the saved templates: " + "; ".join(left))
    if existed and not left:
        say(f"removed: {layout.templates}")
    return left


def _remove_build(layout: Layout) -> None:
    # Our own temporary folder, by its exact name. Nothing in it is mounted;
    # rmtree does not follow symlinks.
    if layout.build.is_symlink():
        os.unlink(layout.build)
    else:
        shutil.rmtree(layout.build, ignore_errors=True)


def _stamp_ok(layout: Layout, stamp: bytes) -> bool:
    try:
        return layout.rootfs.is_file() and layout.rootfs_stamp.read_bytes() == stamp
    except OSError:
        return False


async def _install_firecracker(
    layout: Layout, p: ArchPins, arch: str, *, force: bool, fetch: Fetch, say: Say
) -> None:
    wanted = {layout.firecracker: p.firecracker_sha256, layout.jailer: p.jailer_sha256}
    if not force and all([await asyncio.to_thread(_sha_ok, path, sha) for path, sha in wanted.items()]):
        for path in wanted:
            say(f"keep:    {path}")
        return
    tgz = layout.build / "firecracker.tgz"
    await fetch_verified(fetch, p.firecracker_tgz, tgz)
    members = {
        layout.firecracker: (f"release-{FC_VERSION}-{arch}/firecracker-{FC_VERSION}-{arch}", p.firecracker_sha256),
        layout.jailer: (f"release-{FC_VERSION}-{arch}/jailer-{FC_VERSION}-{arch}", p.jailer_sha256),
    }
    data = await asyncio.to_thread(_tar_members, tgz, [m for m, _ in members.values()])
    for path, (member, sha) in members.items():
        got = hashlib.sha256(data[member]).hexdigest()
        if got != sha:
            raise SetupError(f"SHA256 mismatch for {member}: expected {sha}, got {got}")
        _write_atomic(path, data[member], 0o755)
        say(f"install: {path}")


def _tar_members(tgz: Path, names: list[str]) -> dict[str, bytes]:
    """Read the named regular files from a verified tarball, without
    extracting anything else."""
    out: dict[str, bytes] = {}
    with tarfile.open(tgz, "r:gz") as tar:
        for name in names:
            try:
                info = tar.getmember(name)
            except KeyError:
                raise SetupError(f"{name} not in {tgz.name}") from None
            if not info.isreg() or info.size > 256 * _MiB:
                raise SetupError(f"{name} in {tgz.name} is not a plain file")
            f = tar.extractfile(info)
            assert f is not None
            out[name] = f.read()
    return out


async def _install_kernel(
    layout: Layout, p: ArchPins, *, force: bool, fetch: Fetch, say: Say, source: str | None = None
) -> None:
    if not force and await asyncio.to_thread(_sha_ok, layout.kernel, p.kernel.sha256):
        say(f"keep:    {layout.kernel}")
        return
    tmp = layout.build / "Image"
    if source is None:
        await fetch_verified(fetch, p.kernel, tmp)
    elif source.startswith("https://"):
        # A mirror of the same kernel: same hash and size limit, other URL.
        await fetch_verified(fetch, Pin(source, p.kernel.sha256, p.kernel.max_bytes), tmp)
    else:
        await asyncio.to_thread(_copy_verified, Path(source), p.kernel, tmp)
    os.chmod(tmp, 0o644)
    os.replace(tmp, layout.kernel)
    say(f"install: {layout.kernel}")


def _copy_verified(src: Path, pin: Pin, dest: Path) -> None:
    """Copy a local kernel file and check it against the pinned SHA256; on a
    mismatch nothing is kept and SetupError is raised."""
    if not src.is_absolute():
        raise SetupError(f"--kernel must be an https URL or an absolute path: {src}")
    st = src.stat()
    if not stat.S_ISREG(st.st_mode):
        raise SetupError(f"--kernel is not a regular file: {src}")
    if st.st_size > pin.max_bytes:
        raise SetupError(f"--kernel is larger than {pin.max_bytes} bytes: {src}")
    try:
        shutil.copyfile(src, dest)
        got = sha256_file(dest)
        if got != pin.sha256:
            raise SetupError(
                f"SHA256 mismatch for {src}: expected the pinned {pin.sha256}, got {got}"
            )
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(dest)
        raise


# -- guest image -----------------------------------------------------------------

_DEV_NODES = {"null": (1, 3), "zero": (1, 5), "random": (1, 8), "urandom": (1, 9)}
_CHROOT_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LC_ALL": "C"}
_PROXY_VARS = ("http_proxy", "https_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")


async def build_rootfs(
    out: Path,
    *,
    work: Path,
    pins: ArchPins | None = None,
    fetch: Fetch = http_fetch,
    runner: Runner = run_command,
    say: Say = print,
    debug_console: bool = False,
) -> None:
    """Build the guest image at `out` (replaced atomically), using the empty
    folder `work`. Needs root. Nothing is mounted."""
    p = pins or pins_for(machine())
    files = guest_files()
    alpine = work / "alpine.tar.gz"
    root = work / "root"
    root.mkdir(mode=0o755)
    say(f"fetch:   {p.alpine.url}")
    await fetch_verified(fetch, p.alpine, alpine)

    async def run(*argv: str, timeout: float = 300.0, check: bool = True, env: Mapping[str, str] | None = None) -> None:
        try:
            await runner(list(argv), timeout=timeout, check=check, max_output=1 << 16, env=env)
        except CommandError as e:
            raise SetupError(f"guest image build failed: {e}") from None

    await run("tar", "-xzf", str(alpine), "-C", str(root), "--numeric-owner")
    os.unlink(alpine)
    # Device nodes for the build only (the guest mounts devtmpfs at boot).
    (root / "dev").mkdir(mode=0o755, exist_ok=True)
    for name, (major, minor) in _DEV_NODES.items():
        await run("mknod", "-m", "0666", str(root / "dev" / name), "c", str(major), str(minor))
    resolv = root / "etc" / "resolv.conf"
    with contextlib.suppress(FileNotFoundError):
        os.unlink(resolv)
    # The build's own DNS; replaced below before the image is written.
    resolv.write_bytes(_host_resolv())

    for rel, data in files.items():
        dest = root / rel
        dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(dest)
        dest.write_bytes(data)
        os.chmod(dest, 0o755 if rel == "sbin/ep-init" else 0o644)
    if debug_console:
        with open(root / "etc" / "inittab", "ab") as f:
            f.write(b"ttyS0::respawn:/sbin/getty -L 115200 ttyS0 vt100\n")
    os.chmod(root / "opt" / "emberpool", 0o755)
    init = root / "sbin" / "init"
    with contextlib.suppress(FileNotFoundError):
        os.unlink(init)
    os.symlink("/sbin/ep-init", init)

    env = dict(_CHROOT_ENV)
    env.update({k: v for k in _PROXY_VARS if (v := os.environ.get(k))})
    say("build:   apk add python3 (in a chroot of the image folder)")
    await run("chroot", str(root), "/sbin/apk", "add", "--no-cache", "python3", timeout=900, env=env)
    await run("chroot", str(root), "/bin/busybox", "passwd", "-d", "root", env=_CHROOT_ENV)
    await run("chroot", str(root), "/usr/bin/python3", "-m", "compileall", "-q", "/opt/emberpool", env=_CHROOT_ENV)
    for lib in sorted(glob.glob(str(root / "usr" / "lib" / "python3.*"))):
        inside = "/" + str(Path(lib).relative_to(root))
        await run("chroot", str(root), "/usr/bin/python3", "-m", "compileall", "-q", "-j", "0", inside,
                  timeout=900, check=False, env=_CHROOT_ENV)

    for name in _DEV_NODES:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(root / "dev" / name)
    os.unlink(resolv)
    resolv.write_bytes(b"nameserver 172.16.0.1\n")
    (root / "etc" / "hostname").write_bytes(b"sandbox\n")
    (root / "etc" / "hosts").write_bytes(b"127.0.0.1\tlocalhost\n::1\tlocalhost\n")
    for d in ("mnt/lower", "mnt/scratch", "mnt/root", "oldroot"):
        (root / d).mkdir(mode=0o755, parents=True, exist_ok=True)

    tmp = out.with_name(out.name + ".tmp")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    try:
        os.ftruncate(fd, IMAGE_SIZE)
    finally:
        os.close(fd)
    try:
        await run("mkfs.ext4", "-q", "-F", "-L", "emberpool-root", "-d", str(root), str(tmp))
        os.replace(tmp, out)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    say(f"build:   {out}")


def _host_resolv() -> bytes:
    try:
        with open("/etc/resolv.conf", "rb") as f:
            data = f.read(65536)
    except OSError:
        data = b""
    return data if b"nameserver" in data else b"nameserver 1.1.1.1\n"


# -- check -----------------------------------------------------------------------


@dataclass
class CheckReport:
    failures: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failures


_ARM64_MAGIC = b"ARM\x64"  # at offset 56 of an arm64 Image
_EXT4_MAGIC = b"\x53\xef"  # at offset 1080


def _read_at(path: Path, offset: int, size: int) -> bytes:
    with open(path, "rb") as f:
        f.seek(offset)
        return f.read(size)


async def check(
    environ: Mapping[str, str] | None = None,
    *,
    runner: Runner = run_command,
    arch: str | None = None,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    root: bool | None = None,
    wsl_root: Path | None = None,
) -> CheckReport:
    """Whether this host can run a pool with the settings it would get.
    Read-only. One line per problem. Under WSL, WSL-specific causes and their
    fixes are added (`wsl_root` is where /proc, /dev and /sys are read; tests)."""
    env = os.environ if environ is None else environ
    rep = await _check_host(env, runner=runner, arch=arch, cgroup_root=cgroup_root, root=root)
    if _wsl.is_wsl(wsl_root):
        _add_wsl(rep, env, cgroup_root, wsl_root)
    return rep


def _add_wsl(rep: CheckReport, env: Mapping[str, str], cgroup_root: Path, wsl_root: Path | None) -> None:
    from emberpool import Settings

    paths: dict[str, Path] = {}
    with contextlib.suppress(ValueError):
        values, _, cfg = Settings()._merged(env)
        if cfg is not None:
            paths["setup folder"] = cfg.parent
        for name in (*_settings._FILES, "jail_base"):
            if isinstance(values.get(name), (str, Path)):
                paths[name] = Path(str(values[name]))
    diag = _wsl.diagnose(root=wsl_root, cgroup_root=cgroup_root, paths=paths)
    rep.failures.extend(f for f in diag.failures if f not in rep.failures)
    rep.warnings.extend(diag.warnings)


async def _check_host(
    env: Mapping[str, str],
    *,
    runner: Runner,
    arch: str | None,
    cgroup_root: Path,
    root: bool | None,
) -> CheckReport:
    from emberpool import Settings

    rep = CheckReport()
    fail = rep.failures.append
    problem = _settings.platform_problem()
    if problem is not None:
        fail(problem)
        return rep
    if root is None:
        root = os.geteuid() == 0
    if not root:
        fail("not root: the pool runs as root; run `sudo emberpool check` for the full check")
    for tool, pkg in POOL_TOOLS.items():
        if shutil.which(tool) is None:
            fail(f"missing tool: {tool} (package {pkg})")
    controllers = cgroup_root / "cgroup.controllers"
    try:
        have = set(controllers.read_text().split())
        lacking = {"cpu", "memory", "pids"} - have
        if lacking:
            fail(f"cgroup v2 at {cgroup_root} lacks controllers: {', '.join(sorted(lacking))}")
    except OSError:
        fail(f"missing: cgroup v2 at {cgroup_root}")

    try:
        values, missing, cfg = Settings()._merged(env)
    except ValueError as e:
        fail(str(e))
        return rep
    prefix = values.get("prefix")
    if not isinstance(prefix, str) or _settings._PREFIX_RE.fullmatch(prefix) is None:
        fail(f"settings: invalid prefix {prefix!r}")
        prefix = None
    if root and prefix is not None:
        await _check_firewall(runner, prefix, fail)
    before = len(rep.failures)
    for name in missing:
        hint = _settings.SETUP_HINT if cfg is None else "check the config file"
        fail(f"missing setting: {name} ({hint}, or set {_settings._ENV[name]})")
    for name in _settings._FILES:
        if name not in values:
            continue
        path = Path(str(values[name]))
        if not path.is_file():
            fail(f"missing: {name} {path} ({_settings.SETUP_HINT})")
        elif name in _settings._EXECUTABLES and not os.access(path, os.X_OK):
            fail(f"not executable: {name} {path}")
    if len(rep.failures) > before:
        return rep
    try:
        settings = Settings().resolve(env)
    except Exception as e:
        fail(f"settings: {e}")
        return rep

    for name, path in (("firecracker", settings.firecracker), ("jailer", settings.jailer)):
        assert path is not None
        try:
            r = await runner([str(path), "--version"], timeout=10.0, check=False, max_output=4096)
            first = r.stdout.decode("utf-8", "replace").strip().splitlines()[:1]
            if r.returncode != 0 or not first or FC_VERSION not in first[0]:
                got = first[0] if first else f"exit {r.returncode}"
                fail(f"{name} {path} is {got!r}, expected {FC_VERSION}")
        except Exception as e:
            fail(f"{name} {path} does not run: {e}")

    arch = arch or machine()
    assert settings.kernel is not None and settings.rootfs is not None
    kernel_sha = await asyncio.to_thread(sha256_file, settings.kernel)
    verified = {p.kernel.sha256 for p in PINS.values() if p.kernel_verified}
    if kernel_sha not in verified:
        if arch == "aarch64" and _read_at(settings.kernel, 56, 4) != _ARM64_MAGIC:
            fail(f"kernel {settings.kernel} is not an arm64 Image (on aarch64 use the PE Image, not vmlinux)")
        else:
            rep.warnings.append(
                f"kernel {settings.kernel} is not the verified build; VMGenID support cannot be "
                "checked without booting (the pool checks it at start)"
            )

    if _read_at(settings.rootfs, 1080, 2) != _EXT4_MAGIC:
        fail(f"rootfs {settings.rootfs} is not an ext4 image")
    else:
        try:
            r = await runner(
                ["debugfs", "-R", "cat /opt/emberpool/agent.py", str(settings.rootfs)],
                timeout=30.0, check=False, max_output=1 << 20,
            )
            if r.stdout != _guest_file("agent.py"):
                fail(f"rootfs {settings.rootfs} has a different guest agent from this emberpool "
                     "version: run `sudo emberpool setup --force`")
        except Exception as e:
            fail(f"cannot read rootfs {settings.rootfs}: {e}")

    return rep


async def _check_firewall(runner: Runner, prefix: str, fail: Callable[[str], None]) -> None:
    from emberpool._wiring import table_name
    from emberpool.netpolicy import forward_block_message, forward_blockers

    try:
        r = await runner(["nft", "-j", "list", "ruleset"], timeout=10.0, max_output=16 << 20)
        if r.stdout_truncated:
            raise ValueError("ruleset too large to inspect")
        blockers = forward_blockers(json.loads(r.stdout), prefix, table_name(prefix))
    except Exception as e:
        fail(f"firewall: could not inspect the host ruleset: {e}")
        return
    if blockers:
        fail("firewall: " + " ".join(forward_block_message(blockers, prefix).split()))


# -- teardown --------------------------------------------------------------------


async def teardown(
    layout: Layout,
    prefix: str,
    *,
    say: Say = print,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    checks: bool = True,
    recover: Callable[..., Awaitable[Any]] | None = None,
) -> list[str]:
    """Recover what a crashed pool with `prefix` left (from its ledger), then
    remove the setup folder by exact names. Returns what could not be removed
    (empty when everything went). Raises SetupError (touching nothing) if a
    pool with this prefix is running."""
    from emberpool._ledger import Ledger, LedgerBusy
    from emberpool._ledger import recover as _recover
    from emberpool._types import IsolationError

    if checks:
        _require_platform()
        _require_root()
    if _settings._PREFIX_RE.fullmatch(prefix) is None:
        raise SetupError(f'prefix must be "ep" or "ep-" plus 1-5 of a-z0-9: {prefix!r}')
    if not layout.dir.is_absolute():
        raise SetupError(f"--dir must be an absolute path: {layout.dir}")
    left: list[str] = []
    if not os.path.lexists(layout.dir):
        say(f"nothing to remove: {layout.dir} does not exist")
        return left
    _private_dir(layout.dir, "setup folder")
    recover = recover or _recover

    if os.path.lexists(layout.jail):
        _private_dir(layout.jail, "jail base")
        try:
            ledger = await asyncio.to_thread(Ledger.acquire, layout.jail, prefix)
        except LedgerBusy as e:
            raise SetupError(f"{e}; stop it first") from None
        except IsolationError as e:
            raise SetupError(f"cannot read the ledger: {e}") from None
        try:
            if ledger.stale or ledger.rejected:
                report = await recover(ledger.live, base=layout.jail)
                ledger.reset(report.failed_entries)
                say(f"recovery for prefix {prefix!r}: {report.summary()}")
                for line in ledger.rejected:
                    left.append(f"ledger line rejected, not acted on: {line}")
                for entry, why in report.failed:
                    left.append(f"{entry.describe()}: {why}")
        finally:
            ledger.close()

    def remove(path: Path, *, folder: bool = False) -> None:
        try:
            if folder:
                os.rmdir(path)
            else:
                os.unlink(path)
            say(f"removed: {path}")
        except FileNotFoundError:
            pass
        except OSError as e:
            reason = "not empty" if e.errno in (errno.ENOTEMPTY, errno.EEXIST) else e.strerror
            left.append(f"{path}: {reason}")

    left.extend(await asyncio.to_thread(_remove_templates, layout, say, raise_busy=False))
    cgroup = cgroup_root / prefix
    if cgroup.is_dir() and not cgroup.is_symlink():
        remove(cgroup, folder=True)
    if layout.build.is_symlink():
        remove(layout.build)
    elif layout.build.is_dir():
        await asyncio.to_thread(shutil.rmtree, layout.build, True)
    for path in layout.files():
        remove(path)
        remove(path.with_name(path.name + ".tmp"))
    if layout.jail.is_dir() and not layout.jail.is_symlink():
        exec_dir = layout.jail / "firecracker"  # the jailer's per-binary folder
        if exec_dir.is_dir() and not exec_dir.is_symlink():
            remove(exec_dir, folder=True)
        remove(layout.jail, folder=True)
    remove(layout.dir, folder=True)
    if os.path.lexists(layout.dir):
        for name in sorted(os.listdir(layout.dir)):
            if name == "jail" and os.path.lexists(layout.jail):
                left.extend(f"{layout.jail / n}: not created by setup or still in use"
                            for n in sorted(os.listdir(layout.jail)))
            else:
                left.append(f"{layout.dir / name}: not created by setup")
    return list(dict.fromkeys(left))

