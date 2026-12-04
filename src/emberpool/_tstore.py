"""Saved templates: the store contract.

A pool restores its VMs from templates (snapshots). Without a store, every
template is built fresh on every pool start and never outlives the pool. A
TemplateStore keeps templates on disk between pool starts, one per slot
(0 .. templates-1), so a pool can start from a saved snapshot.

A saved snapshot can go stale (Firecracker, jailer, guest kernel, rootfs, host
CPU or guest shape changed) or be tampered with. The store owns that problem:
load() returns a template only when every recorded fact matches this host and
these settings and every file's hash matches; otherwise it discards the slot
and returns None, and the caller builds a fresh template. A template that
failed a check is never returned (docs/40-rules.md rule 3).

This module is the contract between the pool (which calls it) and the store
implementation. Its names and signatures are frozen for the wave that builds
them; NullStore is the default when no store is configured.

FileTemplateStore is the real store. Its layout under template_dir:

    store.lock          flock held from the first call until close(): one
                        pool at a time per store
    slot-<n>/           one saved template, mode 0700
      manifest.json     mode 0400, strict JSON (TemplateManifest)
      snapshot.state, snapshot.mem, rootfs.ext4, scratch.ext4
                        hard links of the sealed files the engine built:
                        owned by root, group jail_gid, mode 0440 (the jailed
                        VMM reads them through its own hard link; nobody but
                        root can write or chmod them)
    slot-<n>.new/       only while save() runs (or after a crash during it)
    slot-<n>.old/       only while save() swaps slots (or after a crash)

template_dir is a folder owned by root, mode 0700, on a trusted local
filesystem, and on the same filesystem as the jail base (restores hard-link
snapshot files into each VM's jail). Every name is generated here and checked
against a fixed pattern where it is used. Nothing is followed through a
symlink: entries are opened relative to a folder fd with O_NOFOLLOW and their
type, owner and mode are checked on the open fd. Removal is by exact name
only, never by wildcard (docs/40-rules.md rules 8 and 10).
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import hashlib
import importlib.metadata
import json
import logging
import math
import os
import re
import stat
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Protocol

from emberpool import _wsl
from emberpool._protocol import PROTOCOL_VERSION
from emberpool._settings import Settings
from emberpool._types import EmberpoolError, Template

__all__ = [
    "MANIFEST_SCHEMA",
    "TemplateManifest",
    "TemplateStore",
    "NullStore",
    "FileTemplateStore",
    "StoreError",
    "StoreBusy",
    "MAX_SLOTS",
    "SNAPSHOT_FILES",
    "manifest_bytes",
    "parse_manifest",
    "remove_store",
]

log = logging.getLogger("emberpool.tstore")

MANIFEST_SCHEMA = 1


@dataclass(frozen=True)
class TemplateManifest:
    """What a saved template was built from. Recorded at save, compared at load.

    files maps each snapshot file's name (as the store names it) to its
    sha256 hex digest."""

    schema: int
    emberpool_version: str
    protocol_version: int
    firecracker_sha256: str
    jailer_sha256: str
    kernel_sha256: str
    rootfs_sha256: str
    cpu_model: str
    cpu_flags_sha256: str
    host_kernel: str
    vcpus: int
    memory_mib: int
    created: float
    files: dict[str, str] = field(default_factory=dict)


class TemplateStore(Protocol):
    """Templates kept on disk between pool starts, one per slot."""

    async def load(self, slot: int) -> Template | None:
        """The saved template for `slot` if it exists and passes every check
        against this host and these settings, else None. A slot that exists
        but fails a check is discarded (and the reason logged) before None is
        returned. Never raises for a missing, stale or damaged slot."""
        ...

    async def save(self, slot: int, template: Template) -> Template:
        """Store `template` (a freshly built, probed template) in `slot`,
        replacing what was there, and return the stored template: its paths
        point into the store. Atomic: a slot is either the old template or the
        new one, never a mix. Raises on failure; the caller keeps using the
        unsaved `template`."""
        ...

    async def discard(self, slot: int) -> None:
        """Remove `slot` if it exists. Idempotent."""
        ...


class NullStore:
    """The store used when none is configured: nothing is saved or loaded."""

    async def load(self, slot: int) -> Template | None:
        return None

    async def save(self, slot: int, template: Template) -> Template:
        return template

    async def discard(self, slot: int) -> None:
        return None


# --------------------------------------------------------------------------
# Names and limits
# --------------------------------------------------------------------------

MAX_SLOTS = 64
LOCK_NAME = "store.lock"
MANIFEST_NAME = "manifest.json"
_STATE = "snapshot.state"
_MEM = "snapshot.mem"
_ROOTFS = "rootfs.ext4"
_SCRATCH = "scratch.ext4"
SNAPSHOT_FILES = (_STATE, _MEM, _ROOTFS, _SCRATCH)
_SLOT_ENTRIES = frozenset((MANIFEST_NAME, *SNAPSHOT_FILES))
_SUFFIXES = ("", ".new", ".old")
_SLOT_RE = re.compile(r"slot-(0|[1-9][0-9]?)(\.new|\.old)?")

_MiB = 1 << 20
_GiB = 1 << 30
MANIFEST_MAX = 64 * 1024
_STATE_MAX = 64 * _MiB
_CPUINFO_MAX = 4 * _MiB
_DIR_MODE = 0o700
_FILE_MODE = 0o440
_MANIFEST_MODE = 0o400
_CHUNK = _MiB
_HOST_FILE_MAX = 16 * _GiB  # Firecracker, jailer, kernel and rootfs named in the settings

# Local filesystems whose contents only this kernel writes. Network, FUSE and
# host-shared mounts (9p, virtiofs, nfs, cifs, fuse.*) are refused.
TRUSTED_FSTYPES = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs", "bcachefs", "tmpfs"})

_HEX64 = re.compile(r"[0-9a-f]{64}")
_TEXT = re.compile(r"[\x20-\x7e]{1,1024}")
_INT_MAX = 2**31 - 1

# The manifest's fields in the order load() compares them, with the name the
# log line uses. `created` and `files` are not host facts.
_COMPARED: tuple[tuple[str, str], ...] = (
    ("schema", "manifest schema"),
    ("emberpool_version", "emberpool"),
    ("protocol_version", "guest protocol version"),
    ("firecracker_sha256", "Firecracker"),
    ("jailer_sha256", "jailer"),
    ("kernel_sha256", "guest kernel"),
    ("rootfs_sha256", "rootfs"),
    ("cpu_model", "host CPU model"),
    ("cpu_flags_sha256", "host CPU flags"),
    ("host_kernel", "host kernel"),
    ("vcpus", "vcpus"),
    ("memory_mib", "memory_mib"),
)
_KEYS = frozenset(f.name for f in fields(TemplateManifest))
_SHA_KEYS = frozenset(k for k in _KEYS if k.endswith("_sha256"))
_TEXT_KEYS = frozenset({"emberpool_version", "cpu_model", "host_kernel"})
_INT_KEYS = frozenset({"schema", "protocol_version", "vcpus", "memory_mib"})


class StoreError(EmberpoolError):
    """The template store cannot be used or written. The message says why."""


class StoreBusy(StoreError):
    """Another pool holds this template store."""


class _Reject(Exception):
    """A saved slot failed a check; the message is the one log line."""


def _slot_name(slot: object, suffix: str = "") -> str:
    if isinstance(slot, bool) or not isinstance(slot, int) or not 0 <= slot < MAX_SLOTS:
        raise ValueError(f"slot must be an int in 0..{MAX_SLOTS - 1}: {slot!r}")
    name = f"slot-{slot}{suffix}"
    if _SLOT_RE.fullmatch(name) is None:  # pragma: no cover - suffix is ours
        raise ValueError(f"invalid slot name: {name!r}")
    return name


# --------------------------------------------------------------------------
# Manifest
# --------------------------------------------------------------------------


def manifest_bytes(m: TemplateManifest) -> bytes:
    """The manifest file's bytes. Validated by parse_manifest first, so a
    manifest that would not load is never written."""
    data = json.dumps(asdict(m), sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    parse_manifest(data)
    return data


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError(f"invalid number {name}")


def parse_manifest(data: bytes) -> TemplateManifest:
    """Strict parse of a manifest file. Raises ValueError naming the problem:
    too large, not JSON, an unknown or missing key, or a value of the wrong
    type or shape."""
    if len(data) > MANIFEST_MAX:
        raise ValueError("manifest is too large")
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise ValueError(f"manifest is not valid JSON: {e}") from None
    if not isinstance(doc, dict):
        raise ValueError("manifest is not a JSON object")
    unknown = sorted(set(doc) - _KEYS)
    if unknown:
        raise ValueError(f"manifest has unknown key {unknown[0]!r}")
    missing = sorted(_KEYS - set(doc))
    if missing:
        raise ValueError(f"manifest is missing key {missing[0]!r}")
    for key in _INT_KEYS:
        value = doc[key]
        if type(value) is not int or not 0 <= value <= _INT_MAX:
            raise ValueError(f"manifest {key} must be a non-negative int")
    for key in _SHA_KEYS:
        if not isinstance(doc[key], str) or _HEX64.fullmatch(doc[key]) is None:
            raise ValueError(f"manifest {key} must be a sha256 hex digest")
    for key in _TEXT_KEYS:
        if not isinstance(doc[key], str) or _TEXT.fullmatch(doc[key]) is None:
            raise ValueError(f"manifest {key} must be printable text")
    created = doc["created"]
    if type(created) not in (int, float) or not math.isfinite(created) or created < 0:
        raise ValueError("manifest created must be a non-negative number")
    files = doc["files"]
    if not isinstance(files, dict) or set(files) != set(SNAPSHOT_FILES):
        raise ValueError(f"manifest files must name exactly {', '.join(SNAPSHOT_FILES)}")
    for name, digest in files.items():
        if not isinstance(digest, str) or _HEX64.fullmatch(digest) is None:
            raise ValueError(f"manifest files[{name!r}] must be a sha256 hex digest")
    doc["created"] = float(created)
    doc["files"] = dict(files)
    return TemplateManifest(**doc)


# --------------------------------------------------------------------------
# Host facts
# --------------------------------------------------------------------------


def _sha256_fd(fd: int, limit: int, deadline: float) -> str:
    """sha256 of an open file, reading at most `limit` bytes before giving up
    and stopping at `deadline` (time.monotonic())."""
    h = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, _CHUNK)
        if not chunk:
            return h.hexdigest()
        total += len(chunk)
        if total > limit:
            raise StoreError(f"file is larger than {limit} bytes")
        if time.monotonic() > deadline:
            raise TimeoutError("hashing template files took too long")
        h.update(chunk)


def _hash_host_file(path: Path, limit: int, deadline: float) -> str:
    """sha256 of a host file named in the settings. The settings may name a
    symlink (validated by Settings); what is hashed must be a regular file."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise StoreError(f"not a regular file: {path}")
        return _sha256_fd(fd, limit, deadline)
    finally:
        os.close(fd)


def _read_capped(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise StoreError(f"not a regular file: {path}")
        chunks: list[bytes] = []
        size = 0
        while size <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > limit:
            raise StoreError(f"{path} is larger than {limit} bytes")
        return b"".join(chunks)
    finally:
        os.close(fd)


_ARM_ID = ("CPU implementer", "CPU architecture", "CPU variant", "CPU part", "CPU revision")


def cpu_facts(cpuinfo: Path = Path("/proc/cpuinfo")) -> tuple[str, str]:
    """(model, sha256 of the sorted flag set) of this host's CPUs, from
    /proc/cpuinfo: "model name" and "flags" on x86, the CPU id fields and
    "Features" on arm64. Raises StoreError when neither can be read."""
    try:
        text = _read_capped(cpuinfo, _CPUINFO_MAX).decode("ascii", "replace")
    except OSError as e:
        raise StoreError(f"cannot read {cpuinfo}: {e.strerror}") from None
    models: set[str] = set()
    flags: set[str] = set()
    for block in text.split("\n\n"):
        kv: dict[str, str] = {}
        for line in block.splitlines():
            key, sep, value = line.partition(":")
            if sep:
                kv.setdefault(key.strip(), value.strip())
        if "model name" in kv:
            models.add(kv["model name"])
        elif any(k in kv for k in _ARM_ID):
            models.add(" ".join(f"{k.split()[1]}={kv.get(k, '?')}" for k in _ARM_ID))
        for key in ("flags", "Features"):
            if key in kv:
                flags.update(kv[key].split())
    if not models or not flags:
        raise StoreError(f"cannot find the CPU model and flags in {cpuinfo}")
    model = "; ".join(sorted(models))
    model = "".join(c if " " <= c <= "~" else "?" for c in model)[:1024]
    return model, hashlib.sha256(" ".join(sorted(flags)).encode()).hexdigest()


def _emberpool_version() -> str:
    try:
        version = importlib.metadata.version("emberpool")
    except importlib.metadata.PackageNotFoundError:
        raise StoreError("cannot find the installed emberpool version") from None
    if _TEXT.fullmatch(version) is None:
        raise StoreError("the installed emberpool version is not printable text")
    return version


# --------------------------------------------------------------------------
# Folder helpers (all relative to an open folder fd)
# --------------------------------------------------------------------------

# POSIX-only names are looked up at first use, not at import, so that
# `import emberpool` works on any OS and SandboxPool reaches the platform guard.
def _dir_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _file_flags() -> int:
    return os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def _lexists(name: str, dfd: int) -> bool:
    try:
        os.lstat(name, dir_fd=dfd)
    except FileNotFoundError:
        return False
    return True


def _rename(dfd: int, src: str, dst: str) -> None:
    """One rename inside the store folder (a seam for interruption tests)."""
    os.rename(src, dst, src_dir_fd=dfd, dst_dir_fd=dfd)


def _remove_slot(dfd: int, name: str, where: Path) -> None:
    """Remove the slot folder `name` (a slot name, checked here) and the
    entries the store creates in it, by exact name. A symlink or file at that
    name is unlinked itself, never followed. Raises StoreError if anything
    else is in the way."""
    if _SLOT_RE.fullmatch(name) is None:
        raise ValueError(f"not a slot name: {name!r}")
    try:
        st = os.lstat(name, dir_fd=dfd)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(st.st_mode):
        os.unlink(name, dir_fd=dfd)
        return
    sfd = os.open(name, _dir_flags(), dir_fd=dfd)
    try:
        for entry in sorted(_SLOT_ENTRIES):
            try:
                os.unlink(entry, dir_fd=sfd)
            except FileNotFoundError:
                pass
            except IsADirectoryError:
                with contextlib.suppress(OSError):
                    os.rmdir(entry, dir_fd=sfd)
    finally:
        os.close(sfd)
    try:
        os.rmdir(name, dir_fd=dfd)
    except OSError as e:
        if e.errno in (errno.ENOTEMPTY, errno.EEXIST):
            raise StoreError(
                f"{where / name} holds entries emberpool did not create; remove them by hand"
            ) from None
        raise


def _open_lock(dfd: int, where: Path) -> int:
    """The store's lock file, locked exclusively. Raises StoreBusy if another
    process holds it, StoreError if it is not a private regular file."""
    try:
        fd = os.open(LOCK_NAME, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    except OSError as e:
        raise StoreError(f"cannot open {where / LOCK_NAME}: {e.strerror}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise StoreError(f"{where / LOCK_NAME} must be a private regular file owned by root")
        import fcntl  # POSIX only; see _dir_flags()

        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise StoreBusy(f"template store {where} is in use by another pool") from None
    except BaseException:
        os.close(fd)
        raise
    return fd


def _store_fs_problem(path: Path, mounts: Callable[[], list[_wsl.Mount] | None]) -> str | None:
    table = mounts()
    if table is None:
        return "cannot read the mount table to check its filesystem"
    m = _wsl._covering(os.path.realpath(path), table)
    if m is None:
        return "cannot find the filesystem it is on"
    if m.fstype not in TRUSTED_FSTYPES:
        return f"it is on a {m.fstype} filesystem at {m.point}, which emberpool does not trust; use a local filesystem"
    return None


def _existing_ancestor(path: Path) -> Path:
    while not os.path.lexists(path) and path != path.parent:
        path = path.parent
    return path


# --------------------------------------------------------------------------
# The store
# --------------------------------------------------------------------------


class FileTemplateStore:
    """Templates saved on disk under `template_dir` (see the module notes).

    settings must be resolved (Settings.resolve()). max_bytes bounds the
    total size of one slot's snapshot files (default: guest memory plus
    16 GiB). hash_timeout bounds the hashing in one load or save. cpuinfo and
    mounts exist for tests.

    The store lock is taken on the first call and held until close(), so a
    second pool using the same store gets None from load() and StoreBusy
    from save(). Use `async with` or call close() when the pool exits.
    """

    def __init__(
        self,
        template_dir: Path,
        settings: Settings,
        *,
        max_bytes: int | None = None,
        hash_timeout: float = 600.0,
        cpuinfo: Path = Path("/proc/cpuinfo"),
        mounts: Callable[[], list[_wsl.Mount] | None] = _wsl.mounts,
    ) -> None:
        self.dir = Path(template_dir)
        if not self.dir.is_absolute():
            raise ValueError(f"template_dir must be an absolute path: {str(self.dir)!r}")
        needed = ("firecracker", "jailer", "kernel", "rootfs", "jail_base", "jail_gid", "vcpus", "memory_mib")
        unset = [n for n in needed if getattr(settings, n) is None]
        if unset:
            raise ValueError(f"settings must be resolved; unset: {', '.join(unset)}")
        self.settings = settings
        mem = int(settings.memory_mib) * _MiB  # type: ignore[arg-type]
        self.max_bytes = mem + 16 * _GiB if max_bytes is None else max_bytes
        if isinstance(self.max_bytes, bool) or not isinstance(self.max_bytes, int) or self.max_bytes <= 0:
            raise ValueError(f"max_bytes must be a positive int: {max_bytes!r}")
        if isinstance(hash_timeout, bool) or not 0 < hash_timeout < 1e6:
            raise ValueError(f"hash_timeout must be a positive number: {hash_timeout!r}")
        self.hash_timeout = float(hash_timeout)
        self._cpuinfo = cpuinfo
        self._mounts = mounts
        self._lock_fd: int | None = None
        self._host: dict[str, Any] | None = None
        self._mutex = threading.Lock()  # held by the worker thread, survives cancellation
        self._closed = False

    # -- lifetime ---------------------------------------------------------------

    async def __aenter__(self) -> FileTemplateStore:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def close(self) -> None:
        """Release the store lock. Idempotent."""
        await asyncio.to_thread(self._close_sync)

    def __del__(self) -> None:
        # Last resort if close() was never called; the lock dies with the fd.
        fd, self._lock_fd = getattr(self, "_lock_fd", None), None
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)

    def _close_sync(self) -> None:
        with self._mutex:
            self._closed = True
            if self._lock_fd is not None:
                fd, self._lock_fd = self._lock_fd, None
                os.close(fd)

    # -- protocol -----------------------------------------------------------------

    async def load(self, slot: int) -> Template | None:
        _slot_name(slot)
        return await asyncio.to_thread(self._load_sync, slot)

    async def save(self, slot: int, template: Template) -> Template:
        _slot_name(slot)
        if not isinstance(template, Template):
            raise TypeError("template must be a Template")
        if template.scratch_path is None:
            raise ValueError("template has no scratch_path; only templates the engine built can be saved")
        return await asyncio.to_thread(self._save_sync, slot, template)

    async def discard(self, slot: int) -> None:
        _slot_name(slot)
        await asyncio.to_thread(self._discard_sync, slot)

    # -- internals ------------------------------------------------------------------

    def _open_dir(self, *, create: bool) -> tuple[int, os.stat_result]:
        """The store folder, opened and checked. Raises FileNotFoundError
        (create=False and it does not exist) or StoreError."""
        if self._closed:
            raise StoreError("template store is closed")
        if create:
            try:
                os.mkdir(self.dir, _DIR_MODE)
            except FileExistsError:
                pass
            except OSError as e:
                raise StoreError(f"cannot create template store {self.dir}: {e.strerror}") from None
        try:
            fd = os.open(self.dir, _dir_flags())
        except FileNotFoundError:
            if create:
                raise StoreError(f"template store {self.dir} vanished") from None
            raise
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.ENOTDIR):
                raise StoreError(f"template store {self.dir} is not a folder (or is a symlink)") from None
            raise StoreError(f"cannot open template store {self.dir}: {e.strerror}") from None
        try:
            st = os.fstat(fd)
            if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != _DIR_MODE:
                raise StoreError(f"template store {self.dir} must be owned by root with mode 0700")
            problem = _store_fs_problem(self.dir, self._mounts)
            if problem is not None:
                raise StoreError(f"template store {self.dir}: {problem}")
            base = _existing_ancestor(Path(self.settings.jail_base))  # type: ignore[arg-type]
            if os.stat(base).st_dev != st.st_dev:
                raise StoreError(
                    f"template store {self.dir} must be on the same filesystem as the jail base "
                    f"{self.settings.jail_base}"
                )
        except BaseException:
            os.close(fd)
            raise
        return fd, st

    def _take_lock(self, dfd: int) -> None:
        if self._lock_fd is None:
            self._lock_fd = _open_lock(dfd, self.dir)

    def _host_facts(self, deadline: float) -> dict[str, Any]:
        """This host's and these settings' values for every compared field.
        Computed once per store."""
        if self._host is None:
            s = self.settings
            limit = _HOST_FILE_MAX
            model, flags = cpu_facts(self._cpuinfo)
            self._host = {
                "schema": MANIFEST_SCHEMA,
                "emberpool_version": _emberpool_version(),
                "protocol_version": PROTOCOL_VERSION,
                "firecracker_sha256": _hash_host_file(Path(s.firecracker), limit, deadline),  # type: ignore[arg-type]
                "jailer_sha256": _hash_host_file(Path(s.jailer), limit, deadline),  # type: ignore[arg-type]
                "kernel_sha256": _hash_host_file(Path(s.kernel), limit, deadline),  # type: ignore[arg-type]
                "rootfs_sha256": _hash_host_file(Path(s.rootfs), limit, deadline),  # type: ignore[arg-type]
                "cpu_model": model,
                "cpu_flags_sha256": flags,
                "host_kernel": os.uname().release,
                "vcpus": int(s.vcpus),  # type: ignore[arg-type]
                "memory_mib": int(s.memory_mib),  # type: ignore[arg-type]
            }
        return self._host

    def _recover_slot(self, dfd: int, slot: int) -> None:
        """Finish or undo a save that a crash interrupted: a `.new` folder is
        incomplete and removed; a `.old` folder without its slot is the old
        template and moved back (it is verified like any other on load)."""
        name, new, old = (_slot_name(slot, s) for s in _SUFFIXES)
        _remove_slot(dfd, new, self.dir)
        if not _lexists(name, dfd) and _lexists(old, dfd):
            _rename(dfd, old, name)
            os.fsync(dfd)
        else:
            _remove_slot(dfd, old, self.dir)

    def _template(self, slot: int) -> Template:
        d = self.dir / _slot_name(slot)
        return Template(d / _STATE, d / _MEM, d / _ROOTFS, d / _SCRATCH)

    # load --------------------------------------------------------------------

    def _load_sync(self, slot: int) -> Template | None:
        with self._mutex:
            deadline = time.monotonic() + self.hash_timeout
            try:
                dfd, _ = self._open_dir(create=False)
            except FileNotFoundError:
                return None
            except StoreError as e:
                log.warning("%s; not using saved templates", e)
                return None
            try:
                name = _slot_name(slot)
                try:
                    self._take_lock(dfd)
                    try:
                        self._recover_slot(dfd, slot)
                    except StoreError as e:  # leftovers only; the slot itself is checked below
                        log.warning("%s", e)
                    if not _lexists(name, dfd):
                        return None
                    host = self._host_facts(deadline)
                except (StoreError, OSError, TimeoutError) as e:
                    log.warning("template store %s: %s; building a fresh template", self.dir, e)
                    return None
                try:
                    return self._verify(dfd, slot, host, deadline)
                except _Reject as e:
                    reason = str(e)
                except (OSError, ValueError, StoreError, TimeoutError) as e:
                    reason = f"saved template {slot} could not be checked ({type(e).__name__}: {e}); rebuilding"
                log.warning("%s", reason)
                try:
                    _remove_slot(dfd, name, self.dir)
                except (OSError, StoreError) as e:
                    log.warning("could not discard saved template %d: %s", slot, e)
                return None
            finally:
                os.close(dfd)

    def _verify(self, dfd: int, slot: int, host: dict[str, Any], deadline: float) -> Template:
        name = _slot_name(slot)
        where = f"saved template {slot}"
        try:
            sfd = os.open(name, _dir_flags(), dir_fd=dfd)
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.ENOTDIR):
                raise _Reject(f"{where} is not a folder (or is a symlink); rebuilding") from None
            raise
        try:
            st = os.fstat(sfd)
            if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != _DIR_MODE:
                raise _Reject(f"{where} has the wrong owner or mode; rebuilding")
            entries = set(os.listdir(sfd))
            if entries != _SLOT_ENTRIES:
                extra = sorted(entries - _SLOT_ENTRIES)[:3]
                lacking = sorted(_SLOT_ENTRIES - entries)
                what = f"unexpected entries {extra}" if extra else f"missing {lacking}"
                raise _Reject(f"{where} has {what}; rebuilding")
            m = self._read_manifest(sfd, where)
            for key, label in _COMPARED:
                was, now = getattr(m, key), host[key]
                if was != now:
                    raise _Reject(
                        f"{where} was built with {label} {_short(key, was)}; "
                        f"this host has {_short(key, now)}; rebuilding"
                    )
            total = 0
            for fname in SNAPSHOT_FILES:
                digest, size = self._hash_slot_file(sfd, fname, where, deadline, self.max_bytes - total)
                total += size
                if digest != m.files[fname]:
                    raise _Reject(f"{where}: {fname} does not match its recorded sha256; rebuilding")
            if m.files[_ROOTFS] != m.rootfs_sha256:
                raise _Reject(f"{where}: {_ROOTFS} is not a copy of the recorded rootfs; rebuilding")
        finally:
            os.close(sfd)
        return self._template(slot)

    def _read_manifest(self, sfd: int, where: str) -> TemplateManifest:
        try:
            fd = os.open(MANIFEST_NAME, _file_flags(), dir_fd=sfd)
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise _Reject(f"{where}: manifest is a symlink; rebuilding") from None
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise _Reject(f"{where}: manifest is not a regular file; rebuilding")
            if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != _MANIFEST_MODE:
                raise _Reject(f"{where}: manifest has the wrong owner or mode; rebuilding")
            if st.st_size > MANIFEST_MAX:
                raise _Reject(f"{where}: manifest is too large; rebuilding")
            data = os.read(fd, MANIFEST_MAX + 1)
        finally:
            os.close(fd)
        try:
            return parse_manifest(data)
        except ValueError as e:
            raise _Reject(f"{where}: {e}; rebuilding") from None

    def _hash_slot_file(
        self, sfd: int, fname: str, where: str, deadline: float, budget: int
    ) -> tuple[str, int]:
        try:
            fd = os.open(fname, _file_flags(), dir_fd=sfd)
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise _Reject(f"{where}: {fname} is a symlink; rebuilding") from None
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise _Reject(f"{where}: {fname} is not a regular file; rebuilding")
            if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (
                os.geteuid(), self.settings.jail_gid, _FILE_MODE
            ):
                raise _Reject(f"{where}: {fname} has the wrong owner, group or mode; rebuilding")
            limit = min(budget, _STATE_MAX) if fname == _STATE else budget
            if st.st_size > limit:
                raise _Reject(f"{where}: {fname} is larger than allowed; rebuilding")
            try:
                return _sha256_fd(fd, limit, deadline), st.st_size
            except StoreError:
                raise _Reject(f"{where}: {fname} is larger than allowed; rebuilding") from None
        finally:
            os.close(fd)

    # save --------------------------------------------------------------------

    def _save_sync(self, slot: int, template: Template) -> Template:
        with self._mutex:
            deadline = time.monotonic() + self.hash_timeout
            dfd, dst = self._open_dir(create=True)
            try:
                self._take_lock(dfd)
                host = self._host_facts(deadline)
                self._recover_slot(dfd, slot)
                sources = {
                    _STATE: Path(template.state_path),
                    _MEM: Path(template.mem_path),
                    _ROOTFS: Path(template.rootfs_path),
                    _SCRATCH: Path(template.scratch_path),  # type: ignore[arg-type]
                }
                stats: dict[str, os.stat_result] = {}
                total = 0
                for fname, src in sources.items():
                    st = os.lstat(src)
                    if not stat.S_ISREG(st.st_mode):
                        raise StoreError(f"template file is not a regular file: {src}")
                    if st.st_dev != dst.st_dev:
                        raise StoreError(f"template file {src} is not on the store's filesystem ({self.dir})")
                    if fname == _STATE and st.st_size > _STATE_MAX:
                        raise StoreError(f"template state file is too large: {src}")
                    total += st.st_size
                    stats[fname] = st
                if total > self.max_bytes:
                    raise StoreError(f"template is {total} bytes, over the store's limit of {self.max_bytes}")
                self._write_slot(dfd, slot, sources, stats, host, deadline)
            finally:
                os.close(dfd)
            return self._template(slot)

    def _write_slot(
        self,
        dfd: int,
        slot: int,
        sources: dict[str, Path],
        stats: dict[str, os.stat_result],
        host: dict[str, Any],
        deadline: float,
    ) -> None:
        name, new, old = (_slot_name(slot, s) for s in _SUFFIXES)
        os.mkdir(new, _DIR_MODE, dir_fd=dfd)
        committed = False
        try:
            nfd = os.open(new, _dir_flags(), dir_fd=dfd)
            try:
                os.fchmod(nfd, _DIR_MODE)
                files: dict[str, str] = {}
                for fname, src in sources.items():
                    os.link(src, fname, dst_dir_fd=nfd, follow_symlinks=False)
                    fd = os.open(fname, _file_flags(), dir_fd=nfd)
                    try:
                        st = os.fstat(fd)
                        want = stats[fname]
                        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (want.st_dev, want.st_ino):
                            raise StoreError(f"template file changed while it was saved: {src}")
                        gid = self.settings.jail_gid
                        if (st.st_uid, st.st_gid) != (os.geteuid(), gid):
                            os.fchown(fd, os.geteuid(), gid)  # type: ignore[arg-type]
                        if stat.S_IMODE(st.st_mode) != _FILE_MODE:
                            os.fchmod(fd, _FILE_MODE)
                        files[fname] = _sha256_fd(fd, self.max_bytes, deadline)
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                if files[_ROOTFS] != host["rootfs_sha256"]:
                    raise StoreError("the template's rootfs is not a copy of settings.rootfs")
                manifest = TemplateManifest(**host, created=time.time(), files=files)
                data = manifest_bytes(manifest)
                fd = os.open(
                    MANIFEST_NAME,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    _MANIFEST_MODE,
                    dir_fd=nfd,
                )
                try:
                    os.fchmod(fd, _MANIFEST_MODE)
                    view = memoryview(data)
                    while view:
                        view = view[os.write(fd, view):]
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.fsync(nfd)
            finally:
                os.close(nfd)
            # Commit: the slot is the old template, then (for an instant, or
            # after a crash) only slot-N.old, then the new template.
            if _lexists(name, dfd):
                _rename(dfd, name, old)
            _rename(dfd, new, name)
            committed = True
            os.fsync(dfd)
        except BaseException:
            if not committed:
                with contextlib.suppress(OSError, StoreError):
                    _remove_slot(dfd, new, self.dir)
                with contextlib.suppress(OSError):
                    if not _lexists(name, dfd) and _lexists(old, dfd):
                        _rename(dfd, old, name)
            raise
        try:
            _remove_slot(dfd, old, self.dir)
        except (OSError, StoreError) as e:
            log.warning("saved template %d: could not remove the replaced template: %s", slot, e)

    # discard -----------------------------------------------------------------

    def _discard_sync(self, slot: int) -> None:
        with self._mutex:
            try:
                dfd, _ = self._open_dir(create=False)
            except FileNotFoundError:
                return
            try:
                self._take_lock(dfd)
                for suffix in _SUFFIXES:
                    _remove_slot(dfd, _slot_name(slot, suffix), self.dir)
            finally:
                os.close(dfd)


def _short(key: str, value: object) -> str:
    if key in _SHA_KEYS and isinstance(value, str):
        return value[:12]
    return repr(value)


def remove_store(template_dir: Path) -> list[str]:
    """Remove a template store folder and everything the store creates in it,
    by exact names, for `emberpool setup --rebuild-templates` and `emberpool
    teardown`. Returns what could not be removed. Raises StoreBusy (touching
    nothing) if a pool holds the store."""
    path = Path(template_dir)
    if not path.is_absolute():
        raise ValueError(f"template_dir must be an absolute path: {str(path)!r}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return []
    if stat.S_ISLNK(st.st_mode):
        os.unlink(path)  # the link at our exact name, never its target
        return []
    if not stat.S_ISDIR(st.st_mode):
        return [f"{path}: not a folder"]
    if st.st_uid != os.geteuid():
        return [f"{path}: not owned by root"]
    dfd = os.open(path, _dir_flags())
    try:
        lock = _open_lock(dfd, path)
        left: list[str] = []
        try:
            for slot in range(MAX_SLOTS):
                for suffix in _SUFFIXES:
                    try:
                        _remove_slot(dfd, _slot_name(slot, suffix), path)
                    except (OSError, StoreError) as e:
                        left.append(str(e) if isinstance(e, StoreError) else f"{path / _slot_name(slot, suffix)}: {e.strerror}")
            with contextlib.suppress(FileNotFoundError):
                os.unlink(LOCK_NAME, dir_fd=dfd)
        finally:
            os.close(lock)
    finally:
        os.close(dfd)
    try:
        os.rmdir(path)
    except OSError as e:
        if e.errno not in (errno.ENOTEMPTY, errno.EEXIST):
            left.append(f"{path}: {e.strerror}")
        else:
            names = sorted(os.listdir(path))
            claimed = {_slot_name(s, x) for s in range(MAX_SLOTS) for x in _SUFFIXES}
            left.extend(f"{path / n}: not created by emberpool" for n in names[:50] if n not in claimed)
            if not left:
                left.append(f"{path}: not empty")
    return list(dict.fromkeys(left))
