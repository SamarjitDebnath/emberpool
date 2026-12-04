"""Crash-recovery ledger: what a pool created on the host, so that a pool
that died before teardown can be cleaned up by the next one.

One ledger per prefix, in the jail base: `<jail_base>/<prefix>.ledger`, with
an exclusive `flock` on `<jail_base>/<prefix>.ledger.lock` held for the
pool's lifetime. A second pool with the same prefix fails to take the lock
and refuses to start.

The ledger is root-owned, mode 0600, JSON lines. Each line records that a
resource was added or released, and is flushed and fsynced before the call
that creates the resource goes ahead (or, where emberpool only learns the
name from the call, right after it):

    {"v": 1, "op": "add", "kind": "netns", "name": "ep-1a2b3c4d"}
    {"v": 1, "op": "del", "kind": "netns", "name": "ep-1a2b3c4d"}

Kinds: `table` (host nftables table, family inet), `netns`, `link` (a
host-side veth), `jail` (`<jail_base>/<exec>/<vm_id>`), `cgroup`
(`<cgroup root>/<parent>/<vm_id>`), `vmm` (a Firecracker process: pid and vm
id) and `workdir` (`<jail_base>/<name>`).

Recovery (docs/40-rules.md rule 10): every name is validated again when the
ledger is read, and anything that fails is rejected and reported, never
acted on. Each resource is removed by its exact recorded name, only if it
still exists. A process is killed only if its command line is the jailer or
Firecracker with `--id <vm_id>` and it belongs to this jail base (its root
directory is the VM's jail or it sits in the VM's cgroup, or its
`--chroot-base-dir` is the base); the kill goes
through a pidfd, so a recycled pid is never signalled. Trees are removed
without following symlinks. Recovery is idempotent and bounded.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import json
import logging
import os
import re
import select
import shutil
import signal
import stat
import time
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from emberpool._jailer import CGROUP_ROOT, JailLayout, remove_jail
from emberpool._names import (
    CommandResult,
    run_command,
    validate_interface,
    validate_netns,
    validate_nft_table,
    validate_vm_id,
)
from emberpool._types import IsolationError

__all__ = [
    "LEDGER_VERSION",
    "Entry",
    "Ledger",
    "LedgerBusy",
    "RecoveryReport",
    "parse_ledger",
    "is_vmm",
    "recover",
]

log = logging.getLogger(__name__)

LEDGER_VERSION = 1
MAX_LINE = 1024  # bytes per line, newline included
MAX_FILE = 4 << 20  # a larger ledger is refused, never partly trusted
MAX_PID = 1 << 22  # PID_MAX_LIMIT on 64-bit Linux
_COMPACT_MIN = 1024  # lines before the ledger is rewritten with live entries only
_MAX_CMDLINE = 64 << 10

# Kind -> field name -> type. Every line has exactly these keys plus v, op, kind.
_SCHEMA: dict[str, dict[str, type]] = {
    "table": {"name": str},
    "netns": {"name": str},
    "link": {"name": str},
    "jail": {"vm_id": str, "exec": str},
    "cgroup": {"parent": str, "vm_id": str},
    "vmm": {"pid": int, "vm_id": str},
    "workdir": {"name": str},
}
# Removal order: processes first, then what they used.
_ORDER = ("vmm", "jail", "netns", "link", "table", "cgroup", "workdir")

_CGROUP_PARENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class LedgerBusy(IsolationError):
    """Another live pool holds the ledger lock for this prefix."""


@dataclass(frozen=True, slots=True)
class Entry:
    """One recorded resource. Build with the class methods."""

    kind: str
    fields: tuple[tuple[str, str | int], ...]

    @classmethod
    def table(cls, name: str) -> Entry:
        return cls("table", (("name", name),))

    @classmethod
    def netns(cls, name: str) -> Entry:
        return cls("netns", (("name", name),))

    @classmethod
    def link(cls, name: str) -> Entry:
        return cls("link", (("name", name),))

    @classmethod
    def jail(cls, vm_id: str, exec_name: str) -> Entry:
        return cls("jail", (("exec", exec_name), ("vm_id", vm_id)))

    @classmethod
    def cgroup(cls, parent: str, vm_id: str) -> Entry:
        return cls("cgroup", (("parent", parent), ("vm_id", vm_id)))

    @classmethod
    def vmm(cls, pid: int, vm_id: str) -> Entry:
        return cls("vmm", (("pid", pid), ("vm_id", vm_id)))

    @classmethod
    def workdir(cls, name: str) -> Entry:
        return cls("workdir", (("name", name),))

    def get(self, key: str) -> Any:
        return dict(self.fields)[key]

    def describe(self) -> str:
        return self.kind + " " + " ".join(f"{k}={v}" for k, v in self.fields)

    def to_line(self, op: str) -> bytes:
        obj: dict[str, Any] = {"v": LEDGER_VERSION, "op": op, "kind": self.kind}
        obj.update(self.fields)
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"


def check_entry(entry: Entry, base: Path, prefix: str) -> Entry:
    """Validate an entry for a ledger in `base` with `prefix`. Raises ValueError."""
    schema = _SCHEMA.get(entry.kind)
    if schema is None:
        raise ValueError(f"unknown kind: {entry.kind!r}")
    values = dict(entry.fields)
    if set(values) != set(schema) or len(values) != len(entry.fields):
        raise ValueError(f"bad fields for {entry.kind}: {sorted(values)}")
    for key, typ in schema.items():
        if type(values[key]) is not typ:
            raise ValueError(f"{entry.kind}.{key} must be {typ.__name__}")
    if entry.kind == "table":
        validate_nft_table(values["name"])
    elif entry.kind == "netns":
        if not validate_netns(values["name"]).startswith(f"{prefix}-"):
            raise ValueError(f"netns outside prefix {prefix!r}: {values['name']!r}")
    elif entry.kind == "link":
        if not validate_interface(values["name"]).startswith(f"{prefix}-"):
            raise ValueError(f"link outside prefix {prefix!r}: {values['name']!r}")
    elif entry.kind == "jail":
        JailLayout(base, values["exec"], validate_vm_id(values["vm_id"]))
    elif entry.kind == "cgroup":
        if _CGROUP_PARENT_RE.fullmatch(values["parent"]) is None:
            raise ValueError(f"invalid cgroup parent: {values['parent']!r}")
        validate_vm_id(values["vm_id"])
    elif entry.kind == "vmm":
        if not 1 < values["pid"] <= MAX_PID:
            raise ValueError(f"invalid pid: {values['pid']!r}")
        validate_vm_id(values["vm_id"])
    elif entry.kind == "workdir":
        if re.fullmatch(re.escape(prefix) + r"-pool-[0-9a-f]{12}", values["name"]) is None:
            raise ValueError(f"invalid workdir name: {values['name']!r}")
    return entry


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError(f"invalid JSON constant {name}")


def _reject_float(text: str) -> Any:
    raise ValueError("floats are not allowed")


def _parse_line(raw: bytes, base: Path, prefix: str) -> tuple[str, Entry]:
    if len(raw) + 1 > MAX_LINE:
        raise ValueError("line too long")
    obj = json.loads(
        raw.decode("ascii"),
        object_pairs_hook=_no_duplicates,
        parse_constant=_reject_constant,
        parse_float=_reject_float,
    )
    if not isinstance(obj, dict):
        raise ValueError("not an object")
    if type(obj.get("v")) is not int or obj["v"] != LEDGER_VERSION:
        raise ValueError(f"unsupported version: {obj.get('v')!r}")
    op, kind = obj.get("op"), obj.get("kind")
    if op not in ("add", "del"):
        raise ValueError(f"bad op: {op!r}")
    if not isinstance(kind, str) or kind not in _SCHEMA:
        raise ValueError(f"unknown kind: {kind!r}")
    keys = set(obj) - {"v", "op", "kind"}
    if keys != set(_SCHEMA[kind]):
        raise ValueError(f"bad keys for {kind}: {sorted(keys)}")
    entry = Entry(kind, tuple(sorted((k, obj[k]) for k in keys)))
    return op, check_entry(entry, base, prefix)


def parse_ledger(data: bytes, base: Path, prefix: str) -> tuple[list[Entry], list[str]]:
    """Live entries (added and not released, in order) and rejected lines,
    each as a short reason. An unterminated last line is a torn write and is
    rejected."""
    live: dict[Entry, None] = {}
    rejected: list[str] = []
    lines = data.split(b"\n")
    tail = lines.pop()  # b"" when the data ends in a newline
    for number, raw in enumerate(lines, 1):
        try:
            op, entry = _parse_line(raw, base, prefix)
        except (ValueError, UnicodeDecodeError, RecursionError) as e:
            rejected.append(f"line {number}: {type(e).__name__}: {str(e)[:200]}")
            continue
        if op == "add":
            live[entry] = None
        else:
            live.pop(entry, None)
    if tail:
        rejected.append(f"line {len(lines) + 1}: incomplete (torn write)")
    return list(live), rejected


def _check_own_file(fd: int, path: Path) -> os.stat_result:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise IsolationError(f"ledger file is not a regular file: {path}")
    if st.st_uid != os.geteuid():
        raise IsolationError(f"ledger file is not owned by this user: {path}")
    if st.st_mode & 0o077:
        raise IsolationError(f"ledger file is accessible to others (mode {st.st_mode & 0o777:o}): {path}")
    return st


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def _flags() -> int:
    # POSIX-only names, looked up at first use rather than at import, so that
    # SandboxPool reaches the platform guard on any OS (Windows has neither).
    return os.O_CLOEXEC | os.O_NOFOLLOW


class Ledger:
    """The ledger of one pool. Use `Ledger.acquire()`; synchronous and fast
    (each write is one small append and an fsync)."""

    def __init__(self, base: Path, prefix: str, lock_fd: int) -> None:
        self.base = base
        self.prefix = prefix
        self.path = base / f"{prefix}.ledger"
        self.lock_path = base / f"{prefix}.ledger.lock"
        self._tmp_path = base / f"{prefix}.ledger.tmp"
        self._lock_fd: int | None = lock_fd
        self._fd: int | None = None
        self._live: dict[Entry, None] = {}
        self._lines = 0
        # Left by a pool that died: entries and rejected lines.
        self.stale: list[Entry] = []
        self.rejected: list[str] = []

    # -- open and close ----------------------------------------------------

    @classmethod
    def acquire(cls, base: Path, prefix: str) -> Ledger:
        """Take the lock for `prefix` in `base` and read any ledger left behind.
        Raises LedgerBusy if another live pool holds it, IsolationError if a
        ledger file is not this user's own private file or is too large."""
        if not isinstance(prefix, str):
            raise ValueError(f"prefix must be a str: {prefix!r}")
        validate_netns(f"{prefix}-0")
        base = Path(base)
        if not base.is_absolute():
            raise ValueError(f"ledger base must be absolute: {base}")
        lock_path = base / f"{prefix}.ledger.lock"
        import fcntl  # POSIX only; imported here for the reason in _flags()

        for _ in range(8):
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | _flags(), 0o600)
            try:
                st = _check_own_file(fd, lock_path)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise LedgerBusy(
                        f"another emberpool pool with prefix {prefix!r} is running on this host "
                        f"(it holds {lock_path})"
                    ) from None
                # The previous holder may have unlinked the file before we
                # locked it; then the lock guards nothing. Retry.
                try:
                    now = os.stat(lock_path, follow_symlinks=False)
                except FileNotFoundError:
                    now = None
                if now is not None and (now.st_dev, now.st_ino) == (st.st_dev, st.st_ino):
                    break
            except BaseException:
                os.close(fd)
                raise
            os.close(fd)
        else:
            raise IsolationError(f"could not lock {lock_path}: it keeps being replaced")
        ledger = cls(base, prefix, fd)
        try:
            ledger._read_stale()
        except BaseException:
            ledger._release_lock(unlink=False)
            raise
        return ledger

    def _read_stale(self) -> None:
        try:
            fd = os.open(self.path, os.O_RDONLY | _flags())
        except FileNotFoundError:
            return
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise IsolationError(f"ledger file is a symlink: {self.path}") from None
            raise
        try:
            st = _check_own_file(fd, self.path)
            if st.st_size > MAX_FILE:
                raise IsolationError(f"ledger file too large ({st.st_size} bytes): {self.path}")
            data = os.read(fd, MAX_FILE + 1)
            if len(data) > MAX_FILE:
                raise IsolationError(f"ledger file too large: {self.path}")
        finally:
            os.close(fd)
        self.stale, self.rejected = parse_ledger(data, self.base, self.prefix)
        # Recovery acts on these; until it says otherwise, they are live.
        self._live = dict.fromkeys(self.stale)

    def close(self) -> bool:
        """Release the lock. If nothing is live any more, remove the ledger
        first (a clean shutdown) and return True; otherwise keep it for the
        next start to recover, and return False. Idempotent."""
        if self._lock_fd is None:
            return not self._live
        clean = not self._live
        try:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None
            if clean:
                for path in (self.path, self._tmp_path):
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(path)
                _fsync_dir(self.base)
        finally:
            self._release_lock(unlink=clean)
        return clean

    def _release_lock(self, *, unlink: bool) -> None:
        if self._lock_fd is None:
            return
        try:
            if unlink:  # still holding the lock, so nobody else owns this path
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(self.lock_path)
        finally:
            os.close(self._lock_fd)
            self._lock_fd = None

    # -- records -------------------------------------------------------------

    @property
    def closed(self) -> bool:
        return self._lock_fd is None

    @property
    def live(self) -> list[Entry]:
        return list(self._live)

    def add(self, entry: Entry) -> bool:
        """Record a resource before it is created. Returns False if it was
        already live. Raises if it cannot be written durably: the caller must
        then not create the resource."""
        check_entry(entry, self.base, self.prefix)
        if entry in self._live:
            return False
        self._append(entry.to_line("add"))
        self._live[entry] = None
        return True

    def release(self, entry: Entry) -> None:
        """Record that a resource is gone. No-op if it was not live."""
        if entry not in self._live:
            return
        self._append(entry.to_line("del"))
        del self._live[entry]
        if self._lines > _COMPACT_MIN and self._lines > 4 * len(self._live):
            self.reset(list(self._live))

    def reset(self, entries: Sequence[Entry]) -> None:
        """Replace the ledger with `entries` as the only live records (after
        recovery, or to compact it). Atomic: a crash leaves the old or the new
        file, never a mix."""
        for entry in entries:
            check_entry(entry, self.base, self.prefix)
        self._require_open()
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._tmp_path)
        fd = os.open(self._tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _flags(), 0o600)
        try:
            _write_all(fd, b"".join(e.to_line("add") for e in entries))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(self._tmp_path, self.path)
        _fsync_dir(self.base)
        self._live = dict.fromkeys(entries)
        self._lines = len(entries)

    def _require_open(self) -> None:
        if self._lock_fd is None:
            raise IsolationError("ledger is closed")

    def _append(self, line: bytes) -> None:
        self._require_open()
        if self._fd is None:
            created = not os.path.lexists(self.path)
            self._fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | _flags(), 0o600)
            try:
                _check_own_file(self._fd, self.path)
                if created:
                    _fsync_dir(self.base)
            except BaseException:
                os.close(self._fd)
                self._fd = None
                raise
        _write_all(self._fd, line)
        os.fsync(self._fd)
        self._lines += 1


# --------------------------------------------------------------------------
# Recovery
# --------------------------------------------------------------------------

Runner = Callable[..., Awaitable[CommandResult]]


@dataclass(slots=True)
class RecoveryReport:
    removed: list[str] = field(default_factory=list)  # existed and were removed
    absent: list[str] = field(default_factory=list)  # already gone
    failed: list[tuple[Entry, str]] = field(default_factory=list)  # still there
    rejected: list[str] = field(default_factory=list)  # ledger lines never acted on

    @property
    def failed_entries(self) -> list[Entry]:
        return [e for e, _ in self.failed]

    def summary(self) -> str:
        parts = [f"{len(self.removed)} removed", f"{len(self.absent)} already gone"]
        if self.failed:
            parts.append("failed: " + "; ".join(f"{e.describe()}: {why}" for e, why in self.failed))
        if self.rejected:
            parts.append("rejected: " + "; ".join(self.rejected))
        return ", ".join(parts)


def _cmdline(proc_root: Path, pid: int) -> list[bytes] | None:
    try:
        with open(proc_root / str(pid) / "cmdline", "rb") as f:
            data = f.read(_MAX_CMDLINE)
    except OSError:
        return None
    if not data:
        return None
    return data.rstrip(b"\0").split(b"\0")


def _arg(argv: list[bytes], flag: bytes) -> bytes | None:
    for i, arg in enumerate(argv[:-1]):
        if arg == flag:
            return argv[i + 1]
    return None


def _same_dir(a: Path, b: Path) -> bool:
    try:
        sa, sb = os.stat(a), os.stat(b)
    except OSError:
        return False
    return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)


def _in_cgroup(proc_root: Path, pid: int, parent: str, vm_id: str) -> bool:
    try:
        with open(proc_root / str(pid) / "cgroup", "rb") as f:
            data = f.read(4096)
    except OSError:
        return False
    return f"0::/{parent}/{vm_id}".encode() in data.splitlines()


def is_vmm(
    pid: int,
    vm_id: str,
    base: Path,
    *,
    cgroup_parent: str | None = None,
    proc_root: Path = Path("/proc"),
) -> bool:
    """True if `pid` is the jailer or the jailed Firecracker of `vm_id` under
    the jail base `base`. Reads only host facts: the command line must carry
    `--id <vm_id>`, and

    - Firecracker (after the jailer's exec) must have the VM's jail as its
      root directory (same device and inode; the jailer pivots into it in its
      own mount namespace, so the link text is useless), or sit in the VM's
      cgroup `<cgroup_parent>/<vm_id>` when one is given;
    - the jailer (before its exec) must name this base and a Firecracker
      binary.
    """
    argv = _cmdline(proc_root, pid)
    if not argv or _arg(argv, b"--id") != validate_vm_id(vm_id).encode():
        return False
    prog = os.path.basename(argv[0]).decode("ascii", "replace")
    try:
        layout = JailLayout(base, prog, vm_id)  # prog is a firecracker exec name
    except ValueError:
        layout = None
    if layout is not None:
        if _same_dir(proc_root / str(pid) / "root", layout.root):
            return True
        return cgroup_parent is not None and _in_cgroup(proc_root, pid, cgroup_parent, vm_id)
    if "jailer" in prog:
        exec_file = _arg(argv, b"--exec-file")
        chroot_base = _arg(argv, b"--chroot-base-dir")
        if exec_file is None or chroot_base != os.fsencode(base):
            return False
        try:
            JailLayout(base, os.path.basename(exec_file).decode("ascii"), vm_id)
        except (ValueError, UnicodeDecodeError):
            return False
        return True
    return False


def _scan(proc_root: Path, vm_ids: set[str]) -> dict[int, str]:
    """pid -> vm id for every process whose command line names one of
    `vm_ids` with `--id`. Candidates only; is_vmm decides."""
    found: dict[int, str] = {}
    try:
        names = os.listdir(proc_root)
    except OSError:
        return found
    for name in names:
        if not name.isdigit():
            continue
        argv = _cmdline(proc_root, int(name))
        if not argv:
            continue
        value = _arg(argv, b"--id")
        if value is not None:
            text = value.decode("ascii", "replace")
            if text in vm_ids:
                found[int(name)] = text
    return found


def _wait_pidfd(fd: int, timeout: float) -> bool:
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    return bool(poller.poll(int(timeout * 1000)))


async def _kill_vmm(
    pid: int, vm_id: str, base: Path, cgroup_parent: str | None, proc_root: Path, wait: float
) -> bool:
    """Kill one verified VMM. True if it was ours and is now dead, False if it
    was not running or not ours. Raises if it survives."""
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return False
    try:
        # The pidfd pins the process: if the pid was recycled before it was
        # opened, the check below reads the new process and rejects it.
        if not is_vmm(pid, vm_id, base, cgroup_parent=cgroup_parent, proc_root=proc_root):
            return False
        with contextlib.suppress(ProcessLookupError):
            signal.pidfd_send_signal(fd, signal.SIGKILL)
        if not await asyncio.to_thread(_wait_pidfd, fd, wait):
            raise IsolationError(f"VMM {pid} ({vm_id}) did not exit within {wait}s of SIGKILL")
        return True
    finally:
        os.close(fd)


def _lstat(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _plain_dir(path: Path, what: str) -> bool:
    """True if `path` is a real directory, False if absent. Raises otherwise."""
    st = _lstat(path)
    if st is None:
        return False
    if not stat.S_ISDIR(st.st_mode):
        raise IsolationError(f"{what} is not a plain directory: {path}")
    return True


def _rmdir_retry(path: Path, deadline: float) -> None:
    while True:
        try:
            os.rmdir(path)
            return
        except FileNotFoundError:
            return
        except OSError as e:
            # A killed VMM can take a moment to leave its cgroup.
            if e.errno != errno.EBUSY or time.monotonic() >= deadline:
                raise
        time.sleep(0.05)


async def recover(
    entries: Iterable[Entry],
    *,
    base: Path,
    runner: Runner = run_command,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = CGROUP_ROOT,
    command_timeout: float = 10.0,
    kill_wait: float = 10.0,
    total_timeout: float = 300.0,
) -> RecoveryReport:
    """Remove every recorded resource that still exists, by its exact name.
    Entries must already be validated (Ledger does that). Never raises for a
    single resource: failures are collected in the report. Bounded by
    `total_timeout`; whatever was not reached by then is reported failed."""
    report = RecoveryReport()
    by_kind: dict[str, list[Entry]] = {k: [] for k in _ORDER}
    for entry in dict.fromkeys(entries):
        by_kind[entry.kind].append(entry)
    pending: dict[Entry, None] = {e: None for k in _ORDER for e in by_kind[k]}

    def done(entry: Entry, removed: bool) -> None:
        (report.removed if removed else report.absent).append(entry.describe())
        pending.pop(entry, None)

    def fail(entry: Entry, error: BaseException | str) -> None:
        why = error if isinstance(error, str) else f"{type(error).__name__}: {error}"
        report.failed.append((entry, why[:300]))
        pending.pop(entry, None)

    async def run(argv: list[str], check: bool = True) -> CommandResult:
        return await runner(argv, timeout=command_timeout, check=check, max_output=65536)

    async def body() -> None:
        # 1. Processes: recorded pids, and any VMM still running for a recorded
        #    vm id (closes the window before its pid was recorded).
        vm_ids = {e.get("vm_id") for e in by_kind["vmm"] + by_kind["jail"]}
        scanned = await asyncio.to_thread(_scan, proc_root, vm_ids) if vm_ids else {}
        cgroups = {e.get("vm_id"): e.get("parent") for e in by_kind["cgroup"]}
        alive: set[str] = set()  # vm ids with a VMM that survived
        for entry in by_kind["vmm"]:
            pid, vm_id = entry.get("pid"), entry.get("vm_id")
            scanned.pop(pid, None)
            try:
                done(entry, await _kill_vmm(pid, vm_id, base, cgroups.get(vm_id), proc_root, kill_wait))
            except Exception as e:
                alive.add(vm_id)
                fail(entry, e)
        for pid, vm_id in scanned.items():
            try:
                if await _kill_vmm(pid, vm_id, base, cgroups.get(vm_id), proc_root, kill_wait):
                    report.removed.append(f"vmm pid={pid} vm_id={vm_id} (found running)")
            except Exception as e:
                alive.add(vm_id)
                report.failed.append((Entry.vmm(pid, vm_id), f"{type(e).__name__}: {e}"[:300]))

        # 2. Jails: no symlinks followed (fd-based rmtree).
        for entry in by_kind["jail"]:
            if entry.get("vm_id") in alive:
                fail(entry, "its VMM is still running")
                continue
            try:
                layout = JailLayout(base, entry.get("exec"), entry.get("vm_id"))
                if not _plain_dir(layout.id_dir.parent, "jail parent") or not _plain_dir(layout.id_dir, "jail"):
                    done(entry, False)
                    continue
                await asyncio.to_thread(remove_jail, layout)
                done(entry, True)
            except Exception as e:
                fail(entry, e)

        # 3. Namespaces, by exact name, if listed.
        if by_kind["netns"]:
            try:
                out = (await run(["ip", "-j", "netns", "list"])).stdout
                present = {e.get("name") for e in json.loads(out or b"[]") if isinstance(e, dict)}
            except Exception as e:
                for entry in by_kind["netns"]:
                    fail(entry, e)
            else:
                for entry in by_kind["netns"]:
                    name = validate_netns(entry.get("name"))
                    if name not in present:
                        done(entry, False)
                        continue
                    try:
                        await run(["ip", "netns", "del", name])
                        done(entry, True)
                    except Exception as e:
                        fail(entry, e)

        # 4. Host-side veths. Deleting a namespace removes its veth
        #    asynchronously, so one that vanishes meanwhile is not an error.
        for entry in by_kind["link"]:
            name = validate_interface(entry.get("name"))
            try:
                if (await run(["ip", "link", "show", "dev", name], check=False)).returncode != 0:
                    done(entry, False)
                    continue
                r = await run(["ip", "link", "del", "dev", name], check=False)
                if r.returncode != 0:
                    if (await run(["ip", "link", "show", "dev", name], check=False)).returncode == 0:
                        raise IsolationError(r.stderr[-300:].decode("utf-8", "replace").strip())
                done(entry, True)
            except Exception as e:
                fail(entry, e)

        # 5. The host nftables table.
        for entry in by_kind["table"]:
            name = validate_nft_table(entry.get("name"))
            try:
                if (await run(["nft", "list", "table", "inet", name], check=False)).returncode != 0:
                    done(entry, False)
                    continue
                await run(["nft", "delete", "table", "inet", name])
                done(entry, True)
            except Exception as e:
                fail(entry, e)

        # 6. Cgroups (empty once their VMM is gone).
        deadline = time.monotonic() + kill_wait
        for entry in by_kind["cgroup"]:
            if entry.get("vm_id") in alive:
                fail(entry, "its VMM is still running")
                continue
            parent = cgroup_root / entry.get("parent")
            path = parent / validate_vm_id(entry.get("vm_id"))
            try:
                if not _plain_dir(parent, "cgroup parent") or not _plain_dir(path, "cgroup"):
                    done(entry, False)
                    continue
                await asyncio.to_thread(_rmdir_retry, path, deadline)
                done(entry, True)
            except Exception as e:
                fail(entry, e)

        # 7. The template workdir.
        for entry in by_kind["workdir"]:
            path = base / entry.get("name")
            try:
                if not _plain_dir(path, "workdir"):
                    done(entry, False)
                    continue
                await asyncio.to_thread(shutil.rmtree, path)
                done(entry, True)
            except Exception as e:
                fail(entry, e)

    try:
        async with asyncio.timeout(total_timeout):
            await body()
    except TimeoutError:
        for entry in list(pending):
            fail(entry, f"recovery timed out after {total_timeout}s")
    return report
