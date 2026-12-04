"""WSL2 awareness for `emberpool check` and the platform guard.

On Windows 11, emberpool runs inside WSL2: a Linux kernel built by Microsoft
in a Hyper-V VM. Most of what can go wrong there is WSL configuration
(`%UserProfile%\\.wslconfig`, `/etc/wsl.conf`) or the WSL kernel's build
options, and each problem here names the exact fix.

Everything is read from files, never from a command: /proc/version,
/proc/sys/kernel/osrelease, /proc/config.gz, /proc/self/mountinfo, /dev/kvm
and the cgroup root. Every read is size-capped. Paths are taken relative to a
`root` folder (default "/") so tests can use a fake tree.
"""

from __future__ import annotations

import gzip
import io
import os
import re
import stat
import zlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

__all__ = [
    "KERNEL_OPTIONS",
    "Diagnosis",
    "diagnose",
    "is_wsl",
    "kvm_problem",
    "wsl_version",
]

ROOT = Path("/")

_SMALL_MAX = 64 * 1024  # /proc/version, osrelease, cgroup.controllers
_MOUNTINFO_MAX = 4 * 1024 * 1024
_CONFIG_GZ_MAX = 1024 * 1024  # compressed; a kernel config is about 40 KiB
_CONFIG_MAX = 4 * 1024 * 1024  # decompressed; typically about 250 KiB

WSLCONFIG = "%UserProfile%\\.wslconfig"
_RESTART = "then run `wsl --shutdown` from PowerShell and reopen the distribution"
_CUSTOM_KERNEL = (
    "build a WSL kernel with them (Microsoft's WSL2-Linux-Kernel source) and set "
    f"kernel=C:\\\\path\\\\to\\\\bzImage under [wsl2] in {WSLCONFIG}, {_RESTART}"
)

# Kernel options emberpool needs, and what for. Only what the code uses: the
# cgroup controllers are checked from cgroup.controllers instead, KVM from
# /dev/kvm, and vsock needs nothing on the host (Firecracker serves the guest's
# vsock as a Unix socket).
KERNEL_OPTIONS: dict[str, str] = {
    # netpolicy.py: `ip netns add` per VM and the template namespace
    "CONFIG_NET_NS": "network namespaces",
    # netpolicy.py: `ip link add ... type veth` for each VM's uplink
    "CONFIG_VETH": "veth uplinks",
    # netpolicy.py: `ip tuntap add dev tap0 mode tap`, Firecracker's net device
    "CONFIG_TUN": "tap devices",
    # netpolicy.py: all policy is nft rulesets
    "CONFIG_NF_TABLES": "nftables",
    # netpolicy.py: the root table is family inet
    "CONFIG_NF_TABLES_INET": "nftables inet tables",
    # netpolicy.py: each namespace's table is family ip
    "CONFIG_NF_TABLES_IPV4": "nftables ip tables",
    # netpolicy.py: `ct state` matches (established, related, new)
    "CONFIG_NF_CONNTRACK": "connection tracking",
    "CONFIG_NFT_CT": "nftables ct expressions",
    # netpolicy.py: nat chains, DNAT of guest DNS to the host resolver
    "CONFIG_NF_NAT": "NAT",
    "CONFIG_NFT_NAT": "nftables nat chains and dnat",
    # netpolicy.py: masquerade in each namespace and for the uplinks
    "CONFIG_NFT_MASQ": "nftables masquerade",
    # netpolicy.py: `log group` statements on every verdict
    "CONFIG_NFT_LOG": "nftables log statements",
    # trace.py: NflogReader reads the verdicts from nfnetlink_log
    "CONFIG_NETFILTER_NETLINK_LOG": "nflog, the host-side connection trace",
    # Firecracker and the jailer install seccomp filters
    "CONFIG_SECCOMP_FILTER": "seccomp filters for Firecracker",
}

_CONFIG_LINE = re.compile(r"(CONFIG_[A-Z0-9_]+)=(.*)")
# Filesystems a Windows drive (or another Windows-side share) shows up as.
_WINDOWS_FSTYPES = frozenset({"9p", "v9fs", "drvfs", "virtiofs"})
_DRIVE_MOUNT = re.compile(r"/mnt/[a-zA-Z](/.*)?")
_OCTAL = re.compile(r"\\([0-7]{3})")


@dataclass
class Diagnosis:
    failures: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _root(root: Path | None) -> Path:
    return ROOT if root is None else root


def _under(root: Path, absolute: str) -> Path:
    return root / absolute.lstrip("/")


def _read(path: Path, limit: int) -> bytes | None:
    """At most `limit` bytes of a regular file, or None if it cannot be read
    or is larger. procfs files report size 0, so the cap is on what is read."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks: list[bytes] = []
        size = 0
        while size <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > limit:
            return None
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _text(path: Path, limit: int = _SMALL_MAX) -> str | None:
    data = _read(path, limit)
    return None if data is None else data.decode("utf-8", "replace")


def wsl_version(root: Path | None = None) -> int:
    """2 for WSL2, 1 for WSL1, 0 when this is not WSL.

    Both kernels name Microsoft in /proc/version and the osrelease. WSL2's
    real kernel says "microsoft-standard" or "WSL2" (for example
    5.15.153.1-microsoft-standard-WSL2); WSL1, which translates Linux system
    calls and has no Linux kernel, says "<version>-Microsoft". A custom WSL2
    kernel that only says "microsoft" counts as WSL2."""
    r = _root(root)
    release = _text(_under(r, "/proc/sys/kernel/osrelease")) or ""
    version = _text(_under(r, "/proc/version")) or ""
    both = f"{release}\n{version}"
    if "microsoft" not in both.lower():
        return 0
    if "wsl2" in both.lower() or "microsoft-standard" in both.lower():
        return 2
    if release.strip().endswith("-Microsoft") or "Microsoft@Microsoft.com" in version:
        return 1
    return 2


def is_wsl(root: Path | None = None) -> bool:
    """Whether this Linux runs under WSL (1 or 2)."""
    return wsl_version(root) != 0


_WSL1 = (
    "emberpool cannot run under WSL1, which has no Linux kernel (no KVM, network "
    "namespaces or nftables): convert the distribution to WSL2 with "
    "`wsl --set-version <distro> 2` from PowerShell"
)


def kvm_problem(root: Path | None = None) -> str | None:
    """The WSL-specific reason /dev/kvm is missing, or None if this is not
    WSL. Called by the platform guard when /dev/kvm does not exist."""
    v = wsl_version(root)
    if v == 0:
        return None
    if v == 1:
        return _WSL1
    return (
        "emberpool needs KVM: /dev/kvm does not exist in this WSL2 distribution. Turn on "
        f"nested virtualization: add nestedVirtualization=true under [wsl2] in {WSLCONFIG}, "
        f"{_RESTART} (needs Windows 11 and virtualization turned on in the firmware)"
    )


def kernel_config(root: Path | None = None) -> dict[str, str] | None:
    """The running kernel's build options from /proc/config.gz, or None when
    that file is missing, unreadable, too large or not gzip."""
    data = _read(_under(_root(root), "/proc/config.gz"), _CONFIG_GZ_MAX)
    if data is None:
        return None
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
            text = f.read(_CONFIG_MAX + 1)
    except (OSError, EOFError, zlib.error):
        return None
    if len(text) > _CONFIG_MAX:
        return None
    out: dict[str, str] = {}
    for line in text.decode("ascii", "replace").splitlines():
        m = _CONFIG_LINE.fullmatch(line.strip())
        if m:
            out[m.group(1)] = m.group(2)
    return out


def missing_options(config: Mapping[str, str]) -> list[str]:
    """The needed options not built in (=y) or as a module (=m)."""
    return [name for name in KERNEL_OPTIONS if config.get(name) not in ("y", "m")]


@dataclass(frozen=True, slots=True)
class Mount:
    point: str
    fstype: str
    source: str


def _unescape(field_: str) -> str:
    return _OCTAL.sub(lambda m: chr(int(m.group(1), 8)), field_)


def mounts(root: Path | None = None) -> list[Mount] | None:
    """Mounts from /proc/self/mountinfo, or None if it cannot be read.
    Malformed lines are skipped."""
    text = _text(_under(_root(root), "/proc/self/mountinfo"), _MOUNTINFO_MAX)
    if text is None:
        return None
    out: list[Mount] = []
    for line in text.splitlines():
        parts = line.split(" ")
        try:
            sep = parts.index("-", 6)
        except ValueError:
            continue
        if len(parts) < sep + 3:
            continue
        point = _unescape(parts[4])
        if not point.startswith("/"):
            continue
        out.append(Mount(point, parts[sep + 1], _unescape(parts[sep + 2])))
    return out


def _covering(path: str, table: list[Mount]) -> Mount | None:
    """The mount `path` lives on: the last-mounted, longest mount point that
    contains it."""
    best: Mount | None = None
    for m in table:
        p = m.point.rstrip("/") or "/"
        contains = p == "/" or path == p or path.startswith(p + "/")
        if contains and (best is None or len(p) >= len(best.point.rstrip("/") or "/")):
            best = m
    return best


def windows_mount(path: Path, table: list[Mount] | None) -> str | None:
    """How `path` is on a Windows drive ("9p at /mnt/c"), or None. With no
    mount table, a path under /mnt/<letter> counts as one."""
    text = os.path.normpath(str(path))
    if table is not None:
        m = _covering(text, table)
        if m is not None:
            if m.fstype in _WINDOWS_FSTYPES:
                return f"{m.fstype} at {m.point}"
            return None
    if _DRIVE_MOUNT.fullmatch(text):
        return f"under {'/'.join(text.split('/')[:3])}"
    return None


def diagnose(
    *,
    root: Path | None = None,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    paths: Mapping[str, Path] | None = None,
) -> Diagnosis:
    """WSL-specific problems, each naming its fix. Empty when this is not
    WSL. `paths` are the setup folder and settings paths, by name, checked
    for living on a Windows drive."""
    r = _root(root)
    d = Diagnosis()
    v = wsl_version(r)
    if v == 0:
        return d
    if v == 1:
        d.failures.append(_WSL1)
        return d

    kvm = _under(r, "/dev/kvm")
    if not os.path.lexists(kvm):
        problem = kvm_problem(r)
        assert problem is not None
        d.failures.append(problem)

    controllers = _text(cgroup_root / "cgroup.controllers")
    if controllers is None:
        d.failures.append(
            f"WSL: {cgroup_root} is not a unified cgroup v2 hierarchy: add "
            f"kernelCommandLine=cgroup_no_v1=all under [wsl2] in {WSLCONFIG} and systemd=true "
            f"under [boot] in /etc/wsl.conf, {_RESTART}"
        )
    else:
        lacking = {"cpu", "memory", "pids"} - set(controllers.split())
        if lacking:
            d.failures.append(
                f"WSL: cgroup v2 at {cgroup_root} lacks {', '.join(sorted(lacking))}, usually "
                "because cgroup v1 holds them: add kernelCommandLine=cgroup_no_v1=all under "
                f"[wsl2] in {WSLCONFIG} and systemd=true under [boot] in /etc/wsl.conf, {_RESTART}"
            )

    config = kernel_config(r)
    if config is None:
        d.warnings.append(
            "WSL: /proc/config.gz is not available, so the kernel's netfilter, nflog, veth, "
            "tun and namespace options cannot be checked here; the pool refuses to start if "
            "one is missing"
        )
    else:
        lacking_opts = missing_options(config)
        if lacking_opts:
            what = ", ".join(f"{o} ({KERNEL_OPTIONS[o]})" for o in lacking_opts)
            d.failures.append(f"WSL: the kernel lacks {what}: {_CUSTOM_KERNEL}")

    if paths:
        table = mounts(r)
        found: dict[str, list[str]] = {}
        for name, path in paths.items():
            if not path.is_absolute():
                continue
            where = windows_mount(path, table)
            if where is not None:
                found.setdefault(where, []).append(f"{name} {path}")
        for where, names in found.items():
            d.failures.append(
                f"WSL: on a Windows drive ({where}): {', '.join(names)}. The jailer and the "
                "VM files need a Linux filesystem: run setup inside it, for example "
                "`sudo emberpool setup --dir /var/lib/emberpool`"
            )
    return d
