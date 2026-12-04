"""Settings: where the backend files are, and how sandboxes are named.

Every field left as None is filled when the pool is created: from an
environment variable, else from the config file `emberpool setup` writes,
else from the default below. Required fields still missing after that, and any
invalid value, raise ValueError before anything is created (fail closed).

The config file is $EMBERPOOL_CONFIG, or /var/lib/emberpool/config.json. It
must be a regular file owned by root (or the current user) that nobody else
can write; it may set firecracker, jailer, kernel, rootfs and jail_base.

On a host that is not Linux, or has no /dev/kvm, resolve() raises
IsolationError naming what is missing.

    field           variable               default
    firecracker     EMBERPOOL_FIRECRACKER  required
    jailer          EMBERPOOL_JAILER       required
    kernel          EMBERPOOL_KERNEL       required
    rootfs          EMBERPOOL_ROOTFS       required
    jail_base       EMBERPOOL_JAIL_BASE    /srv/jailer
    jail_uid        EMBERPOOL_JAIL_UID     10123
    jail_gid        EMBERPOOL_JAIL_GID     10123
    prefix          EMBERPOOL_PREFIX       ep
    vcpus           EMBERPOOL_VCPUS        1
    memory_mib      EMBERPOOL_MEMORY_MIB   512
    template_dir    EMBERPOOL_TEMPLATE_DIR <setup dir>/templates

The setup dir is the folder holding the config file that was read, else
/var/lib/emberpool. template_dir is where saved templates are kept between
pool starts (see _tstore.py).
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass, fields, replace
from pathlib import Path

from emberpool._types import IsolationError

__all__ = ["Settings"]

DEFAULT_DIR = Path("/var/lib/emberpool")
CONFIG_ENV = "EMBERPOOL_CONFIG"
CONFIG_NAME = "config.json"
CONFIG_VERSION = 1
_CONFIG_KEYS = ("firecracker", "jailer", "kernel", "rootfs", "jail_base")
_CONFIG_MAX = 64 * 1024
_KVM = Path("/dev/kvm")
SETUP_HINT = "run `sudo emberpool setup`"

_ENV = {
    "firecracker": "EMBERPOOL_FIRECRACKER",
    "jailer": "EMBERPOOL_JAILER",
    "kernel": "EMBERPOOL_KERNEL",
    "rootfs": "EMBERPOOL_ROOTFS",
    "jail_base": "EMBERPOOL_JAIL_BASE",
    "jail_uid": "EMBERPOOL_JAIL_UID",
    "jail_gid": "EMBERPOOL_JAIL_GID",
    "prefix": "EMBERPOOL_PREFIX",
    "vcpus": "EMBERPOOL_VCPUS",
    "memory_mib": "EMBERPOOL_MEMORY_MIB",
    "template_dir": "EMBERPOOL_TEMPLATE_DIR",
}
TEMPLATES_NAME = "templates"
_DEFAULTS: dict[str, object] = {
    "jail_base": Path("/srv/jailer"),
    "jail_uid": 10123,
    "jail_gid": 10123,
    "prefix": "ep",
    "vcpus": 1,
    "memory_mib": 512,
}
_FILES = ("firecracker", "jailer", "kernel", "rootfs")
_EXECUTABLES = ("firecracker", "jailer")
# Names become namespace, interface, table and cgroup names: keep them short
# and plain. Interface names are "<prefix>-h<N>", at most 15 characters.
_PREFIX_RE = re.compile(r"ep(-[a-z0-9]{1,5})?")
_MAX_ID = 2**31 - 1
# Guest shape. Firecracker allows at most 32 vCPUs; below 128 MiB the guest
# kernel and agent do not fit, and 64 GiB is far beyond one run's needs.
_SIZES = {"vcpus": (1, 32), "memory_mib": (128, 65536)}


@dataclass(frozen=True, slots=True)
class Settings:
    """Backend paths and naming for a SandboxPool.

    firecracker, jailer: the Firecracker and jailer binaries.
    kernel:              the guest kernel image.
    rootfs:              the guest root filesystem with the emberpool agent.
    jail_base:           folder for jails and the template snapshot.
    jail_uid, jail_gid:  identity the VMM runs as (never 0).
    prefix:              start of every namespace, interface, nftables table
                         and cgroup name, so pools on one host stay apart.
    vcpus:               guest vCPUs (1-32). The VMM's cgroup gets as many
                         CPUs' worth of time.
    memory_mib:          guest memory in MiB (128-65536). The VMM's cgroup
                         memory limit is this plus a fixed VMM overhead.
    template_dir:        folder for saved templates (default: "templates"
                         in the setup folder).
    """

    firecracker: Path | None = None
    jailer: Path | None = None
    kernel: Path | None = None
    rootfs: Path | None = None
    jail_base: Path | None = None
    jail_uid: int | None = None
    jail_gid: int | None = None
    prefix: str | None = None
    vcpus: int | None = None
    memory_mib: int | None = None
    template_dir: Path | None = None

    def resolve(self, environ: Mapping[str, str] | None = None) -> Settings:
        """A copy with every unset field filled from the environment (then the
        defaults), validated. Raises ValueError naming what is missing or wrong."""
        problem = platform_problem()
        if problem is not None:
            raise IsolationError(problem)
        env = os.environ if environ is None else environ
        values, missing, config = self._merged(env)
        if missing:
            text = "emberpool settings missing: " + ", ".join(f"{n} (set {_ENV[n]})" for n in missing)
            if config is None:
                text = f"emberpool is not set up: {SETUP_HINT}. {text}"
            raise ValueError(text)
        out = replace(self, **values)  # type: ignore[arg-type]
        return out._validated()

    def _merged(self, env: Mapping[str, str]) -> tuple[dict[str, object], list[str], Path | None]:
        """Unvalidated values (field, then environment, then config file, then
        default), the required fields still missing, and the config file read
        (None if there was none). Raises ValueError for a bad config file."""
        config_path, file_values = read_config(env)
        values: dict[str, object] = {}
        missing: list[str] = []
        for f in fields(self):
            value = getattr(self, f.name)
            if value is None:
                text = env.get(_ENV[f.name])
                if text:
                    value = text
                elif f.name in file_values:
                    value = file_values[f.name]
                elif f.name in _DEFAULTS:
                    value = _DEFAULTS[f.name]
                elif f.name == "template_dir":
                    setup_dir = config_path.parent if config_path is not None else DEFAULT_DIR
                    value = setup_dir / TEMPLATES_NAME
                else:
                    missing.append(f.name)
                    continue
            values[f.name] = value
        return values, missing, config_path

    def _validated(self) -> Settings:
        paths: dict[str, Path] = {}
        for name in (*_FILES, "jail_base", "template_dir"):
            value = getattr(self, name)
            if not isinstance(value, (str, Path)):
                raise ValueError(f"settings.{name} must be a path: {value!r}")
            path = Path(value)
            if not path.is_absolute():
                raise ValueError(f"settings.{name} must be an absolute path: {str(path)!r}")
            paths[name] = path
        for name in _FILES:
            try:
                st = os.stat(paths[name])
            except OSError as e:
                raise ValueError(f"settings.{name} does not exist: {str(paths[name])!r}") from e
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"settings.{name} is not a regular file: {str(paths[name])!r}")
            if name in _EXECUTABLES and not os.access(paths[name], os.X_OK):
                raise ValueError(f"settings.{name} is not executable: {str(paths[name])!r}")
            if not os.access(paths[name], os.R_OK):
                raise ValueError(f"settings.{name} is not readable: {str(paths[name])!r}")
        base = paths["jail_base"]
        if base.exists() and not base.is_dir():
            raise ValueError(f"settings.jail_base is not a folder: {str(base)!r}")
        tdir = paths["template_dir"]
        if os.path.lexists(tdir) and (tdir.is_symlink() or not tdir.is_dir()):
            raise ValueError(f"settings.template_dir is not a folder (or is a symlink): {str(tdir)!r}")
        ids: dict[str, int] = {}
        for name in ("jail_uid", "jail_gid"):
            value = getattr(self, name)
            if isinstance(value, str):
                if not value.isdigit():
                    raise ValueError(f"settings.{name} must be a number: {value!r}")
                value = int(value)
            if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= _MAX_ID:
                raise ValueError(f"settings.{name} must be a positive id, never root: {value!r}")
            ids[name] = value
        for name, (lo, hi) in _SIZES.items():
            value = getattr(self, name)
            if isinstance(value, str):
                if not (value.isascii() and value.isdigit() and len(value) <= 6):
                    raise ValueError(f"settings.{name} must be a number: {value!r}")
                value = int(value)
            if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
                raise ValueError(f"settings.{name} must be an int in {lo}..{hi}: {value!r}")
            ids[name] = value
        prefix = self.prefix
        if not isinstance(prefix, str) or _PREFIX_RE.fullmatch(prefix) is None:
            raise ValueError(f'settings.prefix must be "ep" or "ep-" plus 1-5 of a-z0-9: {prefix!r}')
        return replace(self, **paths, **ids, prefix=prefix)  # type: ignore[arg-type]


def platform_problem() -> str | None:
    """What this host lacks to run sandboxes, or None."""
    if not sys.platform.startswith("linux"):
        return (
            f"emberpool needs Linux with KVM; this host runs {sys.platform}. "
            "On a Mac, use a Linux VM with nested virtualization."
        )
    try:
        st = os.stat(_KVM)
    except FileNotFoundError:
        from emberpool import _wsl

        wsl = _wsl.kvm_problem()
        if wsl is not None:
            return wsl
        return (
            f"emberpool needs KVM: {_KVM} does not exist on this host. Use bare metal, or a VM "
            "or instance type with (nested) virtualization enabled."
        )
    except OSError as e:
        return f"emberpool needs KVM: cannot inspect {_KVM}: {e.strerror}"
    if not stat.S_ISCHR(st.st_mode):
        return f"emberpool needs KVM: {_KVM} is not a character device"
    return None


def config_path(env: Mapping[str, str] | None = None) -> tuple[Path, bool]:
    """The config file to read, and whether it was named explicitly."""
    env = os.environ if env is None else env
    text = env.get(CONFIG_ENV)
    if text:
        path = Path(text)
        if not path.is_absolute():
            raise ValueError(f"{CONFIG_ENV} must be an absolute path: {text!r}")
        return path, True
    return DEFAULT_DIR / CONFIG_NAME, False


def read_config(env: Mapping[str, str]) -> tuple[Path | None, dict[str, str]]:
    """The config file's path and values, or (None, {}) when the default file
    does not exist. A file named by EMBERPOOL_CONFIG must exist. The file must
    be a private regular file (owned by root or this user, writable by nobody
    else, not a symlink) holding strict JSON with known keys and absolute
    paths; anything else raises ValueError (fail closed)."""
    path, explicit = config_path(env)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        if explicit:
            raise ValueError(f"emberpool config file does not exist: {str(path)!r}") from None
        return None, {}
    except OSError as e:
        raise ValueError(f"cannot open emberpool config file {str(path)!r}: {e.strerror}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"emberpool config file is not a regular file: {str(path)!r}")
        if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
            raise ValueError(
                f"emberpool config file must be owned by root and writable only by its owner: {str(path)!r}"
            )
        if st.st_size > _CONFIG_MAX:
            raise ValueError(f"emberpool config file is too large: {str(path)!r}")
        data = os.read(fd, _CONFIG_MAX + 1)
    finally:
        os.close(fd)
    return path, parse_config(data, path)


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str) -> object:
    raise ValueError(f"invalid number {name}")


def parse_config(data: bytes, path: Path) -> dict[str, str]:
    """Strict parse of a config file's bytes. Raises ValueError."""
    where = f"emberpool config file {str(path)!r}"
    if len(data) > _CONFIG_MAX:
        raise ValueError(f"{where} is too large")
    try:
        doc = json.loads(
            data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_reject_constant
        )
    except (UnicodeDecodeError, ValueError) as e:
        raise ValueError(f"{where} is not valid JSON: {e}") from None
    if not isinstance(doc, dict):
        raise ValueError(f"{where} must hold a JSON object")
    version = doc.get("version")
    if isinstance(version, bool) or version != CONFIG_VERSION:
        raise ValueError(f"{where} has unsupported version {version!r} (expected {CONFIG_VERSION})")
    out: dict[str, str] = {}
    for key, value in doc.items():
        if key == "version":
            continue
        if key not in _CONFIG_KEYS:
            raise ValueError(f"{where} has unknown key {key!r}")
        if not isinstance(value, str) or not value or "\0" in value or not Path(value).is_absolute():
            raise ValueError(f"{where}: {key} must be an absolute path")
        out[key] = value
    return out


def render_config(values: Mapping[str, Path]) -> bytes:
    """The config file for `values` (keys from firecracker, jailer, kernel,
    rootfs, jail_base)."""
    doc: dict[str, object] = {"version": CONFIG_VERSION}
    for key in _CONFIG_KEYS:
        if key in values:
            path = Path(values[key])
            if not path.is_absolute():
                raise ValueError(f"{key} must be an absolute path: {str(path)!r}")
            doc[key] = str(path)
    unknown = set(values) - set(_CONFIG_KEYS)
    if unknown:
        raise ValueError(f"unknown config keys: {sorted(unknown)}")
    return (json.dumps(doc, indent=2) + "\n").encode()
