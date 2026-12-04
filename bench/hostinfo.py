"""What the benchmark ran on. Recorded with every result.

The parsers are pure and unit-tested; `collect` reads the host. Nothing here
needs root. Paths are recorded by file name and hash only, so a results file
carries no local paths or user names.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

_CMD_TIMEOUT = 10.0
_MAX_SCAN = 64 * 1024 * 1024  # bytes of the kernel image searched for its version


def parse_cpuinfo(text: str) -> dict[str, Any]:
    """CPU model and feature flags from /proc/cpuinfo (x86 and arm64 layouts)."""
    model = None
    implementer = part = None
    flags: set[str] = set()
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key == "model name" and model is None and value:
            model = value
        elif key in ("flags", "features"):
            flags.update(value.split())
        elif key == "cpu implementer" and implementer is None:
            implementer = value
        elif key == "cpu part" and part is None:
            part = value
    if model is None and implementer is not None:
        model = f"implementer {implementer} part {part or '?'}"
    return {"model": model, "hypervisor_flag": "hypervisor" in flags}


def parse_lscpu(text: str) -> str | None:
    """'Vendor ID' and 'Model name' from lscpu, or None if neither is useful."""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields.setdefault(key.strip(), value.strip())
    vendor = fields.get("Vendor ID", "")
    model = fields.get("Model name", "")
    parts = [v for v in (vendor, model) if v and v != "-"]
    return " ".join(parts) or None


def parse_meminfo(text: str) -> int | None:
    """MemTotal in bytes."""
    m = re.search(r"^MemTotal:\s+(\d+)\s*kB", text, re.MULTILINE)
    return int(m.group(1)) * 1024 if m else None


def parse_detect_virt(output: str | None) -> str | None:
    """systemd-detect-virt's answer: 'none', a hypervisor name, or None if unknown."""
    if output is None:
        return None
    value = output.strip().splitlines()[0].strip() if output.strip() else ""
    return value or None


def is_virtualized(detect_virt: str | None, hypervisor_flag: bool) -> bool | None:
    """True if either signal says virtualized, False only if detect-virt says
    'none' and there is no hypervisor flag, None when it cannot be told.

    A missing systemd-detect-virt leaves the answer unknown, never False: the
    report treats unknown like virtualized (rule 22).
    """
    if hypervisor_flag:
        return True
    if detect_virt is None:
        return None
    return detect_virt != "none"


def kernel_version(image: bytes) -> str | None:
    """The 'Linux version ...' banner from an uncompressed kernel image."""
    m = re.search(rb"Linux version ([^\s\x00]+)", image)
    return m.group(1).decode("ascii", "replace") if m else None


def host_label(name: str) -> str:
    """The host name made safe for a file name."""
    label = re.sub(r"[^A-Za-z0-9.-]+", "-", name).strip("-.")[:40]
    return label or "host"


def _run(argv: list[str]) -> str | None:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=_CMD_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout


def _read(path: str) -> str:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return ""


def _file_facts(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    facts: dict[str, Any] = {"name": path.name}
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
        facts["sha256"] = h.hexdigest()
        facts["bytes"] = path.stat().st_size
    except OSError as e:
        facts["error"] = type(e).__name__
    return facts


def _guest_kernel(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        with open(path, "rb") as f:
            return kernel_version(f.read(_MAX_SCAN))
    except OSError:
        return None


def _git_commit(repo: Path) -> dict[str, Any]:
    # safe.directory: the harness runs as root in a checkout owned by a user.
    base = ["git", "-c", f"safe.directory={repo}", "-C", str(repo)]
    head = _run([*base, "rev-parse", "HEAD"])
    status = _run([*base, "status", "--porcelain", "--untracked-files=no"])
    return {
        "commit": head.strip() if head else None,
        "dirty": bool(status.strip()) if status is not None else None,
    }


def _package_version(name: str) -> str | None:
    from importlib import metadata

    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def collect(
    *, firecracker: Path | None, kernel: Path | None, rootfs: Path | None, repo: Path
) -> dict[str, Any]:
    """Facts about this host and the inputs a pool runs with."""
    cpu = parse_cpuinfo(_read("/proc/cpuinfo"))
    lscpu = _run(["lscpu"])
    detect = parse_detect_virt(_run(["systemd-detect-virt"]))
    fc_version = _run([str(firecracker), "--version"]) if firecracker else None
    return {
        "hostname": host_label(socket.gethostname()),
        "arch": platform.machine(),
        "cpu_model": (parse_lscpu(lscpu) if lscpu else None) or cpu["model"],
        "cpu_count": os.cpu_count(),
        "memory_bytes": parse_meminfo(_read("/proc/meminfo")),
        "host_kernel": platform.release(),
        "firecracker_version": fc_version.strip().splitlines()[0] if fc_version else None,
        "guest_kernel": _guest_kernel(kernel),
        "kernel_file": _file_facts(kernel),
        "rootfs_file": _file_facts(rootfs),
        "emberpool_version": _package_version("emberpool"),
        "emberpool": _git_commit(repo),
        "python": sys.version.split()[0],
        "detect_virt": detect,
        "hypervisor_flag": cpu["hypervisor_flag"],
        "virtualized": is_virtualized(detect, cpu["hypervisor_flag"]),
    }
