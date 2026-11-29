"""Fixtures for the adversarial suite. Helpers live in `_hostile.py`.

`engine_config` matches the one in tests/test_e2e_vm.py, except that its
safety net only looks at resources carrying the test prefix: other sessions
may run VM tests on the same host at the same time, and their sockets,
processes and cgroups are never counted or touched here.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from emberpool._firecracker import FirecrackerConfig
from emberpool._jailer import CGROUP_ROOT, JailerConfig, vmm_cgroups
from tests.adversarial._hostile import our_vmm_pids
from tests.test_e2e_vm import JAIL_ID, _find_jailer


@pytest.fixture
def engine_config(test_prefix: str) -> Iterator[FirecrackerConfig]:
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
    if our_vmm_pids(test_prefix):
        pytest.fail(f"VMMs with prefix {test_prefix!r} already running; clean up first")
    base = Path(tempfile.mkdtemp(prefix=f"{test_prefix}-", dir="/tmp"))
    os.chmod(base, 0o755)
    sock_glob = f"fc-{test_prefix}-*.sock"
    socks_before = set(Path("/tmp").glob(sock_glob))
    cfg = FirecrackerConfig(
        jailer=JailerConfig(
            jailer_bin=jailer,
            firecracker_bin=fc_dir / "firecracker",
            chroot_base=base / "j",
            uid=JAIL_ID,
            gid=JAIL_ID,
            parent_cgroup=test_prefix,
            cgroups=vmm_cgroups(1, 512),
        ),
        kernel_path=fc_dir / "Image",
        rootfs_path=rootfs,
        scratch_size_mib=64,
    )
    try:
        yield cfg
    finally:
        # Safety net only: the pool should have stopped everything already.
        jail_dir = cfg.jailer.chroot_base / cfg.jailer.exec_name
        leftover_ids = {p.name for p in jail_dir.iterdir()} if jail_dir.is_dir() else set()
        stray = our_vmm_pids(test_prefix)
        for pid in stray:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
        shutil.rmtree(base, ignore_errors=True)
        parent = CGROUP_ROOT / test_prefix
        if parent.is_dir():
            for child in parent.iterdir():
                if child.is_dir():
                    with contextlib.suppress(OSError):
                        os.rmdir(child)
            with contextlib.suppress(OSError):
                os.rmdir(parent)
        new_socks = set(Path("/tmp").glob(sock_glob)) - socks_before
        for sock in new_socks:
            sock.unlink(missing_ok=True)
        assert not stray, f"VMM processes left running: {stray}"
        assert not leftover_ids, f"jails left behind: {leftover_ids}"
        assert not new_socks, f"sockets left behind: {new_socks}"
