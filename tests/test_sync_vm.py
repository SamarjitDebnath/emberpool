"""SyncSandboxPool on the real backends. Root and KVM only.

Needs the same inputs as tests/test_e2e_vm.py (EMBERPOOL_FC_DIR and
EMBERPOOL_TEST_ROOTFS). The test is a plain function, since the blocking API
refuses to run inside an event loop. It switches its thread into a private
"<prefix>-e2e" namespace that plays the host before the pool starts, so the
pool's loop thread, created from it, runs there too: the test neither depends
on nor disturbs the host firewall. Everything it creates carries the test
prefix and is removed.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import threading
from collections.abc import Iterator

import pytest

from emberpool import Settings, SyncSandboxPool
from tests.test_e2e_vm import engine_config  # noqa: F401

pytestmark = pytest.mark.vm

T = 15.0


def sh(*argv: str, check: bool = True) -> bytes:
    return subprocess.run(list(argv), capture_output=True, timeout=T, check=check).stdout


def our_netns(prefix: str) -> set[str]:
    out = sh("ip", "-j", "netns", "list")
    return {e["name"] for e in json.loads(out or b"[]") if e["name"].startswith(f"{prefix}-")}


@contextlib.contextmanager
def private_host(prefix: str) -> Iterator[str]:
    """Switch this thread into a fresh namespace that plays the host (the
    blocking twin of tests.test_e2e_vm.private_host)."""
    ns = f"{prefix}-e2e"
    sh("ip", "netns", "add", ns)
    orig = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    try:
        fd = os.open(f"/run/netns/{ns}", os.O_RDONLY)
        try:
            os.setns(fd, os.CLONE_NEWNET)
        finally:
            os.close(fd)
        try:
            sh("ip", "link", "set", "lo", "up")
            sh("ip", "link", "add", f"{prefix}-d", "type", "dummy")
            sh("ip", "link", "set", f"{prefix}-d", "up")
            sh("ip", "route", "add", "default", "dev", f"{prefix}-d")
            yield ns
        finally:
            os.setns(orig, os.CLONE_NEWNET)
    finally:
        os.close(orig)
        sh("ip", "netns", "del", ns, check=False)


def test_sync_pool_runs_code(engine_config, test_prefix):  # noqa: F811
    jail = engine_config.jailer
    settings = Settings(
        template_dir=jail.chroot_base.parent / "templates",
        firecracker=jail.firecracker_bin,
        jailer=jail.jailer_bin,
        kernel=engine_config.kernel_path,
        rootfs=engine_config.rootfs_path,
        jail_base=jail.chroot_base,
        jail_uid=jail.uid,
        jail_gid=jail.gid,
        prefix=test_prefix,
    )
    assert our_netns(test_prefix) == set()
    with private_host(test_prefix) as host:
        with SyncSandboxPool(size=1, settings=settings) as p:
            r = p.run("print(1)", 120)
            assert (r.stdout, r.exit_code, r.error, r.timed_out) == ("1\n", 0, None, False), r.stderr
            assert r.trace.complete
            assert p.stats().running == 0
            engine = p._pool._engine
        assert engine.tracked() == []  # type: ignore[attr-defined]
        assert [t for t in threading.enumerate() if t.name == "emberpool-sync"] == []
        assert our_netns(test_prefix) == {host}
    assert our_netns(test_prefix) == set()
