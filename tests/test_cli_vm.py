"""`emberpool setup` for real: download, verify and build into a temporary
--dir, `emberpool check`, a pool run from the written config, then
`emberpool teardown`. Root, KVM and network access.

The check and the pool run happen in a private "<prefix>-e2e" namespace that
plays the host (see test_e2e_vm.private_host), so they neither depend on nor
change the host firewall. Everything is named with the test prefix.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from emberpool import SandboxPool, Settings, _settings, _setup
from emberpool._jailer import CGROUP_ROOT
from emberpool._wiring import engine_config, real_backends, table_name
from emberpool.netpolicy import forward_blockers
from tests.test_e2e_vm import _vmm_pids, our_netns, private_host, sh

pytestmark = pytest.mark.vm


def cli(*args: str, netns: str | None = None, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    argv = [sys.executable, "-m", "emberpool.cli", *args]
    if netns is not None:
        # Network namespace only (`ip netns exec` would also remount /sys).
        argv = ["nsenter", f"--net=/run/netns/{netns}", *argv]
    env = {k: v for k, v in os.environ.items() if not k.startswith("EMBERPOOL_")}
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)


async def test_setup_check_run_teardown(test_prefix):
    if _setup.machine() not in _setup.PINS:
        pytest.skip(f"no pins for {_setup.machine()}")
    base = Path(tempfile.mkdtemp(prefix=f"{test_prefix}-", dir="/tmp"))
    os.chmod(base, 0o755)
    layout = _setup.Layout(base / "ep")
    socks_before = set(Path("/tmp").glob("fc-*.sock"))
    try:
        r = cli("setup", "--dir", str(layout.dir), timeout=1800)
        assert r.returncode == 0, r.stdout + r.stderr
        for path in layout.files():
            assert path.is_file(), path
            assert path.stat().st_uid == 0 and not path.stat().st_mode & 0o022
        assert _setup.sha256_file(layout.kernel) == _setup.PINS[_setup.machine()].kernel.sha256

        again = cli("setup", "--dir", str(layout.dir), timeout=300)
        assert again.returncode == 0, again.stderr
        assert again.stdout.count("keep:") == 4, again.stdout

        # In the root namespace check reports exactly the firewall state.
        ruleset = json.loads(await sh("nft", "-j", "list", "ruleset"))
        blocked = forward_blockers(ruleset, test_prefix, table_name(test_prefix))
        r = cli("check", "--dir", str(layout.dir), "--prefix", test_prefix)
        if blocked:
            assert r.returncode == 1 and "firewall: " in r.stdout, r.stdout
            assert sum(not line.startswith("warning:") for line in r.stdout.splitlines()) == 2
        else:
            assert r.returncode == 0, r.stdout

        env = {_settings.CONFIG_ENV: str(layout.config), "EMBERPOOL_PREFIX": test_prefix}
        settings = Settings().resolve(env)
        assert settings.rootfs == layout.rootfs and settings.jail_base == layout.jail
        async with private_host(test_prefix) as host:
            r = cli("check", "--dir", str(layout.dir), "--prefix", test_prefix, netns=host)
            assert r.returncode == 0 and r.stdout.strip().endswith("host OK"), r.stdout + r.stderr
            # The pool's start checks that the guest's vmgenid driver is bound.
            async with real_backends(
                engine_config(settings), prefix=test_prefix, table=table_name(test_prefix), nflog_netns=host
            ) as b:
                async with SandboxPool(1, "deny", **b.pool_kwargs()) as pool:
                    code = "import os, sys\nprint(sys.version_info[:2], os.urandom(8).hex())\n"
                    first, second = await pool.run(code, 60), await pool.run(code, 60)
                    # A bound device is a symlink in the driver's folder. Its name
                    # depends on the architecture: "<address>.vmgenid" from the
                    # device tree on aarch64, "VMGENCTR:00" from ACPI on x86_64.
                    bound = await pool.run(
                        "import os\nd = '/sys/bus/platform/drivers/vmgenid'\n"
                        "print([e for e in os.listdir(d) if os.path.islink(os.path.join(d, e)) and e != 'module'])\n",
                        60,
                    )
        assert bound.exit_code == 0 and bound.stdout.strip() not in ("", "[]"), bound
        for res in (first, second):
            assert res.exit_code == 0 and not res.timed_out and res.error is None, res
        assert first.stdout != second.stdout
        assert await our_netns(test_prefix) == set()

        r = cli("teardown", "--dir", str(layout.dir), "--prefix", test_prefix)
        assert r.returncode == 0, r.stdout + r.stderr
        assert not layout.dir.exists()
        assert not (CGROUP_ROOT / test_prefix).exists()
    finally:
        stray = _vmm_pids({p.name for p in (layout.jail / "firecracker").glob("*")}) if layout.jail.is_dir() else []
        for pid in stray:
            os.kill(pid, signal.SIGKILL)
        shutil.rmtree(base, ignore_errors=True)
        with contextlib.suppress(OSError):
            os.rmdir(CGROUP_ROOT / test_prefix)
        new_socks = set(Path("/tmp").glob("fc-*.sock")) - socks_before
        for sock in new_socks:
            sock.unlink(missing_ok=True)
        assert not stray and not new_socks
