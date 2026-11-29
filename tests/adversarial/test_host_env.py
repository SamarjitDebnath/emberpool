"""Host environment isolation: nothing from the host (environment, user,
paths, hostname) reaches the guest or the VMM (docs/40-rules.md rule 11)."""

from __future__ import annotations

import os
import socket
from pathlib import Path

import pytest

from tests.adversarial._hostile import hostile_pool, last_json

pytestmark = pytest.mark.vm

CANARY_KEY = "EMBERPOOL_TEST_CANARY"
CANARY = "canary-6f1d0c2e9b"

# Collects everything the guest can see about where it runs.
SNOOP = r'''
import glob, json, os, platform
seen = []
seen.append(json.dumps(dict(os.environ)))
for path in ["/proc/cmdline", "/etc/hostname", "/etc/hosts", "/etc/resolv.conf",
             "/proc/mounts", "/proc/version"]:
    try:
        seen.append(open(path, errors="replace").read())
    except OSError:
        pass
seen.append(" ".join(platform.uname()))
for pattern in ("/proc/*/environ", "/proc/*/cmdline"):
    for path in glob.glob(pattern):
        try:
            seen.append(open(path, "rb").read().decode("utf-8", "replace"))
        except OSError:
            pass
seen.append(" ".join(sorted(os.listdir("/"))))
for d in ("/home", "/root", "/mnt", "/srv", "/opt"):
    try:
        seen.append(d + ":" + " ".join(os.listdir(d)))
    except OSError:
        pass
print(json.dumps("\n".join(seen)))
'''


def host_secrets(base: Path) -> set[str]:
    """Strings that identify this host. Read at run time; never committed."""
    found = {CANARY, CANARY_KEY, str(base), os.getcwd(), socket.gethostname()}
    for key in ("SUDO_USER", "USER", "LOGNAME", "HOME", "PWD", "VIRTUAL_ENV",
                "UV_PROJECT_ENVIRONMENT", "SSH_AUTH_SOCK"):
        if os.environ.get(key):
            found.add(os.environ[key])
    # Common names that the guest legitimately has too.
    return {s for s in found if len(s) >= 4 and s not in {"root", "/root", "/", "localhost"}}


async def test_host_environment_never_reaches_guest_or_vmm(engine_config, test_prefix, monkeypatch):
    monkeypatch.setenv(CANARY_KEY, CANARY)
    secrets = host_secrets(engine_config.jailer.chroot_base.parent)
    async with hostile_pool(engine_config, test_prefix) as (pool, _):
        async with pool.checkout(60) as sandbox:
            pid = sandbox._vm.handle.pid  # internal: the host-side VMM pid
            vmm_env = Path(f"/proc/{pid}/environ").read_bytes().decode("utf-8", "replace")
            vmm_cmd = Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", "replace")
            r = await sandbox.run(SNOOP, 60)
    assert r.exit_code == 0 and r.error is None, r.stderr
    seen = last_json(r)
    assert isinstance(seen, str) and len(seen) > 100
    for secret in secrets:
        assert secret not in seen, f"host string reached the guest: {secret[:3]}..."
        assert secret not in vmm_env, f"host string in the VMM environment: {secret[:3]}..."
    assert CANARY not in vmm_cmd and CANARY_KEY not in vmm_cmd
    # The VMM environment is the jailer's minimal one, not the caller's.
    assert len(vmm_env.split("\0")) <= 8, vmm_env.split("\0")
