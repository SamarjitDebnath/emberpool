"""Timeout overrun: whatever the guest does to signals or to the agent, the
host kills the VM at the deadline (docs/40-rules.md rule 14)."""

from __future__ import annotations

import asyncio

import pytest

from tests.adversarial._hostile import hostile_pool, our_vmm_pids

pytestmark = pytest.mark.vm

TIMEOUT = 5.0
# Upper bound on how late the result may come back. Generous on purpose: this
# bounds a hang, it is not a measurement.
LATE = 30.0

CODES = {
    "cpu_spin": "while True:\n    pass\n",
    "ignore_sigterm": (
        "import signal, time\n"
        "for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGQUIT):\n"
        "    signal.signal(s, signal.SIG_IGN)\n"
        "while True:\n    time.sleep(1)\n"
    ),
    # Escapes the agent's process-group kill and keeps the output pipes open.
    "daemon_holds_pipes": (
        "import os, time\n"
        "if os.fork() == 0:\n"
        "    os.setsid()\n"
        "    if os.fork() == 0:\n"
        "        while True:\n            time.sleep(1)\n"
        "    os._exit(0)\n"
        "while True:\n    time.sleep(1)\n"
    ),
    # Freezes the agent, so nothing inside the guest can end the run.
    "stop_the_agent": (
        "import os, signal, time\n"
        "os.kill(os.getppid(), signal.SIGSTOP)\n"
        "while True:\n    time.sleep(1)\n"
    ),
    # Freezes every guest process it can (agent, init's children, kernel
    # threads ignore it) and spins: the guest is useless, the host must cope.
    "sigstop_everything": (
        "import os, signal, time\n"
        "for pid in os.listdir('/proc'):\n"
        "    if pid.isdigit() and int(pid) not in (1, os.getpid()):\n"
        "        try:\n            os.kill(int(pid), signal.SIGSTOP)\n"
        "        except OSError:\n            pass\n"
        "while True:\n    pass\n"
    ),
}


@pytest.mark.parametrize("name", sorted(CODES))
async def test_host_kills_at_the_deadline(engine_config, test_prefix, name):
    loop = asyncio.get_running_loop()
    async with hostile_pool(engine_config, test_prefix) as (pool, b):
        async with pool.checkout(60) as sandbox:
            vm_id = sandbox.vm_id
            pid = sandbox._vm.handle.pid  # internal: the host-side VMM pid
            started = loop.time()
            r = await sandbox.run(CODES[name], TIMEOUT)
            elapsed = loop.time() - started
            # The VMM is gone as soon as run() returns, before the block exits.
            assert vm_id not in b.engine.tracked()
            assert pid not in our_vmm_pids(test_prefix)
        after = await pool.run("print('ok')", 60)
    assert r.timed_out and r.error == "timeout", r
    assert r.exit_code == -1 and r.stdout == "" and r.stderr == ""
    assert TIMEOUT <= elapsed < TIMEOUT + LATE, elapsed
    assert after.stdout == "ok\n", after
