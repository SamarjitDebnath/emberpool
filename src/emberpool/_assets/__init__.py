"""Files `emberpool setup` puts into the guest root filesystem.

    ep-init   guest PID 1: overlay on the scratch drive, then busybox init
    inittab   busybox init table: early setup, then the agent, respawned

The agent itself is emberpool/guest/agent.py with its vendored _protocol.py.
"""
