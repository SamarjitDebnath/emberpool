"""emberpool: warm-pool Firecracker microVM sandboxes for AI agents.

The public API is exactly what this module exports.
"""

from emberpool._types import FilePolicy, FileRecord, IsolationError, PoolExhausted, PoolStats, Result
from emberpool._settings import Settings
from emberpool.pool import Sandbox, SandboxPool
from emberpool.sync import SyncSandboxPool

__all__ = [
    "SandboxPool",
    "Sandbox",
    "Result",
    "Settings",
    "FilePolicy",
    "FileRecord",
    "IsolationError",
    "PoolExhausted",
    "PoolStats",
    "SyncSandboxPool",
]
