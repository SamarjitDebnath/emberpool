"""emberpool: warm-pool Firecracker microVM sandboxes for AI agents.

The public API is exactly what this module exports.
"""

from emberpool._types import FilePolicy, FileRecord, IsolationError, PoolExhausted, PoolStats, Result
from emberpool._settings import Settings
from emberpool.pool import Sandbox, SandboxPool
from emberpool.trace_export import VerifyResult, export_jsonl, verify_jsonl
from emberpool.policy import Policy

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
    "export_jsonl",
    "verify_jsonl",
    "VerifyResult",
    "Policy",
]
