"""On a host without POSIX-only modules (Windows), SandboxPool must reach the
platform guard and raise IsolationError, not crash on an import first.

Simulated in a child process: `fcntl` cannot be imported, the POSIX-only
`os.O_*` flags are gone, and `sys.platform` is "win32". The child sets these
after importing emberpool and dnspython (both pick Windows-only modules such
as asyncio's Windows loop or winreg when they see "win32") and before
`SandboxPool(...)`, which imports the real backends.
"""

from __future__ import annotations

import subprocess
import sys

_CHILD = r"""
import os, sys
import emberpool
import dns.asyncresolver  # loads Windows-only winreg if imported as "win32"
assert "emberpool._ledger" not in sys.modules  # loaded by SandboxPool below
sys.modules["fcntl"] = None  # `import fcntl` now raises ImportError
for flag in ("O_CLOEXEC", "O_NOFOLLOW", "O_DIRECTORY"):
    if hasattr(os, flag):
        delattr(os, flag)
sys.platform = "win32"
try:
    emberpool.SandboxPool(size=1)
except emberpool.IsolationError as e:
    assert "needs Linux" in str(e), e
    print("guarded")
else:
    raise SystemExit("no error")
"""


def test_pool_reaches_platform_guard_without_posix_modules() -> None:
    proc = subprocess.run(
        [sys.executable, "-c", _CHILD], capture_output=True, text=True, timeout=60
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "guarded"
    assert "Traceback" not in proc.stderr


# The same, but the POSIX-only names are gone before `import emberpool`, so a
# module that uses them at import time fails here (as it would on Windows).
_CHILD_IMPORT = r"""
import os, sys
import dns.asyncresolver  # loads Windows-only winreg if imported as "win32"
sys.modules["fcntl"] = None  # `import fcntl` now raises ImportError
for flag in ("O_CLOEXEC", "O_NOFOLLOW", "O_DIRECTORY"):
    if hasattr(os, flag):
        delattr(os, flag)
import emberpool
import emberpool.cli
sys.platform = "win32"
try:
    emberpool.SandboxPool(size=1)
except emberpool.IsolationError as e:
    assert "needs Linux" in str(e), e
    print("guarded")
else:
    raise SystemExit("no error")
"""


def test_import_needs_no_posix_modules() -> None:
    proc = subprocess.run(
        [sys.executable, "-c", _CHILD_IMPORT], capture_output=True, text=True, timeout=60
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "guarded"
    assert "Traceback" not in proc.stderr
