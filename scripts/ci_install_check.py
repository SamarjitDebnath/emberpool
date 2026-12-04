"""CI install check for hosts that are not Linux (macOS, Windows).

Run with the Python of a venv that has the built wheel installed, from outside
the checkout. Passes only if SandboxPool(size=1) raises emberpool.IsolationError
whose message says "needs Linux". Any other outcome fails: no error, another
exception (which propagates with its traceback), or a different message.
"""

from __future__ import annotations

import sys

import emberpool


def main() -> int:
    try:
        emberpool.SandboxPool(size=1)
    except emberpool.IsolationError as e:
        if "needs Linux" not in str(e):
            print(f"FAIL: IsolationError without 'needs Linux': {e}", file=sys.stderr)
            return 1
        print(f"OK: {e}")
        return 0
    print("FAIL: SandboxPool(size=1) raised no error on a non-Linux host", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
