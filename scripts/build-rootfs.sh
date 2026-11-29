#!/usr/bin/env bash
# Build the emberpool guest root filesystem (Alpine minirootfs + python3 + the
# emberpool guest agent, 512 MB ext4) at OUTPUT.ext4.
#
# A thin wrapper: the build is `emberpool build-rootfs`, the same code
# `emberpool setup` runs (src/emberpool/_setup.py, which also describes the
# boot sequence). No Docker; every download is checked against a pinned
# SHA256; nothing is mounted on the host.
#
# Usage (root, with the project's venv):
#   sudo env PATH="$PATH" UV_PROJECT_ENVIRONMENT=<venv> scripts/build-rootfs.sh OUTPUT.ext4
# Set EP_DEBUG_CONSOLE=1 to add a passwordless root login on the serial
# console for manual debugging.

set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 OUTPUT.ext4" >&2
    exit 2
fi
out="$(realpath -m -- "$1")"
args=(build-rootfs "$out")
if [[ "${EP_DEBUG_CONSOLE:-0}" == "1" ]]; then
    args+=(--debug-console)
fi
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"
exec env PYTHONDONTWRITEBYTECODE=1 uv run --no-sync python -m emberpool.cli "${args[@]}"
