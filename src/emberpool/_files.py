"""Host-side checks for file transfer, shared by the pool, the exec client and
the engine.

File transfer is off unless a pool has a FilePolicy, and each direction is
off unless the policy enables it. The host decides every byte that moves:

- inbound: the caller's files are checked here (paths, count, total size)
  before a VM is taken, then pushed in the request frame;
- outbound: the caller names the exact output paths, checked here; after
  the VM is killed the engine reads only those paths from the scratch drive
  (Engine.read_outputs). The guest never sends a file.

Every check raises ValueError, so a bad call fails before any VM is used.
The manifest (FileRecord) is computed here, on the host, from the bytes the
host itself sent or read.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence

from emberpool._protocol import ProtocolError, check_files, check_relpath
from emberpool._types import FilePolicy, FileRecord

__all__ = ["check_inputs", "check_outputs", "check_request", "manifest", "record"]


def check_inputs(files: Mapping[str, bytes], policy: FilePolicy) -> tuple[tuple[str, bytes], ...]:
    """Validate input files against `policy`: inbound enabled, at most
    policy.max_files files and policy.max_in_bytes bytes in total, and every
    path safe (emberpool._protocol.check_relpath). bytearray and memoryview
    content is copied to bytes. Returns (path, content) pairs."""
    if not policy.inbound:
        raise ValueError("inbound file transfer is not enabled by the pool's FilePolicy")
    if not isinstance(files, Mapping):
        raise ValueError("files must be a mapping of relative path to bytes")
    items: list[tuple[object, object]] = []
    for path, data in files.items():
        if isinstance(data, (bytearray, memoryview)):
            data = bytes(data)
        items.append((path, data))
    try:
        return check_files(items, policy.max_files, policy.max_in_bytes)
    except ProtocolError as e:
        raise ValueError(f"files rejected: {e}") from None


def check_outputs(outputs: Sequence[str], policy: FilePolicy) -> tuple[str, ...]:
    """Validate output paths against `policy`: outbound enabled, at most
    policy.max_files paths, every path safe and listed once. A bare string is
    rejected (it would be read as a list of characters)."""
    if not policy.outbound:
        raise ValueError("outbound file transfer is not enabled by the pool's FilePolicy")
    if isinstance(outputs, (str, bytes)) or not isinstance(outputs, Iterable):
        raise ValueError("outputs must be a list of relative paths")
    out: list[str] = []
    for path in outputs:
        if len(out) >= policy.max_files:
            raise ValueError(f"too many outputs: more than {policy.max_files}")
        try:
            p = check_relpath(path)
        except ProtocolError as e:
            raise ValueError(f"outputs rejected: {e}") from None
        if p in out:
            raise ValueError(f"output listed twice: {p!r}")
        out.append(p)
    return tuple(out)


def check_request(
    policy: FilePolicy | None,
    files: Mapping[str, bytes] | None,
    outputs: Sequence[str] | None,
) -> tuple[tuple[tuple[str, bytes], ...], tuple[str, ...]]:
    """What the pool calls before taking a VM. Without a policy, any `files`
    or `outputs` argument (even an empty one) is refused. Returns the checked
    inputs and output paths; both empty when nothing is to move."""
    if policy is None:
        if files is not None or outputs is not None:
            raise ValueError("file transfer is off: create the pool with files=FilePolicy(...)")
        return (), ()
    if not isinstance(policy, FilePolicy):
        raise TypeError("policy must be a FilePolicy")
    inputs = check_inputs(files, policy) if files is not None else ()
    paths = check_outputs(outputs, policy) if outputs is not None else ()
    return inputs, paths


def record(path: str, data: bytes) -> FileRecord:
    """The host's manifest entry for one file."""
    return FileRecord(path, len(data), hashlib.sha256(data).hexdigest())


def manifest(items: Iterable[tuple[str, bytes]]) -> tuple[FileRecord, ...]:
    """Manifest entries, in the given order."""
    return tuple(record(path, data) for path, data in items)
