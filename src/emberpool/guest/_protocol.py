"""vsock wire format between host and guest agent. Frozen contract.

Standard library only, no emberpool imports: the guest agent vendors an exact
copy of this file.

A frame is a 4-byte big-endian unsigned length followed by that many bytes of
UTF-8 JSON. The length is checked against MAX_FRAME before anything is read
or allocated.

Request  {"v": 2, "code": str, "timeout": number, "host_time_ns": int,
          "files": null | {relpath: base64 str, ...}}
Response {"v": 2, "stdout": str, "stderr": str, "exit_code": int}

"host_time_ns" is the host's wall clock (time.time_ns()) taken just before the
request is sent; the agent sets the guest clock to it before running the code,
because a clone restored from an old snapshot resumes with the snapshot's
time. It must be an integer (not a bool) in [HOST_TIME_MIN_NS, HOST_TIME_MAX_NS).

"files" carries input files pushed by the host: absent or null for none,
otherwise an object of 1..MAX_FILES entries mapping a relative path (see
check_relpath) to its content in canonical standard base64, at most
MAX_IN_BYTES decoded in total. The agent writes them under
GUEST_WORKDIR/IN_DIR before the code starts. Nothing about files ever travels
from the guest to the host: outputs are read by the host from the scratch
drive after the VM is killed, at GUEST_WORKDIR/OUT_DIR.

Requests may be larger than responses (MAX_REQUEST_FRAME, read only by the
agent) so that the largest code plus the largest inputs always fit; the host
reads responses with MAX_FRAME. Decoding is strict: exact key sets, exact
types, no NaN or Infinity, no duplicate keys, unknown versions (including v1)
rejected.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import math
import re
import socket
import struct
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = [
    "PROTOCOL_VERSION",
    "HEADER_SIZE",
    "MAX_FRAME",
    "MAX_REQUEST_FRAME",
    "MAX_CODE_BYTES",
    "MAX_OUTPUT_BYTES",
    "MAX_TIMEOUT",
    "HOST_TIME_MIN_NS",
    "HOST_TIME_MAX_NS",
    "MAX_IN_BYTES",
    "MAX_FILES",
    "MAX_PATH_DEPTH",
    "MAX_COMPONENT_CHARS",
    "GUEST_WORKDIR",
    "IN_DIR",
    "OUT_DIR",
    "ProtocolError",
    "Request",
    "Response",
    "check_relpath",
    "check_files",
    "frame",
    "parse_header",
    "encode_request",
    "decode_request",
    "encode_response",
    "decode_response",
    "read_frame",
    "recv_frame",
]

PROTOCOL_VERSION = 2
HEADER_SIZE = 4
_HEADER = struct.Struct(">I")

# Hard ceiling on one frame's payload.
MAX_FRAME = 16 * 1024 * 1024
# Limits on the content. The agent must truncate stdout and stderr to
# MAX_OUTPUT_BYTES of UTF-8 each so a response always fits in MAX_FRAME, even
# when every character is JSON-escaped (up to 6 bytes each).
MAX_CODE_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_TIMEOUT = 24 * 3600.0
_EXIT_CODE_RANGE = (-(2**31), 2**31 - 1)
# Sane bounds for host_time_ns: 2020-01-01T00:00:00Z inclusive to
# 2100-01-01T00:00:00Z exclusive, in nanoseconds since the epoch.
HOST_TIME_MIN_NS = 1_577_836_800 * 10**9
HOST_TIME_MAX_NS = 4_102_444_800 * 10**9

# File transfer. Protocol-level ceilings; a pool's FilePolicy is lower or equal.
MAX_IN_BYTES = 8 * 1024 * 1024  # decoded input bytes per request, all files
MAX_FILES = 256  # input files per request
MAX_PATH_DEPTH = 8
MAX_COMPONENT_CHARS = 64
_COMPONENT_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
# Each run's working directory in the guest (on the overlay, so on the
# scratch drive's upper layer) and its input and output folders.
GUEST_WORKDIR = "/tmp/ep-run"
IN_DIR = "in"
OUT_DIR = "out"


def _b64_len(n: int) -> int:
    return 4 * ((n + 2) // 3)


# Largest request: code with every byte JSON-escaped (6 bytes each), every
# input byte base64-encoded, and per file the quoted path, key syntax and
# padding. Requests are read only by the agent; the host never reads one.
_MAX_PATH_CHARS = MAX_PATH_DEPTH * (MAX_COMPONENT_CHARS + 1)
_REQUEST_WORST = 6 * MAX_CODE_BYTES + _b64_len(MAX_IN_BYTES) + MAX_FILES * (_MAX_PATH_CHARS + 16) + 1024
MAX_REQUEST_FRAME = 20 * 1024 * 1024
assert _REQUEST_WORST <= MAX_REQUEST_FRAME

_REQUEST_KEYS = frozenset({"v", "code", "timeout", "host_time_ns", "files"})
_REQUEST_REQUIRED = frozenset({"v", "code", "timeout", "host_time_ns"})
_RESPONSE_KEYS = frozenset({"v", "stdout", "stderr", "exit_code"})


class ProtocolError(ValueError):
    """Malformed, oversized or unsupported frame."""


@dataclass(frozen=True, slots=True)
class Request:
    code: str
    timeout: float
    host_time_ns: int
    # Input files as (relpath, content), already validated by check_files.
    files: tuple[tuple[str, bytes], ...] = ()


@dataclass(frozen=True, slots=True)
class Response:
    stdout: str
    stderr: str
    exit_code: int


# --------------------------------------------------------------------------
# Framing
# --------------------------------------------------------------------------


def frame(payload: bytes, max_size: int = MAX_FRAME) -> bytes:
    """Prefix a payload with its length."""
    if not 0 < len(payload) <= max_size:
        raise ProtocolError(f"frame payload size {len(payload)} out of range 1..{max_size}")
    return _HEADER.pack(len(payload)) + payload


def parse_header(header: bytes, max_size: int = MAX_FRAME) -> int:
    """Return the payload length from a 4-byte header, rejecting bad sizes."""
    if len(header) != HEADER_SIZE:
        raise ProtocolError(f"short frame header: {len(header)} bytes")
    (length,) = _HEADER.unpack(header)
    if length == 0:
        raise ProtocolError("empty frame")
    if length > max_size:
        raise ProtocolError(f"frame too large: {length} > {max_size}")
    return length


async def read_frame(reader: asyncio.StreamReader, max_size: int = MAX_FRAME) -> bytes:
    """Read one frame payload. Callers bound the wait with a timeout."""
    try:
        header = await reader.readexactly(HEADER_SIZE)
        length = parse_header(header, max_size)
        return await reader.readexactly(length)
    except asyncio.IncompleteReadError as e:
        raise ProtocolError(f"short read: got {len(e.partial)} of {e.expected} bytes") from None


def _recv_exactly(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(n - len(buf), 65536))
        if not chunk:
            raise ProtocolError(f"short read: got {len(buf)} of {n} bytes")
        buf += chunk
    return bytes(buf)


def recv_frame(sock: socket.socket, max_size: int = MAX_FRAME) -> bytes:
    """Blocking read of one frame payload. Callers set a socket timeout."""
    length = parse_header(_recv_exactly(sock, HEADER_SIZE), max_size)
    return _recv_exactly(sock, length)


# --------------------------------------------------------------------------
# Payloads
# --------------------------------------------------------------------------


def _reject_constant(value: str) -> Any:
    raise ProtocolError(f"non-finite number: {value}")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ProtocolError(f"duplicate key: {key!r}")
        out[key] = value
    return out


def _loads(payload: bytes) -> dict[str, Any]:
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        raise ProtocolError("payload is not valid UTF-8") from None
    try:
        data = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_no_duplicates)
    except json.JSONDecodeError as e:
        raise ProtocolError(f"invalid JSON: {e.msg}") from None
    except RecursionError:
        raise ProtocolError("JSON nested too deeply") from None
    if not isinstance(data, dict):
        raise ProtocolError("payload must be a JSON object")
    return data


def _dumps(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")


def _check_version(data: dict[str, Any]) -> None:
    v = data["v"]
    if isinstance(v, bool) or v != PROTOCOL_VERSION:
        raise ProtocolError(f"unsupported protocol version: {v!r}")


def _check_str(name: str, value: object, max_bytes: int) -> str:
    if not isinstance(value, str):
        raise ProtocolError(f"{name} must be a string")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise ProtocolError(f"{name} contains lone surrogates") from None
    if size > max_bytes:
        raise ProtocolError(f"{name} too large: {size} > {max_bytes} bytes")
    return value


def _check_timeout(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ProtocolError("timeout must be a number")
    if not math.isfinite(value) or not 0 < value <= MAX_TIMEOUT:
        raise ProtocolError(f"timeout out of range: {value!r}")
    return float(value)


def _check_host_time(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ProtocolError("host_time_ns must be an integer")
    if not HOST_TIME_MIN_NS <= value < HOST_TIME_MAX_NS:
        raise ProtocolError(f"host_time_ns out of range: {value}")
    return value


def _check_exit_code(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ProtocolError("exit_code must be an integer")
    lo, hi = _EXIT_CODE_RANGE
    if not lo <= value <= hi:
        raise ProtocolError(f"exit_code out of range: {value}")
    return value


def check_relpath(path: object) -> str:
    """Return `path` if it is a safe relative file path, else raise
    ProtocolError. Safe means: a str in normal form (no leading or trailing
    slash, no empty, "." or ".." components), 1..MAX_PATH_DEPTH components,
    each 1..MAX_COMPONENT_CHARS characters of [A-Za-z0-9._-] and not made of
    dots only. Used by the host before sending and by the agent on receipt."""
    if not isinstance(path, str):
        raise ProtocolError("file path must be a string")
    if not 0 < len(path) <= _MAX_PATH_CHARS:
        raise ProtocolError(f"file path length out of range: {len(path)}")
    parts = path.split("/")
    if len(parts) > MAX_PATH_DEPTH:
        raise ProtocolError(f"file path deeper than {MAX_PATH_DEPTH}: {path!r}")
    for part in parts:
        if _COMPONENT_RE.fullmatch(part) is None:
            raise ProtocolError(f"bad file path component in {path!r}")
        if part.strip(".") == "":
            raise ProtocolError(f"dot-only file path component in {path!r}")
    return path


def check_files(
    items: Iterable[tuple[object, object]], max_files: int = MAX_FILES, max_bytes: int = MAX_IN_BYTES
) -> tuple[tuple[str, bytes], ...]:
    """Validate (path, content) pairs: at most `max_files`, each path safe
    (check_relpath), no duplicates, no path that is also the parent folder of
    another, content bytes, at most `max_bytes` in total. Returns them as a
    tuple of (str, bytes) in the given order. Raises ProtocolError."""
    out: list[tuple[str, bytes]] = []
    seen: set[str] = set()
    total = 0
    for path, data in items:
        if len(out) >= max_files:
            raise ProtocolError(f"too many files: more than {max_files}")
        p = check_relpath(path)
        if p in seen:
            raise ProtocolError(f"duplicate file path: {p!r}")
        if not isinstance(data, bytes):
            raise ProtocolError(f"content of {p!r} must be bytes")
        total += len(data)
        if total > max_bytes:
            raise ProtocolError(f"files too large: more than {max_bytes} bytes in total")
        seen.add(p)
        out.append((p, data))
    for p in seen:
        parts = p.split("/")
        for i in range(1, len(parts)):
            if "/".join(parts[:i]) in seen:
                raise ProtocolError(f"file path {p!r} is below another file")
    return tuple(out)


def _encode_files(files: Mapping[str, bytes] | None) -> dict[str, str] | None:
    if files is None:
        return None
    if not isinstance(files, Mapping):
        raise ProtocolError("files must be a mapping of path to bytes")
    checked = check_files(files.items())
    if not checked:
        return None
    return {p: base64.b64encode(data).decode("ascii") for p, data in checked}


def _decode_files(value: object) -> tuple[tuple[str, bytes], ...]:
    if value is None:
        return ()
    if not isinstance(value, dict) or not value:
        raise ProtocolError("files must be null or a non-empty object")
    if len(value) > MAX_FILES:
        raise ProtocolError(f"too many files: {len(value)} > {MAX_FILES}")
    limit = _b64_len(MAX_IN_BYTES)
    pairs: list[tuple[object, object]] = []
    for path, text in value.items():
        check_relpath(path)
        if not isinstance(text, str):
            raise ProtocolError(f"content of {path!r} must be a base64 string")
        if len(text) > limit:
            raise ProtocolError(f"content of {path!r} too large")
        try:
            raw = text.encode("ascii")
            data = binascii.a2b_base64(raw, strict_mode=True) if raw else b""
        except (UnicodeEncodeError, binascii.Error, ValueError):
            raise ProtocolError(f"content of {path!r} is not valid base64") from None
        if base64.b64encode(data) != raw:
            raise ProtocolError(f"content of {path!r} is not canonical base64")
        pairs.append((path, data))
    return check_files(pairs)


def encode_request(
    code: str,
    timeout: float,
    host_time_ns: int | None = None,
    files: Mapping[str, bytes] | None = None,
) -> bytes:
    """Build a complete request frame (header included). `host_time_ns`
    defaults to time.time_ns() now; senders pass it explicitly when they
    encode just before sending. `files` maps relative paths to content (see
    check_files); None or empty sends no files."""
    if host_time_ns is None:
        host_time_ns = time.time_ns()
    req = Request(
        _check_str("code", code, MAX_CODE_BYTES),
        _check_timeout(timeout),
        _check_host_time(host_time_ns),
    )
    return frame(
        _dumps(
            {
                "v": PROTOCOL_VERSION,
                "code": req.code,
                "timeout": req.timeout,
                "host_time_ns": req.host_time_ns,
                "files": _encode_files(files),
            }
        ),
        MAX_REQUEST_FRAME,
    )


def decode_request(payload: bytes) -> Request:
    """Validate a request payload (header already stripped)."""
    if len(payload) > MAX_REQUEST_FRAME:
        raise ProtocolError(f"request too large: {len(payload)} > {MAX_REQUEST_FRAME}")
    data = _loads(payload)
    keys = set(data)
    if not _REQUEST_REQUIRED <= keys or not keys <= _REQUEST_KEYS:
        raise ProtocolError(f"bad request keys: {sorted(keys)}")
    _check_version(data)
    return Request(
        _check_str("code", data["code"], MAX_CODE_BYTES),
        _check_timeout(data["timeout"]),
        _check_host_time(data["host_time_ns"]),
        _decode_files(data.get("files")),
    )


def encode_response(stdout: str, stderr: str, exit_code: int) -> bytes:
    """Build a complete response frame (header included). The caller truncates
    stdout and stderr to MAX_OUTPUT_BYTES first."""
    resp = Response(
        _check_str("stdout", stdout, MAX_OUTPUT_BYTES),
        _check_str("stderr", stderr, MAX_OUTPUT_BYTES),
        _check_exit_code(exit_code),
    )
    return frame(
        _dumps(
            {
                "v": PROTOCOL_VERSION,
                "stdout": resp.stdout,
                "stderr": resp.stderr,
                "exit_code": resp.exit_code,
            }
        )
    )


def decode_response(payload: bytes) -> Response:
    """Validate a response payload (header already stripped). Untrusted input."""
    data = _loads(payload)
    if set(data) != _RESPONSE_KEYS:
        raise ProtocolError(f"bad response keys: {sorted(data)}")
    _check_version(data)
    return Response(
        _check_str("stdout", data["stdout"], MAX_OUTPUT_BYTES),
        _check_str("stderr", data["stderr"], MAX_OUTPUT_BYTES),
        _check_exit_code(data["exit_code"]),
    )
