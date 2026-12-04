"""Framework-neutral execution layer for the network adapters.

The MCP server and the HTTP server both call this module, so every
interface enforces the same rules. It is a library module, not a server, and
it is internal: it is not exported from `emberpool` (decision D3). Its names
below are the contract the adapters build on.

Public names
------------

`ServiceLimits(max_code_bytes, default_timeout, max_timeout, max_request_bytes)`
    Frozen, validated on creation (TypeError for a wrong type, a bool is not
    a number; ValueError for a value out of range). Defaults:
    MAX_CODE_BYTES (the protocol's cap, also the upper bound), 30 s, 300 s
    (upper bound: the protocol's MAX_TIMEOUT), 16 MiB (upper bound: the
    protocol's request frame cap).

`ExecRequest(code, timeout, files, outputs)`
    Frozen. Build it only with `ExecRequest.parse(obj, limits)`, from an
    already-decoded JSON-like object, or `ExecRequest.from_json(data,
    limits)`, from the raw request body (size checked before it is decoded;
    strict JSON: no NaN or Infinity, no duplicate keys). Input keys:

    - `code`: str, required, at most `limits.max_code_bytes` UTF-8 bytes.
    - `timeout`: number of seconds in (0, `limits.max_timeout`], optional
      (null or absent: `limits.default_timeout`). It is one deadline for
      the wait for a VM and the run, as in `SandboxPool.run`.
    - `files`: object of relative path -> canonical base64 content,
      optional; decoded into `files` as ((path, bytes), ...).
    - `outputs`: list of relative paths, optional.

    null, an empty `files` object and an empty `outputs` list all mean "none".
    Anything else (an unknown key, a wrong type, a bool given as a number,
    NaN, oversized code, a timeout outside the limits, an unsafe path, base64
    that is not canonical, a request larger than `max_request_bytes`) raises
    `RequestError`. There is no network field: the egress policy belongs to
    the server's pool, never to a request.

`RequestError(ValueError)`
    A rejected request. `field` names the offending field ("code",
    "timeout", "files", "outputs", or "request" for the request as a whole)
    and the message is a fixed string chosen by the host: it never repeats
    any part of the request, so adapters may return it to the client as is
    (HTTP 400, or an invalid-params tool error).

`Busy(Exception)`
    No VM became free before the request's deadline (the pool raised
    PoolExhausted); no code ran. Fixed message, and the host facts `ready`,
    `running`, `restoring`, `waiting`, `max_size` from that moment. Adapters
    turn it into HTTP 503 or a tool error.

`Executor(pool, limits=None)`
    Wraps a started `SandboxPool`; the caller owns the pool's lifecycle.
    `await executor.execute(request) -> ExecResponse` re-checks the request
    against this executor's limits and the pool's FilePolicy before any VM
    is taken (RequestError otherwise; with no FilePolicy, any files or
    outputs are refused), then runs it with `SandboxPool.run`. Other errors
    from the pool propagate unchanged: IsolationError (the host could not
    isolate a sandbox) and RuntimeError (the pool is closed) are server
    faults, not client errors.
    `await executor.ready() -> dict` is a JSON-safe readiness report:
    {"ready": bool, "network": str, "files": null | {"inbound",
    "outbound", "max_in_bytes", "max_out_bytes", "max_files"},
    "limits": {"max_code_bytes", "default_timeout", "max_timeout",
    "max_request_bytes"}, "stats": {every PoolStats field}}. "ready" is
    True only while the pool is open and not broken.

`ExecResponse(result)`
    Frozen, wraps the pool's Result. `to_dict()` returns a JSON-safe dict
    (json.dumps works on it as is; all text is valid UTF-8) in which every
    field is labelled by who recorded it:

        {
          "host": {                       # recorded by the host: evidence
            "timed_out": bool,
            "error": null | "timeout" | "agent",
            "trace": {...},               # Trace.to_json(), parsed
            "trace_complete": bool,
            "files_in":  [{"path", "size", "sha256"}, ...],
            "files_out": [{"path", "size", "sha256"}, ...],
            "outputs_refused": {path: "missing" | "not a regular file" | "too large"}
          },
          "guest": {                      # reported by the guest: untrusted
            "stdout": str,
            "stderr": str,
            "exit_code": int,
            "outputs": {path: base64 str} # content written by guest code
          },
          "advisory": {                   # read from the guest's disk: end state only
            "file_changes": [str, ...]
          }
        }

    The split is the point: adapters must never merge guest fields into the
    host section, nor present them with the host's authority. Guest text is
    carried only as string values under "guest", so output shaped like the
    host section cannot change it.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import Any, Final

from emberpool._files import check_request
from emberpool._protocol import (
    MAX_CODE_BYTES,
    MAX_FILES,
    MAX_IN_BYTES,
    MAX_REQUEST_FRAME,
    MAX_TIMEOUT,
    ProtocolError,
    check_files,
    check_relpath,
)
from emberpool._types import FilePolicy, FileRecord, PoolExhausted, Result
from emberpool.pool import DEFAULT_TIMEOUT, SandboxPool

__all__ = [
    "Busy",
    "ExecRequest",
    "ExecResponse",
    "Executor",
    "RequestError",
    "ServiceLimits",
]

DEFAULT_MAX_TIMEOUT: Final = 300.0
DEFAULT_MAX_REQUEST_BYTES: Final = 16 * 1024 * 1024

_REQUEST_KEYS: Final = frozenset({"code", "timeout", "files", "outputs"})
# Longest base64 text for the largest input the protocol allows.
_MAX_B64_CHARS: Final = 4 * ((MAX_IN_BYTES + 2) // 3)


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------


class RequestError(ValueError):
    """A rejected request. `field` names the field; the message is fixed by
    the host and never repeats request content."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(f"{field}: {message}")
        self.field = field


class Busy(Exception):
    """No VM became free before the request's deadline; no code ran. The
    attributes are host facts from that moment (see PoolExhausted)."""

    def __init__(
        self, *, ready: int, running: int, restoring: int, waiting: int, max_size: int | None
    ) -> None:
        super().__init__("no sandbox became free before the deadline")
        self.ready = ready
        self.running = running
        self.restoring = restoring
        self.waiting = waiting
        self.max_size = max_size


# --------------------------------------------------------------------------
# Limits
# --------------------------------------------------------------------------


def _finite(value: int | float) -> bool:
    """math.isfinite, without its OverflowError on an int too large for a
    float (such an int is finite but out of every range here)."""
    if isinstance(value, int):
        return True
    return math.isfinite(value)


def _int_in(name: str, value: object, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    if not lo <= value <= hi:
        raise ValueError(f"{name} must be in {lo}..{hi}: {value}")
    return value


def _seconds(name: str, value: object, hi: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number of seconds")
    if not _finite(value) or not 0 < value <= hi:
        raise ValueError(f"{name} must be in (0, {hi}] seconds: {value!r}")
    return float(value)


@dataclass(frozen=True, slots=True)
class ServiceLimits:
    """What a server accepts per request. Validated on creation."""

    max_code_bytes: int = MAX_CODE_BYTES
    default_timeout: float = DEFAULT_TIMEOUT
    max_timeout: float = DEFAULT_MAX_TIMEOUT
    max_request_bytes: int = DEFAULT_MAX_REQUEST_BYTES

    def __post_init__(self) -> None:
        _int_in("max_code_bytes", self.max_code_bytes, 1, MAX_CODE_BYTES)
        _int_in("max_request_bytes", self.max_request_bytes, 1, MAX_REQUEST_FRAME)
        hi = _seconds("max_timeout", self.max_timeout, MAX_TIMEOUT)
        default = _seconds("default_timeout", self.default_timeout, hi)
        object.__setattr__(self, "max_timeout", hi)
        object.__setattr__(self, "default_timeout", default)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------
# Request
# --------------------------------------------------------------------------


def _reject_constant(value: str) -> Any:
    raise RequestError("request", "is not strict JSON (NaN or Infinity)")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise RequestError("request", "has a duplicate key")
        out[key] = value
    return out


def _utf8_len(field: str, text: str) -> int:
    try:
        return len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise RequestError(field, "is not valid UTF-8 text") from None


def _parse_code(value: object, limits: ServiceLimits) -> tuple[str, int]:
    if not isinstance(value, str):
        raise RequestError("code", "must be a string")
    size = _utf8_len("code", value)
    if size > limits.max_code_bytes:
        raise RequestError("code", f"is larger than {limits.max_code_bytes} bytes")
    return value, size


def _parse_timeout(value: object, limits: ServiceLimits) -> float:
    if value is None:
        return limits.default_timeout
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RequestError("timeout", "must be a number of seconds")
    if not _finite(value) or not 0 < value <= limits.max_timeout:
        raise RequestError("timeout", f"must be in (0, {limits.max_timeout}] seconds")
    return float(value)


def _decode_b64(text: str) -> bytes:
    try:
        raw = text.encode("ascii")
        data = binascii.a2b_base64(raw, strict_mode=True) if raw else b""
    except (UnicodeEncodeError, binascii.Error, ValueError):
        raise RequestError("files", "content is not valid base64") from None
    if base64.b64encode(data) != raw:
        raise RequestError("files", "content is not canonical base64")
    return data


def _parse_files(value: object, budget: int) -> tuple[tuple[tuple[str, bytes], ...], int]:
    """Returns the decoded files and the request bytes they used. Every
    shape and size check runs before any content is decoded."""
    if value is None:
        return (), 0
    if not isinstance(value, dict):
        raise RequestError("files", "must be an object of relative path to base64 content")
    if len(value) > MAX_FILES:
        raise RequestError("files", f"has more than {MAX_FILES} entries")
    used = 0
    for path, text in value.items():
        if not isinstance(path, str):
            raise RequestError("files", "paths must be strings")
        try:
            check_relpath(path)
        except ProtocolError:
            raise RequestError("files", "has a path that is not a safe relative path") from None
        if not isinstance(text, str):
            raise RequestError("files", "content must be a base64 string")
        if len(text) > _MAX_B64_CHARS:
            raise RequestError("files", f"content is larger than {MAX_IN_BYTES} bytes")
        used += len(path) + len(text)
        if used > budget:
            raise RequestError("request", "is larger than the server allows")
    pairs = [(path, _decode_b64(text)) for path, text in value.items()]
    try:
        return check_files(pairs, MAX_FILES, MAX_IN_BYTES), used
    except ProtocolError:
        # Paths and types are already checked: what is left is a path below
        # another file, or the total size.
        raise RequestError(
            "files", f"has a path below another file, or more than {MAX_IN_BYTES} bytes in total"
        ) from None


def _parse_outputs(value: object, budget: int) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise RequestError("outputs", "must be a list of relative paths")
    if len(value) > MAX_FILES:
        raise RequestError("outputs", f"has more than {MAX_FILES} entries")
    out: list[str] = []
    seen: set[str] = set()
    used = 0
    for path in value:
        if not isinstance(path, str):
            raise RequestError("outputs", "paths must be strings")
        try:
            check_relpath(path)
        except ProtocolError:
            raise RequestError("outputs", "has a path that is not a safe relative path") from None
        if path in seen:
            raise RequestError("outputs", "lists a path twice")
        used += len(path)
        if used > budget:
            raise RequestError("request", "is larger than the server allows")
        seen.add(path)
        out.append(path)
    return tuple(out)


@dataclass(frozen=True, slots=True)
class ExecRequest:
    """One validated request. Build it with parse() or from_json()."""

    code: str
    timeout: float
    files: tuple[tuple[str, bytes], ...] = ()
    outputs: tuple[str, ...] = ()

    @classmethod
    def parse(cls, obj: object, limits: ServiceLimits) -> ExecRequest:
        """Validate an untrusted, already-decoded JSON-like object."""
        if not isinstance(limits, ServiceLimits):
            raise TypeError("limits must be a ServiceLimits")
        if not isinstance(obj, dict):
            raise RequestError("request", "must be an object")
        for key in obj:
            if not isinstance(key, str) or key not in _REQUEST_KEYS:
                raise RequestError("request", "has an unknown key")
        if "code" not in obj:
            raise RequestError("code", "is required")
        code, used = _parse_code(obj["code"], limits)
        timeout = _parse_timeout(obj.get("timeout"), limits)
        budget = limits.max_request_bytes - used
        if budget < 0:
            raise RequestError("request", "is larger than the server allows")
        files, used_files = _parse_files(obj.get("files"), budget)
        outputs = _parse_outputs(obj.get("outputs"), budget - used_files)
        return cls(code, timeout, files, outputs)

    @classmethod
    def from_json(cls, data: bytes | str, limits: ServiceLimits) -> ExecRequest:
        """Decode a raw request body (size checked first, strict JSON), then
        parse() it."""
        if not isinstance(limits, ServiceLimits):
            raise TypeError("limits must be a ServiceLimits")
        if isinstance(data, str):
            data = data.encode("utf-8", "surrogatepass")
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes or str")
        if len(data) > limits.max_request_bytes:
            raise RequestError("request", "is larger than the server allows")
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError:
            raise RequestError("request", "is not valid UTF-8") from None
        try:
            obj = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_no_duplicates)
        except json.JSONDecodeError:
            raise RequestError("request", "is not valid JSON") from None
        except RecursionError:
            raise RequestError("request", "is nested too deeply") from None
        return cls.parse(obj, limits)


# --------------------------------------------------------------------------
# Response
# --------------------------------------------------------------------------


def _text(value: str) -> str:
    """Valid UTF-8 text: lone surrogates (possible in a path read from the
    guest's disk) become "?", so the dict always serialises."""
    return value.encode("utf-8", "replace").decode("utf-8") if not value.isascii() else value


def _record(r: FileRecord) -> dict[str, Any]:
    return {"path": r.path, "size": r.size, "sha256": r.sha256}


@dataclass(frozen=True, slots=True)
class ExecResponse:
    """One run's outcome. to_dict() labels every field by who recorded it."""

    result: Result

    def to_dict(self) -> dict[str, Any]:
        r = self.result
        return {
            "host": {
                "timed_out": bool(r.timed_out),
                "error": r.error,
                "trace": json.loads(r.trace.to_json()),
                "trace_complete": bool(r.trace.complete),
                "files_in": [_record(f) for f in r.files_in],
                "files_out": [_record(f) for f in r.files_out],
                "outputs_refused": dict(r.outputs_refused),
            },
            "guest": {
                "stdout": _text(r.stdout),
                "stderr": _text(r.stderr),
                "exit_code": int(r.exit_code),
                "outputs": {
                    path: base64.b64encode(data).decode("ascii") for path, data in r.outputs.items()
                },
            },
            "advisory": {
                "file_changes": [_text(p) for p in r.file_changes],
            },
        }


# --------------------------------------------------------------------------
# Executor
# --------------------------------------------------------------------------


def _pool_policy(pool: SandboxPool) -> FilePolicy | None:
    return pool._file_policy  # same package; the pool has no public accessor in 0.3


def _pool_open(pool: SandboxPool) -> bool:
    return pool._state == "open" and pool._broken is None


def _policy_dict(policy: FilePolicy | None) -> dict[str, Any] | None:
    if policy is None:
        return None
    return {
        "inbound": policy.inbound,
        "outbound": policy.outbound,
        "max_in_bytes": policy.max_in_bytes,
        "max_out_bytes": policy.max_out_bytes,
        "max_files": policy.max_files,
    }


class Executor:
    """Runs validated requests on a started SandboxPool the caller owns."""

    def __init__(self, pool: SandboxPool, limits: ServiceLimits | None = None) -> None:
        if not isinstance(pool, SandboxPool):
            raise TypeError("pool must be an emberpool.SandboxPool")
        if limits is None:
            limits = ServiceLimits()
        if not isinstance(limits, ServiceLimits):
            raise TypeError("limits must be a ServiceLimits")
        self._pool = pool
        self._limits = limits

    @property
    def limits(self) -> ServiceLimits:
        return self._limits

    def _check(self, request: ExecRequest) -> None:
        """Everything a VM would be taken for, checked first: this
        executor's limits (the request may have been parsed with others) and
        the pool's FilePolicy."""
        if not isinstance(request, ExecRequest):
            raise TypeError("request must be an ExecRequest")
        _parse_code(request.code, self._limits)
        _parse_timeout(request.timeout, self._limits)
        policy = _pool_policy(self._pool)
        if request.files and (policy is None or not policy.inbound):
            raise RequestError("files", "input files are not enabled on this server")
        if request.outputs and (policy is None or not policy.outbound):
            raise RequestError("outputs", "output files are not enabled on this server")
        if policy is None:
            return
        try:
            check_request(policy, dict(request.files) if request.files else None, None)
        except ValueError:
            raise RequestError("files", "exceed the server's file limits") from None
        try:
            check_request(policy, None, list(request.outputs) if request.outputs else None)
        except ValueError:
            raise RequestError("outputs", "exceed the server's file limits") from None

    async def execute(self, request: ExecRequest) -> ExecResponse:
        """Validate, then run on a fresh VM. RequestError before any VM is
        taken; Busy if none became free before the deadline."""
        self._check(request)
        try:
            result = await self._pool.run(
                request.code,
                request.timeout,
                files=dict(request.files) if request.files else None,
                outputs=list(request.outputs) if request.outputs else None,
            )
        except PoolExhausted as e:
            raise Busy(
                ready=e.ready,
                running=e.running,
                restoring=e.restoring,
                waiting=e.waiting,
                max_size=e.max_size,
            ) from None
        return ExecResponse(result)

    async def ready(self) -> dict[str, Any]:
        """A JSON-safe readiness report; no I/O."""
        return {
            "ready": _pool_open(self._pool),
            "network": self._pool.network,
            "files": _policy_dict(_pool_policy(self._pool)),
            "limits": self._limits.to_dict(),
            "stats": asdict(self._pool.stats()),
        }
