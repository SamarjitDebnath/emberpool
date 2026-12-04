"""Tamper-evident export of a run's trace as hash-chained JSON lines.

Format "emberpool-trace-export/1", one JSON object per line, each line ending
in "\\n":

    {"schema":"emberpool-trace-export/1"}
    {"seq":0,"event":{...},"prev":"<hex>","hash":"<hex>"}
    ...
    {"type":"end","count":N,"complete":true,"head":"<hex>","hmac":"<hex>"}

Each event is the event's own `to_dict()` form. The chain, with digests as
raw 32-byte values and canonical JSON as sorted keys, no spaces, UTF-8, no
NaN:

    prev_0 = sha256(b"emberpool-trace-v1" || run_id)
    hash_n = sha256(prev_n || canonical_json({"seq": n, "run_id": run_id, "event": event_n}))
    prev_n+1 = hash_n
    head   = sha256(prev_N || canonical_json({"type": "end", "count": N,
                                              "complete": complete, "run_id": run_id}))
    hmac   = HMAC-SHA256(key, head)          (only when a key is given)

The end record is the last link, so `head` covers the count and the
`complete` flag as well as every event and its position. Without a key the
chain detects accidental damage and any edit made by someone who does not
recompute it; to detect a deliberate editor, use a key or keep `head`
somewhere the editor cannot reach.

Only host-recorded data is exported: the input is a `Trace`, which holds
host-observed events only (docs/40-rules.md rule 17).

`verify_jsonl` treats its input as hostile: size and line count are bounded,
JSON is strict (no duplicate keys, no NaN or Infinity, exact key sets), every
event must parse as a valid trace event in its canonical form, and failures
return a fixed reason rather than raising.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import json
import re
from dataclasses import dataclass
from typing import Any

from emberpool._types import Trace, _event_from_dict
from emberpool.trace import MAX_EVENTS_PER_VM

__all__ = [
    "EXPORT_SCHEMA",
    "MAX_EXPORT_BYTES",
    "MAX_EXPORT_LINES",
    "MAX_LINE_BYTES",
    "VerifyResult",
    "export_jsonl",
    "verify_jsonl",
]

EXPORT_SCHEMA = "emberpool-trace-export/1"
_CHAIN_TAG = b"emberpool-trace-v1"

# Bounds (rule 13). A trace holds at most MAX_EVENTS_PER_VM events; add the
# schema and end lines. One event line stays well under MAX_LINE_BYTES: the
# longest field is a DNS name of at most 1024 printable ASCII characters,
# which JSON escaping at most doubles.
MAX_EXPORT_LINES = MAX_EVENTS_PER_VM + 2
MAX_LINE_BYTES = 8192
MAX_EXPORT_BYTES = 256 * 1024 * 1024

# Hashed and may be logged, so a fixed pattern: 1-128 chars, alphanumerics
# and ".", "_", "-", starting with an alphanumeric. A UUID fits.
_RUN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_HEX_RE = re.compile(r"[0-9a-f]{64}")

_MIN_KEY_BYTES = 16
_MAX_KEY_BYTES = 1024

_SCHEMA_KEYS = frozenset({"schema"})
_EVENT_KEYS = frozenset({"seq", "event", "prev", "hash"})
_END_KEYS = frozenset({"type", "count", "complete", "head"})
_END_KEYS_HMAC = _END_KEYS | {"hmac"}

# Fixed failure reasons. Never guest or input text.
R_OK = "ok"
R_TOO_LARGE = "too large"
R_TOO_MANY_LINES = "too many lines"
R_MALFORMED = "malformed"
R_BAD_SCHEMA = "bad schema line"
R_BAD_EVENT = "bad event line"
R_BAD_SEQ = "bad sequence"
R_BROKEN_CHAIN = "broken chain"
R_MISSING_END = "missing end line"
R_BAD_END = "bad end line"
R_BAD_COUNT = "count mismatch"
R_BAD_HEAD = "head mismatch"
R_MISSING_HMAC = "missing hmac"
R_UNEXPECTED_HMAC = "unexpected hmac"
R_BAD_HMAC = "hmac mismatch"


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """Outcome of `verify_jsonl`.

    ok is True only if every check passed. count and complete come from the
    verified export and are 0 and False when ok is False. reason is "ok" or
    one fixed failure reason."""

    ok: bool
    count: int
    complete: bool
    reason: str


def _validate_run_id(run_id: object) -> bytes:
    if not isinstance(run_id, str) or _RUN_ID_RE.fullmatch(run_id) is None:
        raise ValueError("run_id must be 1-128 chars of A-Z a-z 0-9 . _ - starting with an alphanumeric")
    return run_id.encode("ascii")


def _validate_key(key: object) -> bytes | None:
    if key is None:
        return None
    if not isinstance(key, bytes):
        raise TypeError("key must be bytes or None")
    if not _MIN_KEY_BYTES <= len(key) <= _MAX_KEY_BYTES:
        raise ValueError(f"key must be {_MIN_KEY_BYTES}-{_MAX_KEY_BYTES} bytes")
    return key


def _canonical(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _line(obj: dict[str, Any]) -> str:
    # Same canonical form as hashed, so the export is stable byte for byte.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _genesis(run_id: str) -> bytes:
    return hashlib.sha256(_CHAIN_TAG + run_id.encode("ascii")).digest()


def _link(prev: bytes, seq: int, run_id: str, event: dict[str, Any]) -> bytes:
    return hashlib.sha256(prev + _canonical({"seq": seq, "run_id": run_id, "event": event})).digest()


def _head(prev: bytes, count: int, complete: bool, run_id: str) -> bytes:
    end = {"type": "end", "count": count, "complete": complete, "run_id": run_id}
    return hashlib.sha256(prev + _canonical(end)).digest()


def export_jsonl(trace: Trace, *, run_id: str, key: bytes | None = None) -> str:
    """Export a trace as hash-chained JSON lines (format "emberpool-trace-export/1").

    run_id names the run and is bound into every hash, so an export cannot be
    passed off as another run's. With a key (16-1024 bytes) the end line
    carries an HMAC-SHA256 of the head. Raises ValueError or TypeError on an
    invalid run_id or key, or a trace beyond the export bounds."""
    _validate_run_id(run_id)
    k = _validate_key(key)
    if not isinstance(trace, Trace):
        raise TypeError("trace must be an emberpool Trace")
    if len(trace.events) > MAX_EXPORT_LINES - 2:
        raise ValueError("trace has more events than an export may hold")

    lines = [_line({"schema": EXPORT_SCHEMA})]
    prev = _genesis(run_id)
    for seq, ev in enumerate(trace.events):
        event = ev.to_dict()
        digest = _link(prev, seq, run_id, event)
        lines.append(_line({"seq": seq, "event": event, "prev": prev.hex(), "hash": digest.hex()}))
        prev = digest
    count = len(trace.events)
    head = _head(prev, count, trace.complete, run_id)
    end: dict[str, Any] = {"type": "end", "count": count, "complete": trace.complete, "head": head.hex()}
    if k is not None:
        end["hmac"] = _hmac.new(k, head, hashlib.sha256).hexdigest()
    lines.append(_line(end))

    for line in lines:
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            raise ValueError("trace event too large to export")
    text = "\n".join(lines) + "\n"
    if len(text.encode("utf-8")) > MAX_EXPORT_BYTES:
        raise ValueError("trace too large to export")
    return text


# --------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------


class _Reject(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def _no_constants(_: str) -> Any:
    raise ValueError("non-finite number")


def _parse(line: str) -> dict[str, Any]:
    if len(line.encode("utf-8")) > MAX_LINE_BYTES:
        raise _Reject(R_TOO_LARGE)
    try:
        obj = json.loads(line, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except (ValueError, RecursionError):
        raise _Reject(R_MALFORMED) from None
    if not isinstance(obj, dict):
        raise _Reject(R_MALFORMED)
    # Lines are byte-canonical: no other spacing, key order or number form.
    try:
        canonical = _line(obj)
    except (ValueError, RecursionError):
        raise _Reject(R_MALFORMED) from None
    if canonical != line:
        raise _Reject(R_MALFORMED)
    return obj


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_hex(v: object) -> bool:
    return isinstance(v, str) and _HEX_RE.fullmatch(v) is not None


def _canonical_event(raw: object) -> dict[str, Any]:
    """The event in its canonical dict form, or reject. The event must be
    exactly what a valid Trace event serialises to."""
    try:
        event = _event_from_dict(raw).to_dict()
    except (ValueError, TypeError):
        raise _Reject(R_BAD_EVENT) from None
    if event != raw:
        raise _Reject(R_BAD_EVENT)
    return event


def _verify(text: str | bytes, run_id: str, key: bytes | None) -> VerifyResult:
    if isinstance(text, bytes):
        if len(text) > MAX_EXPORT_BYTES:
            raise _Reject(R_TOO_LARGE)
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError:
            raise _Reject(R_MALFORMED) from None
    elif not isinstance(text, str):
        raise _Reject(R_MALFORMED)
    # A str's UTF-8 form is at least as long as the str, so this rejects
    # early; the per-line check below bounds the rest.
    if len(text) > MAX_EXPORT_BYTES:
        raise _Reject(R_TOO_LARGE)
    if text.count("\n") > MAX_EXPORT_LINES:
        raise _Reject(R_TOO_MANY_LINES)
    if not text.endswith("\n"):
        raise _Reject(R_MALFORMED)
    lines = text[:-1].split("\n")
    if len(lines) < 2:
        raise _Reject(R_MISSING_END)

    if _parse(lines[0]) != {"schema": EXPORT_SCHEMA}:
        raise _Reject(R_BAD_SCHEMA)

    prev = _genesis(run_id)
    seq = 0
    end: dict[str, Any] | None = None
    for idx, line in enumerate(lines[1:], start=1):
        obj = _parse(line)
        if obj.get("type") == "end":
            if idx != len(lines) - 1:
                raise _Reject(R_BAD_END)  # anything after the end line
            end = obj
            break
        if obj.keys() != _EVENT_KEYS:
            raise _Reject(R_BAD_EVENT)
        if not _is_int(obj["seq"]) or obj["seq"] != seq:
            raise _Reject(R_BAD_SEQ)
        if not _is_hex(obj["prev"]) or not _is_hex(obj["hash"]):
            raise _Reject(R_BAD_EVENT)
        event = _canonical_event(obj["event"])
        if not _hmac.compare_digest(obj["prev"], prev.hex()):
            raise _Reject(R_BROKEN_CHAIN)
        digest = _link(prev, seq, run_id, event)
        if not _hmac.compare_digest(obj["hash"], digest.hex()):
            raise _Reject(R_BROKEN_CHAIN)
        prev = digest
        seq += 1

    if end is None:
        raise _Reject(R_MISSING_END)
    if end.keys() not in (_END_KEYS, _END_KEYS_HMAC):
        raise _Reject(R_BAD_END)
    count, complete, head_hex = end["count"], end["complete"], end["head"]
    if not _is_int(count) or not isinstance(complete, bool) or not _is_hex(head_hex):
        raise _Reject(R_BAD_END)
    if count != seq:
        raise _Reject(R_BAD_COUNT)
    head = _head(prev, count, complete, run_id)
    if not _hmac.compare_digest(head_hex, head.hex()):
        raise _Reject(R_BAD_HEAD)
    if key is None:
        if "hmac" in end:
            raise _Reject(R_UNEXPECTED_HMAC)
    else:
        if "hmac" not in end:
            raise _Reject(R_MISSING_HMAC)
        if not _is_hex(end["hmac"]):
            raise _Reject(R_BAD_END)
        expected = _hmac.new(key, head, hashlib.sha256).hexdigest()
        if not _hmac.compare_digest(end["hmac"], expected):
            raise _Reject(R_BAD_HMAC)
    return VerifyResult(True, count, complete, R_OK)


def verify_jsonl(text: str | bytes, *, run_id: str, key: bytes | None = None) -> VerifyResult:
    """Verify an export made by `export_jsonl` for this run_id (and key).

    The text is treated as hostile: it never raises because of it, and
    returns ok=False with a fixed reason instead. It raises ValueError or
    TypeError only for an invalid run_id or key, which are the caller's.
    If a key is given the export must carry a matching HMAC; if none is
    given it must carry none."""
    _validate_run_id(run_id)
    k = _validate_key(key)
    try:
        return _verify(text, run_id, k)
    except _Reject as exc:
        return VerifyResult(False, 0, False, exc.reason)
