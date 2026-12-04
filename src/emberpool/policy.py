"""Policy files: a deployment's network allowlist, limits, file transfer and
pool shape in one TOML file, so they can be reviewed like code.

    schema = 1

    [network]
    allow = ["pypi.org"]          # empty or absent: deny

    [pool]
    size = 4                      # or max_size (with min_size, low_water,
                                  # refill_concurrency, idle_ttl)
    template_max_age = 86400      # optional, seconds

    [limits]
    vcpus = 1
    memory_mib = 512

    [files]                       # absent: no file transfer
    inbound = false
    outbound = false
    max_in_bytes = 8388608
    max_out_bytes = 8388608
    max_files = 64

    [service]
    default_timeout = 30
    max_timeout = 300
    max_code_bytes = 1048576

Parsing is strict: an unknown table or key, a wrong type (a bool is never a
number), or a value out of range raises ValueError naming the key and, where
it can be found, its line. A file is read only if it is a regular file (not a
symlink), owned by root or the current user, not writable by group or others,
and at most 64 KiB, the same checks as the emberpool config file.
"""

from __future__ import annotations

import math
import os
import re
import stat
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any

from emberpool._protocol import MAX_CODE_BYTES, MAX_TIMEOUT
from emberpool._settings import _SIZES, Settings
from emberpool._types import FilePolicy, NetworkPolicy
from emberpool.pool import (
    DEFAULT_MIN_SIZE,
    DEFAULT_TIMEOUT,
    MAX_IDLE_TTL,
    MAX_POOL_SIZE,
    MAX_REFILL_CONCURRENCY,
    MAX_TEMPLATE_AGE,
)

__all__ = ["Policy", "SCHEMA_VERSION", "MAX_POLICY_BYTES"]

SCHEMA_VERSION = 1
MAX_POLICY_BYTES = 64 * 1024

# Defaults for [service] when a key is absent.
DEFAULT_MAX_TIMEOUT = 300.0

# Every table and key a schema 1 file may hold.
_SCHEMA: dict[str, tuple[str, ...]] = {
    "network": ("allow",),
    "pool": ("size", "min_size", "max_size", "low_water", "refill_concurrency", "idle_ttl", "template_max_age"),
    "limits": ("vcpus", "memory_mib"),
    "files": ("inbound", "outbound", "max_in_bytes", "max_out_bytes", "max_files"),
    "service": ("default_timeout", "max_timeout", "max_code_bytes"),
}
_ELASTIC = ("min_size", "max_size", "low_water", "refill_concurrency", "idle_ttl")
_MAX_ALLOW = 1024


# -- line lookup, for error messages only ---------------------------------------

_BARE = r"[A-Za-z0-9_-]+"
_QUOTED = r'"(?:[^"\\]|\\.)*"|\'[^\']*\''
_KEY_PART = rf"\s*(?:{_BARE}|{_QUOTED})\s*"
_DOTTED = rf"{_KEY_PART}(?:\.{_KEY_PART})*"
_HEADER_RE = re.compile(rf"\[\[?({_DOTTED})\]\]?\s*(?:#.*)?")
_KEYLINE_RE = re.compile(rf"({_DOTTED})=")
_PART_RE = re.compile(rf"\s*({_BARE}|{_QUOTED})\s*")


def _key_parts(dotted: str) -> tuple[str, ...]:
    parts: list[str] = []
    for m in _PART_RE.finditer(dotted):
        part = m.group(1)
        if part[0] in "\"'":
            part = part[1:-1]
        parts.append(part)
    return tuple(parts)


def _line_index(text: str) -> dict[tuple[str, ...], int]:
    """Key path -> first line it appears on (1-based). A best-effort scan used
    only to point error messages at a line; tomllib does the real parsing."""
    out: dict[tuple[str, ...], int] = {}
    table: tuple[str, ...] = ()
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _HEADER_RE.fullmatch(line)
        if m is not None:
            table = _key_parts(m.group(1))
            out.setdefault(table, n)
            continue
        m = _KEYLINE_RE.match(line)
        if m is not None:
            path = table + _key_parts(m.group(1))
            for i in range(1, len(path) + 1):
                out.setdefault(path[:i], n)
    return out


# -- the policy ------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Policy:
    """A parsed, validated policy file. Build one with Policy.load or
    Policy.parse; every value has already been checked.

    network:          the egress allowlist.
    size:             fixed pool size, or None for an elastic pool.
    elastic:          the elastic arguments that were given (max_size and
                      any of min_size, low_water, refill_concurrency, idle_ttl).
    template_max_age: seconds, or None.
    vcpus, memory_mib: guest shape, or None to leave Settings as they are.
    files:            a FilePolicy, or None when [files] is absent (no transfer).
    default_timeout, max_timeout, max_code_bytes: limits for a service layer.
    """

    network: NetworkPolicy
    size: int | None
    elastic: Mapping[str, int | float]
    template_max_age: float | None
    vcpus: int | None
    memory_mib: int | None
    files: FilePolicy | None
    default_timeout: float
    max_timeout: float
    max_code_bytes: int
    source: str = field(default="<string>", compare=False)

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> Policy:
        """Read and parse a policy file. Raises ValueError if the file is not
        a private regular file of at most MAX_POLICY_BYTES, or is not a valid
        schema 1 policy."""
        p = Path(path)
        where = f"policy file {str(p)!r}"
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        except OSError as e:
            raise ValueError(f"cannot open {where}: {e.strerror}") from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"{where} is not a regular file")
            if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
                raise ValueError(f"{where} must be owned by root or this user and writable only by its owner")
            if st.st_size > MAX_POLICY_BYTES:
                raise ValueError(f"{where} is larger than {MAX_POLICY_BYTES} bytes")
            data = os.read(fd, MAX_POLICY_BYTES + 1)
        finally:
            os.close(fd)
        if len(data) > MAX_POLICY_BYTES:
            raise ValueError(f"{where} is larger than {MAX_POLICY_BYTES} bytes")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError(f"{where} is not valid UTF-8") from None
        return cls.parse(text, source=str(p))

    @classmethod
    def parse(cls, text: str, *, source: str = "<string>") -> Policy:
        """Parse a policy from TOML text. Raises ValueError naming the key and
        line of the first problem."""
        if not isinstance(text, str):
            raise TypeError("policy text must be a str")
        if len(text.encode("utf-8", "surrogatepass")) > MAX_POLICY_BYTES:
            raise ValueError(f"policy {source} is larger than {MAX_POLICY_BYTES} bytes")
        try:
            doc = tomllib.loads(text)
        except tomllib.TOMLDecodeError as e:
            raise ValueError(f"policy {source} is not valid TOML: {e}") from None
        return _Parser(doc, _line_index(text), source).policy()

    def pool_kwargs(self) -> dict[str, Any]:
        """Keyword arguments for SandboxPool: network, size or the elastic
        arguments, files and template_max_age. Settings are separate (see
        settings())."""
        out: dict[str, Any] = {"network": str(self.network)}
        if self.size is not None:
            out["size"] = self.size
        else:
            out.update(self.elastic)
        out["files"] = self.files
        out["template_max_age"] = self.template_max_age
        return out

    def settings(self, base: Settings | None = None) -> Settings:
        """`base` (or empty Settings) with vcpus and memory_mib from [limits]
        where the file sets them; the file wins over `base`."""
        if base is None:
            base = Settings()
        if not isinstance(base, Settings):
            raise TypeError("base must be an emberpool.Settings or None")
        changes: dict[str, int] = {}
        if self.vcpus is not None:
            changes["vcpus"] = self.vcpus
        if self.memory_mib is not None:
            changes["memory_mib"] = self.memory_mib
        return replace(base, **changes)  # type: ignore[arg-type]

    def service_limits(self) -> dict[str, int | float]:
        """Plain values for a service layer: default_timeout and max_timeout
        (seconds) and max_code_bytes."""
        return {
            "default_timeout": self.default_timeout,
            "max_timeout": self.max_timeout,
            "max_code_bytes": self.max_code_bytes,
        }


class _Parser:
    def __init__(self, doc: dict[str, Any], lines: dict[tuple[str, ...], int], source: str) -> None:
        self.doc = doc
        self.lines = lines
        self.source = source

    def error(self, path: tuple[str, ...], message: str) -> ValueError:
        key = ".".join(path)
        line = self.lines.get(path)
        at = f"line {line}: " if line is not None else ""
        return ValueError(f"policy {self.source}: {at}{key}: {message}")

    # -- typed getters ---------------------------------------------------

    def integer(self, table: dict[str, Any], path: tuple[str, ...], lo: int, hi: int) -> int:
        value = table[path[-1]]
        if isinstance(value, bool) or not isinstance(value, int):
            raise self.error(path, f"must be an integer, not {_kind(value)}")
        if not lo <= value <= hi:
            raise self.error(path, f"must be in {lo}..{hi}: {value}")
        return value

    def seconds(self, table: dict[str, Any], path: tuple[str, ...], hi: float) -> float:
        value = table[path[-1]]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise self.error(path, f"must be a number of seconds, not {_kind(value)}")
        if not math.isfinite(value) or not 0 < value <= hi:
            raise self.error(path, f"must be in (0, {hi:g}] seconds: {value!r}")
        return float(value)

    def boolean(self, table: dict[str, Any], path: tuple[str, ...]) -> bool:
        value = table[path[-1]]
        if not isinstance(value, bool):
            raise self.error(path, f"must be true or false, not {_kind(value)}")
        return value

    def table(self, name: str) -> dict[str, Any] | None:
        value = self.doc.get(name)
        if value is None:
            return None
        if not isinstance(value, dict):
            raise self.error((name,), f"must be a table, not {_kind(value)}")
        for key in value:
            if key not in _SCHEMA[name]:
                raise self.error((name, key), f"unknown key (allowed: {', '.join(_SCHEMA[name])})")
        return value

    # -- sections --------------------------------------------------------

    def policy(self) -> Policy:
        doc = self.doc
        for key in doc:
            if key != "schema" and key not in _SCHEMA:
                raise self.error((key,), f"unknown key (allowed: schema, {', '.join(_SCHEMA)})")
        if "schema" not in doc:
            raise self.error(("schema",), f"missing; the first line should be `schema = {SCHEMA_VERSION}`")
        schema = doc["schema"]
        if isinstance(schema, bool) or not isinstance(schema, int) or schema != SCHEMA_VERSION:
            raise self.error(("schema",), f"unsupported schema {schema!r} (expected {SCHEMA_VERSION})")
        network = self.network()
        size, elastic, max_age = self.pool()
        vcpus, memory = self.limits()
        files = self.files()
        default_timeout, max_timeout, max_code = self.service()
        return Policy(
            network=network,
            size=size,
            elastic=MappingProxyType(elastic),
            template_max_age=max_age,
            vcpus=vcpus,
            memory_mib=memory,
            files=files,
            default_timeout=default_timeout,
            max_timeout=max_timeout,
            max_code_bytes=max_code,
            source=self.source,
        )

    def network(self) -> NetworkPolicy:
        t = self.table("network")
        if t is None or "allow" not in t:
            return NetworkPolicy()
        path = ("network", "allow")
        allow = t["allow"]
        if not isinstance(allow, list):
            raise self.error(path, f"must be a list of domain names, not {_kind(allow)}")
        if len(allow) > _MAX_ALLOW:
            raise self.error(path, f"has more than {_MAX_ALLOW} names")
        if not allow:
            return NetworkPolicy()
        for name in allow:
            if not isinstance(name, str):
                raise self.error(path, f"must hold only strings, not {_kind(name)}")
            # NetworkPolicy.parse splits on commas and strips spaces; a name
            # here is one name, so refuse anything that would be split or
            # trimmed rather than let it turn into several names.
            if not name or "," in name or name != name.strip():
                raise self.error(path, f"invalid domain {name!r}")
        try:
            return NetworkPolicy.parse("allow:" + ",".join(allow))
        except ValueError as e:
            raise self.error(path, str(e)) from None

    def pool(self) -> tuple[int | None, dict[str, int | float], float | None]:
        t = self.table("pool")
        if t is None:
            raise self.error(("pool",), "missing; set size (a fixed pool) or max_size (an elastic pool)")
        max_age = None
        if "template_max_age" in t:
            max_age = self.seconds(t, ("pool", "template_max_age"), MAX_TEMPLATE_AGE)
        given = [k for k in _ELASTIC if k in t]
        if "size" in t:
            if given:
                raise self.error(("pool", given[0]), "cannot be combined with size")
            return self.integer(t, ("pool", "size"), 1, MAX_POOL_SIZE), {}, max_age
        if "max_size" not in t:
            raise self.error(
                ("pool",), "needs size (a fixed pool) or max_size (an elastic pool); neither is set"
            )
        elastic: dict[str, int | float] = {}
        hi = self.integer(t, ("pool", "max_size"), 1, MAX_POOL_SIZE)
        elastic["max_size"] = hi
        lo = min(DEFAULT_MIN_SIZE, hi)
        if "min_size" in t:
            lo = elastic["min_size"] = self.integer(t, ("pool", "min_size"), 0, hi)
        if "low_water" in t:
            elastic["low_water"] = self.integer(t, ("pool", "low_water"), lo, hi)
        if "refill_concurrency" in t:
            elastic["refill_concurrency"] = self.integer(
                t, ("pool", "refill_concurrency"), 1, MAX_REFILL_CONCURRENCY
            )
        if "idle_ttl" in t:
            elastic["idle_ttl"] = self.seconds(t, ("pool", "idle_ttl"), MAX_IDLE_TTL)
        return None, elastic, max_age

    def limits(self) -> tuple[int | None, int | None]:
        t = self.table("limits")
        if t is None:
            return None, None
        out: dict[str, int | None] = {"vcpus": None, "memory_mib": None}
        for key in out:
            if key in t:
                lo, hi = _SIZES[key]
                out[key] = self.integer(t, ("limits", key), lo, hi)
        return out["vcpus"], out["memory_mib"]

    def files(self) -> FilePolicy | None:
        t = self.table("files")
        if t is None:
            return None
        defaults = FilePolicy()
        values: dict[str, Any] = {}
        for key in ("inbound", "outbound"):
            if key in t:
                values[key] = self.boolean(t, ("files", key))
        for key in ("max_in_bytes", "max_out_bytes", "max_files"):
            if key in t:
                value = t[key]
                if isinstance(value, bool) or not isinstance(value, int):
                    raise self.error(("files", key), f"must be an integer, not {_kind(value)}")
                values[key] = value
        try:
            return replace(defaults, **values)
        except ValueError as e:
            bad = next((k for k in values if f".{k} " in str(e)), None)
            path = ("files", bad) if bad is not None else ("files",)
            raise self.error(path, str(e)) from None

    def service(self) -> tuple[float, float, int]:
        t = self.table("service") or {}
        max_timeout = DEFAULT_MAX_TIMEOUT
        if "max_timeout" in t:
            max_timeout = self.seconds(t, ("service", "max_timeout"), MAX_TIMEOUT)
        default_timeout = min(DEFAULT_TIMEOUT, max_timeout)
        if "default_timeout" in t:
            default_timeout = self.seconds(t, ("service", "default_timeout"), max_timeout)
        max_code = MAX_CODE_BYTES
        if "max_code_bytes" in t:
            max_code = self.integer(t, ("service", "max_code_bytes"), 1, MAX_CODE_BYTES)
        return default_timeout, max_timeout, max_code


def _kind(value: object) -> str:
    if isinstance(value, bool):
        return "a bool"
    if isinstance(value, int):
        return "an integer"
    if isinstance(value, float):
        return "a float"
    if isinstance(value, str):
        return "a string"
    if isinstance(value, list):
        return "a list"
    if isinstance(value, dict):
        return "a table"
    return type(value).__name__
