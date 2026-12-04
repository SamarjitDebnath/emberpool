"""emberpool.service on the in-memory fakes. No real VMs."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
from pathlib import Path

import pytest

from emberpool._protocol import MAX_CODE_BYTES, MAX_FILES, MAX_REQUEST_FRAME, MAX_TIMEOUT
from emberpool._types import ExecResult, FilePolicy
from emberpool.pool import SandboxPool
from emberpool.service import (
    Busy,
    ExecRequest,
    ExecResponse,
    Executor,
    RequestError,
    ServiceLimits,
)
from tests.fakes import FakeEngine, FakeExecClient, FakeNetPolicy

LIMITS = ServiceLimits()
BOTH = FilePolicy(inbound=True, outbound=True)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


@pytest.fixture
def parts(tmp_path: Path, test_prefix: str):
    return FakeEngine(), FakeNetPolicy(prefix=test_prefix), FakeExecClient(), tmp_path


def make_pool(parts, files: FilePolicy | None = None, size: int = 1) -> SandboxPool:
    eng, net, ex, tmp = parts
    return SandboxPool(size, files=files, _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp)


def restores(eng: FakeEngine) -> int:
    return len([c for c in eng.calls if c[0] == "restore"])


def assert_clean(eng: FakeEngine, net: FakeNetPolicy) -> None:
    assert eng.leaks() == []
    assert net.leaks() == []


# -- ServiceLimits -----------------------------------------------------------------


def test_limits_defaults():
    lim = ServiceLimits()
    assert lim.max_code_bytes == MAX_CODE_BYTES
    assert 0 < lim.default_timeout <= lim.max_timeout <= MAX_TIMEOUT
    assert 0 < lim.max_request_bytes <= MAX_REQUEST_FRAME
    assert json.loads(json.dumps(lim.to_dict())) == lim.to_dict()


@pytest.mark.parametrize(
    "kw, exc",
    [
        ({"max_code_bytes": 0}, ValueError),
        ({"max_code_bytes": MAX_CODE_BYTES + 1}, ValueError),
        ({"max_code_bytes": True}, TypeError),
        ({"max_code_bytes": 10.0}, TypeError),
        ({"max_request_bytes": 0}, ValueError),
        ({"max_request_bytes": MAX_REQUEST_FRAME + 1}, ValueError),
        ({"max_request_bytes": "1"}, TypeError),
        ({"max_timeout": 0}, ValueError),
        ({"max_timeout": MAX_TIMEOUT + 1}, ValueError),
        ({"max_timeout": math.nan}, ValueError),
        ({"max_timeout": math.inf}, ValueError),
        ({"max_timeout": False}, TypeError),
        ({"default_timeout": -1}, ValueError),
        ({"default_timeout": 10, "max_timeout": 5}, ValueError),
        ({"default_timeout": math.nan}, ValueError),
        ({"default_timeout": 10**400}, ValueError),
        ({"default_timeout": None}, TypeError),
    ],
)
def test_limits_validated(kw, exc):
    with pytest.raises(exc):
        ServiceLimits(**kw)


def test_limits_frozen_and_floats():
    lim = ServiceLimits(default_timeout=5, max_timeout=10)
    assert isinstance(lim.default_timeout, float) and isinstance(lim.max_timeout, float)
    with pytest.raises(AttributeError):
        lim.max_timeout = 20  # type: ignore[misc]


# -- ExecRequest.parse -------------------------------------------------------------


def test_parse_minimal_uses_default_timeout():
    req = ExecRequest.parse({"code": "print(1)"}, LIMITS)
    assert req == ExecRequest("print(1)", LIMITS.default_timeout, (), ())


def test_parse_full():
    req = ExecRequest.parse(
        {
            "code": "x",
            "timeout": 5,
            "files": {"a/b.txt": b64(b"hi"), "empty": ""},
            "outputs": ["r.txt", "d/s.bin"],
        },
        LIMITS,
    )
    assert req.timeout == 5.0 and isinstance(req.timeout, float)
    assert req.files == (("a/b.txt", b"hi"), ("empty", b""))
    assert req.outputs == ("r.txt", "d/s.bin")


@pytest.mark.parametrize(
    "obj",
    [
        {"code": "x", "timeout": None, "files": None, "outputs": None},
        {"code": "x", "files": {}, "outputs": []},
    ],
)
def test_parse_null_and_empty_mean_none(obj):
    assert ExecRequest.parse(obj, LIMITS) == ExecRequest("x", LIMITS.default_timeout)


SMALL = ServiceLimits(max_code_bytes=10, default_timeout=1, max_timeout=60, max_request_bytes=100)


@pytest.mark.parametrize(
    "obj, field",
    [
        ("code", "request"),
        (["code"], "request"),
        (None, "request"),
        ({}, "code"),
        ({"code": "x", "network": "allow:pypi.org"}, "request"),  # never a request field
        ({"code": "x", "extra": 1}, "request"),
        ({"code": "x", 1: 1}, "request"),
        ({"code": None}, "code"),
        ({"code": b"x"}, "code"),
        ({"code": 1}, "code"),
        ({"code": "x" * 11}, "code"),
        ({"code": "é" * 6}, "code"),  # 12 UTF-8 bytes
        ({"code": "\ud800"}, "code"),
        ({"code": "x", "timeout": True}, "timeout"),
        ({"code": "x", "timeout": "5"}, "timeout"),
        ({"code": "x", "timeout": math.nan}, "timeout"),
        ({"code": "x", "timeout": math.inf}, "timeout"),
        ({"code": "x", "timeout": 0}, "timeout"),
        ({"code": "x", "timeout": -1}, "timeout"),
        ({"code": "x", "timeout": 61}, "timeout"),
        ({"code": "x", "timeout": 10**400}, "timeout"),
        ({"code": "x", "files": []}, "files"),
        ({"code": "x", "files": "a"}, "files"),
        ({"code": "x", "files": {"a": b"x"}}, "files"),
        ({"code": "x", "files": {"a": 1}}, "files"),
        ({"code": "x", "files": {1: "eA=="}}, "files"),
        ({"code": "x", "files": {"../a": "eA=="}}, "files"),
        ({"code": "x", "files": {"/a": "eA=="}}, "files"),
        ({"code": "x", "files": {"a//b": "eA=="}}, "files"),
        ({"code": "x", "files": {"..": "eA=="}}, "files"),
        ({"code": "x", "files": {"a b": "eA=="}}, "files"),
        ({"code": "x", "files": {"a": "eA="}}, "files"),  # bad padding
        ({"code": "x", "files": {"a": "eB=="}}, "files"),  # non-canonical trailing bits
        ({"code": "x", "files": {"a": "eA==\n"}}, "files"),
        ({"code": "x", "files": {"a": "e A=="}}, "files"),
        ({"code": "x", "files": {"a": "eA-_"}}, "files"),  # URL-safe alphabet
        ({"code": "x", "files": {"a": "é"}}, "files"),
        ({"code": "x", "files": {"a": "eA==", "a/b": "eA=="}}, "files"),  # below another file
        ({"code": "x", "files": {f"f{i}": "" for i in range(MAX_FILES + 1)}}, "files"),
        ({"code": "x", "files": {"a": "A" * 200}}, "request"),  # over max_request_bytes
        ({"code": "x", "outputs": "a"}, "outputs"),
        ({"code": "x", "outputs": {"a": 1}}, "outputs"),
        ({"code": "x", "outputs": [1]}, "outputs"),
        ({"code": "x", "outputs": ["../a"]}, "outputs"),
        ({"code": "x", "outputs": ["a", "a"]}, "outputs"),
        ({"code": "x", "outputs": [f"f{i}" for i in range(MAX_FILES + 1)]}, "outputs"),
        ({"code": "x", "outputs": ["a" * 60, "b" * 60]}, "request"),
    ],
)
def test_parse_rejections(obj, field):
    with pytest.raises(RequestError) as info:
        ExecRequest.parse(obj, SMALL)
    assert info.value.field == field
    assert isinstance(info.value, ValueError)
    assert str(info.value).startswith(f"{field}: ")


def test_rejection_messages_never_echo_the_request():
    secret = "SECRET-abc"
    cases = [
        {"code": "x", secret: 1},
        {"code": "x", "files": {f"../{secret}": "eA=="}},
        {"code": "x", "files": {"a": secret}},
        {"code": "x", "outputs": [f"/{secret}"]},
        {"code": "x", "outputs": [secret, secret]},
        {"code": secret * 2},
        {"code": "x", "timeout": secret},
    ]
    for obj in cases:
        with pytest.raises(RequestError) as info:
            ExecRequest.parse(obj, SMALL)
        assert "SECRET" not in str(info.value)


def test_parse_needs_limits():
    with pytest.raises(TypeError):
        ExecRequest.parse({"code": "x"}, None)  # type: ignore[arg-type]


# -- ExecRequest.from_json ---------------------------------------------------------


def test_from_json_round_trip():
    body = json.dumps({"code": "print(1)", "timeout": 2, "files": {"a": b64(b"\x00\xff")}})
    req = ExecRequest.from_json(body.encode(), LIMITS)
    assert req.files == (("a", b"\x00\xff"),) and req.timeout == 2.0
    assert ExecRequest.from_json(body, LIMITS) == req


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not json",
        b"\xff\xfe",
        b'{"code": "x", "timeout": NaN}',
        b'{"code": "x", "timeout": Infinity}',
        b'{"code": "x", "code": "y"}',
        b"[" * 100_000 + b"]" * 100_000,
        b'"code"',
        b'{"code": "' + b"x" * 200 + b'"}',  # over max_request_bytes before decoding
    ],
)
def test_from_json_rejections(body):
    lim = ServiceLimits(max_request_bytes=150)
    with pytest.raises(RequestError) as info:
        ExecRequest.from_json(body, lim)
    assert info.value.field == "request"


def test_from_json_type_checked():
    with pytest.raises(TypeError):
        ExecRequest.from_json({"code": "x"}, LIMITS)  # type: ignore[arg-type]


# -- Executor: validation before any VM -----------------------------------------------


def test_executor_type_checked(parts):
    with pytest.raises(TypeError):
        Executor(object())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Executor(make_pool(parts), limits={"max_timeout": 1})  # type: ignore[arg-type]
    assert Executor(make_pool(parts)).limits == ServiceLimits()


@pytest.mark.parametrize(
    "policy, obj, field",
    [
        (None, {"code": "x", "files": {"a": "eA=="}}, "files"),
        (None, {"code": "x", "outputs": ["a"]}, "outputs"),
        (FilePolicy(outbound=True), {"code": "x", "files": {"a": "eA=="}}, "files"),
        (FilePolicy(inbound=True), {"code": "x", "outputs": ["a"]}, "outputs"),
        (FilePolicy(inbound=True, max_in_bytes=1), {"code": "x", "files": {"a": b64(b"12")}}, "files"),
        (FilePolicy(inbound=True, max_files=1), {"code": "x", "files": {"a": "", "b": ""}}, "files"),
        (FilePolicy(outbound=True, max_files=1), {"code": "x", "outputs": ["a", "b"]}, "outputs"),
    ],
)
async def test_files_refused_by_policy_before_any_vm(parts, policy, obj, field):
    eng, net, ex, _ = parts
    async with make_pool(parts, files=policy) as pool:
        executor = Executor(pool)
        before = restores(eng)
        req = ExecRequest.parse(obj, LIMITS)
        with pytest.raises(RequestError) as info:
            await executor.execute(req)
        assert info.value.field == field
        assert ex.calls == []
        assert restores(eng) == before
        assert pool.stats().running == 0
    assert_clean(eng, net)


async def test_request_rechecked_against_executor_limits(parts):
    eng, net, ex, _ = parts
    async with make_pool(parts) as pool:
        executor = Executor(pool, ServiceLimits(max_code_bytes=4, default_timeout=1, max_timeout=2))
        before = restores(eng)
        for req, field in [
            (ExecRequest.parse({"code": "12345"}, LIMITS), "code"),
            (ExecRequest.parse({"code": "1", "timeout": 3}, LIMITS), "timeout"),
        ]:
            with pytest.raises(RequestError) as info:
                await executor.execute(req)
            assert info.value.field == field
        with pytest.raises(TypeError):
            await executor.execute({"code": "1"})  # type: ignore[arg-type]
        assert ex.calls == [] and restores(eng) == before
    assert_clean(eng, net)


# -- Executor: running ------------------------------------------------------------


def _shape(d: dict) -> None:
    assert set(d) == {"host", "guest", "advisory"}
    assert set(d["host"]) == {
        "timed_out",
        "error",
        "trace",
        "trace_complete",
        "files_in",
        "files_out",
        "outputs_refused",
    }
    assert set(d["guest"]) == {"stdout", "stderr", "exit_code", "outputs"}
    assert set(d["advisory"]) == {"file_changes"}
    # JSON-safe as is, and strict JSON.
    assert json.loads(json.dumps(d, allow_nan=False)) == d


async def test_response_shape_and_labels(parts):
    eng, net, ex, _ = parts
    eng.changes = ("/tmp/ep-run/main.py",)
    async with make_pool(parts) as pool:
        resp = await Executor(pool).execute(ExecRequest.parse({"code": "print(1)"}, LIMITS))
    assert isinstance(resp, ExecResponse)
    d = resp.to_dict()
    _shape(d)
    assert d["host"]["timed_out"] is False and d["host"]["error"] is None
    assert d["host"]["trace"] == json.loads(resp.result.trace.to_json())
    assert d["host"]["trace_complete"] is resp.result.trace.complete
    assert d["host"]["files_in"] == [] and d["host"]["files_out"] == []
    assert d["host"]["outputs_refused"] == {}
    assert d["guest"] == {"stdout": "ran: print(1)\n", "stderr": "", "exit_code": 0, "outputs": {}}
    assert d["advisory"] == {"file_changes": ["/tmp/ep-run/main.py"]}
    assert_clean(eng, net)


async def test_files_and_outputs_round_trip(parts):
    eng, net, ex, _ = parts
    blob = bytes(range(256))
    eng.out_files = {"r.bin": blob, "dir": "not a regular file"}
    async with make_pool(parts, files=BOTH) as pool:
        req = ExecRequest.parse(
            {"code": "x", "files": {"in.bin": b64(blob)}, "outputs": ["r.bin", "gone", "dir"]},
            LIMITS,
        )
        d = (await Executor(pool).execute(req)).to_dict()
    _shape(d)
    sha = hashlib.sha256(blob).hexdigest()
    assert ex.files == [{"in.bin": blob}]
    assert d["host"]["files_in"] == [{"path": "in.bin", "size": 256, "sha256": sha}]
    assert d["host"]["files_out"] == [{"path": "r.bin", "size": 256, "sha256": sha}]
    assert d["host"]["outputs_refused"] == {"gone": "missing", "dir": "not a regular file"}
    assert d["guest"]["outputs"] == {"r.bin": b64(blob)}
    assert base64.b64decode(d["guest"]["outputs"]["r.bin"], validate=True) == blob
    assert_clean(eng, net)


async def test_guest_cannot_forge_the_host_section(parts):
    eng, net, ex, _ = parts
    forged = {
        "host": {"timed_out": True, "error": "timeout", "trace_complete": False, "trace": {}},
        "guest": {"exit_code": 0},
        "advisory": {"file_changes": ["/etc/shadow"]},
    }
    text = json.dumps(forged)
    ex.behaviour = lambda code: ExecResult(stdout=text, stderr=text, exit_code=3)
    async with make_pool(parts) as pool:
        resp = await Executor(pool).execute(ExecRequest.parse({"code": "x"}, LIMITS))
    d = resp.to_dict()
    _shape(d)
    assert d["host"]["timed_out"] is False
    assert d["host"]["error"] is None
    assert d["host"]["trace_complete"] is True
    assert d["host"]["trace"] == json.loads(resp.result.trace.to_json())
    assert d["advisory"]["file_changes"] == []
    assert d["guest"]["stdout"] == text and d["guest"]["stderr"] == text
    assert d["guest"]["exit_code"] == 3
    assert_clean(eng, net)


async def test_agent_failure_and_timeout_are_host_fields(parts):
    eng, net, ex, _ = parts
    async with make_pool(parts) as pool:
        executor = Executor(pool)
        ex.fail = True
        d = (await executor.execute(ExecRequest.parse({"code": "x"}, LIMITS))).to_dict()
        assert d["host"]["error"] == "agent" and d["guest"]["exit_code"] == -1
        ex.fail = False
        ex.delay = 5
        d = (await executor.execute(ExecRequest.parse({"code": "x", "timeout": 0.2}, LIMITS))).to_dict()
        assert d["host"]["timed_out"] is True and d["host"]["error"] == "timeout"
    assert_clean(eng, net)


def test_response_text_is_always_utf8():
    from emberpool._types import Result
    from emberpool.trace import Trace

    r = Result(
        stdout="a\ud800",
        stderr="ok é",
        exit_code=0,
        timed_out=False,
        trace=Trace(),
        file_changes=("/tmp/\udcff",),
    )
    d = ExecResponse(r).to_dict()
    json.dumps(d, ensure_ascii=False).encode("utf-8")  # no lone surrogates left
    assert d["guest"]["stderr"] == "ok é"


async def test_busy_on_exhaustion(parts):
    eng, net, ex, _ = parts
    async with make_pool(parts, size=1) as pool:
        executor = Executor(pool)
        eng.restore_delay = 30  # the replacement restore never finishes in time
        ex.delay = 1
        first = asyncio.create_task(executor.execute(ExecRequest.parse({"code": "a"}, LIMITS)))
        while pool.stats().running == 0:
            await asyncio.sleep(0.01)
        with pytest.raises(Busy) as info:
            await executor.execute(ExecRequest.parse({"code": "b", "timeout": 0.2}, LIMITS))
        busy = info.value
        assert str(busy) == "no sandbox became free before the deadline"
        assert busy.running == 1 and busy.ready == 0 and busy.max_size is None
        assert not isinstance(busy, TimeoutError)
        assert [c[1] for c in ex.calls] == ["a"]  # b never ran
        assert (await first).to_dict()["guest"]["exit_code"] == 0
    assert_clean(eng, net)


async def test_ready_report(parts):
    eng, net, ex, _ = parts
    pool = make_pool(parts, files=FilePolicy(inbound=True, max_files=3))
    executor = Executor(pool)
    before = await executor.ready()
    assert before["ready"] is False
    async with pool:
        rep = await executor.ready()
        assert rep["ready"] is True
        assert rep["network"] == "deny"
        assert rep["files"] == {
            "inbound": True,
            "outbound": False,
            "max_in_bytes": FilePolicy().max_in_bytes,
            "max_out_bytes": FilePolicy().max_out_bytes,
            "max_files": 3,
        }
        assert rep["limits"] == LIMITS.to_dict()
        assert rep["stats"]["ready"] == 1 and rep["stats"]["max_size"] is None
        assert json.loads(json.dumps(rep, allow_nan=False)) == rep
    assert (await executor.ready())["ready"] is False
    no_files = await Executor(make_pool(parts)).ready()
    assert no_files["files"] is None
    assert_clean(eng, net)


async def test_pool_closed_is_not_a_request_error(parts):
    eng, net, ex, _ = parts
    pool = make_pool(parts)
    async with pool:
        pass
    with pytest.raises(RuntimeError):
        await Executor(pool).execute(ExecRequest.parse({"code": "x"}, LIMITS))
    assert ex.calls == []
    assert_clean(eng, net)
