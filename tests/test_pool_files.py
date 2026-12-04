"""File transfer through SandboxPool and Sandbox, on the in-memory fakes. No
real VMs."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

from emberpool._types import EmberpoolError, ExecResult, FilePolicy, FileRecord, VMHandle
from emberpool.pool import ERROR_AGENT, ERROR_TIMEOUT, SandboxPool
from tests.fakes import FakeEngine, FakeExecClient, FakeNetPolicy

BOTH = FilePolicy(inbound=True, outbound=True)


def rec(path: str, data: bytes) -> FileRecord:
    return FileRecord(path, len(data), hashlib.sha256(data).hexdigest())


@pytest.fixture
def parts(tmp_path: Path, test_prefix: str):
    return FakeEngine(), FakeNetPolicy(prefix=test_prefix), FakeExecClient(), tmp_path


def make_pool(parts, files: FilePolicy | None = BOTH, size: int = 1) -> SandboxPool:
    eng, net, ex, tmp = parts
    return SandboxPool(size, files=files, _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp)


def assert_clean(eng: FakeEngine, net: FakeNetPolicy) -> None:
    assert eng.leaks() == []
    assert net.leaks() == []


def reads(eng: FakeEngine) -> list[str]:
    return [vm_id for what, vm_id in eng.calls if what == "read_outputs"]


# -- arguments ---------------------------------------------------------------------


def test_files_policy_type_checked(parts):
    with pytest.raises(TypeError):
        make_pool(parts, files={"inbound": True})  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "policy, kw",
    [
        (None, {"files": {"a": b"x"}}),
        (None, {"outputs": ["a"]}),
        (None, {"files": {}}),  # even empty: transfer is off
        (FilePolicy(outbound=True), {"files": {"a": b"x"}}),
        (FilePolicy(inbound=True), {"outputs": ["a"]}),
        (BOTH, {"files": {"../etc/passwd": b"x"}}),
        (BOTH, {"files": {"a": "text"}}),
        (BOTH, {"outputs": "result.txt"}),  # a bare string is not a list
        (BOTH, {"outputs": ["/abs"]}),
        (BOTH, {"outputs": ["a", "a"]}),
        (FilePolicy(inbound=True, max_in_bytes=4), {"files": {"a": b"12345"}}),
        (FilePolicy(inbound=True, max_files=1), {"files": {"a": b"", "b": b""}}),
        (FilePolicy(outbound=True, max_files=1), {"outputs": ["a", "b"]}),
    ],
)
async def test_bad_request_refused_before_a_vm_is_taken(parts, policy, kw):
    eng, net, ex, _ = parts
    async with make_pool(parts, files=policy) as p:
        restores = len([c for c in eng.calls if c[0] == "restore"])
        ready = p.stats().ready
        with pytest.raises(ValueError):
            await p.run("print(1)", 5, **kw)
        assert ex.calls == []
        assert p.stats().ready == ready and p.stats().running == 0
        assert len([c for c in eng.calls if c[0] == "restore"]) == restores
    assert_clean(eng, net)


async def test_bad_request_leaves_a_checked_out_sandbox_usable(parts):
    eng, net, ex, _ = parts
    async with make_pool(parts) as p:
        async with p.checkout(5) as sb:
            with pytest.raises(ValueError):
                await sb.run("print(1)", 5, outputs=["../x"])
            assert ex.calls == []
            r = await sb.run("print(1)", 5)
            assert r.exit_code == 0
    assert_clean(eng, net)


# -- runs ------------------------------------------------------------------------


async def test_without_policy_runs_carry_no_transfer(parts):
    eng, net, ex, _ = parts
    async with make_pool(parts, files=None) as p:
        r = await p.run("print(1)", 5)
    assert ex.files == [None]
    assert reads(eng) == []
    assert (r.files_in, r.files_out, dict(r.outputs), dict(r.outputs_refused)) == ((), (), {}, {})
    assert_clean(eng, net)


async def test_inputs_and_outputs_round_trip(parts):
    eng, net, ex, _ = parts
    eng.out_files = {"result.txt": b"42\n", "dir": "not a regular file"}
    inputs = {"data/in.csv": b"a,b\n1,2\n", "x.bin": bytearray(b"\x00\x01")}
    async with make_pool(parts) as p:
        r = await p.run(
            "print(1)", 5, files=inputs, outputs=["result.txt", "dir", "gone.txt"]
        )
    assert ex.files == [{"data/in.csv": b"a,b\n1,2\n", "x.bin": b"\x00\x01"}]
    assert r.exit_code == 0 and r.error is None
    assert r.files_in == (rec("data/in.csv", b"a,b\n1,2\n"), rec("x.bin", b"\x00\x01"))
    assert dict(r.outputs) == {"result.txt": b"42\n"}
    assert r.files_out == (rec("result.txt", b"42\n"),)
    assert dict(r.outputs_refused) == {"dir": "not a regular file", "gone.txt": "missing"}
    # Read once, from the VM that ran, after the kill and before cleanup.
    (ran,) = reads(eng)
    steps = [what for what, vm_id in eng.calls if vm_id == ran and what != "list_changes"]
    assert steps == ["restore", "kill", "read_outputs", "cleanup"]
    assert_clean(eng, net)


async def test_outputs_order_follows_the_request(parts):
    eng, net, _, _ = parts
    eng.out_files = {"b": b"2", "a": b"1"}
    async with make_pool(parts, files=FilePolicy(outbound=True)) as p:
        r = await p.run("x", 5, outputs=["b", "a"])
    assert list(r.outputs) == ["b", "a"]
    assert [f.path for f in r.files_out] == ["b", "a"]


async def test_output_caps_are_the_policy(parts):
    eng, _, _, _ = parts
    eng.out_files = {"big": b"x" * 10, "small": b"y"}
    async with make_pool(parts, files=FilePolicy(outbound=True, max_out_bytes=5)) as p:
        r = await p.run("x", 5, outputs=["big", "small"])
    assert dict(r.outputs) == {"small": b"y"}
    assert dict(r.outputs_refused) == {"big": "too large"}


async def test_inputs_only_reads_nothing(parts):
    eng, net, ex, _ = parts
    async with make_pool(parts) as p:
        r = await p.run("x", 5, files={"a": b"1"})
    assert reads(eng) == []
    assert r.files_in == (rec("a", b"1"),) and r.files_out == ()
    assert_clean(eng, net)


async def test_empty_requests_move_nothing(parts):
    eng, _, ex, _ = parts
    async with make_pool(parts) as p:
        r = await p.run("x", 5, files={}, outputs=[])
    assert ex.files == [None]
    assert reads(eng) == []
    assert r.files_in == () and r.files_out == ()


async def test_sandbox_run_takes_files_and_outputs(parts):
    eng, net, ex, _ = parts
    eng.out_files = {"o": b"out"}
    async with make_pool(parts) as p:
        async with p.checkout(5) as sb:
            r = await sb.run("x", 5, files={"i": b"in"}, outputs=["o"])
    assert ex.files == [{"i": b"in"}]
    assert dict(r.outputs) == {"o": b"out"}
    assert_clean(eng, net)


async def test_timeout_still_reads_outputs(parts):
    eng, net, ex, _ = parts
    ex.delay = 10
    eng.out_files = {"partial.txt": b"half"}
    async with make_pool(parts) as p:
        r = await p.run("x", 0.2, files={"i": b"1"}, outputs=["partial.txt", "late.txt"])
    assert r.timed_out and r.error == ERROR_TIMEOUT
    assert dict(r.outputs) == {"partial.txt": b"half"}
    assert dict(r.outputs_refused) == {"late.txt": "missing"}
    assert r.files_in == (rec("i", b"1"),)
    assert_clean(eng, net)


async def test_agent_failure_still_reads_outputs(parts):
    eng, net, ex, _ = parts
    ex.fail = True
    eng.out_files = {"o": b"kept"}
    async with make_pool(parts) as p:
        r = await p.run("x", 5, outputs=["o"])
    assert r.error == ERROR_AGENT
    assert dict(r.outputs) == {"o": b"kept"} and r.files_out == (rec("o", b"kept"),)
    assert_clean(eng, net)


async def test_pool_closing_mid_run_still_reads_outputs(parts):
    eng, net, ex, _ = parts
    # The fake exec is not stopped by the kill, so it returns after its delay;
    # what matters is that the destroy the pool started still read the output.
    ex.delay = 0.5
    eng.out_files = {"o": b"z"}
    p = make_pool(parts)
    await p.__aenter__()
    task = asyncio.create_task(p.run("x", 30, outputs=["o"]))
    while not ex.calls:
        await asyncio.sleep(0.01)
    await p.__aexit__(None, None, None)
    r = await task
    assert dict(r.outputs) == {"o": b"z"}
    assert_clean(eng, net)


@dataclass
class BrokenReader(FakeEngine):
    """read_outputs that fails, or returns something it must not."""

    mode: str = "raise"

    async def read_outputs(
        self, vm: VMHandle, paths: Sequence[str], limits: FilePolicy
    ) -> tuple[Mapping[str, bytes], Mapping[str, str]]:
        self.calls.append(("read_outputs", vm.vm_id))
        if self.mode == "raise":
            raise EmberpoolError("fake: drive unreadable")
        if self.mode == "extra":
            return {"o": b"1", "not-asked": b"2"}, {}
        if self.mode == "both":
            return {"o": b"1"}, {"o": "missing"}
        if self.mode == "reason":
            return {}, {"o": "guest says no"}
        if self.mode == "text":
            return {"o": "str"}, {}  # type: ignore[dict-item]
        return None  # type: ignore[return-value]


@pytest.mark.parametrize("mode", ["raise", "extra", "both", "reason", "text", "none"])
async def test_failed_or_bad_read_reports_no_outputs(tmp_path, test_prefix, mode, caplog):
    eng, net, ex = BrokenReader(mode=mode), FakeNetPolicy(prefix=test_prefix), FakeExecClient()
    async with SandboxPool(1, files=BOTH, _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp_path) as p:
        r = await p.run("x", 5, outputs=["o"])
    # The run's own result is unaffected; no output is claimed, none refused.
    assert r.exit_code == 0 and r.error is None
    assert (dict(r.outputs), dict(r.outputs_refused), r.files_out) == ({}, {}, ())
    assert "read_outputs" in caplog.text
    assert_clean(eng, net)


async def test_outputs_are_read_only_when_asked(parts):
    eng, _, _, _ = parts
    eng.out_files = {"o": b"1"}
    async with make_pool(parts) as p:
        await p.run("x", 5)
        await p.run("x", 5, outputs=["o"])
    assert len(reads(eng)) == 1
