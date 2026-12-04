"""File transfer, host and guest pieces that need no VM: path and policy
validation, the request frame with files, the agent writing in/, the Result
manifest fields and the fakes."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import socket
import struct
import threading
import sys
from pathlib import Path

import pytest

from emberpool import _files
from emberpool import _protocol as p
from emberpool._types import (
    MAX_OUT_BYTES,
    OUTPUT_REFUSALS,
    FilePolicy,
    FileRecord,
    Result,
    Trace,
)
from emberpool.engine import Engine, ExecClient
from tests.fakes import FakeEngine, FakeExecClient
from tests.test_exec_client import DUMMY, PairClient, _load_agent, firecracker_ok

T = 1_700_000_000_000_000_000
MiB = 1024 * 1024
agent = _load_agent()
gproto = agent.proto


@pytest.fixture(autouse=True)
def _no_clock(monkeypatch):
    # Never set the clock of the machine running the tests (they may run as root).
    monkeypatch.setattr(agent, "set_clock", lambda ns: True)


def _payload(frame: bytes) -> bytes:
    (n,) = struct.unpack(">I", frame[:4])
    assert len(frame) == 4 + n
    return frame[4:]


def _raw_request(files: object, **extra: object) -> bytes:
    obj = {"v": 2, "code": "x", "timeout": 1, "host_time_ns": T, "files": files, **extra}
    return json.dumps(obj).encode()


# --------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------

GOOD_PATHS = [
    "a",
    "data.csv",
    "A-b_c.D",
    ".hidden",
    "a..b",
    "x/y/z.txt",
    "/".join(["d"] * 8),
    "c" * 64,
    "/".join(["e" * 64] * 8),
]

BAD_PATHS = [
    "",
    "/abs",
    "/",
    "a/",
    "a//b",
    "./a",
    "a/./b",
    ".",
    "..",
    "../a",
    "a/..",
    "a/../b",
    "...",
    "a b",
    "a\\b",
    "é",
    "a\x00",
    "a\n",
    "a:b",
    "*",
    "c" * 65,
    "/".join(["d"] * 9),
]


@pytest.mark.parametrize("path", GOOD_PATHS)
def test_relpath_accepted(path):
    assert p.check_relpath(path) == path
    assert gproto.check_relpath(path) == path  # the agent's copy agrees


@pytest.mark.parametrize("path", BAD_PATHS)
def test_relpath_rejected(path):
    with pytest.raises(p.ProtocolError):
        p.check_relpath(path)
    with pytest.raises(gproto.ProtocolError):
        gproto.check_relpath(path)


@pytest.mark.parametrize("path", [None, 1, b"a", ["a"], True])
def test_relpath_must_be_str(path):
    with pytest.raises(p.ProtocolError, match="string"):
        p.check_relpath(path)


def test_check_files_rules():
    assert p.check_files([("a", b"1"), ("d/b", b"")]) == (("a", b"1"), ("d/b", b""))
    with pytest.raises(p.ProtocolError, match="duplicate"):
        p.check_files([("a", b""), ("a", b"")])
    for pair in ([("a", b""), ("a/b", b"")], [("a/b/c", b""), ("a", b"")], [("x/a/b", b""), ("x/a", b"")]):
        with pytest.raises(p.ProtocolError, match="below another file"):
            p.check_files(pair)
    with pytest.raises(p.ProtocolError, match="bytes"):
        p.check_files([("a", "text")])
    with pytest.raises(p.ProtocolError, match="bytes"):
        p.check_files([("a", bytearray(b"x"))])
    with pytest.raises(p.ProtocolError, match="too many"):
        p.check_files([(f"f{i}", b"") for i in range(4)], max_files=3)
    assert len(p.check_files([(f"f{i}", b"") for i in range(3)], max_files=3)) == 3
    assert p.check_files([("a", b"x" * 5), ("b", b"y" * 5)], max_bytes=10)
    with pytest.raises(p.ProtocolError, match="too large"):
        p.check_files([("a", b"x" * 5), ("b", b"y" * 6)], max_bytes=10)


def test_guest_and_host_constants_agree():
    for name in ("MAX_IN_BYTES", "MAX_FILES", "MAX_REQUEST_FRAME", "GUEST_WORKDIR", "IN_DIR", "OUT_DIR"):
        assert getattr(p, name) == getattr(gproto, name)


# --------------------------------------------------------------------------
# FilePolicy and the host request check
# --------------------------------------------------------------------------


def test_policy_defaults_are_off():
    pol = FilePolicy()
    assert (pol.inbound, pol.outbound) == (False, False)
    assert (pol.max_in_bytes, pol.max_out_bytes, pol.max_files) == (8 * MiB, 8 * MiB, 64)
    with pytest.raises(AttributeError):
        pol.inbound = True  # type: ignore[misc]


@pytest.mark.parametrize(
    "kw",
    [
        {"inbound": 1},
        {"outbound": "yes"},
        {"inbound": None},
        {"max_in_bytes": 0},
        {"max_in_bytes": p.MAX_IN_BYTES + 1},
        {"max_in_bytes": True},
        {"max_in_bytes": 1.5},
        {"max_out_bytes": 0},
        {"max_out_bytes": MAX_OUT_BYTES + 1},
        {"max_files": 0},
        {"max_files": p.MAX_FILES + 1},
        {"max_files": "3"},
        {"max_files": -1},
    ],
)
def test_policy_rejects_bad_values(kw):
    with pytest.raises(ValueError):
        FilePolicy(**kw)


def test_policy_accepts_the_ceilings():
    FilePolicy(True, True, p.MAX_IN_BYTES, MAX_OUT_BYTES, p.MAX_FILES)
    FilePolicy(max_in_bytes=1, max_out_bytes=1, max_files=1)


@pytest.mark.parametrize(
    ("files", "outputs"),
    [({}, None), (None, []), ({"a": b"x"}, None), (None, ["a"]), ({}, [])],
)
def test_no_policy_refuses_any_files_or_outputs(files, outputs):
    with pytest.raises(ValueError, match="file transfer is off"):
        _files.check_request(None, files, outputs)


def test_no_policy_and_no_files_is_fine():
    assert _files.check_request(None, None, None) == ((), ())


def test_each_direction_needs_its_switch():
    with pytest.raises(ValueError, match="inbound"):
        _files.check_request(FilePolicy(outbound=True), {"a": b""}, None)
    with pytest.raises(ValueError, match="outbound"):
        _files.check_request(FilePolicy(inbound=True), None, ["a"])
    both = FilePolicy(inbound=True, outbound=True)
    assert _files.check_request(both, {"a": bytearray(b"1")}, ["r.txt"]) == ((("a", b"1"),), ("r.txt",))
    with pytest.raises(TypeError):
        _files.check_request("allow", None, None)  # type: ignore[arg-type]


def test_inputs_within_policy_caps():
    pol = FilePolicy(inbound=True, max_in_bytes=10, max_files=2)
    assert _files.check_inputs({"a": b"x" * 4, "b": b"y" * 6}, pol)
    with pytest.raises(ValueError, match="too large"):
        _files.check_inputs({"a": b"x" * 4, "b": b"y" * 7}, pol)
    with pytest.raises(ValueError, match="too many"):
        _files.check_inputs({"a": b"", "b": b"", "c": b""}, pol)
    with pytest.raises(ValueError, match="files rejected"):
        _files.check_inputs({"../etc/passwd": b""}, pol)
    with pytest.raises(ValueError, match="mapping"):
        _files.check_inputs([("a", b"")], pol)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        _files.check_inputs({"a": "text"}, pol)  # type: ignore[dict-item]


def test_outputs_within_policy_caps():
    pol = FilePolicy(outbound=True, max_files=2)
    assert _files.check_outputs(["a", "d/b"], pol) == ("a", "d/b")
    assert _files.check_outputs(("a",), pol) == ("a",)
    with pytest.raises(ValueError, match="too many"):
        _files.check_outputs(["a", "b", "c"], pol)
    with pytest.raises(ValueError, match="twice"):
        _files.check_outputs(["a", "a"], pol)
    with pytest.raises(ValueError, match="list"):
        _files.check_outputs("abc", pol)
    with pytest.raises(ValueError, match="list"):
        _files.check_outputs(None, pol)  # type: ignore[arg-type]
    for bad in ("/etc/shadow", "../x", "a/../../b", ""):
        with pytest.raises(ValueError, match="outputs rejected"):
            _files.check_outputs([bad], pol)


def test_manifest_is_computed_on_the_host():
    rec = _files.record("a", b"hello")
    assert rec == FileRecord("a", 5, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    assert rec.path == "a" and rec[1] == 5
    assert _files.manifest([("a", b""), ("b", b"x")])[1].size == 1


# --------------------------------------------------------------------------
# Request frames with files
# --------------------------------------------------------------------------


def test_request_with_files_round_trip():
    files = {"a.txt": b"hi", "d/e.bin": bytes(range(256)), "empty": b""}
    f = p.encode_request("x", 1, T, files)
    data = json.loads(_payload(f))
    assert data["files"] == {k: base64.b64encode(v).decode() for k, v in files.items()}
    req = p.decode_request(_payload(f))
    assert req.files == tuple(files.items())
    assert gproto.decode_request(_payload(f)).files == req.files


def test_request_without_files_sends_null():
    for files in (None, {}):
        f = p.encode_request("x", 1, T, files)
        assert json.loads(_payload(f))["files"] is None
        assert p.decode_request(_payload(f)).files == ()


def test_request_at_every_cap_fits():
    # Largest code, every byte escaped by JSON, plus the largest inputs.
    code = "\x01" * p.MAX_CODE_BYTES
    n = p.MAX_FILES
    long_dir = "/".join(["d" * 64] * 7)
    files = {f"{long_dir}/{i:060d}": b"\xff" * (p.MAX_IN_BYTES // n) for i in range(n)}
    assert sum(map(len, files.values())) == p.MAX_IN_BYTES
    f = p.encode_request(code, 1, T, files)
    assert len(f) - 4 <= p.MAX_REQUEST_FRAME
    assert len(p.decode_request(_payload(f)).files) == n


def test_request_over_caps_rejected_on_encode():
    with pytest.raises(p.ProtocolError, match="too large"):
        p.encode_request("x", 1, T, {"a": b"x" * (p.MAX_IN_BYTES + 1)})
    with pytest.raises(p.ProtocolError, match="too large"):
        p.encode_request("x", 1, T, {"a": b"x" * p.MAX_IN_BYTES, "b": b"y"})
    with pytest.raises(p.ProtocolError, match="too many"):
        p.encode_request("x", 1, T, {f"f{i}": b"" for i in range(p.MAX_FILES + 1)})
    with pytest.raises(p.ProtocolError):
        p.encode_request("x", 1, T, {"../a": b""})
    with pytest.raises(p.ProtocolError, match="mapping"):
        p.encode_request("x", 1, T, [("a", b"")])  # type: ignore[arg-type]


def _b64(n: int) -> str:
    return base64.b64encode(b"\0" * n).decode()


@pytest.mark.parametrize(
    "files",
    [
        [],
        {},
        "a",
        1,
        True,
        [["a", "aGk="]],
        {"a": 1},
        {"a": None},
        {"a": ["aGk="]},
        {"../a": "aGk="},
        {"/a": "aGk="},
        {"a/": "aGk="},
        {"a": "aGk=", "a/b": "aGk="},
        {"a": "aGk"},  # missing padding
        {"a": "a=Gk"},  # padding in the middle
        {"a": "aGk=\n"},  # whitespace
        {"a": "aG k="},
        {"a": "aGl="},  # non-canonical trailing bits
        {"a": "aGk==="},
        {"a": "aGk*"},
        {"a": "é"},
        {"a": "-_8="},  # urlsafe alphabet
        {f"f{i}": "" for i in range(p.MAX_FILES + 1)},
        {"a": _b64(p.MAX_IN_BYTES + 1)},
        {"a": _b64(p.MAX_IN_BYTES), "b": _b64(1)},
        {"a": "A" * (4 * ((p.MAX_IN_BYTES + 2) // 3) + 4)},
    ],
)
def test_decode_rejects_bad_files(files):
    for mod in (p, gproto):
        with pytest.raises(mod.ProtocolError):
            mod.decode_request(_raw_request(files))


def test_decode_rejects_duplicate_paths_and_unknown_keys():
    raw = b'{"v":2,"code":"x","timeout":1,"host_time_ns":%d,"files":{"a":"","a":""}}' % T
    with pytest.raises(p.ProtocolError, match="duplicate"):
        p.decode_request(raw)
    with pytest.raises(p.ProtocolError, match="keys"):
        p.decode_request(_raw_request({"a": ""}, outputs=["a"]))


def test_decode_accepts_cap_sized_files():
    req = p.decode_request(_raw_request({"a": _b64(p.MAX_IN_BYTES)}))
    assert len(req.files[0][1]) == p.MAX_IN_BYTES


def test_responses_stay_at_max_frame():
    # Only requests may be larger; the host reads replies with MAX_FRAME.
    assert p.MAX_FRAME < p.MAX_REQUEST_FRAME
    with pytest.raises(p.ProtocolError, match="too large"):
        p.parse_header(struct.pack(">I", p.MAX_FRAME + 1))


# --------------------------------------------------------------------------
# Exec client
# --------------------------------------------------------------------------


def test_protocols_still_satisfied():
    assert isinstance(FakeEngine(), Engine)
    assert isinstance(FakeExecClient(), ExecClient)


async def test_exec_client_sends_files():
    seen = []

    def then(s):
        seen.append(p.decode_request(p.recv_frame(s, p.MAX_REQUEST_FRAME)))
        s.sendall(p.encode_response("", "", 0))

    c = PairClient(firecracker_ok(then))
    try:
        await c.run(DUMMY, "x", 5, files={"in.txt": b"data"})
    finally:
        await asyncio.to_thread(c.join)
    assert seen[0].files == (("in.txt", b"data"),)


async def test_exec_client_rejects_bad_files_before_connecting():
    def never(s):
        raise AssertionError("connected")

    c = PairClient(never)
    with pytest.raises(ValueError):
        await c.run(DUMMY, "x", 5, files={"../x": b""})
    assert c.threads == []


async def test_exec_client_end_to_end_with_agent(tmp_path):
    work = str(tmp_path / "run")

    def then(s):
        agent.handle_connection(
            s,
            lambda code, t, files=(): agent.run_code(
                code, t, files, python=sys.executable, max_procs=100_000, workdir=work
            ),
        )

    code = "print(open('in/d/x.txt').read(), end='')\nopen('out/r.txt','w').write('result')"
    c = PairClient(firecracker_ok(then))
    try:
        res = await c.run(DUMMY, code, 10, files={"d/x.txt": b"hello"})
    finally:
        await asyncio.to_thread(c.join)
    assert (res.stdout, res.exit_code) == ("hello", 0), res.stderr
    assert (tmp_path / "run" / "out" / "r.txt").read_text() == "result"


# --------------------------------------------------------------------------
# The agent writing in/
# --------------------------------------------------------------------------


def _run(code, files=(), workdir=None):
    return agent.run_code(code, 10, files, python=sys.executable, max_procs=100_000, workdir=workdir)


def test_agent_writes_inputs_read_only_before_code(tmp_path):
    work = str(tmp_path / "w")
    code = (
        "import os, json, stat\n"
        "out = {}\n"
        "for root, dirs, files in os.walk('in'):\n"
        "    for f in files:\n"
        "        p = os.path.join(root, f)\n"
        "        st = os.lstat(p)\n"
        "        out[p] = [stat.S_ISREG(st.st_mode), oct(st.st_mode & 0o777), open(p, 'rb').read().hex()]\n"
        "print(json.dumps(out, sort_keys=True))\n"
    )
    out, err, rc = _run(code, (("a.txt", b"A"), ("d/e/f.bin", b"\x00\xff")), work)
    assert rc == 0, err
    assert json.loads(out) == {
        "in/a.txt": [True, "0o444", "41"],
        "in/d/e/f.bin": [True, "0o444", "00ff"],
    }
    # Kept for the host, with an out/ folder.
    assert os.path.isdir(os.path.join(work, "out"))
    assert os.path.isfile(os.path.join(work, "main.py"))


def test_agent_temporary_workdir_without_files_is_unchanged():
    out, _, rc = _run("import os\nprint(sorted(os.listdir('.')))\nprint(os.getcwd())")
    lines = out.splitlines()
    assert (rc, lines[0]) == (0, "['main.py']")
    assert not os.path.exists(lines[1])


def test_agent_temporary_workdir_with_files_is_removed():
    out, _, rc = _run("import os\nprint(os.getcwd())", (("a", b"x"),))
    assert rc == 0 and not os.path.exists(out.strip())


def test_prepare_workdir_empties_and_never_follows_symlinks(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "keep").write_text("k")
    work = tmp_path / "w"
    work.symlink_to(target)
    agent.prepare_workdir(str(work))
    assert work.is_dir() and not work.is_symlink()
    assert (target / "keep").read_text() == "k"
    assert sorted(os.listdir(work)) == ["out"]
    (work / "stale").write_text("x")
    agent.prepare_workdir(str(work))
    assert sorted(os.listdir(work)) == ["out"]


def test_write_inputs_refuses_symlink_in_the_way(tmp_path):
    victim = tmp_path / "victim"
    victim.mkdir()
    in_dir = tmp_path / "in"
    in_dir.mkdir()
    (in_dir / "d").symlink_to(victim)
    with pytest.raises(OSError):
        agent.write_inputs(str(in_dir), (("d/x", b"evil"),))
    assert list(victim.iterdir()) == []
    (in_dir / "f").symlink_to(victim / "file")
    with pytest.raises(FileExistsError):
        agent.write_inputs(str(in_dir), (("f", b"evil"),))
    assert not (victim / "file").exists()


def test_write_inputs_refuses_symlinked_in_dir(tmp_path):
    victim = tmp_path / "victim"
    victim.mkdir()
    (tmp_path / "in").symlink_to(victim)
    with pytest.raises(OSError):
        agent.write_inputs(str(tmp_path / "in"), (("x", b"evil"),))
    assert list(victim.iterdir()) == []


def test_write_inputs_uses_o_excl(tmp_path):
    in_dir = tmp_path / "in"
    in_dir.mkdir()
    (in_dir / "x").write_text("old")
    with pytest.raises(FileExistsError):
        agent.write_inputs(str(in_dir), (("x", b"new"),))
    assert (in_dir / "x").read_text() == "old"


def test_write_inputs_checks_paths_again(tmp_path):
    for bad in ((("../x", b""),), (("a", b""), ("a/b", b"")), (("a", "str"),)):
        with pytest.raises(gproto.ProtocolError):
            agent.write_inputs(str(tmp_path / "in"), bad)
    assert not (tmp_path / "x").exists()


def test_failed_inputs_mean_code_not_run(tmp_path, monkeypatch):
    marker = tmp_path / "ran"

    def broken(in_dir, files):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(agent, "write_inputs", broken)
    out, err, rc = _run(f"open({str(marker)!r}, 'w')", (("a", b""),), str(tmp_path / "w"))
    assert (out, rc) == ("", 127) and "code not run" in err
    assert not marker.exists()


def test_handle_connection_passes_files_only_when_present():
    calls = []

    def run_fn(*args):
        calls.append(args)
        return "", "", 0

    for files in ({"a": b"1"}, None):
        host, guest = socket.socketpair()
        with host, guest:
            host.sendall(gproto.encode_request("x", 5, T, files))
            assert agent.handle_connection(guest, run_fn)
    assert calls == [("x", 5.0, (("a", b"1"),)), ("x", 5.0)]


def test_handle_connection_accepts_large_requests():
    # A request bigger than MAX_FRAME (the reply limit) is still read.
    files = {f"f{i}": b"\x00" * (gproto.MAX_IN_BYTES // 2) for i in range(2)}
    frame = gproto.encode_request("\x01" * gproto.MAX_CODE_BYTES, 5, T, files)
    assert len(frame) > gproto.MAX_FRAME
    seen = []
    host, guest = socket.socketpair()
    with host, guest:
        t = threading.Thread(target=host.sendall, args=(frame,), daemon=True)
        t.start()
        assert agent.handle_connection(guest, lambda c, tm, f: seen.append(len(f)) or ("", "", 0))
        t.join(10)
    assert seen == [2]


def test_refuse_run_takes_files():
    assert agent.refuse_run("x", 1, (("a", b""),))[2] == 127


# --------------------------------------------------------------------------
# Result fields
# --------------------------------------------------------------------------


def test_result_file_fields_default_empty_and_come_last():
    r = Result("o", "", 0, False, Trace(), ())
    assert (r.files_in, r.files_out, dict(r.outputs), dict(r.outputs_refused)) == ((), (), {}, {})
    names = list(Result.__dataclass_fields__)
    assert names[:7] == ["stdout", "stderr", "exit_code", "timed_out", "trace", "file_changes", "error"]
    assert names[7:] == ["files_in", "files_out", "outputs", "outputs_refused"]


def test_result_maps_are_read_only_copies():
    src = {"a": b"x"}
    r = Result("o", "", 0, False, Trace(), (), outputs=src, outputs_refused={"b": "missing"})
    src["c"] = b"y"
    assert dict(r.outputs) == {"a": b"x"}
    with pytest.raises(TypeError):
        r.outputs["z"] = b""  # type: ignore[index]


@pytest.mark.parametrize("reason", ["denied", "", "Missing", "too large\n"])
def test_result_refusal_reasons_are_fixed(reason):
    with pytest.raises(ValueError):
        Result("o", "", 0, False, Trace(), (), outputs_refused={"a": reason})


def test_refusal_reasons():
    assert OUTPUT_REFUSALS == {"missing", "not a regular file", "too large"}


# --------------------------------------------------------------------------
# Fakes
# --------------------------------------------------------------------------


async def test_fake_engine_read_outputs(tmp_path: Path):
    eng = FakeEngine(out_files={"a": b"12345", "b": b"678", "link": "not a regular file", "big": b"x" * 20})
    tmpl = await eng.build_template(tmp_path, "ep-fake-tmpl")
    vm = await eng.restore(tmpl, "a1", "ep-fake-a1")
    pol = FilePolicy(outbound=True, max_out_bytes=6)
    with pytest.raises(RuntimeError, match="before kill"):
        await eng.read_outputs(vm, ["a"], pol)
    await eng.kill(vm)
    outputs, refused = await eng.read_outputs(vm, ["a", "b", "link", "big", "nope"], pol)
    assert outputs == {"a": b"12345"}
    assert refused == {"b": "too large", "link": "not a regular file", "big": "too large", "nope": "missing"}
    with pytest.raises(ValueError):
        await eng.read_outputs(vm, ["../a"], pol)
    with pytest.raises(ValueError):
        await eng.read_outputs(vm, ["a"], FilePolicy(inbound=True))
    await eng.cleanup(vm)


async def test_fake_exec_client_records_files():
    ex = FakeExecClient()
    await ex.run(Path("/x"), "c", 1, files={"a": b"1"})
    await ex.run(Path("/x"), "c", 1)
    assert ex.files == [{"a": b"1"}, None]
